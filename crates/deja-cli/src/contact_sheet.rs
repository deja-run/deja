//! The contact sheet of `deja shots`: one HTML file that loads nothing, not even the screenshots
//! beside it, and the pixel comparison behind its badges.

use std::fmt::Write as _;
use std::io::Cursor;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use deja_flow::escape_xml;
use serde::{Deserialize, Serialize};

/// Room for every phone, tablet and desktop screen; a PNG that claims more is not decoded.
const MAX_PIXELS: u64 = 40_000_000;
/// Differences up to this in every channel are invisible, and come from dithering and rounding.
const CHANNEL_TOLERANCE: u8 = 2;
/// Screenshots are embedded at most this wide. The original stays in its own file.
const MAX_EMBEDDED_WIDTH: usize = 640;

/// An 8-bit RGBA picture.
pub struct Pixels {
    width: usize,
    height: usize,
    rgba: Vec<u8>,
}

impl Pixels {
    /// `None` if `bytes` is no PNG that can be decoded safely.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let limits = png::Limits {
            bytes: usize::try_from(MAX_PIXELS * 8).ok()?,
        };
        let mut decoder = png::Decoder::new_with_limits(Cursor::new(bytes), limits);
        decoder.set_transformations(png::Transformations::normalize_to_color8());
        let mut reader = decoder.read_info().ok()?;
        let info = reader.info();
        if u64::from(info.width) * u64::from(info.height) > MAX_PIXELS {
            return None;
        }
        let mut buffer = vec![0; reader.output_buffer_size()?];
        let frame = reader.next_frame(&mut buffer).ok()?;
        buffer.truncate(frame.buffer_size());
        let rgba = match frame.color_type {
            png::ColorType::Rgba => buffer,
            png::ColorType::Rgb => buffer
                .as_chunks::<3>()
                .0
                .iter()
                .flat_map(|p| [p[0], p[1], p[2], 255])
                .collect(),
            png::ColorType::Grayscale => buffer.iter().flat_map(|&g| [g, g, g, 255]).collect(),
            png::ColorType::GrayscaleAlpha => buffer
                .as_chunks::<2>()
                .0
                .iter()
                .flat_map(|p| [p[0], p[0], p[0], p[1]])
                .collect(),
            png::ColorType::Indexed => return None,
        };
        let (width, height) = (frame.width as usize, frame.height as usize);
        (rgba.len() == width * height * 4).then_some(Self {
            width,
            height,
            rgba,
        })
    }

    /// Averages blocks of pixels until the picture is narrow enough to embed. `None` if it already is.
    fn shrink(&self) -> Option<Self> {
        let block = self.width.div_ceil(MAX_EMBEDDED_WIDTH);
        if block <= 1 {
            return None;
        }
        let (width, height) = (self.width.div_ceil(block), self.height.div_ceil(block));
        let mut rgba = Vec::with_capacity(width * height * 4);
        for top in (0..self.height).step_by(block) {
            for left in (0..self.width).step_by(block) {
                let mut sum = [0u32; 4];
                let mut count = 0;
                for y in top..(top + block).min(self.height) {
                    for x in left..(left + block).min(self.width) {
                        let at = (y * self.width + x) * 4;
                        for (sum, value) in sum.iter_mut().zip(&self.rgba[at..at + 4]) {
                            *sum += u32::from(*value);
                        }
                        count += 1;
                    }
                }
                rgba.extend(sum.map(|sum| (sum / count) as u8));
            }
        }
        Some(Self {
            width,
            height,
            rgba,
        })
    }

    fn encode(&self) -> Option<Vec<u8>> {
        let mut bytes = Vec::new();
        let (width, height) = (
            u32::try_from(self.width).ok()?,
            u32::try_from(self.height).ok()?,
        );
        let mut encoder = png::Encoder::new(&mut bytes, width, height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header().ok()?;
        writer.write_image_data(&self.rgba).ok()?;
        writer.finish().ok()?;
        Some(bytes)
    }
}

/// How two screenshots differ.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "status")]
pub enum PixelDiff {
    #[serde(rename_all = "camelCase")]
    Compared {
        /// Share of pixels that differ, from 0 to 100.
        changed_pct: f64,
    },
    SizeDiffers,
    /// There is no such screenshot in the baseline.
    Missing,
    /// One of the two is no readable PNG.
    Unreadable,
}

impl PixelDiff {
    #[must_use]
    pub fn between(a: Option<&Pixels>, b: Option<&Pixels>) -> Self {
        let (Some(a), Some(b)) = (a, b) else {
            return Self::Unreadable;
        };
        if (a.width, a.height) != (b.width, b.height) {
            return Self::SizeDiffers;
        }
        let differs = |(a, b): &(&[u8; 4], &[u8; 4])| {
            a.iter()
                .zip(*b)
                .any(|(a, b)| a.abs_diff(*b) > CHANNEL_TOLERANCE)
        };
        let pairs = a.rgba.as_chunks().0.iter().zip(b.rgba.as_chunks().0);
        let changed = pairs.filter(differs).count();
        let total = (a.width * a.height).max(1);
        Self::Compared {
            changed_pct: changed as f64 / total as f64 * 100.0,
        }
    }

    /// `12.34% changed`; never `0.00%` for pictures that do differ.
    #[must_use]
    pub fn label(self) -> String {
        match self {
            Self::Compared { changed_pct: 0.0 } => "unchanged".to_string(),
            Self::Compared { changed_pct } if changed_pct < 0.01 => "<0.01% changed".to_string(),
            Self::Compared { changed_pct } => format!("{changed_pct:.2}% changed"),
            Self::SizeDiffers => "size differs".to_string(),
            Self::Missing => "new".to_string(),
            Self::Unreadable => "not comparable".to_string(),
        }
    }
}

/// One screen, with a picture for each theme it was captured in.
pub struct SheetCard {
    pub flow: String,
    pub name: String,
    pub images: Vec<SheetImage>,
    /// Light compared with dark.
    pub theme_diff: Option<PixelDiff>,
}

pub struct SheetImage {
    pub theme: String,
    /// `data:` URI from [`embed`].
    pub data_uri: String,
    /// Compared with `--baseline`.
    pub baseline_diff: Option<PixelDiff>,
}

/// The screenshot as a `data:` URI, made smaller if it is large. `pixels` is `png` decoded.
#[must_use]
pub fn embed(png: &[u8], pixels: Option<&Pixels>) -> String {
    let small = pixels
        .and_then(Pixels::shrink)
        .and_then(|pixels| pixels.encode());
    let bytes = small.as_deref().unwrap_or(png);
    format!("data:image/png;base64,{}", BASE64.encode(bytes))
}

const STYLE: &str = "
:root{color-scheme:light dark;--bg:#f5f5f7;--card:#fff;--text:#1d1d1f;--muted:#6e6e73;--line:#d2d2d7;--warn:#b25000}
@media(prefers-color-scheme:dark){:root{--bg:#161617;--card:#232325;--text:#f5f5f7;--muted:#a1a1a6;--line:#424245;--warn:#ff9f0a}}
body{margin:0;padding:24px;background:var(--bg);color:var(--text);font:14px/1.4 system-ui,sans-serif}
h1{font-size:22px;margin:0 0 4px}header{margin-bottom:24px}p{margin:0;color:var(--muted)}
main{display:flex;flex-wrap:wrap;gap:20px;align-items:flex-start}
article{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px;max-width:100%;box-sizing:border-box}
h2{font-size:15px;margin:0;overflow-wrap:anywhere}article p{overflow-wrap:anywhere}
.images{display:flex;flex-wrap:wrap;gap:16px;margin-top:12px}figure{margin:0}
img{display:block;width:240px;max-width:100%;border:1px solid var(--line);border-radius:8px}
figcaption{margin-top:6px}.badge{display:inline-block;margin:6px 6px 0 0;padding:1px 8px;border:1px solid var(--line);border-radius:99px;font-size:12px;color:var(--muted)}
.changed{color:var(--warn);border-color:var(--warn)}
";

fn badge(html: &mut String, what: &str, diff: PixelDiff, highlight: bool) {
    let unchanged = diff == PixelDiff::Compared { changed_pct: 0.0 };
    let class = if highlight && !unchanged {
        "badge changed"
    } else {
        "badge"
    };
    let _ = write!(
        html,
        "<span class=\"{class}\">{what}: {}</span>",
        escape_xml(&diff.label())
    );
}

/// The whole page. Text is escaped here; redact it before. The content security policy blocks scripts
/// and all requests, should anything get past the escaping.
#[must_use]
pub fn render(title: &str, subtitle: &str, cards: &[SheetCard]) -> String {
    let (title, subtitle) = (escape_xml(title), escape_xml(subtitle));
    let mut html = format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; img-src data:; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">\n\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n\
         <title>{title}</title>\n<style>{STYLE}</style>\n</head>\n<body>\n\
         <header><h1>{title}</h1><p>{subtitle}</p></header>\n<main>\n"
    );
    for card in cards {
        let (flow, name) = (escape_xml(&card.flow), escape_xml(&card.name));
        let _ = write!(html, "<article><h2>{name}</h2><p>{flow}</p>");
        if let Some(diff) = card.theme_diff {
            // Light and dark are meant to differ, so this is no warning.
            badge(&mut html, "light vs dark", diff, false);
        }
        html.push_str("<div class=\"images\">");
        for image in &card.images {
            let theme = escape_xml(&image.theme);
            let _ = write!(
                html,
                "<figure><img src=\"{}\" alt=\"{name}, {theme}\"><figcaption>{theme}</figcaption>",
                escape_xml(&image.data_uri)
            );
            if let Some(diff) = image.baseline_diff {
                badge(&mut html, "baseline", diff, true);
            }
            html.push_str("</figure>");
        }
        html.push_str("</div></article>\n");
    }
    html.push_str("</main>\n</body>\n</html>\n");
    html
}

#[cfg(test)]
mod tests {
    use super::*;

    fn picture(width: usize, height: usize, color: [u8; 4]) -> Pixels {
        Pixels {
            width,
            height,
            rgba: color.repeat(width * height),
        }
    }

    #[test]
    fn png_round_trip_and_diff() {
        let white = picture(10, 10, [255; 4]);
        let mut changed = Pixels::decode(&white.encode().unwrap()).unwrap();
        assert_eq!(
            PixelDiff::between(Some(&white), Some(&changed)).label(),
            "unchanged"
        );
        changed.rgba[0] = 253;
        assert_eq!(
            PixelDiff::between(Some(&white), Some(&changed)).label(),
            "unchanged"
        );
        changed.rgba[0] = 0;
        assert_eq!(
            PixelDiff::between(Some(&white), Some(&changed)),
            PixelDiff::Compared { changed_pct: 1.0 }
        );
        let other = picture(10, 11, [255; 4]);
        assert_eq!(
            PixelDiff::between(Some(&white), Some(&other)),
            PixelDiff::SizeDiffers
        );
        assert!(Pixels::decode(b"\x89PNG\r\n\x1a\n").is_none());
        assert_eq!(
            PixelDiff::between(Some(&white), None),
            PixelDiff::Unreadable
        );
        let tiny = PixelDiff::Compared { changed_pct: 0.001 };
        assert_eq!(tiny.label(), "<0.01% changed");
    }

    #[test]
    fn large_screenshots_are_embedded_smaller() {
        let large = picture(1290, 20, [10, 20, 30, 255]);
        let small = large.shrink().unwrap();
        assert_eq!((small.width, small.height), (430, 7));
        assert_eq!(small.rgba[..4], [10, 20, 30, 255]);
        assert!(small.shrink().is_none());
    }

    #[test]
    fn names_cannot_add_markup_and_nothing_is_loaded() {
        let evil = "\"><script>alert(1)</script><img src=x onerror='alert(1)'>";
        let card = SheetCard {
            flow: evil.to_string(),
            name: evil.to_string(),
            images: vec![SheetImage {
                theme: evil.to_string(),
                data_uri: embed(b"png", None),
                baseline_diff: Some(PixelDiff::Compared { changed_pct: 5.0 }),
            }],
            theme_diff: None,
        };
        let html = render(evil, evil, &[card]);
        assert!(!html.contains("<script"), "{html}");
        assert_eq!(html.matches("<img").count(), 1, "{html}");
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("default-src 'none'"));
        assert!(html.contains("baseline: 5.00% changed"));
        assert!(!html.contains("http://") && !html.contains("https://"));
    }
}
