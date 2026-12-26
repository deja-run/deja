//! The contact sheet of `deja shots`: one HTML file that loads nothing, not even the screenshots
//! beside it.

use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use deja_flow::{PixelDiff, Pixels, escape_xml};

/// Screenshots are embedded at most this wide. The original stays in its own file.
const MAX_EMBEDDED_WIDTH: usize = 640;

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
    pub baseline: Option<SheetBaseline>,
}

pub struct SheetBaseline {
    pub diff: PixelDiff,
    /// Whether the difference is allowed. `None` if there is no threshold.
    pub passed: Option<bool>,
    /// `data:` URI of the old screenshot, if the new one looks different.
    pub old_uri: Option<String>,
    /// `data:` URI of the new one with the changed pixels in red, from [`embed_overlay`].
    pub overlay_uri: Option<String>,
}

/// The screenshot as a `data:` URI, made smaller if it is large. `pixels` is `png` decoded.
#[must_use]
pub fn embed(png: &[u8], pixels: Option<&Pixels>) -> String {
    let small = pixels
        .and_then(|pixels| pixels.shrink(MAX_EMBEDDED_WIDTH))
        .and_then(|pixels| pixels.encode());
    data_uri(small.as_deref().unwrap_or(png))
}

/// [`embed`] for a [`Pixels::diff_overlay`], given also as `png`. No changed pixel gets lost.
#[must_use]
pub fn embed_overlay(png: &[u8], overlay: &Pixels) -> String {
    let small = overlay
        .shrink_overlay(MAX_EMBEDDED_WIDTH)
        .and_then(|pixels| pixels.encode());
    data_uri(small.as_deref().unwrap_or(png))
}

fn data_uri(png: &[u8]) -> String {
    format!("data:image/png;base64,{}", BASE64.encode(png))
}

const STYLE: &str = "
:root{color-scheme:light dark;--bg:#f5f5f7;--card:#fff;--text:#1d1d1f;--muted:#6e6e73;--line:#d2d2d7;--warn:#b25000;--fail:#c4001a;--pass:#1a7a34}
@media(prefers-color-scheme:dark){:root{--bg:#161617;--card:#232325;--text:#f5f5f7;--muted:#a1a1a6;--line:#424245;--warn:#ff9f0a;--fail:#ff6961;--pass:#30d158}}
body{margin:0;padding:24px;background:var(--bg);color:var(--text);font:14px/1.4 system-ui,sans-serif}
h1{font-size:22px;margin:0 0 4px}header{margin-bottom:24px}p{margin:0;color:var(--muted)}
main{display:flex;flex-wrap:wrap;gap:20px;align-items:flex-start}
article{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px;max-width:100%;box-sizing:border-box}
h2{font-size:15px;margin:0;overflow-wrap:anywhere}article p{overflow-wrap:anywhere}
.images{display:flex;flex-wrap:wrap;gap:16px;margin-top:12px}figure{margin:0}
img{display:block;width:240px;max-width:100%;border:1px solid var(--line);border-radius:8px}
figcaption{margin-top:6px}.badge{display:inline-block;margin:6px 6px 0 0;padding:1px 8px;border:1px solid var(--line);border-radius:99px;font-size:12px;color:var(--muted)}
.changed{color:var(--warn);border-color:var(--warn)}.fail{color:var(--fail);border-color:var(--fail)}.pass{color:var(--pass);border-color:var(--pass)}
";

fn badge(html: &mut String, what: &str, diff: PixelDiff, highlight: bool) {
    let class = if highlight && !diff.is_unchanged() {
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

/// Opens a `<figure>` with a caption. `name` and `caption` are already escaped.
fn figure(html: &mut String, uri: &str, name: &str, caption: &str) {
    let _ = write!(
        html,
        "<figure><img src=\"{}\" alt=\"{name}, {caption}\"><figcaption>{caption}</figcaption>",
        escape_xml(uri)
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
            figure(&mut html, &image.data_uri, &name, &theme);
            if let Some(baseline) = &image.baseline {
                badge(&mut html, "baseline", baseline.diff, true);
                if let Some(passed) = baseline.passed {
                    let status = if passed { "pass" } else { "fail" };
                    let _ = write!(html, "<span class=\"badge {status}\">{status}</span>");
                }
                let others = [
                    (&baseline.old_uri, "baseline"),
                    (&baseline.overlay_uri, "difference"),
                ];
                for (uri, what) in others {
                    if let Some(uri) = uri {
                        html.push_str("</figure>");
                        figure(&mut html, uri, &name, &format!("{theme}, {what}"));
                    }
                }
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

    fn changed(changed_pct: f64) -> PixelDiff {
        PixelDiff::Compared {
            changed_pct,
            changed_pixels: 5,
            total_pixels: 100,
        }
    }

    fn sheet(evil: &str, baseline: SheetBaseline) -> String {
        let card = SheetCard {
            flow: evil.to_string(),
            name: evil.to_string(),
            images: vec![SheetImage {
                theme: evil.to_string(),
                data_uri: embed(b"png", None),
                baseline: Some(baseline),
            }],
            theme_diff: None,
        };
        render(evil, evil, &[card])
    }

    #[test]
    fn a_changed_screen_is_shown_with_its_baseline_and_difference() {
        let html = sheet(
            "home",
            SheetBaseline {
                diff: changed(5.0),
                passed: Some(false),
                old_uri: Some(embed(b"old", None)),
                overlay_uri: Some(embed(b"overlay", None)),
            },
        );
        assert!(html.contains("baseline: 5.00% changed"));
        assert!(html.contains("<span class=\"badge fail\">fail</span>"));
        for caption in ["home", "home, baseline", "home, difference"] {
            assert!(html.contains(&format!("<figcaption>{caption}</figcaption>")));
        }
        assert_eq!(html.matches("<figure>").count(), 3);
        assert_eq!(html.matches("</figure>").count(), 3);

        let html = sheet(
            "home",
            SheetBaseline {
                diff: changed(0.0),
                passed: Some(true),
                old_uri: None,
                overlay_uri: None,
            },
        );
        assert!(html.contains("<span class=\"badge pass\">pass</span>"));
        assert_eq!(html.matches("<img").count(), 1);
    }

    #[test]
    fn names_cannot_add_markup_and_nothing_is_loaded() {
        let evil = "\"><script>alert(1)</script><img src=x onerror='alert(1)'>";
        let html = sheet(
            evil,
            SheetBaseline {
                diff: changed(5.0),
                passed: None,
                old_uri: None,
                overlay_uri: None,
            },
        );
        assert!(!html.contains("<script"), "{html}");
        assert_eq!(html.matches("<img").count(), 1, "{html}");
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("default-src 'none'"));
        assert!(html.contains("baseline: 5.00% changed"));
        assert!(!html.contains("http://") && !html.contains("https://"));
    }
}
