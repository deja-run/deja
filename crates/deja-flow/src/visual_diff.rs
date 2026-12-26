//! Pixel comparison of PNG screenshots, for `assertScreenshot` and `deja shots`.

use std::io::Cursor;

use serde::{Deserialize, Serialize};

/// Room for every phone, tablet and desktop screen; a PNG that claims more is not decoded.
const MAX_PIXELS: u64 = 40_000_000;
/// Differences up to this in every channel are invisible, and come from dithering and rounding.
pub const DEFAULT_PIXEL_TOLERANCE: u8 = 2;
/// Changed pixels in [`Pixels::diff_overlay`].
const HIGHLIGHT: [u8; 4] = [255, 0, 0, 255];

/// An 8-bit RGBA picture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pixels {
    width: usize,
    height: usize,
    rgba: Vec<u8>,
}

/// Width and height in pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PixelSize {
    pub width: u32,
    pub height: u32,
}

impl std::fmt::Display for PixelSize {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}x{}", self.width, self.height)
    }
}

impl Pixels {
    /// `None` unless `rgba` has exactly four bytes for each pixel.
    #[must_use]
    pub fn from_rgba(width: usize, height: usize, rgba: Vec<u8>) -> Option<Self> {
        let expected = width.checked_mul(height)?.checked_mul(4)?;
        (rgba.len() == expected).then_some(Self {
            width,
            height,
            rgba,
        })
    }

    /// `None` if `bytes` is no PNG that can be decoded safely. Every color type becomes RGBA.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let limits = png::Limits {
            bytes: usize::try_from(MAX_PIXELS * 8).ok()?,
        };
        let mut decoder = png::Decoder::new_with_limits(Cursor::new(bytes), limits);
        // Also expands palettes to RGB or RGBA.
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
        Self::from_rgba(frame.width as usize, frame.height as usize, rgba)
    }

    /// Averages blocks of pixels until the picture is at most `max_width` wide. `None` if it already is.
    #[must_use]
    pub fn shrink(&self, max_width: usize) -> Option<Self> {
        self.shrink_keeping(max_width, None)
    }

    /// [`Self::shrink`] for a [`Self::diff_overlay`]: a block with any changed pixel stays red, so that single
    /// pixels do not fade away.
    #[must_use]
    pub fn shrink_overlay(&self, max_width: usize) -> Option<Self> {
        self.shrink_keeping(max_width, Some(HIGHLIGHT))
    }

    fn shrink_keeping(&self, max_width: usize, keep: Option<[u8; 4]>) -> Option<Self> {
        let block = self.width.div_ceil(max_width.max(1));
        if block <= 1 {
            return None;
        }
        let (width, height) = (self.width.div_ceil(block), self.height.div_ceil(block));
        let mut rgba = Vec::with_capacity(width * height * 4);
        for top in (0..self.height).step_by(block) {
            for left in (0..self.width).step_by(block) {
                let mut sum = [0u32; 4];
                let mut count = 0;
                let mut is_kept = false;
                for y in top..(top + block).min(self.height) {
                    for x in left..(left + block).min(self.width) {
                        let at = (y * self.width + x) * 4;
                        let pixel = &self.rgba[at..at + 4];
                        is_kept |= keep.is_some_and(|keep| pixel == keep);
                        for (sum, value) in sum.iter_mut().zip(pixel) {
                            *sum += u32::from(*value);
                        }
                        count += 1;
                    }
                }
                rgba.extend(match keep {
                    Some(keep) if is_kept => keep,
                    _ => sum.map(|sum| (sum / count) as u8),
                });
            }
        }
        Some(Self {
            width,
            height,
            rgba,
        })
    }

    /// As an RGBA PNG.
    #[must_use]
    pub fn encode(&self) -> Option<Vec<u8>> {
        let mut bytes = Vec::new();
        let PixelSize { width, height } = self.size();
        let mut encoder = png::Encoder::new(&mut bytes, width, height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header().ok()?;
        writer.write_image_data(&self.rgba).ok()?;
        writer.finish().ok()?;
        Some(bytes)
    }

    #[must_use]
    pub fn size(&self) -> PixelSize {
        // Both came from a PNG header or a caller's buffer, far below the limit.
        let side = |length: usize| u32::try_from(length).unwrap_or(u32::MAX);
        PixelSize {
            width: side(self.width),
            height: side(self.height),
        }
    }

    #[must_use]
    pub fn rgba(&self) -> &[u8] {
        &self.rgba
    }

    fn pixels(&self) -> &[[u8; 4]] {
        self.rgba.as_chunks().0
    }

    /// `current` in pale gray, with every pixel in red that [`PixelDiff::between`] counts as changed.
    /// `None` if the sizes differ.
    #[must_use]
    pub fn diff_overlay(baseline: &Self, current: &Self, tolerance: u8) -> Option<Self> {
        if baseline.size() != current.size() {
            return None;
        }
        let pairs = baseline.pixels().iter().zip(current.pixels());
        let rgba = pairs
            .flat_map(|(old, new)| {
                if differs(old, new, tolerance) {
                    return HIGHLIGHT;
                }
                let [r, g, b, _] = new.map(u32::from);
                let gray = (r * 299 + g * 587 + b * 114) / 1000;
                // Between 170 and 255, so that the red stands out also on a dark screen.
                let pale = (170 + gray / 3) as u8;
                [pale, pale, pale, 255]
            })
            .collect();
        Self::from_rgba(current.width, current.height, rgba)
    }
}

/// A number from 0 to 100 as it is written, `digits / 10^decimals`. No float has the exact value of `0.1`, but
/// the shortest text that gives a float is what was written, up to 15 digits.
fn decimal(percent: f64) -> Option<(u64, u32)> {
    let text = percent.abs().to_string();
    let (whole, fraction) = text.split_once('.').unwrap_or((&text, ""));
    let digits = format!("{whole}{fraction}").parse().ok()?;
    Some((digits, u32::try_from(fraction.len()).ok()?))
}

/// `100 - percent` without the noise of floats: `100.0 - 99.9` is a bit less than 0.1.
pub(crate) fn remaining_percent(percent: f64) -> f64 {
    let exact = || {
        let (digits, decimals) = decimal(percent)?;
        let whole = 10_u128.checked_pow(decimals)?.checked_mul(100)?;
        let left = whole.checked_sub(u128::from(digits))?;
        format!("{left}e-{decimals}").parse().ok()
    };
    exact().unwrap_or(100.0 - percent)
}

fn differs(a: &[u8; 4], b: &[u8; 4], tolerance: u8) -> bool {
    a.iter().zip(b).any(|(a, b)| a.abs_diff(*b) > tolerance)
}

/// How two screenshots differ.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "status")]
pub enum PixelDiff {
    #[serde(rename_all = "camelCase")]
    Compared {
        /// Share of pixels that differ, from 0 to 100.
        changed_pct: f64,
        changed_pixels: u64,
        total_pixels: u64,
    },
    #[serde(rename_all = "camelCase")]
    SizeDiffers {
        baseline_size: PixelSize,
        current_size: PixelSize,
    },
    /// There is no such screenshot in the baseline.
    Missing,
    /// One of the two is no readable PNG.
    Unreadable,
}

impl PixelDiff {
    /// A pixel counts as changed if any of its channels differs by more than `tolerance`.
    #[must_use]
    pub fn between(baseline: Option<&Pixels>, current: Option<&Pixels>, tolerance: u8) -> Self {
        let (Some(baseline), Some(current)) = (baseline, current) else {
            return Self::Unreadable;
        };
        if baseline.size() != current.size() {
            return Self::SizeDiffers {
                baseline_size: baseline.size(),
                current_size: current.size(),
            };
        }
        let changed = baseline
            .pixels()
            .iter()
            .zip(current.pixels())
            .filter(|(old, new)| differs(old, new, tolerance))
            .count();
        let total = current.pixels().len();
        Self::Compared {
            changed_pct: changed as f64 * 100.0 / total.max(1) as f64,
            changed_pixels: changed as u64,
            total_pixels: total as u64,
        }
    }

    /// Whether the pictures could be compared and at most `max_changed_pct` percent of the pixels differ. Counts
    /// pixels, so that exactly the limit always passes.
    #[must_use]
    pub fn is_within(self, max_changed_pct: f64) -> bool {
        let Self::Compared {
            changed_pixels,
            total_pixels,
            ..
        } = self
        else {
            return false;
        };
        if max_changed_pct.is_nan() || max_changed_pct < 0.0 {
            return false;
        }
        if max_changed_pct >= 100.0 {
            return changed_pixels <= total_pixels;
        }
        let Some((digits, decimals)) = decimal(max_changed_pct) else {
            return false;
        };
        // `changed / total <= digits / 10^decimals / 100`, without a division. The right side always fits: a
        // number below 100 has at most 17 digits.
        let allowed = u128::from(digits) * u128::from(total_pixels);
        let changed = 10_u128
            .checked_pow(decimals)
            .and_then(|scale| scale.checked_mul(100 * u128::from(changed_pixels)));
        changed.map_or(changed_pixels == 0, |changed| changed <= allowed)
    }

    #[must_use]
    pub fn is_unchanged(self) -> bool {
        self.is_within(0.0)
    }

    /// `12.34% changed`; never `0.00%` for pictures that do differ.
    #[must_use]
    pub fn label(self) -> String {
        match self {
            Self::Compared {
                changed_pct: 0.0, ..
            } => "unchanged".to_string(),
            Self::Compared { changed_pct, .. } if changed_pct < 0.01 => {
                "<0.01% changed".to_string()
            }
            Self::Compared { changed_pct, .. } => format!("{changed_pct:.2}% changed"),
            Self::SizeDiffers { .. } => "size differs".to_string(),
            Self::Missing => "new".to_string(),
            Self::Unreadable => "not comparable".to_string(),
        }
    }
}

/// Two screenshots compared, with what is needed to show the difference.
#[derive(Debug, Clone, PartialEq)]
pub struct Comparison {
    pub diff: PixelDiff,
    /// [`Pixels::diff_overlay`], if more pixels changed than allowed.
    pub overlay: Option<Pixels>,
}

impl Comparison {
    /// With an overlay for every change.
    #[must_use]
    pub fn new(baseline: Option<&Pixels>, current: Option<&Pixels>, tolerance: u8) -> Self {
        Self::allowing(0.0, baseline, current, tolerance)
    }

    /// Makes no overlay if the difference [`PixelDiff::is_within`] `max_changed_pct`.
    #[must_use]
    pub fn allowing(
        max_changed_pct: f64,
        baseline: Option<&Pixels>,
        current: Option<&Pixels>,
        tolerance: u8,
    ) -> Self {
        let diff = PixelDiff::between(baseline, current, tolerance);
        let overlay = match (baseline, current) {
            (Some(baseline), Some(current)) if !diff.is_within(max_changed_pct) => {
                Pixels::diff_overlay(baseline, current, tolerance)
            }
            _ => None,
        };
        Self { diff, overlay }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn picture(width: usize, height: usize, color: [u8; 4]) -> Pixels {
        Pixels::from_rgba(width, height, color.repeat(width * height)).unwrap()
    }

    fn compare(a: &Pixels, b: &Pixels, tolerance: u8) -> PixelDiff {
        PixelDiff::between(Some(a), Some(b), tolerance)
    }

    #[test]
    fn identical_pictures_have_no_difference() {
        let white = picture(10, 10, [255; 4]);
        let same = Pixels::decode(&white.encode().unwrap()).unwrap();
        assert_eq!(same, white);
        let comparison = Comparison::new(Some(&white), Some(&same), 0);
        assert_eq!(
            comparison.diff,
            PixelDiff::Compared {
                changed_pct: 0.0,
                changed_pixels: 0,
                total_pixels: 100,
            }
        );
        assert_eq!(comparison.overlay, None);
        assert_eq!(comparison.diff.label(), "unchanged");
    }

    #[test]
    fn tolerance_applies_to_each_channel_and_includes_its_limit() {
        let white = picture(10, 10, [255; 4]);
        for channel in 0..4 {
            let mut smoothed = white.clone();
            smoothed.rgba[channel] = 245;
            let changed = |tolerance| match compare(&white, &smoothed, tolerance) {
                PixelDiff::Compared { changed_pixels, .. } => changed_pixels,
                other => panic!("{other:?}"),
            };
            assert_eq!((changed(0), changed(9), changed(10)), (1, 1, 0));
        }
        let black = picture(10, 10, [0; 4]);
        assert!(compare(&white, &black, 255).is_unchanged());
    }

    #[test]
    fn threshold_includes_its_limit_and_needs_a_comparison() {
        let white = picture(10, 10, [255; 4]);
        let mut changed = white.clone();
        changed.rgba[0] = 0;
        let diff = compare(&white, &changed, 0);
        assert!(diff.is_within(1.0) && !diff.is_within(0.99));
        assert_eq!(diff.label(), "1.00% changed");
        assert!(!PixelDiff::Missing.is_within(100.0));
        assert!(!PixelDiff::Unreadable.is_within(100.0));
    }

    #[test]
    fn exactly_the_limit_passes_and_one_pixel_more_fails() {
        let diff = |changed_pixels, total_pixels| PixelDiff::Compared {
            changed_pct: changed_pixels as f64 / total_pixels as f64 * 100.0,
            changed_pixels,
            total_pixels,
        };
        // Every limit with one decimal, on pictures of up to the largest size.
        for total in [1_000, 1_179 * 2_556 * 10, MAX_PIXELS] {
            for tenths in 0..1_000 {
                let limit = tenths as f64 / 10.0;
                let most = total * tenths / 1_000;
                for limit in [limit, remaining_percent(remaining_percent(limit))] {
                    assert!(diff(most, total).is_within(limit), "{most}/{total} {limit}");
                    assert!(!diff(most + 1, total).is_within(limit), "{total} {limit}");
                }
            }
        }
        assert!(diff(7, 100).is_within(7.0) && !diff(8, 100).is_within(7.0));
        assert!(!diff(1, MAX_PIXELS).is_unchanged());
    }

    #[test]
    fn a_limit_just_below_the_difference_fails() {
        let diff = |changed_pixels, total_pixels| PixelDiff::Compared {
            changed_pct: changed_pixels as f64 / total_pixels as f64 * 100.0,
            changed_pixels,
            total_pixels,
        };
        for (changed, total) in [(1, 100), (10, 1_000), (400_000, MAX_PIXELS)] {
            assert!(diff(changed, total).is_within(1.0));
            for below in [
                0.9999999,
                0.999999999,
                0.99999999999999,
                1.0_f64.next_down(),
            ] {
                assert!(!diff(changed, total).is_within(below), "{total} {below}");
            }
        }
        // 1 of 3 is 33.333...%, which no limit with an end can match.
        assert!(!diff(1, 3).is_within(33.33333333333333));
        assert!(diff(1, 3).is_within(33.33333333333334));
        // 0.0000025% of the largest picture is one pixel.
        assert!(diff(1, MAX_PIXELS).is_within(0.0000025));
        assert!(!diff(1, MAX_PIXELS).is_within(0.0000024999999));
    }

    #[test]
    fn unusual_limits_are_compared_too() {
        let diff = |changed_pixels| PixelDiff::Compared {
            changed_pct: changed_pixels as f64,
            changed_pixels,
            total_pixels: 100,
        };
        for tiny in [f64::MIN_POSITIVE, 1e-60, 0.0, -0.0] {
            assert!(diff(0).is_within(tiny) && !diff(1).is_within(tiny));
        }
        for all in [100.0, 1e300, f64::INFINITY] {
            assert!(diff(100).is_within(all));
        }
        for never in [f64::NAN, -1.0, f64::NEG_INFINITY] {
            assert!(!diff(0).is_within(never));
        }
    }

    #[test]
    fn the_rest_of_a_percentage_is_exact() {
        for (percent, rest) in [
            (99.9, 0.1),
            (93.1, 6.9),
            (95.0, 5.0),
            (0.0, 100.0),
            (100.0, 0.0),
            (99.00000000001, 0.99999999999),
            // Too small to matter, and too long for whole numbers.
            (1e-36, 100.0),
            (1e-37, 100.0),
            (1e-38, 100.0),
            (1e-300, 100.0),
        ] {
            assert_eq!(remaining_percent(percent), rest);
        }
    }

    #[test]
    fn an_allowed_difference_gets_no_overlay() {
        let white = picture(10, 10, [255; 4]);
        let mut changed = white.clone();
        changed.rgba[0] = 0;
        let overlay = |max| Comparison::allowing(max, Some(&white), Some(&changed), 0).overlay;
        assert!(overlay(1.0).is_none());
        assert!(overlay(0.9).is_some());
    }

    #[test]
    fn other_sizes_and_broken_files_are_not_compared() {
        let white = picture(10, 10, [255; 4]);
        // As many pixels, in another shape.
        let wide = picture(20, 5, [255; 4]);
        let comparison = Comparison::new(Some(&white), Some(&wide), 255);
        let PixelDiff::SizeDiffers {
            baseline_size,
            current_size,
        } = comparison.diff
        else {
            panic!("{comparison:?}");
        };
        assert_eq!(baseline_size.to_string(), "10x10");
        assert_eq!(current_size.to_string(), "20x5");
        assert_eq!(comparison.overlay, None);
        assert!(!comparison.diff.is_within(100.0));

        assert!(Pixels::decode(b"\x89PNG\r\n\x1a\n").is_none());
        assert_eq!(
            PixelDiff::between(Some(&white), None, 0),
            PixelDiff::Unreadable
        );
    }

    #[test]
    fn overlay_marks_exactly_the_changed_pixels() {
        let black = picture(4, 2, [0, 0, 0, 255]);
        let mut changed = black.clone();
        changed.rgba[4 * 5] = 200;
        changed.rgba[4 * 6] = 3;
        let comparison = Comparison::new(Some(&black), Some(&changed), 5);
        let overlay = comparison.overlay.unwrap();
        assert_eq!(
            Pixels::decode(&overlay.encode().unwrap()),
            Some(overlay.clone())
        );
        assert_eq!(overlay.size(), black.size());
        for (index, pixel) in overlay.pixels().iter().enumerate() {
            let expected = if index == 5 {
                HIGHLIGHT
            } else {
                [170, 170, 170, 255]
            };
            assert_eq!(*pixel, expected, "pixel {index}");
        }
    }

    #[test]
    fn every_color_type_becomes_rgba() {
        let encode = |color, palette: Option<Vec<u8>>, data: &[u8]| {
            let mut bytes = Vec::new();
            let mut encoder = png::Encoder::new(&mut bytes, 2, 1);
            encoder.set_color(color);
            encoder.set_depth(png::BitDepth::Eight);
            if let Some(palette) = palette {
                encoder.set_palette(palette);
            }
            let mut writer = encoder.write_header().unwrap();
            writer.write_image_data(data).unwrap();
            writer.finish().unwrap();
            bytes
        };
        let expected = [9, 9, 9, 255, 70, 70, 70, 255];
        for png in [
            encode(png::ColorType::Rgba, None, &expected),
            encode(png::ColorType::Rgb, None, &[9, 9, 9, 70, 70, 70]),
            encode(png::ColorType::Grayscale, None, &[9, 70]),
            encode(png::ColorType::GrayscaleAlpha, None, &[9, 255, 70, 255]),
            encode(
                png::ColorType::Indexed,
                Some(vec![70, 70, 70, 9, 9, 9]),
                &[1, 0],
            ),
        ] {
            assert_eq!(Pixels::decode(&png).unwrap().rgba(), expected);
        }
    }

    #[test]
    fn large_pictures_shrink_by_whole_blocks() {
        let large = picture(1290, 20, [10, 20, 30, 255]);
        let small = large.shrink(640).unwrap();
        assert_eq!(small.size().to_string(), "430x7");
        assert_eq!(small.rgba[..4], [10, 20, 30, 255]);
        assert!(small.shrink(640).is_none());

        let mut overlay = picture(1290, 20, [170, 170, 170, 255]);
        overlay.rgba[..4].copy_from_slice(&HIGHLIGHT);
        let small = overlay.shrink_overlay(640).unwrap();
        assert_eq!(small.rgba[..8], [255, 0, 0, 255, 170, 170, 170, 255]);
    }

    #[test]
    fn a_tiny_difference_is_not_shown_as_zero() {
        let tiny = PixelDiff::Compared {
            changed_pct: 0.001,
            changed_pixels: 1,
            total_pixels: 100_000,
        };
        assert_eq!(tiny.label(), "<0.01% changed");
    }
}
