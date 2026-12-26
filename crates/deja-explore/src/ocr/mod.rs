//! Opt-in reading of a screenshot when the accessibility tree says nothing, as for games, Canvas, and
//! Metal views.
//!
//! Only exploration and repair use this, and only if the caller asks for it. Everything it returns is
//! tagged [`ObservationSource::Pixels`], which no selector and no assertion of a flow ever matches, so
//! replay stays on the exact tree. Text is redacted before it leaves this module.

mod vision;

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::ops::Range;
use std::pin::Pin;
use std::sync::Arc;

use deja_core::{ObservationSource, ObservedElement};
use deja_flow::{
    CancellationToken, DriverError, PlatformDriver, UiHierarchy, UiNode, UiRect, UiSize,
    live_controls, static_texts,
};
use serde::Deserialize;
use thiserror::Error;

pub use vision::VisionOcr;

/// Type of an element that OCR found.
pub const OCR_ELEMENT_TYPE: &str = "OcrText";
/// What stands for a line that holds a secret.
const MASK: &str = "[REDACTED]";
const MIN_CONFIDENCE: f64 = 0.3;
const MAX_LINES: usize = 200;
/// Shorter secrets would hide half the screen when compared loosely. Exact redaction still finds them.
const MIN_FOLDED_SECRET: usize = 3;
/// Shorter ones must be whole words, together: parts of other words often make one.
const MIN_SECRET_INSIDE_WORDS: usize = 4;
/// How far the shapes of the screenshot and the screen may differ.
const MAX_ASPECT_ERROR: f64 = 0.03;

/// Why a screenshot could not be read.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum OcrError {
    #[error(
        "the OCR fallback is only available on macOS, where it uses Apple Vision (this is {0}); run without `--ocr-fallback`"
    )]
    UnsupportedPlatform(String),
    #[error(
        "the OCR helper could not be built with `xcrun swiftc` (are the Xcode tools installed?): {0}"
    )]
    Toolchain(String),
    #[error("text recognition failed: {0}")]
    Failed(String),
    #[error("text recognition timed out")]
    TimedOut,
    #[error("text recognition was cancelled")]
    Cancelled,
    /// Boxes could not be turned into places to tap.
    #[error("the screenshot cannot be mapped to the screen: {0}")]
    UnknownGeometry(String),
}

/// One line of text as the recognizer reports it: a box in fractions of the image, with the origin at
/// the bottom left. Not redacted.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct OcrLine {
    pub text: String,
    /// `0.0..=1.0`.
    pub confidence: f64,
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

/// All text of one image. Not redacted.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct OcrFrame {
    /// Pixels.
    pub width: u32,
    pub height: u32,
    pub lines: Vec<OcrLine>,
}

pub type OcrFuture<'a> = Pin<Box<dyn Future<Output = Result<OcrFrame, OcrError>> + Send + 'a>>;

/// Recognizes text in an image, on this machine.
pub trait OcrProvider: fmt::Debug + Send + Sync {
    /// Short name for diagnostics.
    fn name(&self) -> &str;

    /// `image` is a PNG or JPEG.
    fn recognize<'a>(&'a self, image: &'a [u8], cancel: &'a CancellationToken) -> OcrFuture<'a>;
}

/// The opt-in: without one of these, nothing ever reads pixels.
#[derive(Clone)]
pub struct OcrFallback {
    provider: Arc<dyn OcrProvider>,
    /// Folded, see [`fold`], with how many characters may differ, see [`allowed_errors`].
    secrets: BTreeMap<String, usize>,
}

impl fmt::Debug for OcrFallback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OcrFallback")
            .field("provider", &self.provider)
            .finish_non_exhaustive()
    }
}

impl OcrFallback {
    /// `secrets` are values that must stay hidden also if OCR misreads a character or splits them. They
    /// come on top of the caller's redaction.
    pub fn new<S: AsRef<str>>(
        provider: Arc<dyn OcrProvider>,
        secrets: impl IntoIterator<Item = S>,
    ) -> Self {
        let mut folded_secrets = BTreeMap::new();
        for secret in secrets {
            let secret = secret.as_ref().trim();
            let folded: String = secret.chars().filter_map(fold).collect();
            let len = folded.chars().count();
            if len >= MIN_FOLDED_SECRET {
                let errors = allowed_errors(secret.chars().count(), len);
                let known = folded_secrets.entry(folded).or_insert(errors);
                *known = errors.max(*known);
            }
        }
        Self {
            provider,
            secrets: folded_secrets,
        }
    }

    /// Takes a screenshot and returns what it says as a hierarchy of [`ObservationSource::Pixels`]
    /// nodes, redacted. `viewport` is the size of the screen as the tree reports it, if it is known.
    pub(crate) async fn read_screen(
        &self,
        driver: &dyn PlatformDriver,
        app_id: &str,
        viewport: Option<UiSize>,
        redact: &(dyn Fn(&str) -> String + Sync),
        cancel: &CancellationToken,
    ) -> Result<UiHierarchy, OcrScreenError> {
        let image = driver.take_screenshot(app_id, cancel).await?;
        let frame = self.provider.recognize(&image, cancel).await?;
        let screen = screen_size(driver.platform(), &frame, viewport)?;
        Ok(UiHierarchy {
            app_id: app_id.to_string(),
            viewport: Some(screen),
            nodes: self.nodes(&frame, screen, redact),
            ..UiHierarchy::default()
        })
    }

    /// `frame` as nodes in reading order, in the coordinates of `screen`.
    fn nodes(
        &self,
        frame: &OcrFrame,
        screen: UiSize,
        redact: &(dyn Fn(&str) -> String + Sync),
    ) -> Vec<UiNode> {
        let mut lines: Vec<(&OcrLine, Option<UiRect>)> = frame
            .lines
            .iter()
            .filter(|line| !line.text.trim().is_empty())
            .map(|line| (line, screen_rect(line, screen)))
            .collect();
        sort_for_reading(&mut lines);
        let is_shown = |(line, rect): &(&OcrLine, Option<UiRect>)| {
            line.confidence >= MIN_CONFIDENCE && rect.is_some()
        };

        // Before any line is dropped: the rest of a secret can be on one that is not shown. Once more
        // without those, since noise between two parts of a secret would hide that they belong together.
        let text = |at: &usize| lines[*at].0.text.as_str();
        let all: Vec<usize> = (0..lines.len()).collect();
        let shown: Vec<usize> = all
            .iter()
            .copied()
            .filter(|at| is_shown(&lines[*at]))
            .collect();
        let mut hides_secret = vec![false; lines.len()];
        for group in [&all, &shown] {
            let texts: Vec<&str> = group.iter().map(text).collect();
            for (at, hides) in group.iter().zip(lines_with_secrets(&texts, &self.secrets)) {
                hides_secret[*at] |= hides;
            }
        }

        shown
            .into_iter()
            .take(MAX_LINES)
            .filter_map(|at| {
                Some((
                    redact_line(text(&at), hides_secret[at], redact),
                    lines[at].1?,
                ))
            })
            .enumerate()
            .map(|(index, ((label, is_public), frame))| UiNode {
                index,
                observation_source: ObservationSource::Pixels,
                element_type: OCR_ELEMENT_TYPE.to_string(),
                label,
                // Like every control that only a secret names: nobody may choose it.
                enabled: is_public,
                hittable: is_public,
                is_on_screen: true,
                frame,
                ..UiNode::default()
            })
            .collect()
    }
}

/// Why [`OcrFallback::read_screen`] failed.
#[derive(Debug)]
pub(crate) enum OcrScreenError {
    Driver(DriverError),
    Ocr(OcrError),
}

impl From<DriverError> for OcrScreenError {
    fn from(err: DriverError) -> Self {
        Self::Driver(err)
    }
}

impl From<OcrError> for OcrScreenError {
    fn from(err: OcrError) -> Self {
        match err {
            OcrError::Cancelled => Self::Driver(DriverError::Cancelled),
            err => Self::Ocr(err),
        }
    }
}

impl fmt::Display for OcrScreenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Driver(err) => err.fmt(f),
            Self::Ocr(err) => err.fmt(f),
        }
    }
}

/// Whether the tree names nothing that a flow could use. A control without an id and a name is nothing.
pub(crate) fn is_opaque(hierarchy: &UiHierarchy) -> bool {
    let as_is = |text: &str| text.to_string();
    let is_unnamed =
        |control: &ObservedElement| control.id.trim().is_empty() && control.label.trim().is_empty();
    live_controls(hierarchy, &as_is)
        .iter()
        .all(|(control, _)| is_unnamed(control))
        && static_texts(hierarchy, &as_is).is_empty()
}

/// The size of the screen in the units of taps.
///
/// Android taps in the pixels of the screenshot. Everything else taps in points, which only the tree
/// knows: a guess would tap somewhere else.
fn screen_size(
    platform: &str,
    frame: &OcrFrame,
    viewport: Option<UiSize>,
) -> Result<UiSize, OcrError> {
    let image = UiSize::new(f64::from(frame.width), f64::from(frame.height));
    if !image.is_positive() {
        return Err(OcrError::UnknownGeometry("it is empty".to_string()));
    }
    if platform == "android" {
        return Ok(image);
    }
    let viewport = viewport.filter(|size| size.is_positive()).ok_or_else(|| {
        OcrError::UnknownGeometry("the app never reported the size of its screen".to_string())
    })?;
    let error = (image.width / image.height) / (viewport.width / viewport.height) - 1.0;
    if error.abs() > MAX_ASPECT_ERROR {
        return Err(OcrError::UnknownGeometry(
            "they have different shapes, as after a rotation".to_string(),
        ));
    }
    Ok(viewport)
}

/// From fractions with the origin at the bottom left to `screen` coordinates with the origin at the top
/// left, cut at the edges. `None` if nothing is left.
fn screen_rect(line: &OcrLine, screen: UiSize) -> Option<UiRect> {
    let part = |value: f64| value.clamp(0.0, 1.0);
    let (left, right) = (part(line.x), part(line.x + line.width));
    let (top, bottom) = (part(1.0 - line.y - line.height), part(1.0 - line.y));
    let rect = UiRect::new(
        left * screen.width,
        top * screen.height,
        (right - left) * screen.width,
        (bottom - top) * screen.height,
    );
    // Also false for NaN.
    (rect.width > 0.0 && rect.height > 0.0 && rect.x.is_finite() && rect.y.is_finite())
        .then_some(rect)
}

/// From top to bottom, and from left to right in one row, whose boxes never line up exactly. Lines
/// without a usable box come last.
fn sort_for_reading(lines: &mut [(&OcrLine, Option<UiRect>)]) {
    let middle = |rect: &Option<UiRect>| rect.map_or(f64::INFINITY, |rect| rect.center().y);
    let left = |rect: &Option<UiRect>| rect.map_or(f64::INFINITY, |rect| rect.x);
    lines.sort_by(|(_, a), (_, b)| middle(a).total_cmp(&middle(b)));
    let mut start = 0;
    while start < lines.len() {
        let Some(first) = lines[start].1 else {
            break;
        };
        let len = lines[start..]
            .iter()
            .take_while(|(_, rect)| middle(rect) < first.bottom())
            .count()
            .max(1);
        lines[start..start + len].sort_by(|(_, a), (_, b)| left(a).total_cmp(&left(b)));
        start += len;
    }
}

/// What is left of a character once everything that OCR confuses is the same. `None` for spaces and
/// punctuation.
fn fold(ch: char) -> Option<char> {
    let ch = ch.to_lowercase().next().unwrap_or(ch);
    match ch {
        'o' => Some('0'),
        'l' | 'i' | '|' => Some('1'),
        'z' => Some('2'),
        's' | '$' => Some('5'),
        'b' => Some('8'),
        ch if ch.is_alphanumeric() => Some(ch),
        _ => None,
    }
}

/// How many characters OCR may have misread, added, or lost in a secret of `len` characters, of which
/// `folded_len` are left by [`fold`]. A short one would look like half the words on a screen.
const fn allowed_errors(len: usize, folded_len: usize) -> usize {
    match (len, folded_len) {
        (_, ..=4) | (..=5, _) => 0,
        (..=11, _) => 1,
        _ => 2,
    }
}

/// The parts of `text` that are `secret` with at most `max_errors` characters replaced, added, or
/// missing.
fn near_matches(text: &[char], secret: &[char], max_errors: usize) -> Vec<Range<usize>> {
    // One column of the edit distance for each character of `text` (Sellers' algorithm): the errors of the
    // best match of `secret[..row]` that ends here, and where it starts. The earliest start wins a tie.
    let mut column: Vec<(usize, usize)> = (0..=secret.len()).map(|row| (row, 0)).collect();
    let mut found = Vec::new();
    for (at, ch) in text.iter().enumerate() {
        let errors_before = column[secret.len()].0;
        let mut diagonal = column[0];
        column[0] = (0, at + 1);
        for (row, expected) in secret.iter().enumerate() {
            let replaced = (diagonal.0 + usize::from(ch != expected), diagonal.1);
            let added = (column[row + 1].0 + 1, column[row + 1].1);
            let missing = (column[row].0 + 1, column[row].1);
            diagonal = column[row + 1];
            column[row + 1] = replaced.min(added).min(missing);
        }
        let (errors, start) = column[secret.len()];
        // Where it only gets worse, the match has ended before, and this is what follows it.
        if errors <= max_errors && errors <= errors_before {
            found.push(start..at + 1);
        }
    }
    found
}

/// Which of `texts`, in reading order, hold a part of a secret that OCR misread, spaced out, or split
/// over several lines.
fn lines_with_secrets(texts: &[&str], secrets: &BTreeMap<String, usize>) -> Vec<bool> {
    // Everything as one folded text, with the line of each character.
    let (folded, line_of): (Vec<char>, Vec<usize>) = texts
        .iter()
        .enumerate()
        .flat_map(|(line, text)| text.chars().filter_map(fold).map(move |ch| (ch, line)))
        .unzip();
    // Where a word starts in it, and where the text ends.
    let mut word_starts: Vec<bool> = Vec::with_capacity(folded.len() + 1);
    for text in texts {
        let mut is_start = true;
        for ch in text.chars().map(fold) {
            if ch.is_some() {
                word_starts.push(is_start);
            }
            is_start = ch.is_none();
        }
    }
    word_starts.push(true);
    let mut hides_secret = vec![false; texts.len()];
    for (secret, max_errors) in secrets {
        let secret: Vec<char> = secret.chars().collect();
        for part in near_matches(&folded, &secret, *max_errors) {
            let is_whole = word_starts[part.start] && word_starts[part.end];
            if secret.len() < MIN_SECRET_INSIDE_WORDS && !is_whole {
                continue;
            }
            for line in &line_of[part] {
                hides_secret[*line] = true;
            }
        }
    }
    hides_secret
}

/// `text` as it may be shown, and whether it held no secret at all.
fn redact_line(text: &str, hides_secret: bool, redact: &dyn Fn(&str) -> String) -> (String, bool) {
    let line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let shown = redact(&redact(&line));
    // What is still secret without the spaces was spaced out by OCR.
    let packed: String = shown.split_whitespace().collect();
    if hides_secret || redact(&packed) != packed {
        return (MASK.to_string(), false);
    }
    let is_public = shown == line;
    (shown, is_public)
}

/// The place of `rect` for a `point` of a flow, in whole numbers, as Maestro wants them.
///
/// A percentage fits other screens too, but the executor needs the tree for it, and a rounded one can
/// miss a small target.
pub(crate) fn point_spec(rect: UiRect, screen: UiSize, tree_is_readable: bool) -> String {
    let center = rect.center();
    let percent = |value: f64, extent: f64| (value / extent * 100.0).round();
    let (x, y) = (
        percent(center.x, screen.width),
        percent(center.y, screen.height),
    );
    let (at_x, at_y) = (x / 100.0 * screen.width, y / 100.0 * screen.height);
    let hits = at_x >= rect.x && at_x <= rect.right() && at_y >= rect.y && at_y <= rect.bottom();
    if tree_is_readable && hits {
        format!("{x}%,{y}%")
    } else {
        format!("{},{}", center.x.round(), center.y.round())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct Nothing;

    impl OcrProvider for Nothing {
        fn name(&self) -> &str {
            "nothing"
        }

        fn recognize<'a>(&'a self, _: &'a [u8], _: &'a CancellationToken) -> OcrFuture<'a> {
            Box::pin(std::future::ready(Ok(OcrFrame::default())))
        }
    }

    fn line(text: &str, x: f64, y: f64, width: f64, height: f64) -> OcrLine {
        OcrLine {
            text: text.to_string(),
            confidence: 1.0,
            x,
            y,
            width,
            height,
        }
    }

    fn close(rect: UiRect, expected: [f64; 4]) -> bool {
        [rect.x, rect.y, rect.width, rect.height]
            .iter()
            .zip(expected)
            .all(|(got, want)| (got - want).abs() < 1e-6)
    }

    #[test]
    fn boxes_move_from_the_bottom_left_to_the_top_left() {
        let screen = UiSize::new(400.0, 800.0);
        let rect = |x, y, w, h| screen_rect(&line("a", x, y, w, h), screen);
        // At the bottom of the image is a small `y` for Vision and a large one for taps.
        assert!(close(
            rect(0.25, 0.0, 0.5, 0.1).unwrap(),
            [100.0, 720.0, 200.0, 80.0]
        ));
        assert!(close(
            rect(0.0, 0.9, 1.0, 0.1).unwrap(),
            [0.0, 0.0, 400.0, 80.0]
        ));
        assert!(close(
            rect(-0.1, 0.95, 0.2, 0.1).unwrap(),
            [0.0, 0.0, 40.0, 40.0]
        ));
        for gone in [
            rect(1.0, 0.5, 0.1, 0.1),
            rect(0.5, 0.5, 0.0, 0.1),
            rect(f64::NAN, 0.5, 0.1, 0.1),
        ] {
            assert_eq!(gone, None);
        }
    }

    #[test]
    fn taps_use_the_units_of_the_platform_or_nothing() {
        let frame = OcrFrame {
            width: 1170,
            height: 2532,
            lines: Vec::new(),
        };
        let points = Some(UiSize::new(390.0, 844.0));
        assert_eq!(
            screen_size("android", &frame, points),
            Ok(UiSize::new(1170.0, 2532.0))
        );
        assert_eq!(
            screen_size("ios", &frame, points),
            Ok(UiSize::new(390.0, 844.0))
        );
        for unusable in [None, Some(UiSize::new(844.0, 390.0))] {
            assert!(matches!(
                screen_size("ios", &frame, unusable),
                Err(OcrError::UnknownGeometry(_))
            ));
        }
        assert!(screen_size("android", &OcrFrame::default(), None).is_err());
    }

    #[test]
    fn nodes_are_tagged_sorted_and_redacted() {
        let fallback = OcrFallback::new(Arc::new(Nothing), ["Hunter2-Zoo"]);
        assert!(!format!("{fallback:?}").to_lowercase().contains("hunter"));
        let redact = |text: &str| text.replace("ann@example.com", "[EMAIL]");
        let frame = OcrFrame {
            width: 100,
            height: 100,
            lines: vec![
                line("PLAY", 0.4, 0.1, 0.2, 0.1),
                line("Hi ann@example.com", 0.1, 0.8, 0.5, 0.1),
                // Misread and split.
                line("code: hunterz", 0.1, 0.6, 0.5, 0.1),
                line("- z0O !", 0.1, 0.5, 0.5, 0.1),
                line("ann @example. com", 0.1, 0.4, 0.5, 0.1),
                OcrLine {
                    confidence: 0.1,
                    ..line("noise", 0.1, 0.3, 0.5, 0.1)
                },
            ],
        };
        let nodes = fallback.nodes(&frame, UiSize::new(100.0, 100.0), &redact);
        let seen: Vec<(&str, bool)> = nodes
            .iter()
            .map(|node| (node.label.as_str(), node.enabled))
            .collect();
        assert_eq!(
            seen,
            [
                ("Hi [EMAIL]", false),
                (MASK, false),
                (MASK, false),
                (MASK, false),
                ("PLAY", true)
            ]
        );
        for (index, node) in nodes.iter().enumerate() {
            assert_eq!(node.index, index);
            assert_eq!(node.observation_source, ObservationSource::Pixels);
            assert_eq!(
                serde_json::to_value(node).unwrap()["observationSource"],
                "pixels"
            );
        }
    }

    #[test]
    fn a_secret_that_continues_on_a_dropped_line_stays_hidden() {
        let fallback = OcrFallback::new(Arc::new(Nothing), ["hunter2-zoo"]);
        let screen = UiSize::new(100.0, 100.0);
        let shown = |lines: Vec<OcrLine>| -> Vec<String> {
            let frame = OcrFrame {
                width: 100,
                height: 100,
                lines,
            };
            let nodes = fallback.nodes(&frame, screen, &|text: &str| text.to_string());
            nodes.into_iter().map(|node| node.label).collect()
        };
        let kept = || line("code hunter2", 0.1, 0.6, 0.5, 0.1);
        let rest = || line("-zoo", 0.1, 0.5, 0.5, 0.1);
        let unsure = |line: OcrLine| OcrLine {
            confidence: 0.1,
            ..line
        };
        assert_eq!(shown(vec![kept(), unsure(rest())]), [MASK]);
        assert_eq!(shown(vec![unsure(kept()), rest()]), [MASK]);
        // Without a usable box.
        let outside = OcrLine { x: 2.0, ..rest() };
        assert_eq!(shown(vec![kept(), outside]), [MASK]);
        // Noise between the parts, which is not shown either.
        let noise = unsure(line("x", 0.1, 0.55, 0.5, 0.02));
        assert_eq!(shown(vec![kept(), noise, rest()]), [MASK, MASK]);
        // Behind the last line that is shown.
        let mut many: Vec<OcrLine> = (0..MAX_LINES)
            .map(|nth| line("row", 0.1, 0.99 - nth as f64 * 0.004, 0.5, 0.001))
            .collect();
        many[MAX_LINES - 1].text = "hunter2".to_string();
        many.push(line("-zoo", 0.1, 0.01, 0.5, 0.001));
        let texts = shown(many);
        assert_eq!(texts.len(), MAX_LINES);
        assert_eq!(texts[MAX_LINES - 1], MASK);
        assert_eq!(texts[0], "row");
    }

    /// What is shown of `texts`, one below the other.
    fn shown(secret: &str, texts: &[&str]) -> Vec<String> {
        let fallback = OcrFallback::new(Arc::new(Nothing), [secret]);
        let frame = OcrFrame {
            width: 100,
            height: 100,
            lines: texts
                .iter()
                .enumerate()
                .map(|(nth, text)| line(text, 0.1, 0.9 - nth as f64 * 0.1, 0.5, 0.05))
                .collect(),
        };
        let nodes = fallback.nodes(&frame, UiSize::new(100.0, 100.0), &|text: &str| {
            text.to_string()
        });
        nodes.into_iter().map(|node| node.label).collect()
    }

    #[test]
    fn a_secret_with_misread_characters_stays_hidden() {
        for (secret, misread) in [
            ("mango-7429", "mango-742g"),
            ("mango-7429", "rango-7429"),
            ("mango-7429", "code: manqo-7429 (copy)"),
            ("mango-7429", "man go - 7A29"),
            // One lost, one added.
            ("mango-7429", "mang-7429"),
            ("mango-7429", "mango-74429"),
            ("hunter", "hvnter"),
            ("correct-horse-9", "corrcct-horse-g"),
        ] {
            assert_eq!(
                shown(secret, &["Save", misread, "Next"]),
                ["Save", MASK, "Next"]
            );
        }
        // Misread and split.
        assert_eq!(
            shown("mango-7429", &["Save", "mango-", "742g", "Next"]),
            ["Save", MASK, MASK, "Next"]
        );
    }

    #[test]
    fn a_short_secret_that_is_spaced_out_or_split_stays_hidden() {
        for texts in [["k7", "q"], ["code: k", "7q"], ["K 7", "Q"]] {
            assert_eq!(
                shown("k7q", &["Save", texts[0], texts[1], "Next"]),
                ["Save", MASK, MASK, "Next"],
                "{texts:?}"
            );
        }
        assert_eq!(shown("k7q", &["Save", "k 7 q"]), ["Save", MASK]);
    }

    #[test]
    fn other_words_are_not_mistaken_for_a_secret() {
        let words = [
            "Settings",
            "Mango",
            "Mango 7",
            "Order 7429",
            "Continue",
            "Manage 7 items",
            "Hunt",
        ];
        assert_eq!(shown("mango-7429", &words), words);
        assert_eq!(
            shown("correct-horse-9", &["Correct", "Answer 9"]),
            ["Correct", "Answer 9"]
        );
        // Short ones are often in other words, or between them.
        let words = ["Magic attic", "Category", "Cut", "Arc", "At"];
        assert_eq!(shown("cat", &words), words);
        // Too short for a second guess.
        assert_eq!(shown("tiger", &["Timer", "tiger"]), ["Timer", MASK]);
        // Exact, so the lines around it are not part of it.
        assert_eq!(
            shown("mango-7429", &["Save", "mango-7429", "Next"]),
            ["Save", MASK, "Next"]
        );
    }

    #[test]
    fn a_tree_with_only_unnamed_controls_is_opaque() {
        let tree = |identifier: &str, label: &str| UiHierarchy {
            viewport: Some(UiSize::new(100.0, 100.0)),
            nodes: vec![UiNode {
                element_type: "Button".to_string(),
                identifier: identifier.to_string(),
                label: label.to_string(),
                enabled: true,
                hittable: true,
                is_on_screen: true,
                frame: UiRect::new(0.0, 0.0, 100.0, 100.0),
                ..UiNode::default()
            }],
            ..UiHierarchy::default()
        };
        assert!(is_opaque(&UiHierarchy::default()));
        assert!(is_opaque(&tree("", " ")));
        assert!(!is_opaque(&tree("play", "")));
        assert!(!is_opaque(&tree("", "Play")));
    }

    #[test]
    fn points_are_whole_and_hit_their_target() {
        let screen = UiSize::new(390.0, 844.0);
        let wide = UiRect::new(100.0, 400.0, 190.0, 44.0);
        assert_eq!(point_spec(wide, screen, true), "50%,50%");
        assert_eq!(point_spec(wide, screen, false), "195,422");
        // 1% of the height is more than this line.
        let thin = UiRect::new(100.0, 401.0, 190.0, 3.0);
        assert_eq!(point_spec(thin, screen, true), "195,403");
    }
}
