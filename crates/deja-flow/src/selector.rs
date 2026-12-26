//! Maestro selector matching engine, spatial ranking, anchored ReDoS-bounded regex compilation,
//! scrubbed [`VisibleContext`] synthesis, and adaptive local wait loop (`wait_local`).

use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::Instant;

use deja_core::{ProviderKeyRedactor, Redactor, provider_key_redactor, redact_combined};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio_util::sync::CancellationToken;

use crate::backoff::{PollSchedule, SettleTracker, is_volatile_system_chrome};
use crate::capabilities::{DriverCapability, UnsupportedCapability, VisibleContext};
use crate::driver::{
    DriverError, DriverFuture, PlatformDriver, UiHierarchy, UiNode, UiPoint, UiSize,
    WaitSelectorOutcome, WaitSelectorRequest, is_valid_hex_hash,
};
use crate::traits::Trait;

/// Upper bound on compiled regex program size to prevent ReDoS / memory exhaustion.
pub const REGEX_SIZE_LIMIT: usize = 64 * 1024;

/// Upper bound on compiled regex DFA cache size.
pub const REGEX_DFA_SIZE_LIMIT: usize = 64 * 1024;

/// Maximum relational selector nesting depth (guards against pathological YAML recursion).
pub const MAX_SELECTOR_DEPTH: usize = 16;

/// Single coordinate axis specification (`px` or `%` of viewport).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(tag = "unit", content = "value", rename_all = "lowercase")]
pub enum PointCoord {
    Pixels(f64),
    Percent(f64),
}

impl PointCoord {
    pub fn resolve(self, axis_extent: f64) -> f64 {
        match self {
            Self::Pixels(px) => px,
            Self::Percent(pct) => (pct / 100.0) * axis_extent,
        }
    }
}

/// Tap/swipe coordinate pair parsed from `"x,y"` or `"x%,y%"`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PointSpec {
    pub x: PointCoord,
    pub y: PointCoord,
}

impl PointSpec {
    pub const fn pixels(x: f64, y: f64) -> Self {
        Self {
            x: PointCoord::Pixels(x),
            y: PointCoord::Pixels(y),
        }
    }

    pub const fn percent(x_pct: f64, y_pct: f64) -> Self {
        Self {
            x: PointCoord::Percent(x_pct),
            y: PointCoord::Percent(y_pct),
        }
    }

    /// Parses `"x,y"` or `"x%,y%"` (optional spaces around comma).
    pub fn parse(raw: &str) -> Result<Self, SelectorError> {
        let mut parts = raw.split(',');
        let raw_x = parts
            .next()
            .map(str::trim)
            .ok_or_else(|| SelectorError::InvalidPoint(raw.to_string()))?;
        let raw_y = parts
            .next()
            .map(str::trim)
            .ok_or_else(|| SelectorError::InvalidPoint(raw.to_string()))?;
        if parts.next().is_some() || raw_x.is_empty() || raw_y.is_empty() {
            return Err(SelectorError::InvalidPoint(raw.to_string()));
        }
        let x = parse_coord(raw_x, raw)?;
        let y = parse_coord(raw_y, raw)?;
        Ok(Self { x, y })
    }

    /// Returns `true` when either axis is specified as a viewport percentage.
    pub const fn uses_percent(self) -> bool {
        matches!(self.x, PointCoord::Percent(_)) || matches!(self.y, PointCoord::Percent(_))
    }

    /// Resolves pixel or percentage coordinates against a concrete viewport size.
    pub fn resolve(self, viewport: UiSize) -> UiPoint {
        UiPoint {
            x: self.x.resolve(viewport.width),
            y: self.y.resolve(viewport.height),
        }
    }
}

fn parse_coord(part: &str, full: &str) -> Result<PointCoord, SelectorError> {
    if let Some(pct_str) = part.strip_suffix('%') {
        let val: f64 = pct_str
            .trim()
            .parse()
            .map_err(|_| SelectorError::InvalidPoint(full.to_string()))?;
        if !val.is_finite() || !(0.0..=100.0).contains(&val) {
            return Err(SelectorError::InvalidPoint(full.to_string()));
        }
        Ok(PointCoord::Percent(val))
    } else {
        let val: f64 = part
            .parse()
            .map_err(|_| SelectorError::InvalidPoint(full.to_string()))?;
        if !val.is_finite() || val < 0.0 {
            return Err(SelectorError::InvalidPoint(full.to_string()));
        }
        Ok(PointCoord::Pixels(val))
    }
}

/// Errors raised while parsing or compiling a [`Selector`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SelectorError {
    #[error("invalid regex in selector `{field}` (`{pattern}`): {message}")]
    InvalidRegex {
        field: &'static str,
        pattern: String,
        message: String,
    },

    #[error("invalid point specification `{0}` (expected \"x,y\" or \"x%,y%\")")]
    InvalidPoint(String),

    #[error("selector has no match criteria")]
    EmptySelector,

    #[error("relational selector nesting exceeds maximum depth of {0}")]
    NestingTooDeep(usize),

    #[error(
        "`css` selectors only work on web: {0} apps have no DOM; use `id`, `text` or `traits` instead"
    )]
    CssUnsupported(String),

    #[error("invalid `traits`: {0}")]
    InvalidTraits(String),
}

/// Platform-neutral Maestro element selector.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Selector {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// A CSS selector, for elements of a web page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub css: Option<String>,
    /// Names of [`Trait`]s, separated by commas or spaces. The element must have all of them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traits: Option<String>,
    /// Size of the element, in the units of the hierarchy: points on iOS, pixels on Android, and CSS
    /// pixels on web.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    /// How far `width` and `height` may be off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tolerance: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub focused: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub point: Option<PointSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub below: Option<Box<Selector>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub above: Option<Box<Selector>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left_of: Option<Box<Selector>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub right_of: Option<Box<Selector>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_of: Option<Box<Selector>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contains_child: Option<Box<Selector>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contains_descendants: Vec<Selector>,
    #[serde(default)]
    pub optional: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_to_settle_timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_tap_if_no_change: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repeat: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delay_ms: Option<u64>,
}

fn contains_regex_meta(s: &str) -> bool {
    s.chars().any(|c| {
        matches!(
            c,
            '.' | '*' | '+' | '?' | '^' | '$' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '\\'
        )
    })
}

impl Selector {
    /// Every text in this selector and the selectors inside it.
    pub(crate) fn texts_mut(&mut self) -> Vec<&mut String> {
        let mut texts: Vec<&mut String> = self
            .id
            .iter_mut()
            .chain(&mut self.text)
            .chain(&mut self.css)
            .chain(&mut self.traits)
            .collect();
        for nested in [
            &mut self.below,
            &mut self.above,
            &mut self.left_of,
            &mut self.right_of,
            &mut self.child_of,
            &mut self.contains_child,
        ] {
            texts.extend(nested.iter_mut().flat_map(|selector| selector.texts_mut()));
        }
        texts.extend(
            self.contains_descendants
                .iter_mut()
                .flat_map(Self::texts_mut),
        );
        texts
    }

    /// The selectors directly inside this one.
    fn nested(&self) -> impl Iterator<Item = &Self> {
        [
            &self.below,
            &self.above,
            &self.left_of,
            &self.right_of,
            &self.child_of,
            &self.contains_child,
        ]
        .into_iter()
        .filter_map(|nested| nested.as_deref())
        .chain(&self.contains_descendants)
    }

    /// Every CSS selector in this selector and the selectors inside it, without repeats.
    #[must_use]
    pub fn css_queries(&self) -> Vec<String> {
        let mut found: Vec<String> = self.css.iter().cloned().collect();
        found.extend(self.nested().flat_map(Self::css_queries));
        found.sort_unstable();
        found.dedup();
        found
    }

    pub fn by_text(text: impl Into<String>) -> Self {
        Self {
            text: Some(text.into()),
            ..Self::default()
        }
    }

    pub fn by_id(id: impl Into<String>) -> Self {
        Self {
            id: Some(id.into()),
            ..Self::default()
        }
    }

    pub fn by_point(point: PointSpec) -> Self {
        Self {
            point: Some(point),
            ..Self::default()
        }
    }

    /// Returns `true` if the selector has at least one matching criterion (not counting `point`).
    pub fn has_element_criteria(&self) -> bool {
        self.id.is_some()
            || self.text.is_some()
            || self.css.is_some()
            || self.traits.is_some()
            || self.width.is_some()
            || self.height.is_some()
            || self.enabled.is_some()
            || self.checked.is_some()
            || self.focused.is_some()
            || self.selected.is_some()
            || self.below.is_some()
            || self.above.is_some()
            || self.left_of.is_some()
            || self.right_of.is_some()
            || self.child_of.is_some()
            || self.contains_child.is_some()
            || !self.contains_descendants.is_empty()
    }

    /// Returns `true` when this selector (or any nested relational/descendant selector)
    /// inspects attributes or nodes that a driver's hierarchy hash may leave out, so `knownHash`
    /// caching must be bypassed: volatile system-chrome identifiers, `checked`, which an agent
    /// other than the bundled one may not hash, and `css`, which can depend on anything in the page.
    pub fn uses_unhashed_fields(&self) -> bool {
        if self.checked.is_some() || self.css.is_some() {
            return true;
        }
        if let Some(ref id) = self.id {
            let lower = id.to_ascii_lowercase();
            if lower.contains("com.android.systemui:id/")
                || lower.contains("statusbarbackground")
                || lower.contains("navigationbarbackground")
                || lower.contains("statusbar")
            {
                return true;
            }
        }
        self.below
            .as_deref()
            .is_some_and(Self::uses_unhashed_fields)
            || self
                .above
                .as_deref()
                .is_some_and(Self::uses_unhashed_fields)
            || self
                .left_of
                .as_deref()
                .is_some_and(Self::uses_unhashed_fields)
            || self
                .right_of
                .as_deref()
                .is_some_and(Self::uses_unhashed_fields)
            || self
                .child_of
                .as_deref()
                .is_some_and(Self::uses_unhashed_fields)
            || self
                .contains_child
                .as_deref()
                .is_some_and(Self::uses_unhashed_fields)
            || self
                .contains_descendants
                .iter()
                .any(Self::uses_unhashed_fields)
    }

    /// Returns `true` when this selector AND every nested relational/descendant selector
    /// explicitly requires `enabled == Some(true)`.
    ///
    /// Because [`crate::backoff::hash_hierarchy_nodes`] hashes `hittable` (`enabled && is_on_screen`)
    /// rather than `is_on_screen` independently, a disabled node flipping `is_on_screen` leaves
    /// `hierarchyHash` unchanged. Only selectors requiring `enabled: true` at every level can safely
    /// short-circuit via `knownHash` without risking stale off-screen/on-screen cached nodes.
    pub fn requires_enabled_everywhere(&self) -> bool {
        if self.enabled != Some(true) {
            return false;
        }
        self.below
            .as_deref()
            .is_none_or(Self::requires_enabled_everywhere)
            && self
                .above
                .as_deref()
                .is_none_or(Self::requires_enabled_everywhere)
            && self
                .left_of
                .as_deref()
                .is_none_or(Self::requires_enabled_everywhere)
            && self
                .right_of
                .as_deref()
                .is_none_or(Self::requires_enabled_everywhere)
            && self
                .child_of
                .as_deref()
                .is_none_or(Self::requires_enabled_everywhere)
            && self
                .contains_child
                .as_deref()
                .is_none_or(Self::requires_enabled_everywhere)
            && self
                .contains_descendants
                .iter()
                .all(Self::requires_enabled_everywhere)
    }

    /// Returns `true` ONLY when `id`/`text` contain no regex metacharacters and no `index`,
    /// relational, point, or state filters exist.
    ///
    /// Any regex, relational, indexed, or state-filtered selector returns `false` so it ALWAYS
    /// executes locally in [`wait_local`] with full Rust selector semantics.
    pub fn is_simple_literal_for_server_wait(&self) -> bool {
        if self.id.is_none() && self.text.is_none() {
            return false;
        }
        if let Some(ref id) = self.id
            && (id.is_empty() || contains_regex_meta(id))
        {
            return false;
        }
        if let Some(ref text) = self.text
            && (text.is_empty() || contains_regex_meta(text))
        {
            return false;
        }
        self.index.is_none()
            && self.css.is_none()
            && self.traits.is_none()
            && self.width.is_none()
            && self.height.is_none()
            && self.enabled.is_none()
            && self.checked.is_none()
            && self.focused.is_none()
            && self.selected.is_none()
            && self.point.is_none()
            && self.below.is_none()
            && self.above.is_none()
            && self.left_of.is_none()
            && self.right_of.is_none()
            && self.child_of.is_none()
            && self.contains_child.is_none()
            && self.contains_descendants.is_empty()
    }

    /// Formats a concise human-readable description for step logs and failure labels.
    pub fn describe(&self) -> String {
        if let Some(ref text) = self.text {
            if let Some(ref id) = self.id {
                return format!("\"{text}\" (id: {id})");
            }
            return format!("\"{text}\"");
        }
        if let Some(ref id) = self.id {
            return format!("id: {id}");
        }
        if let Some(ref css) = self.css {
            return format!("css: {css}");
        }
        if let Some(point) = self.point {
            let fmt_coord = |c: PointCoord| match c {
                PointCoord::Pixels(px) => format!("{px}"),
                PointCoord::Percent(pct) => format!("{pct}%"),
            };
            return format!("point {},{}", fmt_coord(point.x), fmt_coord(point.y));
        }
        if let Some(ref below) = self.below {
            return format!("element below {}", below.describe());
        }
        if let Some(ref above) = self.above {
            return format!("element above {}", above.describe());
        }
        if let Some(ref left_of) = self.left_of {
            return format!("element leftOf {}", left_of.describe());
        }
        if let Some(ref right_of) = self.right_of {
            return format!("element rightOf {}", right_of.describe());
        }
        if let Some(ref child_of) = self.child_of {
            return format!("element childOf {}", child_of.describe());
        }
        if let Some(ref traits) = self.traits {
            return format!("traits: {traits}");
        }
        if self.width.is_some() || self.height.is_some() {
            let side = |side: Option<u32>| side.map_or("any".to_string(), |side| side.to_string());
            return format!("size {}x{}", side(self.width), side(self.height));
        }
        "selector".to_string()
    }
}

/// Maximum raw byte length of a single selector `id`/`text` pattern.
pub const MAX_SELECTOR_PATTERN_BYTES: usize = 4096;

/// Compiled exact-or-anchored-regex matcher for a selector `id` or `text` field.
///
/// Exact string equality is always honored alongside anchored regex matching so literal UI
/// copy containing regex metacharacters (such as `$5.00 · 6 stickers`, `Total: $5.00`, or
/// unescaped brackets/parentheses) still matches verbatim while oversized/complex regex
/// patterns fail closed on [`REGEX_SIZE_LIMIT`].
#[derive(Debug, Clone)]
struct CompiledPattern {
    raw: String,
    regex: Option<Regex>,
}

/// A selector pattern that matches exactly `text`.
#[must_use]
pub fn literal_pattern(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if contains_regex_meta(c.encode_utf8(&mut [0; 4])) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

impl CompiledPattern {
    fn compile(field: &'static str, pattern: &str) -> Result<Self, SelectorError> {
        if pattern.len() > MAX_SELECTOR_PATTERN_BYTES {
            return Err(SelectorError::InvalidRegex {
                field,
                pattern: pattern.chars().take(64).collect(),
                message: format!(
                    "selector pattern exceeds maximum length of {MAX_SELECTOR_PATTERN_BYTES} bytes"
                ),
            });
        }
        let anchored = format!("^(?:{pattern})$");
        match RegexBuilder::new(&anchored)
            .size_limit(REGEX_SIZE_LIMIT)
            .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
            .build()
        {
            Ok(re) => Ok(Self {
                raw: pattern.to_string(),
                regex: Some(re),
            }),
            Err(regex::Error::Syntax(_)) => {
                // Literal UI text containing unbalanced regex syntax (e.g. "Save [20%" or
                // "Item (1") falls back to exact string equality.
                Ok(Self {
                    raw: pattern.to_string(),
                    regex: None,
                })
            }
            Err(err) => Err(SelectorError::InvalidRegex {
                field,
                pattern: pattern.to_string(),
                message: err.to_string(),
            }),
        }
    }

    fn is_match(&self, candidate: &str) -> bool {
        if candidate.is_empty() && !self.raw.is_empty() {
            return false;
        }
        if candidate == self.raw {
            return true;
        }
        self.regex.as_ref().is_some_and(|re| re.is_match(candidate))
    }
}

/// Pre-compiled [`Selector`] with bounded anchored regexes ready for repeated polling evaluations.
#[derive(Debug, Clone)]
pub struct CompiledSelector {
    is_android: bool,
    css: Option<String>,
    traits: Vec<Trait>,
    width: Option<u32>,
    height: Option<u32>,
    tolerance: u32,
    id_pattern: Option<CompiledPattern>,
    text_pattern: Option<CompiledPattern>,
    index: Option<usize>,
    enabled: Option<bool>,
    checked: Option<bool>,
    focused: Option<bool>,
    selected: Option<bool>,
    below: Option<Box<CompiledSelector>>,
    above: Option<Box<CompiledSelector>>,
    left_of: Option<Box<CompiledSelector>>,
    right_of: Option<Box<CompiledSelector>>,
    child_of: Option<Box<CompiledSelector>>,
    contains_child: Option<Box<CompiledSelector>>,
    contains_descendants: Vec<CompiledSelector>,
}

impl CompiledSelector {
    /// Compiles a [`Selector`], enforcing anchored regex size limits and nesting depth caps.
    pub fn compile(selector: &Selector) -> Result<Self, SelectorError> {
        Self::compile_depth(selector, 0, false)
    }

    /// Like [`Self::compile`], with the rules of `platform`: on Android, `id` also matches a resource ID
    /// without its package, and native apps have no `css`.
    pub fn compile_for(selector: &Selector, platform: &str) -> Result<Self, SelectorError> {
        if matches!(platform, "ios" | "android") && !selector.css_queries().is_empty() {
            let name = if platform == "ios" { "iOS" } else { "Android" };
            return Err(SelectorError::CssUnsupported(name.to_string()));
        }
        Self::compile_depth(selector, 0, platform == "android")
    }

    fn compile_depth(
        selector: &Selector,
        depth: usize,
        is_android: bool,
    ) -> Result<Self, SelectorError> {
        if depth > MAX_SELECTOR_DEPTH {
            return Err(SelectorError::NestingTooDeep(MAX_SELECTOR_DEPTH));
        }
        if !selector.has_element_criteria() {
            return Err(SelectorError::EmptySelector);
        }
        let id_pattern = match &selector.id {
            Some(pat) => Some(CompiledPattern::compile("id", pat)?),
            None => None,
        };
        let text_pattern = match &selector.text {
            Some(pat) => Some(CompiledPattern::compile("text", pat)?),
            None => None,
        };
        let below = selector
            .below
            .as_deref()
            .map(|s| Self::compile_depth(s, depth + 1, is_android).map(Box::new))
            .transpose()?;
        let above = selector
            .above
            .as_deref()
            .map(|s| Self::compile_depth(s, depth + 1, is_android).map(Box::new))
            .transpose()?;
        let left_of = selector
            .left_of
            .as_deref()
            .map(|s| Self::compile_depth(s, depth + 1, is_android).map(Box::new))
            .transpose()?;
        let right_of = selector
            .right_of
            .as_deref()
            .map(|s| Self::compile_depth(s, depth + 1, is_android).map(Box::new))
            .transpose()?;
        let child_of = selector
            .child_of
            .as_deref()
            .map(|s| Self::compile_depth(s, depth + 1, is_android).map(Box::new))
            .transpose()?;
        let contains_child = selector
            .contains_child
            .as_deref()
            .map(|s| Self::compile_depth(s, depth + 1, is_android).map(Box::new))
            .transpose()?;
        let mut contains_descendants = Vec::with_capacity(selector.contains_descendants.len());
        for desc in &selector.contains_descendants {
            contains_descendants.push(Self::compile_depth(desc, depth + 1, is_android)?);
        }

        let traits = match &selector.traits {
            Some(names) => Trait::parse_list(names).map_err(SelectorError::InvalidTraits)?,
            None => Vec::new(),
        };

        Ok(Self {
            is_android,
            css: selector.css.clone(),
            traits,
            width: selector.width,
            height: selector.height,
            tolerance: selector.tolerance.unwrap_or(0),
            id_pattern,
            text_pattern,
            index: selector.index,
            enabled: selector.enabled,
            checked: selector.checked,
            focused: selector.focused,
            selected: selector.selected,
            below,
            above,
            left_of,
            right_of,
            child_of,
            contains_child,
            contains_descendants,
        })
    }

    fn matches_local_attributes(&self, node: &UiNode) -> bool {
        // Replay is fail-closed: text that OCR read from pixels is never an element, neither a target or
        // an assertion nor an anchor of a nested selector.
        if node.observation_source.is_pixels() {
            return false;
        }
        if let Some(ref pat) = self.id_pattern
            && !pat.is_match(&node.identifier)
            && !(self.is_android
                && android_id_name(&node.identifier).is_some_and(|name| pat.is_match(name)))
        {
            return false;
        }
        if let Some(ref pat) = self.text_pattern {
            let candidates = [
                Some(node.label.as_str()),
                Some(node.title.as_str()),
                node.value.as_deref(),
                node.placeholder_value.as_deref(),
            ];
            let matched = candidates.into_iter().flatten().any(|s| pat.is_match(s));
            if !matched {
                return false;
            }
        }
        match &self.css {
            Some(css) if !node.css_matches.contains(css) => return false,
            None if node.css_only => return false,
            _ => {}
        }
        // Flows give whole numbers, but bounds can lie between them.
        let is_size = |expected: Option<u32>, actual: f64| {
            expected.is_none_or(|expected| {
                (actual.round() - f64::from(expected)).abs() <= f64::from(self.tolerance)
            })
        };
        if !is_size(self.width, node.frame.width) || !is_size(self.height, node.frame.height) {
            return false;
        }
        if let Some(expected) = self.enabled
            && node.enabled != expected
        {
            return false;
        }
        if let Some(expected) = self.checked
            && node.checked != expected
        {
            return false;
        }
        if let Some(expected) = self.focused
            && node.has_focus != expected
        {
            return false;
        }
        if let Some(expected) = self.selected
            && node.selected != expected
        {
            return false;
        }
        true
    }

    /// Evaluates this selector against visible (`is_on_screen`) nodes, honoring `index` on both
    /// top-level and nested relational selectors, and ranking matches by spatial distance (when
    /// directional predicates are active), then `hittable && is_on_screen`, then `is_on_screen`,
    /// then original tree order.
    pub fn match_all<'a>(&self, nodes: &'a [UiNode]) -> Vec<&'a UiNode> {
        let graph = TreeIndex::build(nodes);
        self.match_all_with_index(nodes, &graph, true)
    }

    /// Evaluates this selector across ALL nodes including off-screen (`is_on_screen == false`)
    /// nodes, ranking `hittable && is_on_screen` ahead of `is_on_screen` ahead of off-screen.
    pub fn match_all_including_offscreen<'a>(&self, nodes: &'a [UiNode]) -> Vec<&'a UiNode> {
        let graph = TreeIndex::build(nodes);
        self.match_all_with_index(nodes, &graph, false)
    }

    /// Evaluates this selector against visible (`is_on_screen`) nodes and returns the selected
    /// node (honoring `index`, defaulting to `0`).
    pub fn match_one<'a>(&self, nodes: &'a [UiNode]) -> Option<&'a UiNode> {
        self.match_all(nodes).into_iter().next()
    }

    fn match_all_with_index<'a>(
        &self,
        nodes: &'a [UiNode],
        graph: &TreeIndex,
        visible_only: bool,
    ) -> Vec<&'a UiNode> {
        let below_anchors = self
            .below
            .as_deref()
            .map(|s| s.match_all_with_index(nodes, graph, visible_only));
        let above_anchors = self
            .above
            .as_deref()
            .map(|s| s.match_all_with_index(nodes, graph, visible_only));
        let left_anchors = self
            .left_of
            .as_deref()
            .map(|s| s.match_all_with_index(nodes, graph, visible_only));
        let right_anchors = self
            .right_of
            .as_deref()
            .map(|s| s.match_all_with_index(nodes, graph, visible_only));

        let child_of_anchor_ids: Option<HashSet<usize>> = self.child_of.as_deref().map(|s| {
            s.match_all_with_index(nodes, graph, visible_only)
                .into_iter()
                .map(|n| n.index)
                .collect()
        });
        let contains_child_ids: Option<HashSet<usize>> = self.contains_child.as_deref().map(|s| {
            s.match_all_with_index(nodes, graph, visible_only)
                .into_iter()
                .map(|n| n.index)
                .collect()
        });
        let descendant_id_sets: Vec<HashSet<usize>> = self
            .contains_descendants
            .iter()
            .map(|s| {
                s.match_all_with_index(nodes, graph, visible_only)
                    .into_iter()
                    .map(|n| n.index)
                    .collect()
            })
            .collect();

        // The title of a bar is a heading, but native apps only say that it is a text in a bar.
        let title_bars: HashSet<usize> = if self.traits.contains(&Trait::Header) {
            nodes
                .iter()
                .filter(|node| crate::traits::is_title_bar(node))
                .map(|node| node.index)
                .collect()
        } else {
            HashSet::new()
        };

        let has_spatial = below_anchors.is_some()
            || above_anchors.is_some()
            || left_anchors.is_some()
            || right_anchors.is_some();

        let mut ranked: Vec<(f64, usize, &'a UiNode)> = Vec::new();

        for (pos, node) in nodes.iter().enumerate() {
            if visible_only && !node.is_on_screen {
                continue;
            }
            if !self.matches_local_attributes(node) {
                continue;
            }
            let has_trait = |wanted: &Trait| {
                wanted.matches(node, self.is_android)
                    || *wanted == Trait::Header
                        && Trait::StaticText.matches(node, self.is_android)
                        && graph.has_ancestor_in(node.index, &title_bars)
            };
            if !self.traits.iter().all(has_trait) {
                continue;
            }

            if let Some(ref anchors) = child_of_anchor_ids
                && !graph.has_ancestor_in(node.index, anchors)
            {
                continue;
            }

            if let Some(ref child_matches) = contains_child_ids
                && !graph.has_direct_child_in(node.index, child_matches)
            {
                continue;
            }

            if !descendant_id_sets.is_empty()
                && !descendant_id_sets
                    .iter()
                    .all(|targets| graph.has_descendant_in(node.index, targets))
            {
                continue;
            }

            let mut total_dist = 0.0_f64;

            if let Some(ref anchors) = below_anchors {
                let Some(d) = min_directional_distance(node, anchors, Direction::Below, graph)
                else {
                    continue;
                };
                total_dist += d;
            }
            if let Some(ref anchors) = above_anchors {
                let Some(d) = min_directional_distance(node, anchors, Direction::Above, graph)
                else {
                    continue;
                };
                total_dist += d;
            }
            if let Some(ref anchors) = left_anchors {
                let Some(d) = min_directional_distance(node, anchors, Direction::LeftOf, graph)
                else {
                    continue;
                };
                total_dist += d;
            }
            if let Some(ref anchors) = right_anchors {
                let Some(d) = min_directional_distance(node, anchors, Direction::RightOf, graph)
                else {
                    continue;
                };
                total_dist += d;
            }

            ranked.push((if has_spatial { total_dist } else { 0.0 }, pos, node));
        }

        ranked.sort_by(|(da, pa, na), (db, pb, nb)| {
            if has_spatial {
                let ord = da.total_cmp(db);
                if ord != std::cmp::Ordering::Equal {
                    return ord;
                }
            }
            let a_hit_vis = na.hittable && na.is_on_screen;
            let b_hit_vis = nb.hittable && nb.is_on_screen;
            b_hit_vis
                .cmp(&a_hit_vis)
                .then_with(|| nb.is_on_screen.cmp(&na.is_on_screen))
                .then_with(|| pa.cmp(pb))
        });

        let ordered: Vec<&'a UiNode> = ranked.into_iter().map(|(_, _, node)| node).collect();
        if let Some(idx) = self.index {
            ordered.get(idx).copied().into_iter().collect()
        } else {
            ordered
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    Below,
    Above,
    LeftOf,
    RightOf,
}

fn min_directional_distance(
    candidate: &UiNode,
    anchors: &[&UiNode],
    dir: Direction,
    graph: &TreeIndex,
) -> Option<f64> {
    let cc = candidate.frame.center();
    let cf = candidate.frame;
    let mut best: Option<f64> = None;

    for anchor in anchors {
        if anchor.index == candidate.index {
            continue;
        }
        // Exclude enclosing ancestor containers from claiming directional relation to their own child.
        if graph.is_proper_ancestor(candidate.index, anchor.index) {
            continue;
        }
        let ac = anchor.frame.center();
        let af = anchor.frame;
        let in_dir = match dir {
            Direction::Below => cc.y > ac.y && cf.y >= ac.y && cf.bottom() > af.bottom(),
            Direction::Above => cc.y < ac.y && cf.bottom() <= ac.y && cf.y < af.y,
            Direction::LeftOf => cc.x < ac.x && cf.right() <= ac.x && cf.x < af.x,
            Direction::RightOf => cc.x > ac.x && cf.x >= ac.x && cf.right() > af.right(),
        };
        if !in_dir {
            continue;
        }
        let dist = ((cc.x - ac.x).powi(2) + (cc.y - ac.y).powi(2)).sqrt();
        if !dist.is_finite() {
            continue;
        }
        best = Some(match best {
            Some(prev) => prev.min(dist),
            None => dist,
        });
    }
    best
}

struct TreeIndex {
    parent_by_id: HashMap<usize, Option<usize>>,
    children_by_id: HashMap<usize, Vec<usize>>,
    /// See [`UiNode::css_only`].
    css_only: HashSet<usize>,
}

impl TreeIndex {
    fn build(nodes: &[UiNode]) -> Self {
        let mut parent_by_id = HashMap::with_capacity(nodes.len());
        let mut children_by_id: HashMap<usize, Vec<usize>> = HashMap::new();
        for node in nodes {
            parent_by_id.insert(node.index, node.parent_index);
            if let Some(parent) = node.parent_index {
                children_by_id.entry(parent).or_default().push(node.index);
            }
        }
        Self {
            parent_by_id,
            children_by_id,
            css_only: nodes
                .iter()
                .filter(|node| node.css_only)
                .map(|node| node.index)
                .collect(),
        }
    }

    /// Walks `parent_index` upward with a cycle guard to test if any proper ancestor is in `targets`.
    fn has_ancestor_in(&self, node_id: usize, targets: &HashSet<usize>) -> bool {
        if targets.is_empty() {
            return false;
        }
        let mut visited = HashSet::new();
        visited.insert(node_id);
        let mut cursor = self.parent_by_id.get(&node_id).copied().flatten();
        while let Some(parent) = cursor {
            if !visited.insert(parent) {
                // Defensive cycle guard.
                break;
            }
            if targets.contains(&parent) {
                return true;
            }
            cursor = self.parent_by_id.get(&parent).copied().flatten();
        }
        false
    }

    /// Returns `true` if `maybe_ancestor` is a proper ancestor of `descendant` (cycle-guarded).
    fn is_proper_ancestor(&self, maybe_ancestor: usize, descendant: usize) -> bool {
        let mut visited = HashSet::new();
        visited.insert(descendant);
        let mut cursor = self.parent_by_id.get(&descendant).copied().flatten();
        while let Some(parent) = cursor {
            if !visited.insert(parent) {
                break;
            }
            if parent == maybe_ancestor {
                return true;
            }
            cursor = self.parent_by_id.get(&parent).copied().flatten();
        }
        false
    }

    fn has_direct_child_in(&self, node_id: usize, targets: &HashSet<usize>) -> bool {
        if targets.is_empty() {
            return false;
        }
        // Without the CSS query, the children of a CSS-only node would be those of its parent.
        let mut visited = HashSet::from([node_id]);
        let mut pending = vec![node_id];
        while let Some(parent) = pending.pop() {
            for child in self.children_by_id.get(&parent).into_iter().flatten() {
                if targets.contains(child) {
                    return true;
                }
                if self.css_only.contains(child) && visited.insert(*child) {
                    pending.push(*child);
                }
            }
        }
        false
    }

    fn has_descendant_in(&self, node_id: usize, targets: &HashSet<usize>) -> bool {
        if targets.is_empty() {
            return false;
        }
        let mut visited = HashSet::new();
        visited.insert(node_id);
        let mut queue = VecDeque::new();
        if let Some(children) = self.children_by_id.get(&node_id) {
            for &c in children {
                if visited.insert(c) {
                    queue.push_back(c);
                }
            }
        }
        while let Some(curr) = queue.pop_front() {
            if targets.contains(&curr) {
                return true;
            }
            if let Some(children) = self.children_by_id.get(&curr) {
                for &c in children {
                    if visited.insert(c) {
                        queue.push_back(c);
                    }
                }
            }
        }
        false
    }
}

/// Identifies all volatile system chrome nodes and their descendants in `O(n)` memoized time.
fn volatile_chrome_node_ids(nodes: &[UiNode]) -> HashSet<usize> {
    subtree_node_ids(nodes, |node| {
        is_volatile_system_chrome(&node.source, &node.element_type, &node.identifier)
    })
}

/// Indices of every node matching `is_root` plus all their descendants, in `O(n)` memoized time.
pub(crate) fn subtree_node_ids(
    nodes: &[UiNode],
    is_root: impl Fn(&UiNode) -> bool,
) -> HashSet<usize> {
    let mut parent_by_id = HashMap::with_capacity(nodes.len());
    let mut status: HashMap<usize, bool> = HashMap::with_capacity(nodes.len());
    for node in nodes {
        parent_by_id.insert(node.index, node.parent_index);
        if is_root(node) {
            status.insert(node.index, true);
        }
    }
    let mut chain = Vec::new();
    let mut visiting = HashSet::new();
    for node in nodes {
        if status.contains_key(&node.index) {
            continue;
        }
        chain.clear();
        visiting.clear();
        let mut cursor = Some(node.index);
        let in_subtree = loop {
            let Some(idx) = cursor else {
                break false;
            };
            if let Some(&known) = status.get(&idx) {
                break known;
            }
            if !visiting.insert(idx) {
                break false;
            }
            chain.push(idx);
            cursor = parent_by_id.get(&idx).copied().flatten();
        };
        for idx in &chain {
            status.insert(*idx, in_subtree);
        }
    }
    status
        .into_iter()
        .filter_map(|(idx, inside)| inside.then_some(idx))
        .collect()
}

/// Applies fixture and provider-key redaction to raw node text.
struct Scrubber<'a> {
    redactor: Option<&'a Redactor>,
    provider: Cow<'a, ProviderKeyRedactor>,
}

impl<'a> Scrubber<'a> {
    fn new(
        redactor: Option<&'a Redactor>,
        provider_redactor: Option<&'a ProviderKeyRedactor>,
    ) -> Self {
        let provider = provider_redactor.map_or_else(
            || Cow::Owned(provider_key_redactor(std::iter::empty::<(&str, &str)>())),
            Cow::Borrowed,
        );
        Self { redactor, provider }
    }

    fn scrub(&self, raw: &str) -> String {
        match self.redactor {
            Some(r) => redact_combined(r, &self.provider, raw),
            None => self.provider.redact(raw),
        }
    }

    /// Redacted non-blank descriptors of `node`, in display order.
    fn descriptors(&self, node: &UiNode) -> Vec<String> {
        node_texts(node)
            .filter(|raw| !raw.trim().is_empty())
            .map(|raw| self.scrub(raw))
            .collect()
    }
}

/// `save` for the Android resource ID `com.example:id/save`. Flows may use either, as in Maestro.
fn android_id_name(id: &str) -> Option<&str> {
    id.split_once(":id/").map(|(_, name)| name)
}

/// Selector-visible text fields of `node`, in display order.
fn node_texts(node: &UiNode) -> impl Iterator<Item = &str> {
    [
        Some(node.label.as_str()),
        Some(node.title.as_str()),
        node.value.as_deref(),
        Some(node.identifier.as_str()),
        node.placeholder_value.as_deref(),
    ]
    .into_iter()
    .flatten()
}

/// Builds a bounded, redacted [`VisibleContext`] excluding volatile system chrome (and its
/// descendants) and off-screen nodes.
pub fn build_visible_context(
    nodes: &[UiNode],
    redactor: Option<&Redactor>,
    provider_redactor: Option<&ProviderKeyRedactor>,
    limit: usize,
) -> VisibleContext {
    let scrubber = Scrubber::new(redactor, provider_redactor);
    let chrome = volatile_chrome_node_ids(nodes);
    let scrubbed: Vec<String> = nodes
        .iter()
        .filter(|node| node.is_on_screen && !chrome.contains(&node.index))
        .flat_map(|node| scrubber.descriptors(node))
        .collect();
    VisibleContext::from_candidates(scrubbed.iter().map(String::as_str), limit)
}

/// Most descriptors [`build_visible_context_for_target`] takes from nodes resembling the target,
/// leaving room for headings and error labels in document order.
const MAX_RANKED_DESCRIPTORS: usize = 20;

/// Like [`build_visible_context`], but lists what most resembles a missed `selector` first.
///
/// Descriptors of nodes similar to `selector.id` / `selector.text` come first (best match first,
/// at most [`MAX_RANKED_DESCRIPTORS`]); the remaining slots keep document order. On-screen
/// keyboards are always left out, since their keys would crowd out the app's own content.
pub fn build_visible_context_for_target(
    nodes: &[UiNode],
    selector: &Selector,
    redactor: Option<&Redactor>,
    provider_redactor: Option<&ProviderKeyRedactor>,
    limit: usize,
) -> VisibleContext {
    let scrubber = Scrubber::new(redactor, provider_redactor);
    let excluded = chrome_and_keyboard_node_ids(nodes);
    let profile = TargetProfile::new(selector);
    // Scores read raw text, but only redacted text ever reaches the output.
    let eligible: Vec<(u32, Vec<String>)> = nodes
        .iter()
        .filter(|node| node.is_on_screen && !excluded.contains(&node.index))
        .map(|node| (profile.score(node), scrubber.descriptors(node)))
        .collect();

    let mut ranked: Vec<&(u32, Vec<String>)> =
        eligible.iter().filter(|(score, _)| *score > 0).collect();
    // Stable, so equal scores keep document order.
    ranked.sort_by_key(|(score, _)| Reverse(*score));
    let best = VisibleContext::from_candidates(
        ranked
            .iter()
            .flat_map(|(_, texts)| texts.iter().map(String::as_str)),
        MAX_RANKED_DESCRIPTORS,
    );

    let document_order = eligible
        .iter()
        .flat_map(|(_, texts)| texts.iter().map(String::as_str));
    VisibleContext::from_candidates(
        best.items()
            .iter()
            .map(String::as_str)
            .chain(document_order),
        limit,
    )
}

/// On-screen nodes of the app itself, in document order: no system chrome and no keyboard.
pub(crate) fn app_nodes(nodes: &[UiNode]) -> Vec<&UiNode> {
    let excluded = chrome_and_keyboard_node_ids(nodes);
    nodes
        .iter()
        .filter(|node| node.is_on_screen && !excluded.contains(&node.index))
        .collect()
}

fn chrome_and_keyboard_node_ids(nodes: &[UiNode]) -> HashSet<usize> {
    subtree_node_ids(nodes, |node| {
        is_volatile_system_chrome(&node.source, &node.element_type, &node.identifier)
            || element_type_leaf(&node.element_type).eq_ignore_ascii_case("Keyboard")
    })
}

/// Last `.`-separated segment of an element type without the `XCUIElementType` prefix.
pub(crate) fn element_type_leaf(element_type: &str) -> &str {
    let leaf = element_type.rsplit('.').next().unwrap_or(element_type);
    leaf.strip_prefix("XCUIElementType").unwrap_or(leaf)
}

pub(crate) fn is_interactive_type(element_type: &str) -> bool {
    const INTERACTIVE: &[&str] = &[
        "Button",
        "Link",
        "TextField",
        "SecureTextField",
        "SearchField",
        "TextView",
        "Switch",
        "Toggle",
        "CheckBox",
        "RadioButton",
        "Slider",
        "MenuItem",
        "Tab",
        "Cell",
    ];
    let leaf = element_type_leaf(element_type);
    INTERACTIVE.iter().any(|t| leaf.eq_ignore_ascii_case(t))
}

/// What a selector's `id` and `text` say about the element it was looking for.
struct TargetProfile {
    /// Lowercase leading literals, without surrounding whitespace.
    literals: Vec<String>,
    /// Lowercase namespace prefixes such as `tab.`.
    namespaces: Vec<String>,
    tokens: HashSet<String>,
}

impl TargetProfile {
    fn new(selector: &Selector) -> Self {
        let mut profile = Self {
            literals: Vec::new(),
            namespaces: Vec::new(),
            tokens: HashSet::new(),
        };
        for pattern in [&selector.id, &selector.text].into_iter().flatten() {
            let body = strip_anchors(pattern);
            let literal = leading_literal(body).trim().to_lowercase();
            if let Some(end) = literal.rfind(['.', ':', '/', '_', '-']) {
                // Every separator is one ASCII byte.
                let namespace = &literal[..=end];
                if namespace.chars().any(char::is_alphanumeric) {
                    profile.namespaces.push(namespace.to_string());
                }
            }
            if !literal.is_empty() {
                profile.literals.push(literal);
            }
            collect_tokens(&strip_escapes(body), &mut profile.tokens);
        }
        profile
    }

    fn score(&self, node: &UiNode) -> u32 {
        if self.literals.is_empty() && self.tokens.is_empty() {
            return 0;
        }
        let mut score = 0;
        if node_texts(node).any(|raw| self.literals.contains(&raw.trim().to_lowercase())) {
            score += 1000;
        }
        let identifier = node.identifier.to_lowercase();
        if self
            .namespaces
            .iter()
            .any(|ns| identifier.starts_with(ns.as_str()))
        {
            score += 400;
        }
        let mut node_tokens = HashSet::new();
        for raw in node_texts(node) {
            collect_tokens(raw, &mut node_tokens);
        }
        score += match self.tokens.intersection(&node_tokens).count() {
            0 => 0,
            1 => 100,
            2 => 200,
            _ => 300,
        };
        if score > 0 && is_interactive_type(&node.element_type) {
            score += 40;
        }
        score
    }
}

/// Removes a leading `^` and an unescaped trailing `$`.
fn strip_anchors(pattern: &str) -> &str {
    let body = pattern.strip_prefix('^').unwrap_or(pattern);
    match body.strip_suffix('$') {
        Some(rest) if (rest.len() - rest.trim_end_matches('\\').len()) % 2 == 0 => rest,
        _ => body,
    }
}

/// Literal text a pattern starts with, up to its first unescaped regex metacharacter.
///
/// A bare `.` without a quantifier counts as a literal dot: ids such as `tab.feed` are usually
/// written unescaped, and stopping there would lose their namespace.
fn leading_literal(body: &str) -> String {
    let mut out = String::new();
    let mut chars = body.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => match chars.next() {
                Some(escaped) if escaped.is_ascii_punctuation() => out.push(escaped),
                _ => break,
            },
            '.' if !matches!(chars.peek(), Some('*' | '+' | '?' | '{')) => out.push('.'),
            '.' | '*' | '+' | '?' | '[' | '(' | '{' | '|' => break,
            other => out.push(other),
        }
    }
    out
}

/// Replaces `\d`-style classes with a space and unescapes everything else.
fn strip_escapes(body: &str) -> String {
    let mut out = String::with_capacity(body.len());
    let mut chars = body.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
        } else if let Some(escaped) = chars.next() {
            out.push(if escaped.is_alphanumeric() {
                ' '
            } else {
                escaped
            });
        }
    }
    out
}

/// Adds the lowercase words of `text` (split on non-alphanumerics and camelCase boundaries) that
/// are at least two characters long.
fn collect_tokens(text: &str, out: &mut HashSet<String>) {
    for word in text.split(|c: char| !c.is_alphanumeric()) {
        let chars: Vec<char> = word.chars().collect();
        let mut start = 0;
        for i in 1..=chars.len() {
            let boundary = i == chars.len()
                || (chars[i].is_uppercase()
                    && (!chars[i - 1].is_uppercase()
                        || chars.get(i + 1).is_some_and(|c| c.is_lowercase())));
            if boundary {
                if i - start >= 2 {
                    out.insert(chars[start..i].iter().collect::<String>().to_lowercase());
                }
                start = i;
            }
        }
    }
}

/// The screen, with the elements that each of the `css` selectors matches.
pub(crate) fn observe<'a, D: PlatformDriver + ?Sized>(
    driver: &'a D,
    app_id: &'a str,
    include_system_ui: bool,
    css: &'a [String],
    known_hash: Option<&'a str>,
    cancel: &'a CancellationToken,
) -> DriverFuture<'a, UiHierarchy> {
    if css.is_empty() {
        driver.hierarchy(app_id, include_system_ui, known_hash, cancel)
    } else {
        driver.hierarchy_with_css(app_id, css, cancel)
    }
}

/// Looks for the selector of `req` in the hierarchy of a wait that ended without a match, and completes
/// `outcome` if the condition is met there. An agent that needed longer than its time for the last capture
/// reports a miss, although that capture can show what was waited for.
///
/// On iOS, this never confirms that something is gone. The agent compares texts like Swift does, where `é` equals
/// `e` with an accent after it, so a text that it still sees can look like another one here.
pub fn recheck_last_capture(
    req: &WaitSelectorRequest,
    platform: &str,
    outcome: &mut WaitSelectorOutcome,
) {
    // One capture does not show that a screen is stable.
    if outcome.matched || req.wait_stable || (req.not_visible && platform == "ios") {
        return;
    }
    let Some(hierarchy) = outcome.hierarchy.as_ref().filter(|h| !h.unchanged) else {
        return;
    };
    let Ok(compiled) = CompiledSelector::compile_for(&req.selector, platform) else {
        return;
    };
    let found = compiled
        .match_one(&hierarchy.nodes)
        .filter(|node| !req.require_hittable || node.hittable)
        .cloned();
    outcome.matched = if req.not_visible {
        found.is_none() && !hierarchy.truncated && !hierarchy.has_pixel_nodes()
    } else {
        found.is_some()
    };
    if outcome.matched {
        outcome.matched_node = found;
        outcome.visible_context = VisibleContext::default();
    }
}

/// Adaptive local selector polling loop using [`PollSchedule`], [`SettleTracker`],
/// [`CancellationToken`], and `knownHash` cached-node reuse.
pub async fn wait_local<D: PlatformDriver + ?Sized>(
    driver: &D,
    req: &WaitSelectorRequest,
    cancel: &CancellationToken,
) -> Result<WaitSelectorOutcome, DriverError> {
    if cancel.is_cancelled() {
        return Err(DriverError::Cancelled);
    }

    let compiled = CompiledSelector::compile_for(&req.selector, driver.platform()).map_err(
        |err| match err {
            SelectorError::CssUnsupported(_) => DriverError::Unsupported(UnsupportedCapability {
                platform: driver.platform().to_string(),
                capability: DriverCapability::CssSelectors,
                reason: err.to_string(),
            }),
            err => DriverError::InvalidArgument(err.to_string()),
        },
    )?;
    let css = req.selector.css_queries();

    let start = Instant::now();
    let deadline = start + req.timeout;
    let single_probe = req.timeout.is_zero();
    let selector_tracks_unhashed = req.include_system_ui || req.selector.uses_unhashed_fields();
    // `hash_hierarchy_nodes` hashes `hittable` (`enabled && is_on_screen`), not `is_on_screen`
    // independently, so disabled nodes flipping `is_on_screen` keep the same hash. Only use
    // `knownHash` short-circuiting when no unhashed fields/chrome are queried AND disabled nodes
    // cannot match any part of the selector.
    let allow_known_hash = !selector_tracks_unhashed && req.selector.requires_enabled_everywhere();
    let mut schedule = PollSchedule::default();
    let mut settle = SettleTracker::new(req.stable_polls.max(1));
    let mut miss_settle = if !selector_tracks_unhashed {
        req.fail_fast_on_settle_polls
            .map(|n| SettleTracker::new(n.max(2)))
    } else {
        None
    };
    let mut polls: u32 = 0;

    let mut cached_hierarchy: Option<UiHierarchy> = None;
    let mut latest_hierarchy: Option<UiHierarchy> = None;
    let mut known_hash: Option<String> = None;
    let mut last_observed_hash: Option<String> = None;
    let mut had_usable_observation_this_wait = false;

    if let Some(ref init) = req.initial_hierarchy
        && !init.unchanged
    {
        let h_u64 = init.hierarchy_hash_u64();
        let h_hex = if is_valid_hex_hash(&init.hierarchy_hash) {
            init.hierarchy_hash.to_ascii_lowercase()
        } else {
            format!("{h_u64:016x}")
        };
        if allow_known_hash && !init.truncated {
            known_hash = Some(h_hex);
        }
        cached_hierarchy = Some(init.clone());
        latest_hierarchy = Some(init.clone());
    }

    let mut last_transient_err: Option<DriverError> = None;

    loop {
        if cancel.is_cancelled() {
            return Err(DriverError::Cancelled);
        }
        let remaining_for_fetch = if single_probe {
            None
        } else {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            Some(rem)
        };
        polls = polls.saturating_add(1);
        let request_known_hash = if allow_known_hash {
            known_hash.as_deref()
        } else {
            None
        };

        let fetch = match remaining_for_fetch {
            None => tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(DriverError::Cancelled),
                res = observe(
                    driver,
                    &req.app_id,
                    req.include_system_ui,
                    &css,
                    request_known_hash,
                    cancel,
                ) => res,
            },
            Some(rem) => tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(DriverError::Cancelled),
                timed = tokio::time::timeout(
                    rem,
                    observe(
                        driver,
                        &req.app_id,
                        req.include_system_ui,
                        &css,
                        request_known_hash,
                        cancel,
                    ),
                ) => match timed {
                    Ok(res) => res,
                    Err(_) => break,
                },
            },
        };

        if !single_probe && Instant::now() > deadline {
            break;
        }

        match fetch {
            Ok(resp) => {
                last_transient_err = None;
                let effective: Option<UiHierarchy> = if resp.unchanged {
                    if let Some(ref cached) = cached_hierarchy {
                        // Reuse ONLY `cached.nodes` while preserving the fresh response's
                        // `truncated`, `state`, `viewport`, and `hierarchy_hash` metadata.
                        Some(resp.merge_unchanged_with_cached_nodes(cached))
                    } else {
                        // Driver returned `unchanged: true` without any cached nodes:
                        // never treat empty payload as absence! Reset settle and re-poll uncached.
                        if req.wait_stable {
                            settle.reset();
                        }
                        if let Some(ref mut ms) = miss_settle {
                            ms.reset();
                        }
                        known_hash = None;
                        None
                    }
                } else {
                    let h_u64 = resp.hierarchy_hash_u64();
                    let h_hex = if is_valid_hex_hash(&resp.hierarchy_hash) {
                        resp.hierarchy_hash.to_ascii_lowercase()
                    } else {
                        format!("{h_u64:016x}")
                    };
                    if allow_known_hash && !resp.truncated {
                        known_hash = Some(h_hex);
                    } else {
                        known_hash = None;
                    }
                    cached_hierarchy = Some(resp.clone());
                    Some(resp)
                };

                if let Some(effective) = effective {
                    had_usable_observation_this_wait = true;
                    // Text from pixels stands for a tree that could not be read.
                    let effective_truncated = effective.truncated || effective.has_pixel_nodes();
                    let hash_u64 = effective.hierarchy_hash_u64();
                    let hash_hex = if is_valid_hex_hash(&effective.hierarchy_hash) {
                        effective.hierarchy_hash.to_ascii_lowercase()
                    } else {
                        format!("{hash_u64:016x}")
                    };
                    last_observed_hash = Some(hash_hex.clone());

                    if req.wait_stable {
                        if effective_truncated {
                            settle.reset();
                        } else {
                            settle.observe_hash(hash_u64);
                        }
                    }

                    let matched_node = compiled
                        .match_one(&effective.nodes)
                        .filter(|node| !req.require_hittable || node.hittable)
                        .cloned();
                    let condition_met = if req.not_visible {
                        // Never falsely pass `not_visible` on a truncated hierarchy capture!
                        if effective_truncated {
                            false
                        } else {
                            matched_node.is_none()
                        }
                    } else {
                        matched_node.is_some()
                    };

                    let stable_ok = !req.wait_stable || settle.is_settled();

                    latest_hierarchy = Some(effective);

                    if condition_met && stable_ok {
                        let elapsed = start.elapsed();
                        return Ok(WaitSelectorOutcome {
                            matched: true,
                            elapsed_ms: elapsed.as_millis() as u64,
                            polls,
                            settled_early: !single_probe && elapsed < req.timeout,
                            obtained_fresh_observation: true,
                            hierarchy_hash: hash_hex,
                            matched_node,
                            visible_context: VisibleContext::default(),
                            hierarchy: if req.return_hierarchy {
                                latest_hierarchy
                            } else {
                                None
                            },
                        });
                    }

                    // Settled fail-fast for missing action selectors on a static, complete screen.
                    if let Some(ref mut ms) = miss_settle {
                        if condition_met || effective_truncated {
                            ms.reset();
                        } else if ms.observe_hash(hash_u64).is_settled()
                            && start.elapsed() >= req.fail_fast_min_wait
                        {
                            break;
                        }
                    }
                }
            }
            Err(DriverError::Cancelled) => return Err(DriverError::Cancelled),
            Err(err @ DriverError::AppCrashed(_))
            | Err(err @ DriverError::Unsupported(_))
            | Err(err @ DriverError::SessionClosed(_)) => return Err(err),
            Err(
                err @ DriverError::Transport {
                    transient: true, ..
                },
            ) => {
                if req.wait_stable {
                    settle.reset();
                }
                if let Some(ref mut ms) = miss_settle {
                    ms.reset();
                }
                last_transient_err = Some(err);
            }
            Err(err) => return Err(err),
        }

        if single_probe {
            break;
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        let Some(delay) = schedule.next_delay(remaining) else {
            break;
        };
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(DriverError::Cancelled),
            _ = tokio::time::sleep(delay) => {}
        }
    }

    if let Some(err) = last_transient_err
        && !had_usable_observation_this_wait
    {
        return Err(err);
    }

    let nodes = latest_hierarchy
        .as_ref()
        .map(|h| h.nodes.as_slice())
        .unwrap_or(&[]);
    let visible_context = build_visible_context_for_target(
        nodes,
        &req.selector,
        req.redactor.as_ref(),
        req.provider_redactor.as_ref(),
        VisibleContext::DEFAULT_LIMIT,
    );

    Ok(WaitSelectorOutcome {
        matched: false,
        elapsed_ms: start.elapsed().as_millis() as u64,
        polls,
        settled_early: false,
        obtained_fresh_observation: had_usable_observation_this_wait,
        hierarchy_hash: last_observed_hash.or(known_hash).unwrap_or_default(),
        matched_node: None,
        visible_context,
        hierarchy: if req.return_hierarchy {
            latest_hierarchy
        } else {
            None
        },
    })
}

#[cfg(test)]
mod tests {
    use super::{CompiledSelector, Selector, SelectorError, build_visible_context};
    use crate::driver::{UiNode, UiRect};
    use deja_core::ObservationSource::{Pixels, Tree};
    use deja_core::{create_redactor, provider_key_redactor};

    #[test]
    fn nested_selectors_follow_the_rules_of_the_platform() {
        let node = |index: usize, parent_index, identifier: &str| UiNode {
            index,
            parent_index,
            identifier: identifier.to_string(),
            ..UiNode::default()
        };
        let nodes = [
            node(0, None, "app:id/form"),
            node(1, Some(0), "app:id/save"),
        ];
        let by_id = |id: &str| Selector {
            id: Some(id.to_string()),
            ..Selector::default()
        };
        let selector = Selector {
            child_of: Some(Box::new(by_id("form"))),
            ..by_id("app:id/save")
        };
        for (platform, expected) in [("android", true), ("ios", false), ("web", false)] {
            let compiled = CompiledSelector::compile_for(&selector, platform).unwrap();
            assert_eq!(compiled.match_one(&nodes).is_some(), expected, "{platform}");
        }
    }

    #[test]
    fn css_width_height_and_traits_narrow_each_other_down() {
        let node =
            |index: usize, element_type: &str, label: &str, width: f64, css: &[&str]| UiNode {
                index,
                element_type: element_type.to_string(),
                label: label.to_string(),
                css_matches: css.iter().map(ToString::to_string).collect(),
                frame: UiRect::new(0.0, 0.0, width, 44.0),
                ..UiNode::default()
            };
        let nodes = [
            node(0, "Button", "Save", 100.4, &[".primary"]),
            node(1, "Button", "Save", 120.0, &[".primary", "form > button"]),
            node(2, "Link", "Save", 100.0, &[]),
            node(3, "Image", "", 44.0, &[]),
        ];
        let found = |selector: &Selector| -> Vec<usize> {
            let compiled = CompiledSelector::compile_for(selector, "web").unwrap();
            compiled.match_all(&nodes).iter().map(|n| n.index).collect()
        };
        let css = |css: &str| Selector {
            css: Some(css.to_string()),
            ..Selector::default()
        };
        assert_eq!(found(&css(".primary")), [0, 1]);
        assert_eq!(found(&css("form > button")), [1]);
        assert!(found(&css(".other")).is_empty());
        let second = Selector {
            text: Some("Save".to_string()),
            index: Some(1),
            ..css(".primary")
        };
        assert_eq!(found(&second), [1]);

        let sized = |width, height, tolerance| Selector {
            width,
            height,
            tolerance,
            ..Selector::default()
        };
        assert_eq!(found(&sized(Some(100), None, None)), [0, 2]);
        assert_eq!(found(&sized(Some(110), Some(44), Some(10))), [0, 1, 2]);
        assert_eq!(found(&sized(Some(44), Some(44), None)), [3]);
        assert!(found(&sized(Some(110), None, Some(9))).is_empty());
        assert!(found(&sized(None, Some(45), None)).is_empty());

        let traits = |names: &str| Selector {
            traits: Some(names.to_string()),
            ..Selector::default()
        };
        assert_eq!(found(&traits("button")), [0, 1]);
        assert_eq!(found(&traits("text, link")), [2]);
        assert_eq!(found(&traits("image square")), [3]);
        let combined = Selector {
            width: Some(120),
            ..traits("button")
        };
        assert_eq!(found(&combined), [1]);
        assert!(matches!(
            CompiledSelector::compile(&traits("buton")),
            Err(SelectorError::InvalidTraits(_))
        ));
    }

    #[test]
    fn only_css_finds_the_nodes_that_are_there_for_css() {
        let node = |index: usize, parent_index, identifier: &str, css: &[&str]| UiNode {
            index,
            parent_index,
            identifier: identifier.to_string(),
            css_matches: css.iter().map(ToString::to_string).collect(),
            css_only: !css.is_empty(),
            ..UiNode::default()
        };
        let nodes = [
            node(0, None, "page", &[]),
            node(1, Some(0), "decoration", &["#decoration"]),
            node(2, Some(1), "save", &[]),
        ];
        let found = |selector: &Selector| -> Vec<usize> {
            let compiled = CompiledSelector::compile_for(selector, "web").unwrap();
            compiled.match_all(&nodes).iter().map(|n| n.index).collect()
        };
        let css = Selector {
            css: Some("#decoration".to_string()),
            ..Selector::default()
        };
        assert_eq!(found(&css), [1]);
        assert!(found(&Selector::by_id("decoration")).is_empty());
        let both = Selector {
            css: css.css.clone(),
            ..Selector::by_id("decoration")
        };
        assert_eq!(found(&both), [1]);
        // It does not come between a parent and its child either.
        let parent = Selector {
            contains_child: Some(Box::new(Selector::by_id("save"))),
            ..Selector::default()
        };
        assert_eq!(found(&parent), [0]);
        let inside = Selector {
            child_of: Some(Box::new(css)),
            ..Selector::default()
        };
        assert_eq!(found(&inside), [2]);
    }

    #[test]
    fn css_is_refused_on_native_platforms_also_when_nested() {
        let css = Selector {
            css: Some("#save".to_string()),
            ..Selector::default()
        };
        let nested = Selector {
            below: Some(Box::new(css.clone())),
            ..Selector::by_id("row")
        };
        assert_eq!(nested.css_queries(), ["#save"]);
        for selector in [&css, &nested] {
            assert!(selector.uses_unhashed_fields());
            assert!(!selector.is_simple_literal_for_server_wait());
            for (platform, name) in [("ios", "iOS"), ("android", "Android")] {
                let err = CompiledSelector::compile_for(selector, platform).unwrap_err();
                assert!(err.to_string().contains(name), "{err}");
                assert!(err.to_string().contains("only work on web"), "{err}");
            }
            assert!(CompiledSelector::compile_for(selector, "web").is_ok());
        }
    }

    #[test]
    fn text_from_pixels_is_never_a_match_nor_an_anchor() {
        let node = |index: usize, parent_index, label: &str, observation_source| UiNode {
            index,
            parent_index,
            identifier: format!("id_{index}"),
            label: label.to_string(),
            enabled: true,
            hittable: true,
            is_on_screen: true,
            observation_source,
            ..UiNode::default()
        };
        let by_text = |text: &str| Selector {
            text: Some(text.to_string()),
            ..Selector::default()
        };
        let selectors = [
            by_text("Play"),
            Selector {
                id: Some("id_1".to_string()),
                ..Selector::default()
            },
            // Only the anchor is from pixels.
            Selector {
                child_of: Some(Box::new(by_text("Menu"))),
                ..by_text("Play")
            },
        ];
        for platform in ["android", "ios", "web"] {
            for (nth, selector) in selectors.iter().enumerate() {
                let compiled = CompiledSelector::compile_for(selector, platform).unwrap();
                let matches = |menu, play| {
                    let nodes = [node(0, None, "Menu", menu), node(1, Some(0), "Play", play)];
                    compiled.match_one(&nodes).is_some()
                };
                assert!(matches(Tree, Tree), "{platform} {nth}");
                assert!(!matches(Pixels, Pixels), "{platform} {nth}");
                assert!(!matches(Tree, Pixels), "{platform} {nth}");
                assert_eq!(matches(Pixels, Tree), nth < 2, "{platform} {nth}");
            }
        }
    }

    #[test]
    fn the_title_of_a_native_bar_is_a_header() {
        let node = |index, parent_index, element_type: &str| UiNode {
            index,
            parent_index,
            element_type: element_type.to_string(),
            label: "Settings".to_string(),
            ..UiNode::default()
        };
        let nodes = [
            node(0, None, "NavigationBar"),
            node(1, Some(0), "StaticText"),
            node(2, Some(0), "Button"),
            node(3, None, "StaticText"),
        ];
        let header = Selector {
            traits: Some("header".to_string()),
            ..Selector::by_text("Settings")
        };
        let compiled = CompiledSelector::compile_for(&header, "ios").unwrap();
        let found: Vec<usize> = compiled.match_all(&nodes).iter().map(|n| n.index).collect();
        assert_eq!(found, [1]);
    }

    #[test]
    fn an_android_id_matches_with_and_without_its_package() {
        let id = "com.example:id/save_button";
        let node = |identifier: &str| UiNode {
            identifier: identifier.to_string(),
            ..UiNode::default()
        };
        for (pattern, identifier, expected) in [
            ("save_button", id, true),
            ("save_.*", id, true),
            ("com.example:id/save_button", id, true),
            ("button", id, false),
            ("id/save_button", id, false),
            ("save_button", "com.example:id/other", false),
            ("save_button", "save_button", true),
            ("save_button", "screen/save_button", false),
        ] {
            let selector = Selector {
                id: Some(pattern.to_string()),
                ..Selector::default()
            };
            let matches = |platform: &str| {
                CompiledSelector::compile_for(&selector, platform)
                    .unwrap()
                    .matches_local_attributes(&node(identifier))
            };
            assert_eq!(matches("android"), expected, "{pattern} on {identifier}");
            // There, `:id/` is a normal part of an id.
            let is_whole_id = pattern == identifier;
            for platform in ["ios", "web"] {
                assert_eq!(
                    matches(platform),
                    is_whole_id,
                    "{pattern} on {identifier} on {platform}"
                );
            }
        }
    }

    #[test]
    fn build_visible_context_redacts_raw_whitespace_and_newline_secrets_before_normalizing() {
        let secret = "my  secret\npayload";
        let redactor = create_redactor("/tmp/ws", None, &[secret.to_string()]);
        let provider = provider_key_redactor(std::iter::empty::<(&str, &str)>());

        let node = UiNode {
            index: 1,
            parent_index: Some(0),
            depth: 1,
            label: format!("Greeting {secret} end"),
            is_on_screen: true,
            ..UiNode::default()
        };

        let ctx = build_visible_context(&[node], Some(&redactor), Some(&provider), 10);
        let summary = ctx.format_summary();
        assert!(
            !summary.contains("secret") && !summary.contains("payload"),
            "secret with repeated spaces and newline leaked into VisibleContext: {summary}"
        );
        assert!(
            summary.contains("<redacted-fixture-value>")
                && summary.contains("Greeting")
                && summary.contains("end"),
            "expected redacted placeholder with surrounding text: {summary}"
        );
    }
}
