//! Passive accessibility, layout and performance audits.
//!
//! The rules are pure functions of UI snapshots and timings that a run captured anyway, so an audit
//! never talks to a device. Findings hold text from the app: callers redact them with
//! [`AuditFinding::map_text`] before showing or saving them.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::graph::is_text_input;

pub const AUDIT_SCHEMA_VERSION: u32 = 1;

/// Smallest tap target on iOS and the web, in points or CSS pixels.
pub const MIN_TAP_TARGET: f64 = 44.0;
/// Smallest tap target on Android, in density-independent pixels.
pub const MIN_TAP_TARGET_ANDROID_DP: f64 = 48.0;
/// How far an element may reach outside the viewport before it counts as clipped.
pub const VIEWPORT_TOLERANCE: f64 = 2.0;
/// Share of the smaller control that has to be covered for an overlap.
pub const MAX_OVERLAP_RATIO: f64 = 0.4;
pub const DEFAULT_SLOW_STEP_MS: u64 = 5_000;
pub const DEFAULT_BUDGET_PCT: f64 = 25.0;
/// Fewer earlier runs than this say too little about how long a flow normally takes.
pub const MIN_BASELINE_RUNS: usize = 3;
/// Snapshot findings kept for one attempt at a flow.
pub const MAX_AUDIT_FINDINGS: usize = 500;

const MAX_ELEMENT_TEXT_CHARS: usize = 80;
/// Layout engines place 44-point controls at fractions such as 43.999.
const SIZE_EPSILON: f64 = 0.01;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuditCategory {
    A11y,
    Layout,
    Perf,
}

impl AuditCategory {
    pub const ALL: [Self; 3] = [Self::A11y, Self::Layout, Self::Perf];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::A11y => "a11y",
            Self::Layout => "layout",
            Self::Perf => "perf",
        }
    }
}

/// A non-empty selection of categories, parsed from `a11y,layout,perf` or `all`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AuditCategories(BTreeSet<AuditCategory>);

impl AuditCategories {
    #[must_use]
    pub fn all() -> Self {
        Self(AuditCategory::ALL.into())
    }

    #[must_use]
    pub fn contains(&self, category: AuditCategory) -> bool {
        self.0.contains(&category)
    }

    pub fn iter(&self) -> impl Iterator<Item = AuditCategory> + '_ {
        self.0.iter().copied()
    }

    /// Whether any selected rule looks at UI snapshots.
    #[must_use]
    pub fn needs_snapshots(&self) -> bool {
        self.contains(AuditCategory::A11y) || self.contains(AuditCategory::Layout)
    }
}

impl FromStr for AuditCategories {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let mut selected = BTreeSet::new();
        for part in raw.split(',') {
            let part = part.trim().to_ascii_lowercase();
            if part == "all" {
                selected.extend(AuditCategory::ALL);
                continue;
            }
            let category = AuditCategory::ALL
                .into_iter()
                .find(|category| category.as_str() == part)
                .ok_or_else(|| {
                    format!("unknown audit category {part:?}; use a11y, layout, perf or all")
                })?;
            selected.insert(category);
        }
        Ok(Self(selected))
    }
}

impl fmt::Display for AuditCategories {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.iter().map(AuditCategory::as_str).collect();
        f.write_str(&names.join(","))
    }
}

/// `Error` findings fail a strict audit; the others never do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuditSeverity {
    Error,
    Warning,
    Info,
}

impl AuditSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
            Self::Info => "info",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditFinding {
    pub category: AuditCategory,
    pub rule_id: String,
    pub severity: AuditSeverity,
    /// First step on whose screen this was seen. `None` when it is about the whole flow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_index: Option<usize>,
    /// Names the element or step, for people and for comparing reports.
    pub element_key: String,
    pub summary: String,
    /// `[x, y, width, height]` in the driver's coordinates (raw pixels on Android).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bounds: Option<[f64; 4]>,
    pub remediation: String,
}

impl AuditFinding {
    /// Applies `redact` to the fields that can hold text from the app.
    #[must_use]
    pub fn map_text(mut self, redact: impl Fn(&str) -> String) -> Self {
        self.element_key = redact(&self.element_key);
        self.summary = redact(&self.summary);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditReport {
    pub schema_version: u32,
    pub categories: AuditCategories,
    pub strict: bool,
    /// Errors first.
    pub findings: Vec<AuditFinding>,
    /// Includes findings that [`MAX_AUDIT_FINDINGS`] left out.
    pub error_count: usize,
    pub warning_count: usize,
    /// `false` only for a strict audit with errors.
    pub passed: bool,
    /// Why a selected rule could not be checked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

impl AuditReport {
    #[must_use]
    pub fn new(
        categories: AuditCategories,
        strict: bool,
        mut findings: Vec<AuditFinding>,
        omitted: OmittedFindings,
        notes: Vec<String>,
    ) -> Self {
        findings.sort_by_key(|finding| finding.severity);
        let count = |severity| findings.iter().filter(|f| f.severity == severity).count();
        let error_count = count(AuditSeverity::Error) + omitted.errors;
        let warning_count = count(AuditSeverity::Warning) + omitted.warnings;
        Self {
            schema_version: AUDIT_SCHEMA_VERSION,
            categories,
            strict,
            error_count,
            warning_count,
            passed: !strict || error_count == 0,
            findings,
            notes,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct AuditRect {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

impl AuditRect {
    #[must_use]
    pub const fn new(x: f64, y: f64, width: f64, height: f64) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    fn is_drawn(self) -> bool {
        self.to_array().iter().all(|value| value.is_finite())
            && self.width > 0.0
            && self.height > 0.0
    }

    fn area(self) -> f64 {
        self.width * self.height
    }

    fn overlap_area(self, other: Self) -> f64 {
        let width = (self.x + self.width).min(other.x + other.width) - self.x.max(other.x);
        let height = (self.y + self.height).min(other.y + other.height) - self.y.max(other.y);
        width.max(0.0) * height.max(0.0)
    }

    const fn to_array(self) -> [f64; 4] {
        [self.x, self.y, self.width, self.height]
    }
}

/// One element of an [`AuditSnapshot`].
#[derive(Debug, Clone, Default)]
pub struct AuditNode<'a> {
    pub index: usize,
    pub parent_index: Option<usize>,
    /// `false` for the system's own elements, which the app cannot fix.
    pub in_app: bool,
    pub element_type: &'a str,
    pub identifier: &'a str,
    pub label: &'a str,
    pub title: &'a str,
    pub placeholder: &'a str,
    pub visible: bool,
    pub bounds: AuditRect,
}

impl AuditNode<'_> {
    fn name(&self) -> Option<&str> {
        [self.label, self.title, self.placeholder]
            .into_iter()
            .map(str::trim)
            .find(|text| !text.is_empty())
    }
}

/// A screen that a driver returned while a step ran.
#[derive(Debug, Clone, Default)]
pub struct AuditSnapshot<'a> {
    pub platform: &'a str,
    /// Width and height, in the same units as the bounds.
    pub viewport: Option<(f64, f64)>,
    /// Physical pixels per density-independent pixel. Android bounds are pixels, so without this
    /// their size cannot be judged.
    pub density: Option<f64>,
    pub nodes: Vec<AuditNode<'a>>,
}

impl AuditSnapshot<'_> {
    fn known_density(&self) -> Option<f64> {
        self.density
            .filter(|density| density.is_finite() && *density > 0.0)
    }

    fn known_viewport(&self) -> Option<(f64, f64)> {
        self.viewport
            .filter(|(w, h)| w.is_finite() && h.is_finite() && *w > 0.0 && *h > 0.0)
    }
}

fn is_android(platform: &str) -> bool {
    platform.eq_ignore_ascii_case("android")
}

fn is_ios(platform: &str) -> bool {
    platform.eq_ignore_ascii_case("ios")
}

/// Whether users operate elements of this type directly. List rows are left out: they usually get
/// their name from what is inside them.
fn is_interactive(platform: &str, element_type: &str) -> bool {
    let kind = element_type.to_ascii_lowercase();
    if is_android(platform) {
        // Class names, also from support libraries: `AppCompatImageButton`, `SwitchMaterial`.
        const CLASSES: [&str; 8] = [
            "button", "edittext", "checkbox", "switch", "spinner", "seekbar", "slider", "chip",
        ];
        return CLASSES.iter().any(|name| kind.contains(name)) && !kind.ends_with("group")
            || kind == "checkedtextview";
    }
    matches!(
        kind.as_str(),
        "button"
            | "link"
            | "textfield"
            | "securetextfield"
            | "searchfield"
            | "textarea"
            | "switch"
            | "toggle"
            | "checkbox"
            | "radiobutton"
            | "slider"
            | "menuitem"
            | "tab"
            | "popupbutton"
            | "menubutton"
            | "toolbarbutton"
            | "combobox"
            | "stepper"
            | "disclosuretriangle"
    ) || (kind == "textview" && is_ios(platform))
        // A list box is one control, and its options are clicked one by one.
        || (matches!(kind.as_str(), "listbox" | "option") && platform.eq_ignore_ascii_case("web"))
}

fn is_scroll_container(element_type: &str) -> bool {
    let kind = element_type.to_ascii_lowercase();
    kind.contains("scrollview")
        || kind.contains("recyclerview")
        || kind.contains("viewpager")
        || matches!(
            kind.as_str(),
            "table" | "collectionview" | "webview" | "listview" | "gridview"
        )
}

fn is_keyboard(element_type: &str) -> bool {
    element_type.eq_ignore_ascii_case("keyboard")
}

fn is_window(element_type: &str) -> bool {
    element_type.eq_ignore_ascii_case("window")
}

/// The elements around `node`, from its parent up to the root. Bounded, since a malformed tree could
/// have a cycle.
fn ancestors<'t, 'a>(
    by_index: &'t BTreeMap<usize, &'t AuditNode<'a>>,
    node: &AuditNode<'_>,
) -> impl Iterator<Item = &'t AuditNode<'a>> + use<'t, 'a> {
    let find = move |index: Option<usize>| index.and_then(|index| by_index.get(&index).copied());
    std::iter::successors(find(node.parent_index), move |node| find(node.parent_index))
        .take(by_index.len())
}

/// Whether the element has this label and no id. An app that sets an id on its own control keeps it
/// audited, whatever its label.
fn has_only_label(node: &AuditNode<'_>, label: &str) -> bool {
    node.identifier.trim().is_empty() && node.label.trim().eq_ignore_ascii_case(label)
}

/// The bar with word predictions above the iOS keyboard. It is a sibling of the `Keyboard`, and never a
/// control itself. `SystemInputAssistantView` is an unlocalized UIKit identifier on a non-interactive
/// container, so plain `Other`/`Group` containers under plain host containers are trusted even when an
/// out-of-process keyboard is omitted from the app snapshot; any other non-interactive container or
/// the localized `"Typing Predictions"` label still needs a `Keyboard` in the same window.
fn is_ios_system_input_assistant(node: &AuditNode<'_>) -> bool {
    !is_interactive("ios", node.element_type)
        && node
            .identifier
            .trim()
            .eq_ignore_ascii_case("SystemInputAssistantView")
}

fn is_plain_assistant_container(node: &AuditNode<'_>) -> bool {
    node.element_type.eq_ignore_ascii_case("other")
        || node.element_type.eq_ignore_ascii_case("group")
}

fn is_ios_typing_predictions_bar(node: &AuditNode<'_>) -> bool {
    !is_interactive("ios", node.element_type) && has_only_label(node, "Typing Predictions")
}

/// Buttons that iOS puts below the keyboard, next to the `Keyboard` element.
fn is_ios_keyboard_dock_button(node: &AuditNode<'_>) -> bool {
    node.element_type.eq_ignore_ascii_case("button")
        && (node.identifier.trim().eq_ignore_ascii_case("dictation")
            || has_only_label(node, "Next keyboard"))
}

/// Maximum vertical gap below the bottom of a `Keyboard` frame where UIKit's bottom dock buttons
/// (`dictation` / `Next keyboard`) can start.
const MAX_KEYBOARD_DOCK_BELOW: f64 = 80.0;

/// Whether `bounds` lie horizontally aligned with `keyboard` and start in its lower half or its
/// bottom dock band. System dock buttons can sit inset inside a keyboard frame that includes the
/// dock background, while an app's `inputAccessoryView` sits above the keyboard and app controls
/// beside or far below a floating iPad keyboard remain outside this band.
fn is_in_keyboard_dock(bounds: AuditRect, keyboard: AuditRect) -> bool {
    let horizontally_aligned = bounds.x + bounds.width > keyboard.x - VIEWPORT_TOLERANCE
        && bounds.x < keyboard.x + keyboard.width + VIEWPORT_TOLERANCE;
    let keyboard_bottom = keyboard.y + keyboard.height;
    horizontally_aligned
        && bounds.y >= keyboard.y + keyboard.height * 0.5
        && bounds.y <= keyboard_bottom + MAX_KEYBOARD_DOCK_BELOW
}

fn is_bar_container(node: &AuditNode<'_>) -> bool {
    ["toolbar", "navigationbar", "tabbar"]
        .iter()
        .any(|kind| node.element_type.eq_ignore_ascii_case(kind))
}

/// Finds the controls that iOS adds to the screen of an app, which the app cannot fix.
struct IosSystemChrome<'t, 'a> {
    by_index: &'t BTreeMap<usize, &'t AuditNode<'a>>,
    /// Bounds of the drawn keyboards in each window around a `Keyboard`, which can be none. `None`
    /// stands for keyboards outside of any window, as in a reduced tree.
    ///
    /// Apps can add their own controls to such a window, such as an `inputAccessoryView`, so being
    /// inside one is not enough to be ignored.
    keyboards: BTreeMap<Option<usize>, Vec<AuditRect>>,
}

impl<'t, 'a> IosSystemChrome<'t, 'a> {
    fn new(by_index: &'t BTreeMap<usize, &'t AuditNode<'a>>) -> Self {
        let mut chrome = Self {
            by_index,
            keyboards: BTreeMap::new(),
        };
        for keyboard in by_index
            .values()
            .filter(|node| is_keyboard(node.element_type))
        {
            for window in chrome.windows(keyboard) {
                let drawn = chrome.keyboards.entry(window).or_default();
                drawn.extend(Some(keyboard.bounds).filter(|bounds| bounds.is_drawn()));
            }
        }
        chrome
    }

    /// The windows around `node`, or only `None` if there are none.
    fn windows(&self, node: &AuditNode<'_>) -> Vec<Option<usize>> {
        let mut windows: Vec<_> = ancestors(self.by_index, node)
            .filter(|node| is_window(node.element_type))
            .map(|node| Some(node.index))
            .collect();
        if windows.is_empty() {
            windows.push(None);
        }
        windows
    }

    fn is_in_keyboard_window(&self, node: &AuditNode<'_>) -> bool {
        let windows = self.windows(node);
        windows.iter().any(|key| self.keyboards.contains_key(key))
    }

    fn is_in_prediction_bar(&self, node: &AuditNode<'_>) -> bool {
        let is_plain_host = |ancestor: &AuditNode<'_>| {
            ["other", "group", "window", "application"]
                .iter()
                .any(|kind| ancestor.element_type.eq_ignore_ascii_case(kind))
        };
        let in_keyboard_window = self.is_in_keyboard_window(node);
        ancestors(self.by_index, node).any(|ancestor| {
            if is_ios_system_input_assistant(ancestor) {
                return in_keyboard_window
                    || (is_plain_assistant_container(ancestor)
                        && ancestors(self.by_index, ancestor).all(is_plain_host));
            }
            is_ios_typing_predictions_bar(ancestor) && in_keyboard_window
        })
    }

    fn is_dock_button(&self, node: &AuditNode<'_>) -> bool {
        is_ios_keyboard_dock_button(node)
            && !ancestors(self.by_index, node).any(is_bar_container)
            && self
                .windows(node)
                .iter()
                .filter_map(|key| self.keyboards.get(key))
                .flatten()
                .any(|keyboard| is_in_keyboard_dock(node.bounds, *keyboard))
    }

    /// The handle that UIKit adds to a sheet, which apps cannot resize or move. It has no id, so its
    /// place and shape tell it apart from a button of the app with the same label: a wide pill, centered
    /// at the top edge of the sheet, with nothing but plain containers around it.
    fn is_uikit_sheet_grabber(&self, node: &AuditNode<'_>) -> bool {
        const MIN_WIDTH: f64 = 60.0;
        const MAX_HEIGHT: f64 = 32.0;
        const MIN_ASPECT_RATIO: f64 = 2.5;
        const MAX_OFF_CENTER: f64 = 4.0;
        /// UIKit places it 4 points above the sheet.
        const MAX_FROM_TOP: f64 = 16.0;

        let is_plain_container = |node: &AuditNode<'_>| {
            ["other", "sheet", "window", "application"]
                .iter()
                .any(|kind| node.element_type.eq_ignore_ascii_case(kind))
        };
        let is_sheet_container = |node: &AuditNode<'_>| {
            node.element_type.eq_ignore_ascii_case("other")
                || node.element_type.eq_ignore_ascii_case("sheet")
        };
        let Some(sheet) = ancestors(self.by_index, node).next() else {
            return false;
        };
        let (pill, edge) = (node.bounds, sheet.bounds);
        let off_center = (pill.x + pill.width / 2.0) - (edge.x + edge.width / 2.0);
        node.element_type.eq_ignore_ascii_case("button")
            && has_only_label(node, "Sheet Grabber")
            && node.title.trim().is_empty()
            && node.placeholder.trim().is_empty()
            && pill.width >= MIN_WIDTH
            && pill.height <= MAX_HEIGHT
            && pill.width >= pill.height * MIN_ASPECT_RATIO
            && is_sheet_container(sheet)
            && edge.is_drawn()
            && off_center.abs() <= MAX_OFF_CENTER
            && (pill.y - edge.y).abs() <= MAX_FROM_TOP
            && ancestors(self.by_index, node).all(is_plain_container)
    }

    fn contains(&self, node: &AuditNode<'_>) -> bool {
        self.is_uikit_sheet_grabber(node)
            || self.is_in_prediction_bar(node)
            || self.is_dock_button(node)
    }
}

fn is_text_area(element_type: &str) -> bool {
    element_type.eq_ignore_ascii_case("textarea")
}

/// Elements that the Web driver reports for a rich text editor.
fn is_text_editor(element_type: &str) -> bool {
    is_text_area(element_type)
        || ["textfield", "searchfield"]
            .iter()
            .any(|kind| element_type.eq_ignore_ascii_case(kind))
}

/// Indices of all text fields, of what is inside them and of everything around them. Their labels can
/// repeat what the user typed, as in the UI graph.
fn may_show_typed(by_index: &BTreeMap<usize, &AuditNode<'_>>) -> BTreeSet<usize> {
    let mut found = BTreeSet::new();
    for node in by_index.values() {
        // The way up to the root. A malformed tree could have a cycle.
        let mut path = Vec::new();
        let mut next = Some(*node);
        while let Some(node) = next.filter(|_| path.len() < by_index.len()) {
            path.push(node);
            next = node
                .parent_index
                .and_then(|index| by_index.get(&index).copied());
        }
        if is_text_input(node.element_type) {
            found.extend(path.iter().map(|node| node.index));
        } else if path.iter().any(|node| is_text_input(node.element_type)) {
            found.insert(node.index);
        }
    }
    found
}

fn shorten(text: &str) -> String {
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if text.chars().count() <= MAX_ELEMENT_TEXT_CHARS {
        return text;
    }
    let mut short: String = text.chars().take(MAX_ELEMENT_TEXT_CHARS - 1).collect();
    short.push('…');
    short
}

/// A name for the element that stays the same from one screen to the next where possible. With
/// `is_typed`, only its id and placeholder are used.
fn element_key(node: &AuditNode<'_>, is_typed: bool, text: &dyn Fn(&str) -> String) -> String {
    let id = node.identifier.trim();
    if !id.is_empty() {
        return shorten(&text(id));
    }
    let kind = if node.element_type.is_empty() {
        "Element"
    } else {
        node.element_type
    };
    let name = if is_typed {
        Some(node.placeholder.trim()).filter(|text| !text.is_empty())
    } else {
        node.name()
    };
    match name {
        Some(name) => format!("{kind} \"{}\"", shorten(&text(name))),
        None => format!("{kind}@{:.0},{:.0}", node.bounds.x, node.bounds.y),
    }
}

/// What differs between the snapshot rules.
struct Rule {
    category: AuditCategory,
    id: &'static str,
    severity: AuditSeverity,
    remediation: &'static str,
}

const SMALL_TAP_TARGET: Rule = Rule {
    category: AuditCategory::A11y,
    id: "a11y.small-tap-target",
    severity: AuditSeverity::Warning,
    remediation: "Make the control, or its touch area, at least the minimum size.",
};
const MISSING_LABEL: Rule = Rule {
    category: AuditCategory::A11y,
    id: "a11y.missing-label",
    severity: AuditSeverity::Error,
    remediation: "Give the control an accessibility label, or visible text.",
};
/// Only a warning: rows of an Android list share a resource id by design.
const DUPLICATE_ID: Rule = Rule {
    category: AuditCategory::A11y,
    id: "a11y.duplicate-id",
    severity: AuditSeverity::Warning,
    remediation: "Give each control its own accessibility id, so that an `id` selector matches one.",
};
const OFFSCREEN_CLIP: Rule = Rule {
    category: AuditCategory::Layout,
    id: "layout.offscreen-clip",
    severity: AuditSeverity::Warning,
    remediation: "Keep the control inside the screen, or put it in a scroll view.",
};
const INTERACTIVE_OVERLAP: Rule = Rule {
    category: AuditCategory::Layout,
    id: "layout.interactive-overlap",
    severity: AuditSeverity::Error,
    remediation: "Move the controls apart, or hide the one that is covered.",
};

/// Findings that were counted, but are not listed because of [`MAX_AUDIT_FINDINGS`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OmittedFindings {
    pub errors: usize,
    pub warnings: usize,
}

/// What a [`SnapshotAuditor`] found.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SnapshotAudit {
    pub findings: Vec<AuditFinding>,
    pub omitted: OmittedFindings,
    /// Why a rule could not be checked.
    pub notes: Vec<String>,
}

/// Applies the snapshot rules to each screen of one attempt and keeps every distinct finding once.
pub struct SnapshotAuditor {
    categories: AuditCategories,
    /// Applied to text from the app before it is shortened, so that no part of a secret is left over.
    redact: Box<dyn Fn(&str) -> String + Send + Sync>,
    seen: BTreeSet<(&'static str, String)>,
    findings: Vec<AuditFinding>,
    omitted: OmittedFindings,
    unknown_density: bool,
    /// [`may_show_typed`] for the screen that is being checked.
    typed: BTreeSet<usize>,
}

impl SnapshotAuditor {
    #[must_use]
    pub fn new(
        categories: AuditCategories,
        redact: impl Fn(&str) -> String + Send + Sync + 'static,
    ) -> Self {
        Self {
            categories,
            redact: Box::new(redact),
            seen: BTreeSet::new(),
            findings: Vec::new(),
            omitted: OmittedFindings::default(),
            unknown_density: false,
            typed: BTreeSet::new(),
        }
    }

    fn key(&self, node: &AuditNode<'_>) -> String {
        element_key(node, self.typed.contains(&node.index), &self.redact)
    }

    /// Checks one screen. `step_index` is the step during which it was captured.
    pub fn observe(&mut self, step_index: usize, snapshot: &AuditSnapshot<'_>) {
        let by_index: BTreeMap<usize, &AuditNode<'_>> = snapshot
            .nodes
            .iter()
            .map(|node| (node.index, node))
            .collect();
        let is_inside = |node: &AuditNode<'_>, container: fn(&str) -> bool| {
            ancestors(&by_index, node).any(|ancestor| container(ancestor.element_type))
        };
        let ios_chrome = is_ios(snapshot.platform).then(|| IosSystemChrome::new(&by_index));
        let controls: Vec<&AuditNode<'_>> = snapshot
            .nodes
            .iter()
            .filter(|node| {
                node.in_app
                    && node.visible
                    && node.bounds.is_drawn()
                    && is_interactive(snapshot.platform, node.element_type)
                    && !is_inside(node, is_keyboard)
                    && !ios_chrome.as_ref().is_some_and(|chrome| chrome.contains(node))
                    // The Web driver reports each line of a rich text editor as a text area too.
                    && !(is_text_area(node.element_type) && is_inside(node, is_text_editor))
            })
            .collect();
        self.typed = may_show_typed(&by_index);
        let mut siblings: BTreeMap<Option<usize>, Vec<&AuditNode<'_>>> = BTreeMap::new();
        for &control in &controls {
            siblings
                .entry(control.parent_index)
                .or_default()
                .push(control);
        }

        if self.categories.contains(AuditCategory::A11y) {
            self.check_tap_targets(step_index, snapshot, &controls);
            self.check_labels(step_index, snapshot.platform, &by_index, &controls);
            for group in siblings.values() {
                self.check_duplicate_ids(step_index, group);
            }
        }
        if self.categories.contains(AuditCategory::Layout) {
            for control in &controls {
                if !is_inside(control, is_scroll_container) {
                    self.check_viewport(step_index, snapshot, control);
                }
            }
            for group in siblings.values() {
                self.check_overlaps(step_index, group);
            }
        }
    }

    #[must_use]
    pub fn finish(self) -> SnapshotAudit {
        let mut notes = Vec::new();
        if self.unknown_density {
            notes.push(format!(
                "{} was not checked: the screen density is unknown",
                SMALL_TAP_TARGET.id
            ));
        }
        let omitted = self.omitted.errors + self.omitted.warnings;
        if omitted > 0 {
            notes.push(format!(
                "only {} of {} a11y and layout findings are listed",
                self.findings.len(),
                self.findings.len() + omitted
            ));
        }
        SnapshotAudit {
            findings: self.findings,
            omitted: self.omitted,
            notes,
        }
    }

    /// Lists a new finding. When the list is full, an error replaces a warning.
    fn add(
        &mut self,
        rule: &Rule,
        step_index: usize,
        element_key: String,
        bounds: AuditRect,
        summary: String,
    ) {
        let seen = (rule.id, element_key);
        if self.seen.contains(&seen) {
            return;
        }
        if self.findings.len() >= MAX_AUDIT_FINDINGS {
            let last_warning = (rule.severity == AuditSeverity::Error)
                .then(|| {
                    self.findings
                        .iter()
                        .rposition(|finding| finding.severity != AuditSeverity::Error)
                })
                .flatten();
            if let Some(index) = last_warning {
                self.findings.remove(index);
                self.omitted.warnings += 1;
            } else {
                match rule.severity {
                    AuditSeverity::Error => self.omitted.errors += 1,
                    _ => self.omitted.warnings += 1,
                }
                self.seen.insert(seen);
                return;
            }
        }
        self.findings.push(AuditFinding {
            category: rule.category,
            rule_id: rule.id.to_string(),
            severity: rule.severity,
            step_index: Some(step_index),
            element_key: seen.1.clone(),
            summary,
            bounds: Some(bounds.to_array()),
            remediation: rule.remediation.to_string(),
        });
        self.seen.insert(seen);
    }

    fn check_tap_targets(
        &mut self,
        step_index: usize,
        snapshot: &AuditSnapshot<'_>,
        controls: &[&AuditNode<'_>],
    ) {
        let (minimum, unit, scale) = if is_android(snapshot.platform) {
            let Some(density) = snapshot.known_density() else {
                self.unknown_density |= !controls.is_empty();
                return;
            };
            (MIN_TAP_TARGET_ANDROID_DP, "dp", density)
        } else {
            (MIN_TAP_TARGET, "pt", 1.0)
        };
        for control in controls {
            let (width, height) = (control.bounds.width / scale, control.bounds.height / scale);
            if width.min(height) + SIZE_EPSILON < minimum {
                let key = self.key(control);
                let summary = format!(
                    "{key} is {width:.1}×{height:.1} {unit}; the minimum is {minimum:.0}×{minimum:.0} {unit}"
                );
                self.add(&SMALL_TAP_TARGET, step_index, key, control.bounds, summary);
            }
        }
    }

    fn check_labels(
        &mut self,
        step_index: usize,
        platform: &str,
        by_index: &BTreeMap<usize, &AuditNode<'_>>,
        controls: &[&AuditNode<'_>],
    ) {
        // On the web, the id is a `data-testid`, `id` or `name`, which screen readers do not read.
        let id_is_a_name = !platform.eq_ignore_ascii_case("web");
        // Screen readers name a control after the text inside it, so a named descendant is enough, unless
        // it is hidden.
        let mut named: BTreeSet<usize> = BTreeSet::new();
        for node in by_index
            .values()
            .filter(|node| node.visible && node.name().is_some())
        {
            let mut current = Some(node.index);
            while let Some(index) = current
                && named.insert(index)
            {
                current = by_index.get(&index).and_then(|node| node.parent_index);
            }
        }
        for control in controls {
            let has_id = id_is_a_name && !control.identifier.trim().is_empty();
            if !has_id && !named.contains(&control.index) {
                let key = self.key(control);
                let summary = if id_is_a_name {
                    format!("{key} has no label, text or accessibility id")
                } else {
                    format!("{key} has no label or text")
                };
                self.add(&MISSING_LABEL, step_index, key, control.bounds, summary);
            }
        }
    }

    fn check_duplicate_ids(&mut self, step_index: usize, siblings: &[&AuditNode<'_>]) {
        let mut by_id: BTreeMap<&str, Vec<&AuditNode<'_>>> = BTreeMap::new();
        for node in siblings {
            if !node.identifier.trim().is_empty() {
                by_id.entry(node.identifier).or_default().push(node);
            }
        }
        for nodes in by_id.values().filter(|nodes| nodes.len() > 1) {
            let key = self.key(nodes[0]);
            let count = nodes.len();
            let summary = format!("{count} controls next to each other share the id {key}");
            self.add(&DUPLICATE_ID, step_index, key, nodes[1].bounds, summary);
        }
    }

    fn check_viewport(
        &mut self,
        step_index: usize,
        snapshot: &AuditSnapshot<'_>,
        control: &AuditNode<'_>,
    ) {
        let Some((width, height)) = snapshot.known_viewport() else {
            return;
        };
        let tolerance = VIEWPORT_TOLERANCE * snapshot.known_density().unwrap_or(1.0);
        let bounds = control.bounds;
        // A web page itself scrolls down, so only its sides are a boundary.
        let fixed_height = !snapshot.platform.eq_ignore_ascii_case("web");
        let sides: Vec<&str> = [
            ("left", -bounds.x, true),
            ("right", bounds.x + bounds.width - width, true),
            ("top", -bounds.y, fixed_height),
            ("bottom", bounds.y + bounds.height - height, fixed_height),
        ]
        .into_iter()
        .filter(|(_, overshoot, is_boundary)| *is_boundary && *overshoot > tolerance)
        .map(|(side, ..)| side)
        .collect();
        if !sides.is_empty() {
            let key = self.key(control);
            let sides = sides.join(" and ");
            let summary = format!("{key} is cut off at the {sides} of the screen");
            self.add(&OFFSCREEN_CLIP, step_index, key, bounds, summary);
        }
    }

    fn check_overlaps(&mut self, step_index: usize, siblings: &[&AuditNode<'_>]) {
        for (i, first) in siblings.iter().enumerate() {
            for second in &siblings[i + 1..] {
                let smaller = first.bounds.area().min(second.bounds.area());
                let ratio = first.bounds.overlap_area(second.bounds) / smaller;
                if ratio > MAX_OVERLAP_RATIO {
                    let (a, b) = (self.key(first), self.key(second));
                    let percent = ratio * 100.0;
                    let summary =
                        format!("{a} and {b} overlap by {percent:.0}% of the smaller one");
                    let key = format!("{a} + {b}");
                    self.add(
                        &INTERACTIVE_OVERLAP,
                        step_index,
                        key,
                        second.bounds,
                        summary,
                    );
                }
            }
        }
    }
}

/// `perf.slow-step`, for a step that took longer than `threshold_ms`.
#[must_use]
pub fn audit_step_duration(
    step_index: usize,
    command: &str,
    duration_ms: u64,
    threshold_ms: u64,
) -> Option<AuditFinding> {
    (duration_ms > threshold_ms).then(|| AuditFinding {
        category: AuditCategory::Perf,
        rule_id: "perf.slow-step".to_string(),
        severity: AuditSeverity::Warning,
        step_index: Some(step_index),
        element_key: format!("step {step_index} {command}"),
        summary: format!("{command} took {duration_ms} ms; the limit is {threshold_ms} ms"),
        bounds: None,
        remediation: "Look for slow loading or long animations during this step.".to_string(),
    })
}

/// `perf.regression`, for a run that took over `budget_pct` percent longer than `baseline_p95_ms`.
#[must_use]
pub fn audit_flow_duration(
    duration_ms: u64,
    baseline_p95_ms: u64,
    budget_pct: f64,
) -> Option<AuditFinding> {
    exceeds_baseline(duration_ms, baseline_p95_ms, budget_pct).then(|| AuditFinding {
        category: AuditCategory::Perf,
        rule_id: "perf.regression".to_string(),
        severity: AuditSeverity::Error,
        step_index: None,
        element_key: "flow".to_string(),
        summary: format!(
            "the run took {duration_ms} ms, over {budget_pct}% more than the p95 of earlier runs ({baseline_p95_ms} ms)"
        ),
        bounds: None,
        remediation: "Compare the step timings with an earlier report to find the slower step."
            .to_string(),
    })
}

/// Whether `duration_ms` is more than `budget_pct` percent above `baseline_ms`. Exact for the percentage
/// as it was written: 115 ms is not more than 15% above 100 ms.
#[must_use]
pub fn exceeds_baseline(duration_ms: u64, baseline_ms: u64, budget_pct: f64) -> bool {
    exceeds_exactly(duration_ms, baseline_ms, budget_pct)
        .unwrap_or(duration_ms as f64 > baseline_ms as f64 * (1.0 + budget_pct / 100.0))
}

/// `None` if the percentage is negative or needs too many digits.
fn exceeds_exactly(duration_ms: u64, baseline_ms: u64, budget_pct: f64) -> Option<bool> {
    // The shortest decimal number that reads back as this one, so `0.1` is a tenth.
    let decimal = budget_pct.to_string();
    let (whole, fraction) = decimal.split_once('.').unwrap_or((&decimal, ""));
    let budget: u128 = format!("{whole}{fraction}").parse().ok()?;
    let scale = 10u128.checked_pow(u32::try_from(fraction.len()).ok()?)?;
    let Some(increase) = duration_ms.checked_sub(baseline_ms) else {
        return Some(false);
    };
    let increase = u128::from(increase).checked_mul(100)?.checked_mul(scale)?;
    Some(increase > u128::from(baseline_ms).checked_mul(budget)?)
}

/// Nearest-rank 95th percentile, or `None` without values.
#[must_use]
pub fn p95(values: &[u64]) -> Option<u64> {
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let rank = (sorted.len() * 95).div_ceil(100);
    sorted.get(rank.checked_sub(1)?).copied()
}

/// [`p95`] of earlier runs, or `None` with fewer than [`MIN_BASELINE_RUNS`].
#[must_use]
pub fn baseline_p95(earlier_ms: &[u64]) -> Option<u64> {
    if earlier_ms.len() < MIN_BASELINE_RUNS {
        return None;
    }
    p95(earlier_ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn button<'a>(index: usize, id: &'a str, rect: [f64; 4]) -> AuditNode<'a> {
        AuditNode {
            index,
            in_app: true,
            element_type: "Button",
            identifier: id,
            label: id,
            visible: true,
            bounds: AuditRect::new(rect[0], rect[1], rect[2], rect[3]),
            ..AuditNode::default()
        }
    }

    fn screen<'a>(platform: &'a str, nodes: Vec<AuditNode<'a>>) -> AuditSnapshot<'a> {
        AuditSnapshot {
            platform,
            viewport: Some((390.0, 844.0)),
            density: None,
            nodes,
        }
    }

    fn audit(snapshot: &AuditSnapshot<'_>) -> SnapshotAudit {
        let mut auditor = SnapshotAuditor::new(AuditCategories::all(), str::to_string);
        auditor.observe(3, snapshot);
        auditor.finish()
    }

    /// `(rule, element)` of every finding.
    fn found(snapshot: &AuditSnapshot<'_>) -> Vec<(String, String)> {
        let findings = audit(snapshot).findings.into_iter();
        findings.map(|f| (f.rule_id, f.element_key)).collect()
    }

    fn pair(rule: &str, key: &str) -> (String, String) {
        (rule.to_string(), key.to_string())
    }

    #[test]
    fn categories_parse_lists_and_all() {
        let parse = |raw: &str| raw.parse::<AuditCategories>();
        assert_eq!(parse("all").unwrap(), AuditCategories::all());
        assert_eq!(parse("perf, A11Y,perf").unwrap().to_string(), "a11y,perf");
        assert!(!parse("perf").unwrap().needs_snapshots());
        for bad in ["", "a11y,", "speed", "a11y layout"] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn small_tap_targets_use_the_minimum_of_the_platform() {
        let nodes = || vec![button(1, "ok", [0.0, 0.0, 44.0, 44.0])];
        assert!(found(&screen("ios", nodes())).is_empty());
        assert!(found(&screen("web", nodes())).is_empty());
        let mut android = screen("android", nodes());
        android.density = Some(1.0);
        assert_eq!(found(&android), [pair("a11y.small-tap-target", "ok")]);

        for rect in [[0.0, 0.0, 43.0, 90.0], [0.0, 0.0, 90.0, 43.0]] {
            let small = screen("ios", vec![button(1, "ok", rect)]);
            assert_eq!(found(&small), [pair("a11y.small-tap-target", "ok")]);
        }
        let rounded = screen("ios", vec![button(1, "ok", [0.0, 0.0, 43.995, 44.0])]);
        assert!(found(&rounded).is_empty());
    }

    #[test]
    fn android_pixels_are_converted_to_dp() {
        // 40 dp at 420 dpi: well over 48 pixels, but too small.
        let mut snapshot = screen("android", vec![button(1, "ok", [0.0, 0.0, 105.0, 126.0])]);
        snapshot.viewport = Some((1080.0, 2400.0));
        snapshot.density = Some(2.625);
        let result = audit(&snapshot);
        assert_eq!(result.findings.len(), 1);
        assert!(result.findings[0].summary.contains("40.0×48.0 dp"));

        snapshot.density = None;
        let result = audit(&snapshot);
        assert!(result.findings.is_empty());
        assert!(result.notes[0].contains("density is unknown"));
    }

    #[test]
    fn hidden_zero_size_static_and_system_elements_are_ignored() {
        let mut hidden = button(1, "", [0.0, 0.0, 10.0, 10.0]);
        hidden.visible = false;
        let empty = button(2, "", [0.0, 0.0, 0.0, 0.0]);
        let nan = button(3, "", [f64::NAN, 0.0, 10.0, 10.0]);
        let mut text = button(4, "", [0.0, 0.0, 10.0, 10.0]);
        text.element_type = "StaticText";
        let mut system = button(5, "", [0.0, 0.0, 10.0, 10.0]);
        system.in_app = false;
        let mut keyboard = button(6, "kb", [0.0, 500.0, 390.0, 300.0]);
        keyboard.element_type = "Keyboard";
        let mut key = button(7, "", [0.0, 500.0, 30.0, 40.0]);
        key.parent_index = Some(6);
        let nodes = vec![hidden, empty, nan, text, system, keyboard, key];
        assert!(found(&screen("ios", nodes)).is_empty());
    }

    #[test]
    fn missing_label_needs_neither_name_nor_id() {
        let rect = [10.0, 20.0, 50.0, 50.0];
        assert_eq!(
            found(&screen("ios", vec![button(1, "", rect)])),
            [pair("a11y.missing-label", "Button@10,20")]
        );

        let mut only_id = button(1, "close", rect);
        only_id.label = "";
        assert!(found(&screen("ios", vec![only_id])).is_empty());

        let mut field = button(1, "", rect);
        field.element_type = "TextField";
        field.placeholder = "Email";
        assert!(found(&screen("ios", vec![field])).is_empty());

        // A test id is not read to anybody.
        let mut only_test_id = button(1, "buy-btn", rect);
        only_test_id.label = "";
        assert_eq!(
            found(&screen("web", vec![only_test_id])),
            [pair("a11y.missing-label", "buy-btn")]
        );

        // Compose puts the text of a button in a descendant.
        let mut text = button(3, "", rect);
        text.element_type = "TextView";
        text.label = "Buy";
        text.parent_index = Some(2);
        let mut wrapper = text.clone();
        wrapper.index = 2;
        wrapper.label = "";
        wrapper.parent_index = Some(1);
        let mut compose = screen("android", vec![button(1, "", rect), wrapper, text]);
        compose.density = Some(1.0);
        assert!(found(&compose).is_empty());
        compose.nodes[2].visible = false;
        assert_eq!(
            found(&compose),
            [pair("a11y.missing-label", "Button@10,20")],
            "nobody hears hidden text"
        );
    }

    #[test]
    fn typed_text_is_not_quoted() {
        let small = |index, element_type, label, x, parent_index| AuditNode {
            element_type,
            label,
            parent_index,
            ..button(index, "", [x, 0.0, 20.0, 20.0])
        };
        let mut field = small(2, "EditText", "jane@example.com", 0.0, Some(1));
        let mut android = screen(
            "android",
            vec![
                small(1, "Button", "jane@example.com", 0.0, None),
                field.clone(),
                small(3, "Button", "remove jane", 30.0, Some(2)),
                small(4, "Button", "Send", 60.0, None),
            ],
        );
        android.density = Some(1.0);
        let findings = audit(&android).findings;
        assert!(findings.len() >= 4, "{findings:?}");
        assert!(!format!("{findings:?}").contains("jane"), "{findings:?}");
        assert!(findings.iter().any(|f| f.element_key == "Button \"Send\""));

        field.parent_index = None;
        field.placeholder = "Email";
        android.nodes = vec![field];
        let key = "EditText \"Email\"";
        assert_eq!(found(&android), [pair("a11y.small-tap-target", key)]);
    }

    #[test]
    fn duplicate_ids_count_only_between_visible_siblings() {
        let at = |index, x, parent| AuditNode {
            parent_index: Some(parent),
            ..button(index, "row", [x, 0.0, 50.0, 50.0])
        };
        let result = audit(&screen(
            "ios",
            vec![at(1, 0.0, 0), at(2, 60.0, 0), at(3, 120.0, 0)],
        ));
        assert_eq!(result.findings.len(), 1);
        assert_eq!(result.findings[0].rule_id, "a11y.duplicate-id");
        assert!(result.findings[0].summary.starts_with("3 controls"));

        assert!(found(&screen("ios", vec![at(1, 0.0, 0), at(2, 60.0, 9)])).is_empty());
        let mut hidden = at(2, 60.0, 0);
        hidden.visible = false;
        assert!(found(&screen("ios", vec![at(1, 0.0, 0), hidden])).is_empty());
        let mut no_id = vec![at(1, 0.0, 0), at(2, 60.0, 0)];
        for node in &mut no_id {
            node.identifier = "";
        }
        assert!(found(&screen("ios", no_id)).is_empty());
    }

    #[test]
    fn offscreen_clip_has_a_tolerance_and_skips_scrolled_content() {
        let clip = [pair("layout.offscreen-clip", "ok")];
        let at = |rect| screen("ios", vec![button(1, "ok", rect)]);
        assert!(found(&at([-2.0, -2.0, 394.0, 848.0])).is_empty());
        assert_eq!(found(&at([-3.0, 0.0, 50.0, 50.0])), clip);
        assert_eq!(found(&at([343.0, 0.0, 50.0, 50.0])), clip);
        assert_eq!(found(&at([0.0, 797.0, 50.0, 50.0])), clip);

        let mut list = button(1, "list", [0.0, 0.0, 390.0, 844.0]);
        list.element_type = "ScrollView";
        let mut row = button(2, "ok", [0.0, 820.0, 50.0, 50.0]);
        row.parent_index = Some(1);
        assert!(found(&screen("ios", vec![list, row.clone()])).is_empty());

        // Pages scroll down, not sideways.
        row.parent_index = None;
        assert!(found(&screen("web", vec![row.clone()])).is_empty());
        row.bounds.x = 370.0;
        assert_eq!(found(&screen("web", vec![row.clone()])), clip);

        let mut no_viewport = screen("ios", vec![row]);
        no_viewport.viewport = None;
        assert!(found(&no_viewport).is_empty());
    }

    #[test]
    fn overlap_needs_siblings_and_more_than_forty_percent() {
        let two = |second| {
            let first = button(1, "a", [0.0, 0.0, 100.0, 100.0]);
            screen("ios", vec![first, button(2, "b", second)])
        };
        let exactly_40_percent = two([60.0, 0.0, 100.0, 100.0]);
        assert!(found(&exactly_40_percent).is_empty());
        assert_eq!(
            found(&two([59.0, 0.0, 100.0, 100.0])),
            [pair("layout.interactive-overlap", "a + b")]
        );
        // Measured against the smaller control.
        assert_eq!(found(&two([50.0, 50.0, 44.0, 44.0])).len(), 1);

        let mut nested = two([10.0, 10.0, 50.0, 50.0]);
        nested.nodes[1].parent_index = Some(1);
        assert!(found(&nested).is_empty(), "a child lies on its parent");
    }

    #[test]
    fn findings_are_listed_once_with_the_first_step_and_only_for_chosen_categories() {
        let snapshot = screen("ios", vec![button(1, "ok", [-10.0, 0.0, 20.0, 20.0])]);
        let mut auditor = SnapshotAuditor::new("layout".parse().unwrap(), str::to_string);
        auditor.observe(1, &snapshot);
        auditor.observe(2, &snapshot);
        let findings = auditor.finish().findings;
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "layout.offscreen-clip");
        assert_eq!(findings[0].step_index, Some(1));
        assert_eq!(findings[0].bounds, Some([-10.0, 0.0, 20.0, 20.0]));
    }

    #[test]
    fn long_text_is_redacted_before_it_is_shortened() {
        let secret = "s3cret-value-that-is-long";
        let label = format!("{}{secret}", "x".repeat(MAX_ELEMENT_TEXT_CHARS - 10));
        let mut node = button(1, "", [0.0, 0.0, 20.0, 20.0]);
        node.label = &label;
        let mut auditor = SnapshotAuditor::new(AuditCategories::all(), move |text: &str| {
            text.replace(secret, "***")
        });
        auditor.observe(0, &screen("ios", vec![node]));
        let findings = auditor.finish().findings;
        assert_eq!(findings.len(), 1);
        assert!(!findings[0].summary.contains("s3c"), "{findings:?}");
    }

    #[test]
    fn errors_count_and_are_listed_even_after_the_list_is_full() {
        let ids: Vec<String> = (0..MAX_AUDIT_FINDINGS + 5)
            .map(|i| format!("id{i}"))
            .collect();
        let warnings = ids.iter().enumerate();
        let warnings = warnings
            .map(|(i, id)| AuditNode {
                parent_index: Some(10_000 + i),
                ..button(i, id, [0.0, 0.0, 20.0, 20.0])
            })
            .collect();
        let unlabeled = |x: usize| button(x, "", [x as f64, 0.0, 50.0, 50.0]);
        let mut auditor = SnapshotAuditor::new("a11y".parse().unwrap(), str::to_string);
        auditor.observe(0, &screen("ios", warnings));
        auditor.observe(1, &screen("ios", vec![unlabeled(7)]));
        let audit = auditor.finish();
        assert_eq!(audit.findings.len(), MAX_AUDIT_FINDINGS);
        assert_eq!((audit.omitted.errors, audit.omitted.warnings), (0, 6));
        assert!(
            audit.notes[0].contains("only 500 of 506"),
            "{:?}",
            audit.notes
        );
        let categories = AuditCategories::all();
        let report = AuditReport::new(categories, true, audit.findings, audit.omitted, audit.notes);
        assert!(!report.passed);
        assert_eq!((report.error_count, report.warning_count), (1, 505));
        assert_eq!(report.findings[0].rule_id, "a11y.missing-label");

        // More errors than fit are still all counted, each one once.
        let mut auditor = SnapshotAuditor::new("a11y".parse().unwrap(), str::to_string);
        for _ in 0..2 {
            let nodes = (0..MAX_AUDIT_FINDINGS + 3).map(unlabeled).collect();
            auditor.observe(0, &screen("ios", nodes));
        }
        assert_eq!(auditor.finish().omitted.errors, 3);
    }

    #[test]
    fn every_interactive_type_of_the_web_driver_is_checked() {
        for kind in [
            "Button",
            "Link",
            "TextField",
            "SecureTextField",
            "SearchField",
            "TextArea",
            "CheckBox",
            "RadioButton",
            "Switch",
            "ComboBox",
            "ListBox",
            "Option",
            "Tab",
            "Slider",
            "MenuItem",
        ] {
            let mut node = button(1, "", [0.0, 0.0, 50.0, 50.0]);
            node.element_type = kind;
            let rules = found(&screen("web", vec![node]));
            assert_eq!(rules, [pair("a11y.missing-label", &format!("{kind}@0,0"))]);
        }
        for kind in ["ListItem", "Group", "Heading", "List"] {
            assert!(!is_interactive("web", kind), "{kind}");
        }
    }

    #[test]
    fn the_lines_of_a_rich_text_editor_are_not_controls() {
        let area = |index: usize, id, parent, rect| {
            let mut node = button(index, id, rect);
            node.element_type = "TextArea";
            node.label = "";
            node.parent_index = parent;
            node
        };
        for host in ["TextArea", "TextField", "SearchField"] {
            let mut editor = area(1, "", None, [0.0, 0.0, 300.0, 200.0]);
            editor.element_type = host;
            let line = area(2, "", Some(1), [0.0, 0.0, 300.0, 18.0]);
            let bold = area(3, "", Some(2), [0.0, 0.0, 30.0, 18.0]);
            assert_eq!(
                found(&screen("web", vec![editor, line, bold])),
                [pair("a11y.missing-label", &format!("{host}@0,0"))]
            );
        }
    }

    #[test]
    fn a_tree_with_a_parent_cycle_ends() {
        let mut nodes = vec![
            button(1, "", [0.0, 0.0, 50.0, 50.0]),
            button(2, "", [60.0, 0.0, 50.0, 50.0]),
        ];
        nodes[0].parent_index = Some(2);
        nodes[1].parent_index = Some(1);
        nodes[1].label = "named";
        let _ = audit(&screen("ios", nodes));
    }

    fn inside(parent: usize, mut node: AuditNode<'_>) -> AuditNode<'_> {
        node.parent_index = Some(parent);
        node
    }

    fn element<'a>(index: usize, kind: &'a str, id: &'a str) -> AuditNode<'a> {
        let mut node = button(index, id, [0.0, 500.0, 390.0, 344.0]);
        node.element_type = kind;
        node.label = "";
        node
    }

    fn labeled(index: usize, label: &str, rect: [f64; 4]) -> AuditNode<'_> {
        let mut node = button(index, "", rect);
        node.label = label;
        node
    }

    /// The two overlapping buttons that iOS shows for dictation.
    fn dictation(first_index: usize) -> [AuditNode<'static>; 2] {
        let rect = [320.0, 805.0, 68.0, 68.0];
        [first_index, first_index + 1].map(|index| button(index, "dictation", rect))
    }

    fn keyboard(index: usize) -> AuditNode<'static> {
        let mut node = element(index, "Keyboard", "");
        node.bounds = AuditRect::new(0.0, 590.0, 402.0, 226.0);
        node
    }

    /// A screen with the size of the iPhone that the bounds of the system's controls are from.
    fn iphone<'a>(platform: &'a str, nodes: Vec<AuditNode<'a>>) -> AuditSnapshot<'a> {
        let mut snapshot = screen(platform, nodes);
        snapshot.viewport = Some((402.0, 874.0));
        snapshot
    }

    fn dictation_findings() -> [(String, String); 2] {
        [
            pair("a11y.duplicate-id", "dictation"),
            pair("layout.interactive-overlap", "dictation + dictation"),
        ]
    }

    /// The structure of the iOS 27.2 keyboard window, with indices up to 13.
    fn ios_keyboard_window() -> Vec<AuditNode<'static>> {
        let mut predictions = element(3, "Other", "");
        predictions.label = "Typing Predictions";
        let [first, second] = dictation(11);
        vec![
            element(1, "Window", ""),
            inside(1, element(2, "Other", "SystemInputAssistantView")),
            inside(2, predictions),
            inside(3, button(4, "", [0.0, 546.0, 134.0, 40.0])),
            inside(3, button(5, "", [134.0, 546.0, 134.0, 40.0])),
            inside(3, button(6, "", [268.0, 546.0, 134.0, 40.0])),
            inside(1, keyboard(7)),
            inside(7, button(8, "shift", [0.0, 700.0, 40.0, 40.0])),
            inside(7, button(9, "", [40.0, 700.0, 30.0, 40.0])),
            inside(1, element(10, "Other", "")),
            inside(10, first),
            inside(10, second),
            inside(10, labeled(13, "Next keyboard", [8.0, 805.0, 68.0, 68.0])),
        ]
    }

    #[test]
    fn ios_keyboard_chrome_is_ignored() {
        assert!(found(&iphone("ios", ios_keyboard_window())).is_empty());
        assert!(found(&iphone("iOS", ios_keyboard_window())).is_empty());

        // Either name of the prediction bar is enough.
        let mut only_label = ios_keyboard_window();
        only_label[1].identifier = "";
        assert!(found(&iphone("ios", only_label)).is_empty());
        let mut only_id = ios_keyboard_window();
        only_id[2].label = "";
        assert!(found(&iphone("ios", only_id)).is_empty());

        // Other platforms keep every finding.
        let on_web = found(&iphone("web", ios_keyboard_window()));
        for finding in dictation_findings() {
            assert!(on_web.contains(&finding), "{on_web:?}");
        }
        assert!(on_web.contains(&pair("a11y.missing-label", "Button@0,546")));
    }

    #[test]
    fn out_of_process_system_input_assistant_view_is_ignored_without_keyboard_node() {
        for container_kind in ["Other", "Group"] {
            let mut predictions = element(3, "Other", "");
            predictions.label = "Typing Predictions";
            let nodes = vec![
                element(1, "Window", ""),
                inside(1, element(2, container_kind, "SystemInputAssistantView")),
                inside(2, predictions),
                inside(3, button(4, "", [0.0, 546.0, 134.0, 40.0])),
                inside(3, button(5, "", [134.0, 546.0, 134.0, 40.0])),
            ];
            assert!(
                found(&iphone("ios", nodes.clone())).is_empty(),
                "{container_kind}"
            );

            // Also with a Keyboard node in the same window.
            let mut with_keyboard = nodes.clone();
            with_keyboard.push(inside(1, keyboard(6)));
            assert!(
                found(&iphone("ios", with_keyboard)).is_empty(),
                "{container_kind} with keyboard"
            );

            // Non-iOS platforms still audit SystemInputAssistantView controls.
            assert_eq!(
                found(&iphone("web", nodes)),
                [
                    pair("a11y.small-tap-target", "Button@0,546"),
                    pair("a11y.small-tap-target", "Button@134,546"),
                    pair("a11y.missing-label", "Button@0,546"),
                    pair("a11y.missing-label", "Button@134,546"),
                ],
                "{container_kind} on web"
            );
        }

        // An interactive element named SystemInputAssistantView is still audited itself, and its
        // children are not excused either.
        let mut interactive_host =
            button(10, "SystemInputAssistantView", [0.0, 546.0, 134.0, 40.0]);
        interactive_host.label = "Assistant";
        let child = inside(10, button(11, "", [0.0, 546.0, 44.0, 44.0]));
        assert_eq!(
            found(&iphone("ios", vec![interactive_host, child])),
            [
                pair("a11y.small-tap-target", "SystemInputAssistantView"),
                pair("a11y.missing-label", "Button@0,546"),
            ]
        );

        // Without a Keyboard node, an app container inside a ScrollView/Toolbar/Sheet is still audited.
        for host_kind in ["ScrollView", "Toolbar", "Sheet"] {
            let nested = vec![
                element(1, "Window", ""),
                inside(1, element(2, host_kind, "")),
                inside(2, element(3, "Other", "SystemInputAssistantView")),
                inside(3, button(4, "", [0.0, 546.0, 30.0, 30.0])),
            ];
            let findings = found(&iphone("ios", nested));
            assert!(
                findings.contains(&pair("a11y.missing-label", "Button@0,546")),
                "{host_kind}: {findings:?}"
            );
        }
    }

    #[test]
    fn inset_ios_keyboard_dock_buttons_are_ignored_when_keyboard_frame_includes_dock() {
        // Keyboard frame reaches the bottom of the screen (580..874, midpoint 727), while inset
        // dock buttons end 25 pt above the bottom edge (805..849).
        let mut full_keyboard = element(2, "Keyboard", "");
        full_keyboard.bounds = AuditRect::new(0.0, 580.0, 402.0, 294.0);
        let nodes = vec![
            element(1, "Window", ""),
            inside(1, full_keyboard),
            inside(1, element(3, "Other", "")),
            inside(3, button(4, "dictation", [320.0, 805.0, 44.0, 44.0])),
            inside(3, button(5, "dictation", [320.0, 805.0, 44.0, 44.0])),
            inside(3, labeled(6, "Next keyboard", [8.0, 805.0, 36.0, 36.0])),
        ];
        assert!(found(&iphone("ios", nodes)).is_empty());

        // App controls above the midpoint or in a bar container stay audited.
        let mut full_keyboard = element(2, "Keyboard", "");
        full_keyboard.bounds = AuditRect::new(0.0, 580.0, 402.0, 294.0);
        let above_midpoint = vec![
            element(1, "Window", ""),
            inside(1, full_keyboard.clone()),
            inside(1, element(3, "Other", "")),
            inside(3, button(4, "dictation", [320.0, 700.0, 30.0, 30.0])),
        ];
        assert_eq!(
            found(&iphone("ios", above_midpoint)),
            [pair("a11y.small-tap-target", "dictation")]
        );

        let in_toolbar = vec![
            element(1, "Window", ""),
            inside(1, full_keyboard),
            inside(1, element(3, "Toolbar", "")),
            inside(3, button(4, "dictation", [320.0, 805.0, 30.0, 30.0])),
        ];
        assert_eq!(
            found(&iphone("ios", in_toolbar)),
            [pair("a11y.small-tap-target", "dictation")]
        );

        // Floating iPad keyboard: an app button beside it or far below it stays audited.
        let mut floating = element(2, "Keyboard", "");
        floating.bounds = AuditRect::new(0.0, 480.0, 320.0, 220.0);
        let mut ipad = screen(
            "ios",
            vec![
                element(1, "Window", ""),
                inside(1, floating.clone()),
                inside(1, element(3, "Other", "")),
                inside(3, button(4, "dictation", [700.0, 605.0, 30.0, 30.0])),
            ],
        );
        ipad.viewport = Some((1024.0, 768.0));
        assert_eq!(found(&ipad), [pair("a11y.small-tap-target", "dictation")]);

        let mut far_below = screen(
            "ios",
            vec![
                element(1, "Window", ""),
                inside(1, floating),
                inside(1, element(3, "Other", "")),
                inside(3, button(4, "dictation", [100.0, 820.0, 30.0, 30.0])),
            ],
        );
        far_below.viewport = Some((1024.0, 1024.0));
        assert_eq!(
            found(&far_below),
            [pair("a11y.small-tap-target", "dictation")]
        );
    }

    #[test]
    fn app_controls_in_the_ios_keyboard_window_are_audited() {
        let mut nodes = ios_keyboard_window();
        nodes.push(inside(1, element(20, "Toolbar", "")));
        nodes.push(inside(20, button(21, "", [0.0, 440.0, 50.0, 50.0])));
        nodes.push(inside(20, button(22, "done", [300.0, 440.0, 60.0, 30.0])));
        // Its own id tells it apart from the button of the system.
        let mut next = labeled(23, "Next keyboard", [100.0, 440.0, 60.0, 30.0]);
        next.identifier = "next-kb";
        nodes.push(inside(20, next));
        assert_eq!(
            found(&iphone("ios", nodes)),
            [
                pair("a11y.small-tap-target", "done"),
                pair("a11y.small-tap-target", "next-kb"),
                pair("a11y.missing-label", "Button@0,440"),
            ]
        );
    }

    #[test]
    fn app_dictation_buttons_above_the_ios_keyboard_are_audited() {
        let with_container = |kind, y| {
            let mut nodes = ios_keyboard_window();
            nodes.push(inside(1, element(20, kind, "")));
            for index in [21, 22] {
                let rect = [300.0, y, 30.0, 30.0];
                nodes.push(inside(20, button(index, "dictation", rect)));
            }
            found(&iphone("ios", nodes))
        };
        let [duplicate, overlap] = dictation_findings();
        let expected = [
            pair("a11y.small-tap-target", "dictation"),
            duplicate,
            overlap,
        ];
        assert_eq!(with_container("Toolbar", 550.0), expected);
        assert_eq!(with_container("Other", 550.0), expected);
        // A bar belongs to the app wherever it is.
        for bar in ["Toolbar", "NavigationBar", "TabBar"] {
            assert_eq!(with_container(bar, 820.0), expected, "{bar}");
        }
        assert!(with_container("Other", 820.0).is_empty());

        // Also without windows.
        let mut nodes = vec![keyboard(1)];
        nodes.push(button(2, "dictation", [300.0, 550.0, 30.0, 30.0]));
        assert_eq!(
            found(&iphone("ios", nodes)),
            [pair("a11y.small-tap-target", "dictation")]
        );
    }

    #[test]
    fn app_elements_labeled_like_the_prediction_bar_are_audited() {
        let switch = || {
            let mut node = labeled(41, "Typing Predictions", [20.0, 100.0, 30.0, 30.0]);
            node.element_type = "Switch";
            node
        };
        let small = [pair(
            "a11y.small-tap-target",
            "Switch \"Typing Predictions\"",
        )];
        assert_eq!(found(&iphone("ios", vec![switch()])), small);
        // In a window of the app, and even in the window of the keyboard.
        for window in [40, 1] {
            let mut nodes = ios_keyboard_window();
            nodes.push(element(40, "Window", ""));
            nodes.push(inside(window, switch()));
            assert_eq!(found(&iphone("ios", nodes)), small, "{window}");
        }

        let container = || {
            let mut node = element(42, "Other", "");
            node.label = "Typing Predictions";
            let unlabeled = button(43, "", [20.0, 200.0, 50.0, 50.0]);
            [node, inside(42, unlabeled)]
        };
        let missing = [pair("a11y.missing-label", "Button@20,200")];
        assert_eq!(found(&iphone("ios", container().to_vec())), missing);
        let mut nodes = ios_keyboard_window();
        let [node, unlabeled] = container();
        nodes.extend([element(40, "Window", ""), inside(40, node), unlabeled]);
        assert_eq!(found(&iphone("ios", nodes)), missing);
    }

    #[test]
    fn dictation_buttons_in_another_ios_window_are_audited() {
        let in_app_window = || {
            let [first, second] = dictation(31);
            let window = element(30, "Window", "");
            [window, inside(30, first), inside(30, second)]
        };
        let mut nodes = ios_keyboard_window();
        nodes.extend(in_app_window());
        assert_eq!(found(&iphone("ios", nodes)), dictation_findings());

        // A keyboard without a window says nothing about controls that are in one.
        let mut nodes = vec![keyboard(1)];
        nodes.extend(in_app_window());
        assert_eq!(found(&iphone("ios", nodes)), dictation_findings());
    }

    #[test]
    fn dictation_buttons_without_windows_are_ignored_only_next_to_a_keyboard() {
        let mut nodes = dictation(1).to_vec();
        assert_eq!(found(&iphone("ios", nodes.clone())), dictation_findings());
        nodes.push(keyboard(3));
        assert!(found(&iphone("ios", nodes.clone())).is_empty());
        assert_eq!(found(&iphone("web", nodes)), dictation_findings());
    }

    const FULL_SHEET: [f64; 4] = [0.0, 60.0, 402.0, 814.0];
    /// Where UIKit puts the grabber of [`FULL_SHEET`].
    const FULL_SHEET_GRABBER: [f64; 4] = [151.0, 56.0, 100.0, 24.0];

    /// The structure of an iOS 27.2 sheet. Index 4 is the sheet, and 5 its grabber.
    fn sheet(sheet: [f64; 4], grabber: [f64; 4]) -> Vec<AuditNode<'static>> {
        let mut container = element(4, "Other", "");
        container.bounds = AuditRect::new(sheet[0], sheet[1], sheet[2], sheet[3]);
        vec![
            element(1, "Application", ""),
            inside(1, element(2, "Window", "")),
            inside(2, element(3, "Other", "")),
            inside(3, container),
            inside(4, labeled(5, "Sheet Grabber", grabber)),
        ]
    }

    #[test]
    fn the_sheet_grabber_of_uikit_is_ignored() {
        let half = ([8.0, 450.0, 386.0, 424.0], [153.0, 446.0, 96.0, 23.0]);
        let dismissing = ([0.0, 865.0, 402.0, 814.0], [151.0, 861.0, 100.0, 24.0]);
        for (bounds, grabber) in [(FULL_SHEET, FULL_SHEET_GRABBER), half, dismissing] {
            let findings = found(&iphone("ios", sheet(bounds, grabber)));
            assert!(findings.is_empty(), "{bounds:?}: {findings:?}");
        }

        // Native XCUI sheets can appear as `Sheet` either directly or as a plain ancestor.
        let mut sheet_parent = sheet(FULL_SHEET, FULL_SHEET_GRABBER);
        sheet_parent[3].element_type = "Sheet";
        assert!(found(&iphone("ios", sheet_parent)).is_empty());

        let mut sheet_ancestor = sheet(FULL_SHEET, FULL_SHEET_GRABBER);
        sheet_ancestor[2].element_type = "Sheet";
        assert!(found(&iphone("ios", sheet_ancestor)).is_empty());
    }

    #[test]
    fn app_buttons_labeled_like_the_sheet_grabber_are_audited() {
        let small = [pair("a11y.small-tap-target", "Button \"Sheet Grabber\"")];
        let full = || sheet(FULL_SHEET, FULL_SHEET_GRABBER);

        for rect in [
            // Too small for the handle, at its exact place.
            [186.0, 56.0, 30.0, 30.0],
            // The right size, but off-center or in the middle of the sheet.
            [20.0, 56.0, 100.0, 24.0],
            [151.0, 400.0, 100.0, 24.0],
        ] {
            let nodes = sheet(FULL_SHEET, rect);
            assert_eq!(found(&iphone("ios", nodes)), small, "{rect:?}");
        }
        for rect in [[186.0, 56.0, 30.0, 30.0], FULL_SHEET_GRABBER] {
            let standalone = labeled(1, "Sheet Grabber", rect);
            assert_eq!(found(&iphone("ios", vec![standalone])), small, "{rect:?}");

            // Directly in a scroll view, or in a container inside of one.
            for scroll_view in [3, 2] {
                let mut nodes = sheet(FULL_SHEET, rect);
                nodes[scroll_view].element_type = "ScrollView";
                assert_eq!(found(&iphone("ios", nodes)), small, "{rect:?}");
            }
        }

        let mut undrawn_sheet = full();
        undrawn_sheet[3].bounds.height = 0.0;
        assert_eq!(found(&iphone("ios", undrawn_sheet)), small);

        let mut with_id = full();
        with_id[4].identifier = "my-grabber";
        assert_eq!(
            found(&iphone("ios", with_id)),
            [pair("a11y.small-tap-target", "my-grabber")]
        );

        assert_eq!(found(&iphone("web", full())), small);
        let mut android = iphone("android", full());
        android.density = Some(1.0);
        assert_eq!(found(&android), small);
    }

    #[test]
    fn ios_keyboard_chrome_with_a_parent_cycle_ends() {
        // Window -> Keyboard -> prediction bar -> Window.
        let [first, second] = dictation(4);
        let nodes = vec![
            inside(2, element(1, "Window", "")),
            inside(3, keyboard(2)),
            inside(1, element(3, "Other", "SystemInputAssistantView")),
            inside(1, first),
            inside(3, second),
            inside(1, button(6, "", [0.0, 0.0, 10.0, 10.0])),
        ];
        assert!(found(&iphone("ios", nodes)).is_empty());

        // Nothing to stop at: the keyboard has no window, and the buttons are their own parents.
        let [first, second] = dictation(3);
        let nodes = vec![
            inside(2, keyboard(1)),
            inside(1, element(2, "Other", "")),
            inside(3, first),
            inside(4, second),
        ];
        assert!(found(&iphone("ios", nodes)).is_empty());
    }

    #[test]
    fn slow_steps_and_regressions_need_to_exceed_their_limit() {
        assert!(audit_step_duration(2, "tapOn", 5_000, 5_000).is_none());
        let slow = audit_step_duration(2, "tapOn", 5_001, 5_000).unwrap();
        assert_eq!(slow.rule_id, "perf.slow-step");
        assert_eq!(slow.step_index, Some(2));

        assert!(audit_flow_duration(1_250, 1_000, 25.0).is_none());
        let slower = audit_flow_duration(1_251, 1_000, 25.0).unwrap();
        assert_eq!(slower.rule_id, "perf.regression");
        assert_eq!(slower.severity, AuditSeverity::Error);
    }

    #[test]
    fn budgets_are_compared_without_rounding() {
        for (limit, baseline, pct) in [
            (115, 100, 15.0),
            (110, 100, 10.0),
            (107, 100, 7.0),
            (1_001, 1_000, 0.1),
            (1_123, 1_000, 12.3),
            (100, 100, 0.0),
        ] {
            let exceeds = |duration| exceeds_baseline(duration, baseline, pct);
            assert!(!exceeds(limit), "{limit} is {baseline} + {pct}%");
            assert!(
                exceeds(limit + 1),
                "{limit} + 1 is over {baseline} + {pct}%"
            );
        }
        assert!(!exceeds_baseline(u64::MAX, u64::MAX, 1e300));
        assert!(!exceeds_baseline(5, 0, f64::INFINITY));
        assert!(!exceeds_baseline(1, 100, 1e-300));
    }

    #[test]
    fn p95_is_nearest_rank_and_baselines_need_enough_runs() {
        assert_eq!(p95(&[]), None);
        assert_eq!(p95(&[7]), Some(7));
        let twenty: Vec<u64> = (1..=20).rev().collect();
        assert_eq!(p95(&twenty), Some(19));
        assert_eq!(baseline_p95(&[1, 2]), None);
        assert_eq!(baseline_p95(&[1, 3, 2]), Some(3));
    }

    #[test]
    fn only_a_strict_audit_with_errors_fails() {
        let error = audit_flow_duration(10, 1, 0.0).unwrap();
        let warning = audit_step_duration(0, "back", 2, 1).unwrap();
        let report = |strict, findings: &[&AuditFinding]| {
            let findings = findings.iter().map(|f| (*f).clone()).collect();
            AuditReport::new(
                AuditCategories::all(),
                strict,
                findings,
                OmittedFindings::default(),
                Vec::new(),
            )
        };
        assert!(report(false, &[&error]).passed);
        assert!(report(true, &[&warning]).passed);
        let failed = report(true, &[&warning, &error]);
        assert!(!failed.passed);
        assert_eq!((failed.error_count, failed.warning_count), (1, 1));
        assert_eq!(failed.findings[0], error, "errors come first");
        let json = serde_json::to_value(&failed).unwrap();
        assert_eq!(json["schemaVersion"], 1);
        assert_eq!(
            json["categories"],
            serde_json::json!(["a11y", "layout", "perf"])
        );
        assert_eq!(json["findings"][0]["ruleId"], "perf.regression");
    }
}
