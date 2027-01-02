//! Platform-neutral [`PlatformDriver`] trait, UI hierarchy model, compound act/wait contracts,
//! and typed [`DriverError`] definitions.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::time::{Duration, Instant};

use deja_core::{
    CrashSignal, CrashSignalSource, LaunchArgumentValue, ProviderKeyRedactor, Redactor,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio_util::sync::CancellationToken;

use crate::backoff::{HashableNode, hash_hierarchy_nodes};
use crate::capabilities::{
    DriverCapabilities, DriverCapability, ObservationSource, UnsupportedCapability, VisibleContext,
};
use crate::selector::{self, Selector};

/// Dyn-compatible boxed future returned by [`PlatformDriver`] async methods.
pub type DriverFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, DriverError>> + Send + 'a>>;

/// Default viewport width used when neither the driver nor hierarchy nodes report screen bounds.
pub const DEFAULT_VIEWPORT_WIDTH: f64 = 390.0;

/// Default viewport height used when neither the driver nor hierarchy nodes report screen bounds.
pub const DEFAULT_VIEWPORT_HEIGHT: f64 = 844.0;

/// 2D point in logical screen coordinates.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UiPoint {
    pub x: f64,
    pub y: f64,
}

impl UiPoint {
    pub const fn new(x: f64, y: f64) -> Self {
        Self { x, y }
    }
}

/// 2D screen or viewport dimensions in logical coordinates.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UiSize {
    pub width: f64,
    pub height: f64,
}

impl UiSize {
    pub const fn new(width: f64, height: f64) -> Self {
        Self { width, height }
    }

    pub fn is_positive(self) -> bool {
        self.width.is_finite() && self.height.is_finite() && self.width > 0.0 && self.height > 0.0
    }
}

/// Axis-aligned bounding rectangle of a UI element in logical coordinates.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UiRect {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

impl UiRect {
    pub const fn new(x: f64, y: f64, width: f64, height: f64) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    /// Center point `(x + width/2, y + height/2)`.
    pub fn center(self) -> UiPoint {
        UiPoint {
            x: self.x + self.width / 2.0,
            y: self.y + self.height / 2.0,
        }
    }

    pub fn right(self) -> f64 {
        self.x + self.width
    }

    pub fn bottom(self) -> f64 {
        self.y + self.height
    }

    pub fn area(self) -> f64 {
        if !self.width.is_finite() || !self.height.is_finite() {
            return 0.0;
        }
        self.width.max(0.0) * self.height.max(0.0)
    }

    pub fn is_empty(self) -> bool {
        self.area() <= 0.0
    }

    /// Computes intersection area with another rectangle.
    pub fn intersection_area(self, other: UiRect) -> f64 {
        let left = self.x.max(other.x);
        let top = self.y.max(other.y);
        let right = self.right().min(other.right());
        let bottom = self.bottom().min(other.bottom());
        if !left.is_finite() || !top.is_finite() || !right.is_finite() || !bottom.is_finite() {
            return 0.0;
        }
        (right - left).max(0.0) * (bottom - top).max(0.0)
    }

    /// Returns the fraction `[0.0, 1.0]` of this rectangle visible within `[0..viewport]`.
    pub fn visible_fraction_in(self, viewport: UiSize) -> f64 {
        let total = self.area();
        if total <= 0.0 || !viewport.is_positive() {
            return 0.0;
        }
        let vp_rect = UiRect::new(0.0, 0.0, viewport.width, viewport.height);
        (self.intersection_area(vp_rect) / total).clamp(0.0, 1.0)
    }
}

fn default_true() -> bool {
    true
}

fn round_coord_to_i32(v: f64) -> i32 {
    if !v.is_finite() {
        return 0;
    }
    let rounded = v.round();
    if rounded >= i32::MAX as f64 {
        i32::MAX
    } else if rounded <= i32::MIN as f64 {
        i32::MIN
    } else {
        rounded as i32
    }
}

/// Platform-neutral accessibility/DOM/OCR UI element node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", from = "UiNodeWire")]
pub struct UiNode {
    pub index: usize,
    pub parent_index: Option<usize>,
    pub depth: usize,
    pub source: String,
    pub observation_source: ObservationSource,
    pub element_type: String,
    pub identifier: String,
    pub label: String,
    pub title: String,
    pub value: Option<String>,
    pub placeholder_value: Option<String>,
    pub enabled: bool,
    pub checked: bool,
    pub selected: bool,
    pub has_focus: bool,
    pub hittable: bool,
    pub is_on_screen: bool,
    pub frame: UiRect,
    /// Optional clipped visible hit rectangle when the node is partially clipped by the viewport
    /// or an overflow scroll container. When present and non-empty, [`UiNode::tap_point`] targets
    /// this rect's center while [`Self::frame`] retains the full unclipped bounds for visibility
    /// fraction checks (such as `scrollUntilVisible`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visible_frame: Option<UiRect>,
    /// The CSS selectors that match this node, of those that
    /// [`PlatformDriver::hierarchy_with_css`] was asked about.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub css_matches: Vec<String>,
    /// The node is only here because of [`Self::css_matches`]: [`PlatformDriver::hierarchy`] leaves it
    /// out. Selectors without `css` do not match it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub css_only: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UiNodeWire {
    index: usize,
    #[serde(default)]
    parent_index: Option<usize>,
    #[serde(default)]
    depth: usize,
    #[serde(default)]
    source: String,
    #[serde(default)]
    observation_source: ObservationSource,
    #[serde(default)]
    element_type: String,
    #[serde(default)]
    identifier: String,
    #[serde(default)]
    label: String,
    #[serde(default)]
    title: String,
    #[serde(default)]
    value: Option<String>,
    #[serde(default)]
    placeholder_value: Option<String>,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    checked: bool,
    #[serde(default)]
    selected: bool,
    #[serde(default)]
    has_focus: bool,
    #[serde(default)]
    hittable: bool,
    #[serde(default)]
    is_on_screen: Option<bool>,
    frame: UiRect,
    #[serde(default)]
    visible_frame: Option<UiRect>,
    #[serde(default)]
    css_matches: Vec<String>,
    #[serde(default)]
    css_only: bool,
}

impl From<UiNodeWire> for UiNode {
    fn from(wire: UiNodeWire) -> Self {
        Self {
            index: wire.index,
            parent_index: wire.parent_index,
            depth: wire.depth,
            source: wire.source,
            observation_source: wire.observation_source,
            element_type: wire.element_type,
            identifier: wire.identifier,
            label: wire.label,
            title: wire.title,
            value: wire.value,
            placeholder_value: wire.placeholder_value,
            enabled: wire.enabled,
            checked: wire.checked,
            selected: wire.selected,
            has_focus: wire.has_focus,
            hittable: wire.hittable,
            // Preserve explicit `isOnScreen` from modern drivers (so disabled on-screen nodes
            // remain visible while scroll-clipped nodes stay off-screen). Legacy JSON payloads
            // that omit `isOnScreen` fall back to `hittable` instead of blindly defaulting `true`.
            is_on_screen: wire.is_on_screen.unwrap_or(wire.hittable),
            frame: wire.frame,
            visible_frame: wire.visible_frame,
            css_matches: wire.css_matches,
            css_only: wire.css_only,
        }
    }
}

impl Default for UiNode {
    fn default() -> Self {
        Self {
            index: 0,
            parent_index: None,
            depth: 0,
            source: "app".to_string(),
            observation_source: ObservationSource::Tree,
            element_type: String::new(),
            identifier: String::new(),
            label: String::new(),
            title: String::new(),
            value: None,
            placeholder_value: None,
            enabled: true,
            checked: false,
            selected: false,
            has_focus: false,
            hittable: false,
            is_on_screen: true,
            frame: UiRect::default(),
            visible_frame: None,
            css_matches: Vec::new(),
            css_only: false,
        }
    }
}

impl UiNode {
    /// Returns the preferred tap point for this node: the center of its clipped visible hit
    /// region (`visible_frame`) when present and non-empty, otherwise `frame.center()`.
    #[must_use]
    pub fn tap_point(&self) -> UiPoint {
        self.visible_frame
            .filter(|r| !r.is_empty())
            .unwrap_or(self.frame)
            .center()
    }

    /// Returns the fraction `[0.0, 1.0]` of this node's full [`Self::frame`] visible inside
    /// `viewport`, using [`Self::visible_frame`] when clipped by an overflow scroll container
    /// or viewport boundary and falling back to [`UiRect::visible_fraction_in`] otherwise.
    #[must_use]
    pub fn visible_fraction(&self, viewport: UiSize) -> f64 {
        let total = self.frame.area();
        if total <= 0.0 || !viewport.is_positive() {
            return 0.0;
        }
        if let Some(clipped) = self.visible_frame {
            let vp_rect = UiRect::new(0.0, 0.0, viewport.width, viewport.height);
            return (clipped.intersection_area(vp_rect) / total).clamp(0.0, 1.0);
        }
        self.frame.visible_fraction_in(viewport)
    }

    /// Projects this node into a [`HashableNode`] for [`hash_hierarchy_nodes`].
    pub fn as_hashable(&self) -> HashableNode<'_> {
        HashableNode {
            index: self.index,
            parent_index: self.parent_index,
            depth: self.depth,
            source: &self.source,
            element_type: &self.element_type,
            identifier: &self.identifier,
            label: &self.label,
            title: &self.title,
            value: self.value.as_deref(),
            placeholder_value: self.placeholder_value.as_deref(),
            enabled: self.enabled,
            checked: self.checked,
            selected: self.selected,
            has_focus: self.has_focus,
            hittable: self.hittable,
            x: round_coord_to_i32(self.frame.x),
            y: round_coord_to_i32(self.frame.y),
            width: round_coord_to_i32(self.frame.width),
            height: round_coord_to_i32(self.frame.height),
        }
    }
}

/// Captured UI hierarchy snapshot returned by a [`PlatformDriver`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UiHierarchy {
    #[serde(default)]
    pub app_id: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub viewport: Option<UiSize>,
    /// Physical pixels per density-independent pixel, on platforms whose coordinates are pixels.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub density: Option<f64>,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub hierarchy_hash: String,
    #[serde(default)]
    pub unchanged: bool,
    #[serde(default)]
    pub nodes: Vec<UiNode>,
}

/// Returns `true` when `hash` is a valid 16-character hexadecimal FNV-1a digest.
pub(crate) fn is_valid_hex_hash(hash: &str) -> bool {
    hash.len() == 16 && hash.bytes().all(|b| b.is_ascii_hexdigit())
}

impl UiHierarchy {
    /// Whether OCR read any of this from pixels. Such a hierarchy never proves that something is absent.
    #[must_use]
    pub fn has_pixel_nodes(&self) -> bool {
        self.nodes
            .iter()
            .any(|node| node.observation_source.is_pixels())
    }

    /// Projects all nodes into [`HashableNode`] records for deterministic FNV-1a hashing.
    pub fn as_hashable(&self) -> Vec<HashableNode<'_>> {
        self.nodes.iter().map(UiNode::as_hashable).collect()
    }

    /// Computes the deterministic chrome-stripped 64-bit FNV-1a hierarchy hash.
    ///
    /// Delegates to [`hash_hierarchy_nodes`] whenever nodes are present (or `unchanged == false`).
    /// When `unchanged == true` and `nodes` is empty, parses the driver-supplied 16-hex
    /// `hierarchy_hash` if valid.
    ///
    /// Equals `hierarchy_hash` bit for bit, except on iOS while a switch is on: the runner hashes only
    /// the `value` that `checked` is derived from. So compare results of this method with each other,
    /// and send `hierarchy_hash` as the `knownHash`.
    pub fn hierarchy_hash_u64(&self) -> u64 {
        if self.unchanged
            && self.nodes.is_empty()
            && is_valid_hex_hash(&self.hierarchy_hash)
            && let Ok(parsed) = u64::from_str_radix(&self.hierarchy_hash, 16)
        {
            return parsed;
        }
        hash_hierarchy_nodes(self.as_hashable())
    }

    /// [`Self::hierarchy_hash_u64`] without the [`UiNode::css_only`] nodes, as if they had never been listed.
    /// Only this can be compared between a capture for a CSS selector and one without.
    #[must_use]
    pub fn hash_without_css_only(&self) -> u64 {
        if !self.nodes.iter().any(|node| node.css_only) {
            return self.hierarchy_hash_u64();
        }
        let by_index: HashMap<usize, &UiNode> =
            self.nodes.iter().map(|node| (node.index, node)).collect();
        hash_hierarchy_nodes(self.nodes.iter().filter(|node| !node.css_only).map(|node| {
            let mut parent = node.parent_index;
            let mut skipped = 0;
            // `skipped` ends malformed trees that loop.
            while let Some(listed) = parent.and_then(|index| by_index.get(&index))
                && listed.css_only
                && skipped < self.nodes.len()
            {
                parent = listed.parent_index;
                skipped += 1;
            }
            // One that is still a parent further up counts for the depth, too.
            let mut above = parent.and_then(|index| by_index.get(&index));
            let mut steps = 0;
            while let Some(listed) = above
                && steps < self.nodes.len()
            {
                skipped += usize::from(listed.css_only);
                above = listed.parent_index.and_then(|index| by_index.get(&index));
                steps += 1;
            }
            HashableNode {
                parent_index: parent,
                depth: node.depth.saturating_sub(skipped),
                ..node.as_hashable()
            }
        }))
    }

    /// Returns a 16-character lowercase hexadecimal representation of [`Self::hierarchy_hash_u64`].
    pub fn hierarchy_hash_hex(&self) -> String {
        format!("{:016x}", self.hierarchy_hash_u64())
    }

    /// Reconstructs a full hierarchy snapshot from an `unchanged: true` response by reusing ONLY
    /// `cached.nodes` while preserving the fresh response's `truncated`, `state`, `viewport`,
    /// `app_id`, and `hierarchy_hash` metadata (and remaining truncated if `cached` was truncated).
    pub fn merge_unchanged_with_cached_nodes(self, cached: &UiHierarchy) -> UiHierarchy {
        let effective_hash = if !self.hierarchy_hash.is_empty() {
            self.hierarchy_hash
        } else {
            cached.hierarchy_hash.clone()
        };
        let effective_viewport = self.viewport.or(cached.viewport);
        let effective_app_id = if !self.app_id.is_empty() {
            self.app_id
        } else {
            cached.app_id.clone()
        };
        let effective_state = if !self.state.is_empty() {
            self.state
        } else {
            cached.state.clone()
        };
        let nodes = if self.nodes.is_empty() {
            cached.nodes.clone()
        } else {
            self.nodes
        };
        UiHierarchy {
            app_id: effective_app_id,
            state: effective_state,
            viewport: effective_viewport,
            density: self.density.or(cached.density),
            truncated: self.truncated || cached.truncated,
            hierarchy_hash: effective_hash,
            unchanged: false,
            nodes,
        }
    }

    /// Resolves the screen viewport from `self.viewport`, falling back to root/max node bounds
    /// or [`DEFAULT_VIEWPORT_WIDTH`] x [`DEFAULT_VIEWPORT_HEIGHT`].
    pub fn effective_viewport(&self) -> UiSize {
        if let Some(vp) = self.viewport
            && vp.is_positive()
        {
            return vp;
        }
        if let Some(root) = self
            .nodes
            .iter()
            .find(|n| n.depth == 0 && n.frame.width > 0.0 && n.frame.height > 0.0)
        {
            let size = UiSize::new(root.frame.width, root.frame.height);
            if size.is_positive() {
                return size;
            }
        }
        let mut max_x = 0.0_f64;
        let mut max_y = 0.0_f64;
        for n in &self.nodes {
            if n.frame.right().is_finite() {
                max_x = max_x.max(n.frame.right());
            }
            if n.frame.bottom().is_finite() {
                max_y = max_y.max(n.frame.bottom());
            }
        }
        let inferred = UiSize::new(max_x, max_y);
        if inferred.is_positive() {
            inferred
        } else {
            UiSize::new(DEFAULT_VIEWPORT_WIDTH, DEFAULT_VIEWPORT_HEIGHT)
        }
    }
}

/// Options supplied to [`PlatformDriver::launch_app`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LaunchOptions {
    pub clear_state: bool,
    pub clear_keychain: bool,
    pub stop_app: bool,
    /// `None` when omitted in flow YAML (preserving platform default permissions); `Some(empty)`
    /// when explicitly set to `{}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub arguments: BTreeMap<String, LaunchArgumentValue>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

impl Default for LaunchOptions {
    fn default() -> Self {
        Self {
            clear_state: false,
            clear_keychain: false,
            stop_app: true,
            permissions: None,
            arguments: BTreeMap::new(),
            env: BTreeMap::new(),
        }
    }
}

/// Options forwarded to [`PlatformDriver::open_link`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenLinkOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_verify: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser: Option<bool>,
}

/// Coordinates and timing for [`PlatformDriver::swipe`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SwipeParams {
    pub app_id: String,
    pub start: UiPoint,
    pub end: UiPoint,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold_duration_ms: Option<u64>,
}

/// Key press request for [`PlatformDriver::press_key`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyPress {
    pub key: String,
    #[serde(default)]
    pub modifiers: Vec<String>,
    pub count: u32,
}

impl KeyPress {
    pub fn single(key: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            modifiers: Vec::new(),
            count: 1,
        }
    }
}

/// Crash evidence surfaced directly by a driver or OS diagnostic report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DriverCrashSignal {
    pub source: CrashSignalSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl DriverCrashSignal {
    pub fn to_core(&self) -> CrashSignal {
        CrashSignal {
            source: self.source,
            report_file: self.report_file.clone(),
            process: self.process.clone(),
        }
    }

    pub fn source_label(&self) -> &'static str {
        match self.source {
            CrashSignalSource::MaestroOutput => "maestro-output",
            CrashSignalSource::CrashReport => "crash-report",
        }
    }
}

impl From<DriverCrashSignal> for CrashSignal {
    fn from(value: DriverCrashSignal) -> Self {
        value.to_core()
    }
}

/// Action kind executed by [`PlatformDriver::act_and_observe`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "camelCase")]
pub enum ActAction {
    Tap {
        x: f64,
        y: f64,
    },
    LongPress {
        x: f64,
        y: f64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        duration_ms: Option<u64>,
    },
    DoubleTap {
        x: f64,
        y: f64,
    },
    Swipe {
        start: UiPoint,
        end: UiPoint,
        duration_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hold_duration_ms: Option<u64>,
    },
    InputText {
        text: String,
    },
    EraseText {
        count: u32,
    },
    PressKey {
        key: String,
        #[serde(default)]
        modifiers: Vec<String>,
        count: u32,
    },
    HideKeyboard,
    Back,
}

/// Compound action + optional post-action hierarchy capture request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActPayload {
    pub app_id: String,
    pub action: ActAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_action_delay_ms: Option<u64>,
    pub return_hierarchy: bool,
    pub include_system_ui: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known_hash: Option<String>,
}

/// Result of [`PlatformDriver::act_and_observe`].
///
/// When the action succeeds but the follow-up hierarchy fetch fails, `action_ok` stays `true`
/// and `hierarchy_error` captures the error message so callers never replay the action.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActOutcome {
    pub action_ok: bool,
    pub elapsed_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hierarchy: Option<UiHierarchy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hierarchy_error: Option<String>,
}

/// Request parameters for [`PlatformDriver::wait_for_selector`] and [`selector::wait_local`].
#[derive(Debug, Clone)]
pub struct WaitSelectorRequest {
    pub app_id: String,
    pub selector: Selector,
    pub not_visible: bool,
    /// When `true` (used for Web selector-based taps), a matched element is only accepted once
    /// `node.hittable == true` so occluded elements behind a modal/overlay keep polling until
    /// unoccluded or timeout instead of dispatching a click onto the obscuring overlay.
    pub require_hittable: bool,
    pub wait_stable: bool,
    pub stable_polls: usize,
    /// When `Some(n)`, fails fast on a missing selector once the screen produces `n`
    /// consecutive identical non-truncated hierarchy hashes (used for action lookups like
    /// `tapOn`, left `None` for explicit waits like `extendedWaitUntil`/`assertVisible`).
    pub fail_fast_on_settle_polls: Option<usize>,
    /// Minimum time a missing selector keeps polling before settled fail-fast may end the wait
    /// (DEJA-88). A screen can stay static while a late element (for example an iOS tab bar
    /// right after launch) has not reached the accessibility tree yet. `Duration::MAX` (the
    /// executor default) means a stable miss never ends the wait before `timeout`.
    pub fail_fast_min_wait: Duration,
    pub timeout: Duration,
    pub include_system_ui: bool,
    pub return_hierarchy: bool,
    pub initial_hierarchy: Option<UiHierarchy>,
    pub redactor: Option<Redactor>,
    pub provider_redactor: Option<ProviderKeyRedactor>,
}

impl WaitSelectorRequest {
    pub fn visible(app_id: impl Into<String>, selector: Selector, timeout: Duration) -> Self {
        Self {
            app_id: app_id.into(),
            selector,
            not_visible: false,
            require_hittable: false,
            wait_stable: false,
            stable_polls: 2,
            fail_fast_on_settle_polls: None,
            fail_fast_min_wait: Duration::ZERO,
            timeout,
            include_system_ui: false,
            return_hierarchy: true,
            initial_hierarchy: None,
            redactor: None,
            provider_redactor: None,
        }
    }

    pub fn not_visible(app_id: impl Into<String>, selector: Selector, timeout: Duration) -> Self {
        Self {
            not_visible: true,
            ..Self::visible(app_id, selector, timeout)
        }
    }
}

/// Outcome of a selector wait poll loop.
#[derive(Debug, Clone, PartialEq)]
pub struct WaitSelectorOutcome {
    pub matched: bool,
    pub elapsed_ms: u64,
    pub polls: u32,
    pub settled_early: bool,
    /// `true` only when at least one poll inside this wait obtained a fresh observation
    /// (as opposed to returning the pre-wait `initial_hierarchy` after an immediate timeout).
    pub obtained_fresh_observation: bool,
    pub hierarchy_hash: String,
    pub matched_node: Option<UiNode>,
    pub visible_context: VisibleContext,
    pub hierarchy: Option<UiHierarchy>,
}

/// Typed errors emitted by [`PlatformDriver`] implementations.
#[derive(Debug, Error)]
pub enum DriverError {
    #[error(transparent)]
    Unsupported(#[from] UnsupportedCapability),

    #[error("driver operation cancelled")]
    Cancelled,

    #[error("timed out after {elapsed_ms}ms during {operation}: {detail}")]
    Timeout {
        operation: String,
        elapsed_ms: u64,
        detail: String,
    },

    #[error("failed to launch app `{app_id}`: {detail}")]
    LaunchFailed { app_id: String, detail: String },

    #[error("navigation failed for `{target}`: {detail}")]
    NavigationFailed { target: String, detail: String },

    #[error("app crashed ({})", .0.source_label())]
    AppCrashed(DriverCrashSignal),

    /// Text input was requested while no element held keyboard focus.
    #[error("no keyboard focus: {detail}")]
    NoKeyboardFocus { detail: String },

    #[error("invalid driver argument: {0}")]
    InvalidArgument(String),

    #[error("driver transport error during {operation}: {detail}")]
    Transport {
        operation: String,
        detail: String,
        transient: bool,
    },

    /// The accessibility tree of an animated or opaque screen stayed unreadable, so the driver does not
    /// ask for it again before `retry_after_ms`. See [`crate::tree_busy`].
    #[error(
        "accessibility tree-busy circuit breaker open after {consecutive} consecutive failures during {operation} (next try in {retry_after_ms}ms): {detail}"
    )]
    TreeBusy {
        operation: String,
        consecutive: u32,
        retry_after_ms: u64,
        detail: String,
    },

    #[error("driver session closed: {0}")]
    SessionClosed(String),

    #[error(transparent)]
    Io(#[from] std::io::Error),
}

impl DriverError {
    /// For an error of [`PlatformDriver::hierarchy`] or [`PlatformDriver::wait_for_selector`]: whether the
    /// tree of the screen could not be read, rather than that the device or the session is broken.
    #[must_use]
    pub fn is_unreadable_tree(&self) -> bool {
        let is_capture = |operation: &str| matches!(operation, "hierarchy" | "wait_for_selector");
        match self {
            Self::TreeBusy { .. } => true,
            // The web driver names the browser command. Starting a session has other names everywhere.
            Self::Timeout { operation, .. } => {
                is_capture(operation) || operation.starts_with("cdp:")
            }
            // Busy, or no answer before the deadline of a wait.
            Self::Transport {
                operation,
                transient: true,
                ..
            } => is_capture(operation),
            _ => false,
        }
    }
}

/// A valid position on Earth, in degrees.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct GeoPoint {
    pub latitude: f64,
    pub longitude: f64,
}

impl GeoPoint {
    pub fn new(latitude: f64, longitude: f64) -> Result<Self, String> {
        // A range never contains NaN.
        if !(-90.0..=90.0).contains(&latitude) {
            return Err("latitude must be a number from -90 to 90".to_string());
        }
        if !(-180.0..=180.0).contains(&longitude) {
            return Err("longitude must be a number from -180 to 180".to_string());
        }
        Ok(Self {
            latitude,
            longitude,
        })
    }

    pub(crate) fn parse(latitude: &str, longitude: &str) -> Result<Self, String> {
        let number = |text: &str| text.trim().parse().unwrap_or(f64::NAN);
        Self::new(number(latitude), number(longitude))
    }

    /// Parses `latitude,longitude`.
    pub(crate) fn parse_pair(text: &str) -> Result<Self, String> {
        let (latitude, longitude) = text
            .split_once(',')
            .ok_or("a point must look like `latitude,longitude`")?;
        Self::parse(latitude, longitude)
    }

    /// The point after `part` (0 to 1) of the way to `other`. Like [`Self::meters_to`], takes the
    /// short way around, which can cross the 180th meridian.
    pub(crate) fn toward(self, other: Self, part: f64) -> Self {
        if part >= 1.0 {
            return other;
        }
        let wrap = |degrees: f64| {
            if degrees > 180.0 {
                degrees - 360.0
            } else if degrees < -180.0 {
                degrees + 360.0
            } else {
                degrees
            }
        };
        let turn = wrap(other.longitude - self.longitude);
        Self {
            latitude: self.latitude + (other.latitude - self.latitude) * part,
            longitude: wrap(self.longitude + turn * part),
        }
    }

    /// Distance along the surface.
    pub(crate) fn meters_to(self, other: Self) -> f64 {
        const EARTH_RADIUS_METERS: f64 = 6_371_000.0;
        let half_sine = |from: f64, to: f64| ((to - from).to_radians() / 2.0).sin().powi(2);
        let a = half_sine(self.latitude, other.latitude)
            + half_sine(self.longitude, other.longitude)
                * self.latitude.to_radians().cos()
                * other.latitude.to_radians().cos();
        2.0 * EARTH_RADIUS_METERS * a.sqrt().min(1.0).asin()
    }
}

/// How the device is held.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DeviceOrientation {
    Portrait,
    LandscapeLeft,
    LandscapeRight,
    UpsideDown,
}

impl DeviceOrientation {
    /// The name in flows, for example `LANDSCAPE_LEFT`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Portrait => "PORTRAIT",
            Self::LandscapeLeft => "LANDSCAPE_LEFT",
            Self::LandscapeRight => "LANDSCAPE_RIGHT",
            Self::UpsideDown => "UPSIDE_DOWN",
        }
    }

    /// Ignores case and underscores, like Maestro.
    pub(crate) fn parse(text: &str) -> Result<Self, String> {
        let name = text.trim().replace('_', "").to_ascii_uppercase();
        [
            Self::Portrait,
            Self::LandscapeLeft,
            Self::LandscapeRight,
            Self::UpsideDown,
        ]
        .into_iter()
        .find(|orientation| orientation.as_str().replace('_', "") == name)
        .ok_or_else(|| {
            "expected PORTRAIT, LANDSCAPE_LEFT, LANDSCAPE_RIGHT, or UPSIDE_DOWN".to_string()
        })
    }
}

/// The light or dark theme that an app is asked to use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorScheme {
    Light,
    Dark,
}

impl ColorScheme {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }
}

/// Dyn-compatible platform abstraction implemented by iOS, Android, Web, and mock drivers.
pub trait PlatformDriver: Send + Sync {
    /// Canonical lowercase platform identifier (`"ios"`, `"android"`, `"web"`, `"mock"`, ...).
    fn platform(&self) -> &'static str;

    /// Capabilities genuinely supported by this driver implementation.
    fn capabilities(&self) -> &DriverCapabilities;

    /// Optional warm-session attach counter for drivers that track session creation/recovery
    /// (such as `IosDriver` and `WebDriver`), reported by `deja daemon status`.
    fn session_attach_count(&self) -> Option<u64> {
        None
    }

    /// Returns `true` when this driver proxies a leased session from the persistent warm daemon,
    /// allowing long-lived callers such as `deja-mcp` to release the exclusive lease immediately
    /// after each tool call while the daemon keeps the underlying driver warm.
    fn is_daemon_backed(&self) -> bool {
        false
    }

    /// Returns `true` when this driver benefits from asynchronous background reset between warm
    /// daemon leases (for example rotating a dirty Web `BrowserContext`).
    fn needs_idle_reuse_prep(&self) -> bool {
        false
    }

    /// Whether the future of [`Self::hierarchy`] can be dropped while it is in flight without
    /// harming the session. When `false`, the driver ends every capture itself (for example with a
    /// request timeout), and the pre-tap settle waits for that instead of dropping the capture.
    fn can_drop_hierarchy_capture(&self) -> bool {
        true
    }

    /// Optional post-lease idle reset hook invoked asynchronously by the warm daemon after
    /// releasing a client lease when [`Self::needs_idle_reuse_prep`] returns `true`.
    fn prepare_idle_reuse<'a>(&'a self, _cancel: &'a CancellationToken) -> DriverFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    /// Size of the app's screen in the units of taps, from the last tree that this driver read, also while
    /// it launched the app. Asks nothing of the device, so it answers while the tree is unreadable.
    /// `None` if the driver does not keep it.
    fn last_viewport<'a>(
        &'a self,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, Option<UiSize>> {
        Box::pin(async { Ok(None) })
    }

    /// Stable identity of the device/runtime this driver targets for app-state checkpoints
    /// (for example `ios:<udid>:<runtime>`), or `None` when the driver cannot snapshot and
    /// restore app state. `None` disables checkpoints for the run (fail closed to replay).
    fn checkpoint_scope<'a>(
        &'a self,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, Option<String>> {
        Box::pin(async { Ok(None) })
    }

    /// Stops `app_id` and copies its persistent app state into the absolute, not-yet-existing
    /// directory `dest`. Only called when [`Self::checkpoint_scope`] returned `Some`.
    ///
    /// - If the state of this app cannot be saved, the driver must find out before it touches the app, and
    ///   return [`DriverError::Unsupported`] for [`DriverCapability::StateCheckpoints`]. Only then the run
    ///   goes on as if it had no checkpoints. After any other error it fails, because its steps so far
    ///   must not be repeated.
    /// - The next [`Self::launch_app`] must find what [`Self::restore_app_state`] would leave behind. If
    ///   `dest` does not hold everything that the app keeps, the driver restores it here too. The screen
    ///   check then covers what is missing, instead of the first run that restores the checkpoint.
    /// - The state can hold sessions, so only the owner may be able to read `dest`, and no error or log may
    ///   contain any of it.
    fn snapshot_app_state<'a>(
        &'a self,
        _app_id: &'a str,
        _dest: &'a Path,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async {
            Err(DriverError::InvalidArgument(
                "app-state checkpoints are not supported by this driver".to_string(),
            ))
        })
    }

    /// Stops `app_id`, wipes its persistent app state exactly like `clearState`, and copies the
    /// state previously captured by [`Self::snapshot_app_state`] from the absolute directory
    /// `src` back in place. The app is left stopped. It checks `src` before it changes anything, and after
    /// a later failure it leaves an app without state, never one with a part of it.
    fn restore_app_state<'a>(
        &'a self,
        _app_id: &'a str,
        _src: &'a Path,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async {
            Err(DriverError::InvalidArgument(
                "app-state checkpoints are not supported by this driver".to_string(),
            ))
        })
    }

    fn ensure_session<'a>(&'a self, cancel: &'a CancellationToken) -> DriverFuture<'a, ()>;

    fn launch_app<'a>(
        &'a self,
        app_id: &'a str,
        opts: &'a LaunchOptions,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()>;

    fn stop_app<'a>(
        &'a self,
        app_id: &'a str,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()>;

    fn kill_app<'a>(
        &'a self,
        app_id: &'a str,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()>;

    fn clear_state<'a>(
        &'a self,
        app_id: &'a str,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()>;

    fn clear_keychain<'a>(&'a self, cancel: &'a CancellationToken) -> DriverFuture<'a, ()>;

    fn open_link<'a>(
        &'a self,
        app_id: Option<&'a str>,
        url: &'a str,
        opts: &'a OpenLinkOptions,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()>;

    fn add_media<'a>(
        &'a self,
        paths: &'a [PathBuf],
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()>;

    fn hierarchy<'a>(
        &'a self,
        app_id: &'a str,
        include_system_ui: bool,
        known_hash: Option<&'a str>,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, UiHierarchy>;

    /// Like [`Self::hierarchy`], with every element that one of the `css` selectors matches, also those
    /// that it leaves out. [`UiNode::css_matches`] says which ones do.
    fn hierarchy_with_css<'a>(
        &'a self,
        _app_id: &'a str,
        _css: &'a [String],
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, UiHierarchy> {
        Box::pin(async { Err(self.unsupported(DriverCapability::CssSelectors)) })
    }

    fn tap_point<'a>(
        &'a self,
        app_id: &'a str,
        point: UiPoint,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()>;

    fn long_press_point<'a>(
        &'a self,
        app_id: &'a str,
        point: UiPoint,
        duration_ms: Option<u64>,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()>;

    fn double_tap_point<'a>(
        &'a self,
        app_id: &'a str,
        point: UiPoint,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()>;

    fn swipe<'a>(
        &'a self,
        params: &'a SwipeParams,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()>;

    fn input_text<'a>(
        &'a self,
        app_id: &'a str,
        text: &'a str,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()>;

    fn erase_text<'a>(
        &'a self,
        app_id: &'a str,
        count: u32,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()>;

    fn press_key<'a>(
        &'a self,
        app_id: &'a str,
        key: &'a KeyPress,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()>;

    fn hide_keyboard<'a>(
        &'a self,
        app_id: &'a str,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()>;

    fn back<'a>(&'a self, app_id: &'a str, cancel: &'a CancellationToken) -> DriverFuture<'a, ()>;

    fn take_screenshot<'a>(
        &'a self,
        app_id: &'a str,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, Vec<u8>>;

    /// Best-effort screenshot used exclusively by `--trace` step recording.
    ///
    /// Drivers with a faster in-process capture path may override this while keeping
    /// [`Self::take_screenshot`] unchanged for `takeScreenshot`, `assertScreenshot`, `deja shots`,
    /// failure evidence, and OCR.
    fn take_trace_screenshot<'a>(
        &'a self,
        app_id: &'a str,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, Vec<u8>> {
        self.take_screenshot(app_id, cancel)
    }

    fn check_app_crash<'a>(
        &'a self,
        app_id: &'a str,
        since_epoch_ms: u64,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, Option<DriverCrashSignal>>;

    fn shutdown<'a>(&'a self) -> DriverFuture<'a, ()>;

    /// Text on the device clipboard, or `None` when it holds none.
    fn get_clipboard<'a>(
        &'a self,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, Option<String>> {
        Box::pin(async { Err(self.unsupported(DriverCapability::Clipboard)) })
    }

    fn set_clipboard<'a>(
        &'a self,
        _text: &'a str,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async { Err(self.unsupported(DriverCapability::Clipboard)) })
    }

    fn set_location<'a>(
        &'a self,
        _point: GeoPoint,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async { Err(self.unsupported(DriverCapability::Location)) })
    }

    /// Turns the device. `app_id` is the app on screen.
    fn set_orientation<'a>(
        &'a self,
        _app_id: &'a str,
        _orientation: DeviceOrientation,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async { Err(self.unsupported(DriverCapability::Orientation)) })
    }

    /// Switches airplane mode on or off, or to the other state for `None`.
    fn set_airplane_mode<'a>(
        &'a self,
        _enabled: Option<bool>,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async { Err(self.unsupported(DriverCapability::AirplaneMode)) })
    }

    /// Emulates a theme in this session, also for later flows. `None` goes back to the default. Only for
    /// browsers: on a device, the theme is a setting outside the session.
    fn set_color_scheme<'a>(
        &'a self,
        _scheme: Option<ColorScheme>,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async { Err(self.unsupported(DriverCapability::ColorScheme)) })
    }

    /// The error for a `capability` that this driver does not have.
    fn unsupported(&self, capability: DriverCapability) -> DriverError {
        DriverError::Unsupported(UnsupportedCapability {
            platform: self.platform().to_string(),
            capability,
            reason: "the driver has no way to do this".to_string(),
        })
    }

    /// Executes an action and optionally captures a post-action hierarchy snapshot.
    ///
    /// Drivers advertising [`crate::capabilities::DriverCapability::CompoundAct`] may override
    /// this to collapse action + observation into a single IPC round-trip. The default fallback
    /// executes the primitive action, honors `post_action_delay_ms`, and if `return_hierarchy`
    /// fails after the action succeeded, preserves `action_ok: true` with `hierarchy_error`.
    fn act_and_observe<'a>(
        &'a self,
        req: &'a ActPayload,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ActOutcome> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(DriverError::Cancelled);
            }
            let started = Instant::now();
            match &req.action {
                ActAction::Tap { x, y } => {
                    self.tap_point(&req.app_id, UiPoint::new(*x, *y), cancel)
                        .await?;
                }
                ActAction::LongPress { x, y, duration_ms } => {
                    self.long_press_point(&req.app_id, UiPoint::new(*x, *y), *duration_ms, cancel)
                        .await?;
                }
                ActAction::DoubleTap { x, y } => {
                    self.double_tap_point(&req.app_id, UiPoint::new(*x, *y), cancel)
                        .await?;
                }
                ActAction::Swipe {
                    start,
                    end,
                    duration_ms,
                    hold_duration_ms,
                } => {
                    let params = SwipeParams {
                        app_id: req.app_id.clone(),
                        start: *start,
                        end: *end,
                        duration_ms: *duration_ms,
                        hold_duration_ms: *hold_duration_ms,
                    };
                    self.swipe(&params, cancel).await?;
                }
                ActAction::InputText { text } => {
                    self.input_text(&req.app_id, text, cancel).await?;
                }
                ActAction::EraseText { count } => {
                    self.erase_text(&req.app_id, *count, cancel).await?;
                }
                ActAction::PressKey {
                    key,
                    modifiers,
                    count,
                } => {
                    let kp = KeyPress {
                        key: key.clone(),
                        modifiers: modifiers.clone(),
                        count: *count,
                    };
                    self.press_key(&req.app_id, &kp, cancel).await?;
                }
                ActAction::HideKeyboard => {
                    self.hide_keyboard(&req.app_id, cancel).await?;
                }
                ActAction::Back => {
                    self.back(&req.app_id, cancel).await?;
                }
            }

            if let Some(delay_ms) = req.post_action_delay_ms
                && delay_ms > 0
            {
                tokio::select! {
                    _ = cancel.cancelled() => return Err(DriverError::Cancelled),
                    _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
                }
            }

            let (hierarchy, hierarchy_error) = if req.return_hierarchy {
                match self
                    .hierarchy(
                        &req.app_id,
                        req.include_system_ui,
                        req.known_hash.as_deref(),
                        cancel,
                    )
                    .await
                {
                    Ok(h) => (Some(h), None),
                    Err(DriverError::Cancelled) => return Err(DriverError::Cancelled),
                    Err(err) => (None, Some(err.to_string())),
                }
            } else {
                (None, None)
            };

            Ok(ActOutcome {
                action_ok: true,
                elapsed_ms: started.elapsed().as_millis() as u64,
                hierarchy,
                hierarchy_error,
            })
        })
    }

    /// Waits for a selector condition to hold, defaulting to local adaptive polling via
    /// [`selector::wait_local`] with `PollSchedule`, `SettleTracker`, and `knownHash` reuse.
    fn wait_for_selector<'a>(
        &'a self,
        req: &'a WaitSelectorRequest,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, WaitSelectorOutcome> {
        Box::pin(async move { selector::wait_local(self, req, cancel).await })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_failed_capture_is_an_unreadable_tree() {
        let timeout = |operation: &str| DriverError::Timeout {
            operation: operation.to_string(),
            elapsed_ms: 1,
            detail: String::new(),
        };
        let transport = |operation: &str, transient| DriverError::Transport {
            operation: operation.to_string(),
            detail: String::new(),
            transient,
        };
        for (err, expected) in [
            (timeout("hierarchy"), true),
            (timeout("wait_for_selector"), true),
            (timeout("cdp:Runtime.evaluate"), true),
            (timeout("ensure_booted"), false),
            (timeout("tap_point"), false),
            (transport("wait_for_selector", true), true),
            (transport("wait_for_selector", false), false),
            (transport("tap_point", true), false),
            (DriverError::Cancelled, false),
        ] {
            assert_eq!(err.is_unreadable_tree(), expected, "{err:?}");
        }
    }

    #[test]
    fn a_hash_can_leave_out_what_only_css_found() {
        let node = |index, parent_index, depth, label: &str, css_only| UiNode {
            index,
            parent_index,
            depth,
            label: label.to_string(),
            css_only,
            ..UiNode::default()
        };
        let tree = |nodes| UiHierarchy {
            nodes,
            ..UiHierarchy::default()
        };
        let plain = tree(vec![
            node(0, None, 0, "Page", false),
            node(3, Some(0), 1, "Card", false),
            node(4, Some(3), 2, "Save", false),
        ]);
        let with_css = tree(vec![
            node(0, None, 0, "Page", false),
            node(1, Some(0), 1, "", true),
            node(2, Some(1), 2, "", true),
            node(3, Some(2), 3, "Card", false),
            node(4, Some(3), 4, "Save", false),
        ]);
        assert_ne!(with_css.hierarchy_hash_u64(), plain.hierarchy_hash_u64());
        assert_eq!(with_css.hash_without_css_only(), plain.hierarchy_hash_u64());
        let mut changed = with_css.clone();
        changed.nodes[4].label = "Saved".to_string();
        assert_ne!(
            changed.hash_without_css_only(),
            with_css.hash_without_css_only()
        );
    }

    #[test]
    fn nodes_say_where_they_were_read_and_old_snapshots_still_load() {
        let mut node = UiNode::default();
        let mut json = serde_json::to_value(&node).unwrap();
        assert_eq!(json["observationSource"], "tree");
        json.as_object_mut().unwrap().remove("observationSource");
        let old: UiNode = serde_json::from_value(json).unwrap();
        assert_eq!(old.observation_source, ObservationSource::Tree);
        node.observation_source = ObservationSource::Pixels;
        let json = serde_json::to_value(&node).unwrap();
        assert_eq!(json["observationSource"], "pixels");
        let back: UiNode = serde_json::from_value(json).unwrap();
        assert!(back.observation_source.is_pixels());
    }

    #[test]
    fn points_between_take_the_short_way_around() {
        let point = |latitude, longitude| GeoPoint {
            latitude,
            longitude,
        };
        for (from, to, part, expected) in [
            ((0.0, 179.0), (0.0, -179.0), 0.25, (0.0, 179.5)),
            ((0.0, 179.0), (0.0, -179.0), 0.75, (0.0, -179.5)),
            ((0.0, -179.0), (4.0, 179.0), 0.75, (3.0, 179.5)),
            ((0.0, 179.0), (0.0, -179.0), 1.0, (0.0, -179.0)),
            ((0.0, 180.0), (0.0, -180.0), 0.5, (0.0, 180.0)),
            ((10.0, -20.0), (20.0, 40.0), 0.5, (15.0, 10.0)),
            ((0.0, -90.0), (0.0, 90.0), 0.5, (0.0, 0.0)),
        ] {
            let between = point(from.0, from.1).toward(point(to.0, to.1), part);
            assert_eq!(
                between,
                point(expected.0, expected.1),
                "{from:?} {to:?} {part}"
            );
        }
    }
}
