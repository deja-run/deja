//! Turns UI hierarchies into redacted screens of a [`deja_core::UiTransitionGraph`], and collects what
//! each step of a run did.
//!
//! Recording never asks the driver for anything: a [`StepObservation`] only shares the hierarchies
//! that steps captured for themselves.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use deja_core::{
    EdgeObservation, GraphActionKind, GraphEdge, LAUNCH_SCREEN, MAX_OBSERVED_ELEMENTS,
    ObservedElement, ScreenNode, compute_screen_fingerprint_v2, element_key, is_text_input,
};

use crate::driver::{UiHierarchy, UiNode, UiSize};
use crate::parser::FlowStep;
use crate::selector::{
    Selector, app_nodes, element_type_leaf, is_interactive_type, subtree_node_ids,
};

/// Steps recorded per run. A long `repeat` loop goes over the same screens anyway.
const MAX_STEP_OBSERVATIONS: usize = 500;
const MAX_TEXT_CHARS: usize = 120;
/// Steps per axis of [`ObservedElement::bounds_bucket`].
const BOUNDS_STEPS: f64 = 20.0;

/// Hides every secret in a text. Applied to all text before it leaves this module.
pub type RedactText<'a> = &'a (dyn Fn(&str) -> String + 'a);

/// What one action did, with the hierarchies that the run captured around it, or a look at a screen that
/// no recorded action led to. Not redacted.
#[derive(Debug, Clone)]
pub struct StepObservation {
    pub app_id: String,
    /// The screen the action started on. `None` for a launch, or if nothing looked at it.
    pub before: Option<Arc<UiHierarchy>>,
    /// `None` for a look at the screen `before`, without an action.
    pub action_kind: Option<GraphActionKind>,
    /// What a swipe or a directed scroll did, as written in the flow. `None` for a plain `scroll`, which
    /// is the only one that can be repeated without the flow.
    pub gesture: Option<String>,
    /// The selector as written in the flow.
    pub selector: Option<Selector>,
    /// The element the action used.
    pub target: Option<UiNode>,
    /// The last screen seen before the next action.
    pub after: Option<Arc<UiHierarchy>>,
    pub succeeded: bool,
    pub duration_ms: u64,
}

/// Shared list that a [`crate::FlowExecutor`] fills while it runs, see
/// [`crate::FlowExecutionConfig::step_observations`].
#[derive(Debug, Clone, Default)]
pub struct StepObservationLog(Arc<Mutex<Vec<StepObservation>>>);

impl StepObservationLog {
    pub(crate) fn push(&self, observation: StepObservation) {
        let mut log = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if log.len() < MAX_STEP_OBSERVATIONS {
            log.push(observation);
        }
    }

    /// Removes and returns everything recorded so far, oldest first.
    #[must_use]
    pub fn take(&self) -> Vec<StepObservation> {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

/// Watches the steps of one run and pairs each action with the screens around it.
#[derive(Debug, Default)]
pub(crate) struct StepRecorder {
    log: Option<StepObservationLog>,
    /// The last action, until the next one shows which screen it led to.
    pending: Option<StepObservation>,
    /// The last screen that a step looked at while no action was pending.
    standing: Option<StepObservation>,
    before: Option<Arc<UiHierarchy>>,
    target: Option<UiNode>,
    dispatched: bool,
}

impl StepRecorder {
    pub(crate) fn new(log: Option<StepObservationLog>) -> Self {
        Self {
            log,
            ..Self::default()
        }
    }

    pub(crate) fn start_step(&mut self) {
        self.before = None;
        self.target = None;
        self.dispatched = false;
    }

    pub(crate) fn set_target(&mut self, node: &UiNode) {
        if self.log.is_some() {
            self.target = Some(node.clone());
        }
    }

    /// Call before every driver action. `current` is the screen if it was captured since the action
    /// before this one.
    pub(crate) fn before_action(&mut self, current: Option<&UiHierarchy>) {
        if self.log.is_none() || self.dispatched {
            return;
        }
        self.dispatched = true;
        self.see(current);
        // Sharing one hierarchy tells `graph_observations` that this is the same visit.
        self.before = match &self.pending {
            Some(pending) => pending.after.clone(),
            None => current.cloned().map(Arc::new),
        };
        self.flush();
    }

    /// `failed` is `None` when the step passed, and otherwise whether the app is to blame.
    pub(crate) fn finish_step(
        &mut self,
        step: &FlowStep,
        app_id: Option<&str>,
        current: Option<&UiHierarchy>,
        failed: Option<bool>,
        duration_ms: u64,
    ) {
        if self.log.is_none() {
            return;
        }
        let Some(action_kind) = action_kind(step) else {
            if self.dispatched || !leaves_screen_alone(step) {
                self.flush();
            } else {
                self.look(app_id, current);
            }
            return;
        };
        match failed {
            // An optional tap without a target did nothing.
            None if !self.dispatched => {
                self.see(current);
                return;
            }
            Some(false) => return,
            Some(true) if !self.dispatched => self.before_action(current),
            _ => {}
        }
        let observation = StepObservation {
            app_id: app_id.unwrap_or_default().to_string(),
            before: self
                .before
                .take()
                .filter(|_| action_kind != GraphActionKind::Launch),
            action_kind: Some(action_kind),
            gesture: gesture(step),
            selector: step_selector(step).cloned(),
            target: self.target.take(),
            after: None,
            succeeded: failed.is_none(),
            duration_ms,
        };
        self.pending = Some(observation);
        if failed.is_some() {
            self.flush();
        } else {
            self.see(current);
        }
    }

    /// The run ended on `current`.
    pub(crate) fn finish_run(&mut self, current: Option<&UiHierarchy>) {
        self.see(current);
        self.flush();
    }

    /// A step that only looks saw `current`.
    fn look(&mut self, app_id: Option<&str>, current: Option<&UiHierarchy>) {
        if self.pending.is_some() {
            self.see(current);
        } else if let Some(current) = current {
            self.standing = Some(StepObservation {
                app_id: app_id.unwrap_or_default().to_string(),
                before: Some(Arc::new(current.clone())),
                action_kind: None,
                gesture: None,
                selector: None,
                target: None,
                after: None,
                succeeded: true,
                duration_ms: 0,
            });
        }
    }

    fn see(&mut self, current: Option<&UiHierarchy>) {
        if let (Some(pending), Some(current)) = (&mut self.pending, current) {
            pending.after = Some(Arc::new(current.clone()));
        }
    }

    fn flush(&mut self) {
        let standing = self.standing.take();
        if let Some(log) = &self.log {
            // At most one of them is there.
            for seen in standing.into_iter().chain(self.pending.take()) {
                log.push(seen);
            }
        }
    }
}

fn action_kind(step: &FlowStep) -> Option<GraphActionKind> {
    match step {
        FlowStep::LaunchApp(_) => Some(GraphActionKind::Launch),
        FlowStep::TapOn(_) => Some(GraphActionKind::Tap),
        FlowStep::LongPressOn(_) => Some(GraphActionKind::LongPress),
        FlowStep::DoubleTapOn(_) => Some(GraphActionKind::DoubleTap),
        FlowStep::InputText(_)
        | FlowStep::InputRandom(_)
        | FlowStep::PasteText(_)
        | FlowStep::EraseText(_) => Some(GraphActionKind::Input),
        FlowStep::PressKey(s) if s.key.eq_ignore_ascii_case("back") => Some(GraphActionKind::Back),
        FlowStep::PressKey(_) => Some(GraphActionKind::Input),
        FlowStep::Scroll | FlowStep::ScrollUntilVisible(_) | FlowStep::Swipe(_) => {
            Some(GraphActionKind::Scroll)
        }
        FlowStep::Back => Some(GraphActionKind::Back),
        _ => None,
    }
}

fn gesture(step: &FlowStep) -> Option<String> {
    match step {
        FlowStep::Swipe(s) => Some(match s.direction {
            Some(direction) => format!("swipe {}", direction.as_str()),
            None => "swipe".to_string(),
        }),
        FlowStep::ScrollUntilVisible(s) => Some(format!("scroll {} until", s.direction.as_str())),
        _ => None,
    }
}

/// Whether what the screen shows after `step` is still the result of the action before it.
const fn leaves_screen_alone(step: &FlowStep) -> bool {
    matches!(
        step,
        FlowStep::AssertVisible(_)
            | FlowStep::AssertNotVisible(_)
            | FlowStep::AssertScreenshot(_)
            | FlowStep::AssertTrue(_)
            | FlowStep::ExtendedWaitUntil(_)
            | FlowStep::WaitForAnimationToEnd(_)
            | FlowStep::TakeScreenshot(_)
            | FlowStep::CopyTextFrom(_)
            | FlowStep::SetClipboard(_)
            | FlowStep::EvalScript(_)
            | FlowStep::RunScript(_)
    )
}

const fn step_selector(step: &FlowStep) -> Option<&Selector> {
    match step {
        FlowStep::TapOn(s) | FlowStep::LongPressOn(s) | FlowStep::DoubleTapOn(s) => {
            Some(&s.selector)
        }
        _ => None,
    }
}

/// The structure of one screen, redacted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedScreen {
    pub fingerprint: String,
    pub title: String,
    pub elements: Vec<ObservedElement>,
}

/// Where and when a screen or an action was seen.
#[derive(Debug, Clone, Copy)]
pub struct ObservationContext<'a> {
    pub platform: &'a str,
    /// Lowercase SHA-256.
    pub build_fingerprint: &'a str,
    /// ISO 8601.
    pub at: &'a str,
}

impl ObservedScreen {
    #[must_use]
    pub fn to_node(&self, app_id: &str, context: ObservationContext<'_>) -> ScreenNode {
        ScreenNode {
            screen_fingerprint: self.fingerprint.clone(),
            title: self.title.clone(),
            app_id: app_id.to_string(),
            platform: context.platform.to_string(),
            elements: self.elements.clone(),
            visit_count: 1,
            first_seen_at: context.at.to_string(),
            last_seen_at: context.at.to_string(),
            last_build_fingerprint: context.build_fingerprint.to_string(),
        }
    }
}

/// How much a node says about which screen this is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Landmark {
    /// Covers the screen below it.
    Modal,
    Heading,
    Other,
}

fn landmark(node: &UiNode) -> Option<Landmark> {
    let leaf = element_type_leaf(&node.element_type).to_ascii_lowercase();
    match leaf.as_str() {
        "alert" | "dialog" | "alertdialog" | "sheet" => Some(Landmark::Modal),
        "heading" | "header" | "navigationbar" | "title" => Some(Landmark::Heading),
        "tabbar" | "toolbar" => Some(Landmark::Other),
        _ => None,
    }
}

/// Whether a user can act on an element of this type.
fn is_control(element_type: &str) -> bool {
    const ALSO: &[&str] = &[
        "ComboBox",
        "DatePicker",
        "ImageButton",
        "Option",
        "Picker",
        "Stepper",
    ];
    let leaf = element_type_leaf(element_type);
    is_interactive_type(element_type)
        || is_text_input(element_type)
        || ALSO.iter().any(|kind| leaf.eq_ignore_ascii_case(kind))
}

/// Where a text from pixels is. Nothing else tells two of them apart.
fn pixel_place(node: &UiNode) -> Option<(i64, i64)> {
    node.observation_source.is_pixels().then(|| {
        let center = node.frame.center();
        (center.x.round() as i64, center.y.round() as i64)
    })
}

/// [`is_control`] for a node. Pixels do not tell what can be tapped, so all text from them can.
fn is_control_node(node: &UiNode) -> bool {
    node.observation_source.is_pixels() || is_control(&node.element_type)
}

fn is_static_text(node: &UiNode) -> bool {
    let leaf = element_type_leaf(&node.element_type);
    ["StaticText", "Text", "TextView", "Label"]
        .iter()
        .any(|kind| leaf.eq_ignore_ascii_case(kind))
}

/// The names of everything in one hierarchy, worked out once for many lookups.
#[derive(Debug, Clone, Default)]
pub struct ScreenTexts {
    /// By [`UiNode::index`], unredacted.
    names: HashMap<usize, String>,
    /// Unredacted, and as shown, in document order.
    shown: Vec<(String, String)>,
    /// Ids that more than one visible element has.
    shared_ids: HashSet<String>,
}

impl ScreenTexts {
    #[must_use]
    pub fn of(hierarchy: &UiHierarchy, redact: RedactText<'_>) -> Self {
        let screen = Screen::of(hierarchy);
        Self {
            names: hierarchy
                .nodes
                .iter()
                .map(|node| (node.index, screen.label(node).to_string()))
                .collect(),
            shown: screen
                .nodes
                .iter()
                .map(|node| screen.label(node))
                .filter(|raw| !raw.trim().is_empty())
                .map(|raw| (raw.to_string(), clean(raw, redact)))
                .collect(),
            shared_ids: screen
                .ids
                .iter()
                .filter(|(id, uses)| !id.is_empty() && **uses > 1)
                .map(|(id, _)| (*id).to_string())
                .collect(),
        }
    }

    /// [`element_text`] for a node of the hierarchy.
    #[must_use]
    pub fn name(&self, node: &UiNode) -> &str {
        self.names.get(&node.index).map_or("", String::as_str)
    }

    /// [`find_text`] in the hierarchy.
    #[must_use]
    pub fn find(&self, text: &str) -> Option<&str> {
        let found = self.shown.iter().find(|(_, shown)| shown == text);
        found.map(|(raw, _)| raw.as_str())
    }

    /// Whether another visible element has the same id.
    #[must_use]
    pub fn shares_id(&self, node: &UiNode) -> bool {
        self.shared_ids.contains(node.identifier.trim())
    }
}

/// The parts of a hierarchy that make up a screen, and what they are called.
struct Screen<'a> {
    /// [`app_nodes`] without the content of text fields, which is what the user typed, or comes and
    /// goes with it like a clear button.
    nodes: Vec<&'a UiNode>,
    /// Text fields and everything around them.
    may_show_typed: HashSet<usize>,
    /// How many nodes use each id.
    ids: HashMap<&'a str, usize>,
    viewport: UiSize,
}

impl<'a> Screen<'a> {
    fn of(hierarchy: &'a UiHierarchy) -> Self {
        let in_field = subtree_node_ids(&hierarchy.nodes, |node| is_text_input(&node.element_type));
        let mut nodes = app_nodes(&hierarchy.nodes);
        nodes.retain(|node| {
            !node.css_only
                && !node
                    .parent_index
                    .is_some_and(|parent| in_field.contains(&parent))
        });
        let mut ids = HashMap::new();
        for node in &nodes {
            *ids.entry(node.identifier.trim()).or_default() += 1;
        }
        Self {
            nodes,
            may_show_typed: fields_and_ancestors(&hierarchy.nodes),
            ids,
            viewport: hierarchy.effective_viewport(),
        }
    }

    /// The name of an element. Never something the user typed.
    ///
    /// The value can be that. For text fields, so can the label (Android puts the content there) and
    /// the title (which Android only sets once the field has content). What is around a field can
    /// repeat its text in both, as a paragraph does. That leaves the placeholder.
    fn label<'n>(&self, node: &'n UiNode) -> &'n str {
        let placeholder = node.placeholder_value.as_deref().unwrap_or_default();
        if self.may_show_typed.contains(&node.index) {
            return placeholder;
        }
        [node.label.as_str(), node.title.as_str(), placeholder]
            .into_iter()
            .find(|text| !text.trim().is_empty())
            .unwrap_or_default()
    }

    fn element(&self, node: &UiNode, redact: RedactText<'_>) -> ObservedElement {
        let role = element_type_leaf(&node.element_type).to_ascii_lowercase();
        let id = clean(&node.identifier, redact);
        let label = clean(self.label(node), redact);
        let id_is_shared = self.ids.get(node.identifier.trim()).copied() > Some(1);
        ObservedElement {
            element_key: element_key(&role, &id, &label, id_is_shared),
            role,
            id,
            label,
            interactive: is_control_node(node),
            bounds_bucket: bucket(node, self.viewport),
            source: node.observation_source,
        }
    }
}

/// Indices of all text fields and of every node that has one inside, on screen or not.
fn fields_and_ancestors(nodes: &[UiNode]) -> HashSet<usize> {
    let parents: HashMap<usize, Option<usize>> = nodes
        .iter()
        .map(|node| (node.index, node.parent_index))
        .collect();
    let mut found = HashSet::new();
    for field in nodes.iter().filter(|n| is_text_input(&n.element_type)) {
        let mut next = Some(field.index);
        // Stops where an earlier field went up already, and in malformed trees that loop.
        while let Some(index) = next.filter(|index| found.insert(*index)) {
            next = parents.get(&index).copied().flatten();
        }
    }
    found
}

/// `text` as one redacted line of at most `max` characters.
///
/// Redacts the raw text first, since a secret can hold the whitespace that this collapses, and again
/// after that, since the app can break a secret into lines. Shortening comes last, so that no part of a
/// secret stays at the end.
#[must_use]
pub fn redacted_line(text: &str, max: usize, redact: RedactText<'_>) -> String {
    let line = redact(text)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    redact(&line).chars().take(max).collect()
}

fn clean(text: &str, redact: RedactText<'_>) -> String {
    redacted_line(text, MAX_TEXT_CHARS, redact)
}

fn bucket(node: &UiNode, viewport: UiSize) -> [u16; 4] {
    // Float casts saturate, so off-screen and broken frames stay in range.
    let step = |value: f64, extent: f64| (value / extent * BOUNDS_STEPS).round() as u16;
    let frame = node.frame;
    [
        step(frame.x, viewport.width),
        step(frame.y, viewport.height),
        step(frame.width, viewport.width),
        step(frame.height, viewport.height),
    ]
}

/// What identifies the screen in `hierarchy`: its interactive elements, headings, and labelled ids.
/// System chrome, the keyboard, and everything off-screen are left out.
#[must_use]
pub fn observe_screen(hierarchy: &UiHierarchy, redact: RedactText<'_>) -> ObservedScreen {
    let screen = Screen::of(hierarchy);
    let element = |node: &UiNode| screen.element(node, redact);

    let mut elements: Vec<ObservedElement> = Vec::new();
    let mut headings: Vec<(Landmark, String)> = Vec::new();
    for node in screen.nodes.iter().copied() {
        let mark = landmark(node);
        let identified_text = is_static_text(node) && !node.identifier.trim().is_empty();
        if let Some(mark) = mark.filter(|mark| *mark != Landmark::Other) {
            let name = match screen.label(node) {
                // UIKit puts the title of a navigation bar into its identifier.
                "" => node.identifier.as_str(),
                label => label,
            };
            if !name.trim().is_empty() {
                headings.push((mark, clean(name, redact)));
            }
        }
        if (is_control_node(node) || mark.is_some() || identified_text)
            && elements.len() < MAX_OBSERVED_ELEMENTS
        {
            elements.push(element(node));
        }
    }

    // The first of the most telling kind; `min_by_key` keeps the first of equals.
    let mut title = headings
        .into_iter()
        .min_by_key(|(mark, _)| *mark)
        .map(|(_, name)| name);
    if title.is_none()
        && let Some(first) = screen
            .nodes
            .iter()
            .copied()
            .filter(|node| is_static_text(node) || node.observation_source.is_pixels())
            .filter(|node| !screen.label(node).trim().is_empty())
            .min_by(|a, b| a.frame.y.total_cmp(&b.frame.y))
    {
        // Without a heading, the topmost text is all that tells two screens apart.
        title = Some(clean(screen.label(first), redact));
        if !is_control_node(first)
            && first.identifier.trim().is_empty()
            && elements.len() < MAX_OBSERVED_ELEMENTS
        {
            elements.push(element(first));
        }
    }
    ObservedScreen {
        fingerprint: compute_screen_fingerprint_v2(&elements),
        title: title.unwrap_or_default(),
        elements,
    }
}

/// The element of the screen that `target` belongs to: itself, or the control around a text or icon.
/// Everything in a text field belongs to the field.
fn target_element(
    hierarchy: &UiHierarchy,
    target: &UiNode,
    redact: RedactText<'_>,
) -> ObservedElement {
    let ancestors = std::iter::successors(Some(target), |node| {
        let parent = node.parent_index?;
        hierarchy.nodes.iter().find(|node| node.index == parent)
    });
    let mut control = None;
    // `take` ends malformed trees that loop.
    for node in ancestors.take(hierarchy.nodes.len() + 1) {
        if is_text_input(&node.element_type) || (control.is_none() && is_control_node(node)) {
            control = Some(node);
        }
    }
    Screen::of(hierarchy).element(control.unwrap_or(target), redact)
}

/// Every visible control that a flow can tell apart from the others by id and name, in document order,
/// with its unredacted node.
///
/// Keys leave out numbers, so `Order 1234` and `Order 5678` share one. Here `element_key` is a handle
/// for this moment instead: such controls get `@1`, `@2`, and so on after their key. So do texts from pixels
/// that say the same in different places, since a flow taps their place and not their name.
#[must_use]
pub fn live_controls<'a>(
    hierarchy: &'a UiHierarchy,
    redact: RedactText<'_>,
) -> Vec<(ObservedElement, &'a UiNode)> {
    let screen = Screen::of(hierarchy);
    let name = |node: &'a UiNode| {
        (
            node.identifier.trim(),
            screen.label(node),
            pixel_place(node),
        )
    };
    let mut named = HashSet::new();
    let mut controls: Vec<(ObservedElement, &UiNode)> = screen
        .nodes
        .iter()
        .copied()
        .filter(|node| is_control_node(node))
        .map(|node| (screen.element(node, redact), node))
        .filter(|(element, node)| named.insert((element.element_key.clone(), name(node))))
        .collect();

    let mut uses: HashMap<String, usize> = HashMap::new();
    for (element, _) in &controls {
        *uses.entry(element.element_key.clone()).or_default() += 1;
    }
    let mut last_number: HashMap<String, usize> = HashMap::new();
    for (element, _) in &mut controls {
        if uses[&element.element_key] < 2 {
            continue;
        }
        let number = last_number.entry(element.element_key.clone()).or_default();
        element.element_key = loop {
            *number += 1;
            let handle = format!("{}@{number}", element.element_key);
            // An id can end like this too.
            if !uses.contains_key(&handle) {
                break handle;
            }
        };
    }
    controls
}

/// The control with this handle from [`live_controls`], or else the visible text or heading that
/// [`observe_screen`] lists with this key. `None` if `key` fits several different elements.
#[must_use]
pub fn find_element<'a>(
    hierarchy: &'a UiHierarchy,
    key: &str,
    redact: RedactText<'_>,
) -> Option<&'a UiNode> {
    let control = live_controls(hierarchy, redact)
        .into_iter()
        .find(|(element, _)| element.element_key == key);
    if let Some((_, node)) = control {
        return Some(node);
    }
    let screen = Screen::of(hierarchy);
    let mut found = screen
        .nodes
        .iter()
        .copied()
        .filter(|node| screen.element(node, redact).element_key == key);
    let first = found.next()?;
    let is_same = |node: &UiNode| {
        node.identifier == first.identifier
            && screen.label(node) == screen.label(first)
            && pixel_place(node) == pixel_place(first)
    };
    (!is_control_node(first) && found.all(is_same)).then_some(first)
}

/// The name of `node` in `hierarchy` that a `text` selector can match, unredacted: label, title, or
/// placeholder. Only the placeholder for text fields and what is around them, whose other texts can be
/// what the user typed.
#[must_use]
pub fn element_text<'n>(hierarchy: &UiHierarchy, node: &'n UiNode) -> &'n str {
    Screen::of(hierarchy).label(node)
}

/// The unredacted text of the visible element that shows as `text` in an [`ObservedScreen`] or in
/// [`static_texts`].
#[must_use]
pub fn find_text<'a>(
    hierarchy: &'a UiHierarchy,
    text: &str,
    redact: RedactText<'_>,
) -> Option<&'a str> {
    let screen = Screen::of(hierarchy);
    screen
        .nodes
        .iter()
        .map(|node| screen.label(node))
        .find(|raw| !raw.trim().is_empty() && clean(raw, redact) == text)
}

/// Redacted texts that are not part of a control, in document order and without duplicates. They tell
/// what a screen shows, while the label of a button only tells where it leads.
#[must_use]
pub fn static_texts(hierarchy: &UiHierarchy, redact: RedactText<'_>) -> Vec<String> {
    let in_control = subtree_node_ids(&hierarchy.nodes, is_control_node);
    let mut texts: Vec<String> = Vec::new();
    let screen = Screen::of(hierarchy);
    for node in screen.nodes.iter().copied() {
        if in_control.contains(&node.index) || !(is_static_text(node) || landmark(node).is_some()) {
            continue;
        }
        let text = clean(screen.label(node), redact);
        if !text.is_empty() && !texts.contains(&text) {
            texts.push(text);
        }
    }
    texts
}

/// What a run adds to a graph, in order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GraphObservations {
    /// One entry per visit.
    pub screens: Vec<ScreenNode>,
    pub edges: Vec<EdgeObservation>,
}

/// Converts what a run recorded into redacted screens and edges.
#[must_use]
pub fn graph_observations<'a>(
    steps: &'a [StepObservation],
    context: ObservationContext<'_>,
    redact: RedactText<'_>,
) -> GraphObservations {
    let mut out = GraphObservations::default();
    // The hierarchy looked at last, and its fingerprint.
    let mut current: Option<(&'a Arc<UiHierarchy>, String)> = None;
    for step in steps {
        let mut visit = |hierarchy: &'a Arc<UiHierarchy>, out: &mut GraphObservations| {
            if let Some((seen, fingerprint)) = &current
                && Arc::ptr_eq(seen, hierarchy)
            {
                return fingerprint.clone();
            }
            let screen = observe_screen(hierarchy, redact);
            let stayed = current
                .as_ref()
                .is_some_and(|(_, fingerprint)| *fingerprint == screen.fingerprint);
            if !stayed {
                out.screens.push(screen.to_node(&step.app_id, context));
            }
            current = Some((hierarchy, screen.fingerprint.clone()));
            screen.fingerprint
        };
        let from = match &step.before {
            Some(before) => Some(visit(before, &mut out)),
            None if step.action_kind == Some(GraphActionKind::Launch) => {
                Some(LAUNCH_SCREEN.to_string())
            }
            None => None,
        };
        let Some(action_kind) = step.action_kind else {
            continue;
        };
        let to = match &step.after {
            Some(after) => Some(visit(after, &mut out)),
            None if step.succeeded => None,
            None => from.clone(),
        };
        let (Some(from_screen), Some(to_screen)) = (from, to) else {
            continue;
        };
        let (selector, label) = edge_target(step, redact);
        out.edges.push(EdgeObservation {
            edge: GraphEdge {
                from_screen,
                to_screen,
                app_id: step.app_id.clone(),
                platform: context.platform.to_string(),
                action_kind,
                selector,
                label,
                success_count: 0,
                failure_count: 0,
                avg_duration_ms: 0,
                last_build_fingerprint: context.build_fingerprint.to_string(),
                last_observed_at: context.at.to_string(),
            },
            succeeded: step.succeeded,
            duration_ms: step.duration_ms,
        });
    }
    out
}

/// `selector` and `label` of an edge.
fn edge_target(step: &StepObservation, redact: RedactText<'_>) -> (String, String) {
    let focused = || {
        step.before
            .as_ref()
            .filter(|_| step.action_kind == Some(GraphActionKind::Input))
            .and_then(|before| before.nodes.iter().find(|node| node.has_focus))
    };
    if let (Some(before), Some(target)) = (&step.before, step.target.as_ref().or_else(focused)) {
        let element = target_element(before, target, redact);
        let label = if element.label.is_empty() {
            element.id
        } else {
            element.label
        };
        return (element.element_key, label);
    }
    if let Some(gesture) = &step.gesture {
        return (format!("gesture={gesture}"), gesture.clone());
    }
    let Some(selector) = &step.selector else {
        return (String::new(), String::new());
    };
    let id = clean(selector.id.as_deref().unwrap_or_default(), redact);
    let text = clean(selector.text.as_deref().unwrap_or_default(), redact);
    if id.is_empty() && text.is_empty() {
        let described = clean(&selector.describe(), redact);
        return (described.clone(), described);
    }
    let key = element_key("", &id, &text, false);
    (key, if text.is_empty() { id } else { text })
}
