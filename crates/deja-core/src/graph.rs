//! Pure UI transition graph: structural screen fingerprints, observed screens and actions, and the
//! path, frontier, diff, and rendering algorithms over them.
//!
//! Nothing here reads a device or a database. Callers redact text before they build an
//! [`ObservedElement`], [`ScreenNode`], or [`GraphEdge`].

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::contracts::{MAX_OBSERVED_ELEMENTS, ROUTE_GRAPH_SCHEMA_VERSION, SCREEN_FINGERPRINT_V2};

/// `fromScreen` of a `launch` edge: the app was not running, so there is no screen before it.
pub const LAUNCH_SCREEN: &str = "launch";

/// Characters of a fingerprint that summaries show. Queries accept any prefix this long or longer.
const SHORT_FINGERPRINT: usize = 8;
/// Shortest text that a query may match as a fingerprint prefix.
const MIN_FINGERPRINT_PREFIX: usize = 4;
/// Upper bound on [`UiTransitionGraph::to_agent_summary`], about 400 tokens.
const MAX_SUMMARY_CHARS: usize = 1_300;
const MAX_SUMMARY_EDGES_PER_SCREEN: usize = 5;
const MAX_SUMMARY_FRONTIER_PER_SCREEN: usize = 3;

/// A redacted UI element that a user can act on or that identifies its screen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObservedElement {
    /// Stable identity on its screen, see [`element_key`].
    pub element_key: String,
    pub role: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
    pub interactive: bool,
    /// `x`, `y`, width, and height in coarse steps of the viewport. Not part of the fingerprint.
    #[serde(default)]
    pub bounds_bucket: [u16; 4],
}

/// The stable identity of an element on its screen: its id, else its label without volatile parts,
/// else its role. `id_is_shared` adds the label when several elements on the screen have this id.
#[must_use]
pub fn element_key(role: &str, id: &str, label: &str, id_is_shared: bool) -> String {
    let text = normalize_volatile_text(label);
    match (id.is_empty(), text.is_empty()) {
        (false, false) if id_is_shared => format!("id={id}&text={text}"),
        (false, _) => format!("id={id}"),
        (true, false) => format!("text={text}"),
        (true, true) => format!("role={}", role.to_lowercase()),
    }
}

fn volatile_patterns() -> &'static [(Regex, &'static str)] {
    static PATTERNS: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        const MONTH: &str = "(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|\
                             aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)";
        const WEEKDAY: &str =
            "(?:(?:mon|tue|tues|wed|wednes|thu|thur|thurs|fri|sat|satur|sun)(?:day)?,? )?";
        [
            (
                r"\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b".to_string(),
                "#",
            ),
            (
                r"\b\d{4}-\d{2}-\d{2}(?:[t ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:z|[+-]\d{2}:?\d{2})?)?"
                    .to_string(),
                "<date>",
            ),
            (
                format!(r"\b{WEEKDAY}{MONTH}\.? \d{{1,2}}(?:st|nd|rd|th)?(?:,? \d{{4}})?\b"),
                "<date>",
            ),
            (
                format!(r"\b{WEEKDAY}\d{{1,2}}(?:st|nd|rd|th)? {MONTH}\b\.?(?:,? \d{{4}}\b)?"),
                "<date>",
            ),
            (
                r"\b\d{1,2}:\d{2}(?::\d{2})?(?: ?[ap]\.?m\b\.?)?".to_string(),
                "<time>",
            ),
            (
                r"\b(?:\d+|an?|one) ?(?:s|secs?|seconds?|m|mins?|minutes?|h|hrs?|hours?|d|days?|w|wks?|weeks?|months?|y|yrs?|years?) ago\b|\bjust now\b"
                    .to_string(),
                "<time>",
            ),
            (r"[+-]?\d+(?:[.,]\d+)*".to_string(), "#"),
            // A badge comes and goes with its count: `Inbox` and `Inbox (3)` are the same.
            (r" ?\(#\+?\)$".to_string(), ""),
        ]
        .into_iter()
        .map(|(pattern, with)| (Regex::new(&pattern).expect("valid volatile pattern"), with))
        .collect()
    })
}

/// Lowercases `text`, collapses its whitespace, and replaces dates, times, and numbers, so that
/// labels which differ only in data compare equal.
#[must_use]
pub fn normalize_volatile_text(text: &str) -> String {
    let mut out = text
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    for (pattern, with) in volatile_patterns() {
        if let std::borrow::Cow::Owned(replaced) = pattern.replace_all(&out, *with) {
            out = replaced;
        }
    }
    out
}

/// Ids keep short numbers (`step-2` is not `step-3`), but not generated ones.
fn normalize_id(id: &str) -> String {
    static GENERATED: OnceLock<Regex> = OnceLock::new();
    GENERATED
        .get_or_init(|| {
            Regex::new(r"(?i)[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}|\d{4,}")
                .expect("valid generated id pattern")
        })
        .replace_all(id.trim(), "#")
        .into_owned()
}

/// SHA-256 over the structure of a screen: its distinct roles, ids, labels, and what is interactive.
///
/// Order, repetition, position, and volatile parts of labels do not count, so one screen gets the
/// same fingerprint on every run and device size.
#[must_use]
pub fn compute_screen_fingerprint_v2(elements: &[ObservedElement]) -> String {
    let skeleton: BTreeSet<(String, String, String, bool)> = elements
        .iter()
        .map(|el| {
            (
                el.role.trim().to_lowercase(),
                normalize_id(&el.id),
                normalize_volatile_text(&el.label),
                el.interactive,
            )
        })
        .collect();
    let mut hasher = Sha256::new();
    hasher.update(format!(
        "deja-screen-fingerprint-v{SCREEN_FINGERPRINT_V2}\n"
    ));
    for (role, id, label, interactive) in &skeleton {
        // Length prefixes keep `("a", "bc")` apart from `("ab", "c")`.
        for part in [role, id, label] {
            hasher.update(format!("{}:", part.len()));
            hasher.update(part.as_bytes());
        }
        hasher.update([u8::from(*interactive), b'\n']);
    }
    hex::encode(hasher.finalize())
}

/// One distinct screen of an app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScreenNode {
    pub screen_fingerprint: String,
    pub title: String,
    pub app_id: String,
    pub platform: String,
    /// At most [`MAX_OBSERVED_ELEMENTS`].
    pub elements: Vec<ObservedElement>,
    pub visit_count: u64,
    pub first_seen_at: String,
    pub last_seen_at: String,
    pub last_build_fingerprint: String,
}

/// What moved the app from one screen to the next.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GraphActionKind {
    Tap,
    Input,
    Scroll,
    Back,
    Launch,
}

impl GraphActionKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tap => "tap",
            Self::Input => "input",
            Self::Scroll => "scroll",
            Self::Back => "back",
            Self::Launch => "launch",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        [
            Self::Tap,
            Self::Input,
            Self::Scroll,
            Self::Back,
            Self::Launch,
        ]
        .into_iter()
        .find(|kind| kind.as_str() == raw)
    }
}

/// An action that was seen to lead from one screen to another.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphEdge {
    /// [`LAUNCH_SCREEN`] for a launch.
    pub from_screen: String,
    /// Equal to `from_screen` when the action failed or changed nothing.
    pub to_screen: String,
    pub app_id: String,
    pub platform: String,
    pub action_kind: GraphActionKind,
    /// [`ObservedElement::element_key`] of the target when it is known, and empty without a target.
    pub selector: String,
    pub label: String,
    pub success_count: u64,
    pub failure_count: u64,
    pub avg_duration_ms: u64,
    pub last_build_fingerprint: String,
    pub last_observed_at: String,
}

/// One use of an edge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeObservation {
    /// Its counts are not read.
    pub edge: GraphEdge,
    pub succeeded: bool,
    pub duration_ms: u64,
}

type EdgeKey<'a> = (&'a str, &'a str, GraphActionKind, &'a str);

impl GraphEdge {
    /// More successes than failures.
    #[must_use]
    pub const fn is_reliable(&self) -> bool {
        self.success_count > self.failure_count
    }

    fn key(&self) -> EdgeKey<'_> {
        (
            &self.from_screen,
            &self.to_screen,
            self.action_kind,
            &self.selector,
        )
    }

    /// Counts one more observation of this edge.
    pub fn observe(&mut self, succeeded: bool, duration_ms: u64) {
        let runs = u128::from(self.success_count) + u128::from(self.failure_count);
        let total = u128::from(self.avg_duration_ms) * runs + u128::from(duration_ms);
        self.avg_duration_ms = u64::try_from(total / (runs + 1)).unwrap_or(u64::MAX);
        let count = if succeeded {
            &mut self.success_count
        } else {
            &mut self.failure_count
        };
        *count = count.saturating_add(1);
    }

    fn targets(&self, element: &ObservedElement) -> bool {
        if self.selector.is_empty() {
            return false;
        }
        self.selector == element.element_key
            || (!element.id.is_empty() && self.selector == element.id)
            || (!element.label.is_empty()
                && (self.selector == element.label || self.label == element.label))
    }

    fn describe(&self) -> String {
        let target = if self.label.is_empty() {
            &self.selector
        } else {
            &self.label
        };
        if target.is_empty() {
            self.action_kind.as_str().to_string()
        } else {
            format!("{} {}", self.action_kind.as_str(), target)
        }
    }
}

/// One action of a [`GraphPath`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphPathStep {
    pub from_title: String,
    pub to_title: String,
    #[serde(flatten)]
    pub edge: GraphEdge,
}

/// The fewest known actions between two screens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphPath {
    pub from_screen: String,
    pub to_screen: String,
    pub from_title: String,
    pub to_title: String,
    /// `false` when some step fails at least as often as it succeeds.
    pub reliable: bool,
    /// Empty when both queries mean the same screen.
    pub steps: Vec<GraphPathStep>,
}

/// Why an edge counts as broken in a [`GraphDiff`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BrokenEdgeReason {
    /// The current graph never saw it.
    Missing,
    /// The current graph saw it fail at least as often as succeed.
    Failing,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrokenEdge {
    pub reason: BrokenEdgeReason,
    #[serde(flatten)]
    pub edge: GraphEdge,
}

/// How the navigation of an app changed between two graphs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphDiff {
    pub added_screens: Vec<ScreenNode>,
    pub missing_screens: Vec<ScreenNode>,
    pub broken_edges: Vec<BrokenEdge>,
    pub new_edges: Vec<GraphEdge>,
}

impl GraphDiff {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.added_screens.is_empty()
            && self.missing_screens.is_empty()
            && self.broken_edges.is_empty()
            && self.new_edges.is_empty()
    }
}

/// Every known screen of an app on one platform, and how to get from one to another.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UiTransitionGraph {
    pub schema_version: u32,
    pub app_id: String,
    pub platform: String,
    pub nodes: Vec<ScreenNode>,
    pub edges: Vec<GraphEdge>,
}

impl UiTransitionGraph {
    #[must_use]
    pub fn new(app_id: impl Into<String>, platform: impl Into<String>) -> Self {
        Self {
            schema_version: ROUTE_GRAPH_SCHEMA_VERSION,
            app_id: app_id.into(),
            platform: platform.into(),
            nodes: Vec::new(),
            edges: Vec::new(),
        }
    }

    #[must_use]
    pub fn node(&self, screen_fingerprint: &str) -> Option<&ScreenNode> {
        self.nodes
            .iter()
            .find(|node| node.screen_fingerprint == screen_fingerprint)
    }

    /// Adds one visit of `node`, replacing what was known about its elements.
    pub fn observe_screen(&mut self, node: &ScreenNode) {
        let mut seen = node.clone();
        seen.elements.truncate(MAX_OBSERVED_ELEMENTS);
        match self
            .nodes
            .iter_mut()
            .find(|known| known.screen_fingerprint == node.screen_fingerprint)
        {
            Some(known) => {
                seen.visit_count = known.visit_count.saturating_add(1);
                seen.first_seen_at.clone_from(&known.first_seen_at);
                *known = seen;
            }
            None => {
                seen.visit_count = 1;
                self.nodes.push(seen);
            }
        }
    }

    /// Adds one observation of `edge`. Its own counts are ignored.
    pub fn observe_edge(&mut self, edge: &GraphEdge, succeeded: bool, duration_ms: u64) {
        if let Some(known) = self
            .edges
            .iter_mut()
            .find(|known| known.key() == edge.key())
        {
            known.observe(succeeded, duration_ms);
            known.label.clone_from(&edge.label);
            known
                .last_build_fingerprint
                .clone_from(&edge.last_build_fingerprint);
            known.last_observed_at.clone_from(&edge.last_observed_at);
            return;
        }
        let mut new = GraphEdge {
            success_count: 0,
            failure_count: 0,
            avg_duration_ms: 0,
            ..edge.clone()
        };
        new.observe(succeeded, duration_ms);
        self.edges.push(new);
    }

    /// Screens that `query` means, by the first rule that finds any: fingerprint, fingerprint prefix,
    /// title, part of a title, part of an element's label or id.
    #[must_use]
    pub fn matching_screens(&self, query: &str) -> Vec<&str> {
        let query = query.trim().to_lowercase();
        if query.is_empty() {
            return Vec::new();
        }
        if query == LAUNCH_SCREEN && self.edges.iter().any(|e| e.from_screen == LAUNCH_SCREEN) {
            return vec![LAUNCH_SCREEN];
        }
        let is_prefix = query.len() >= MIN_FINGERPRINT_PREFIX;
        let holds = |text: &str| text.to_lowercase().contains(&query);
        let rules: [&dyn Fn(&ScreenNode) -> bool; 5] = [
            &|node| node.screen_fingerprint == query,
            &|node| is_prefix && node.screen_fingerprint.starts_with(&query),
            &|node| node.title.to_lowercase() == query,
            &|node| holds(&node.title),
            &|node| {
                node.elements
                    .iter()
                    .any(|el| holds(&el.label) || holds(&el.id))
            },
        ];
        for rule in rules {
            let found: BTreeSet<&str> = self
                .nodes
                .iter()
                .filter(|node| rule(node))
                .map(|node| node.screen_fingerprint.as_str())
                .collect();
            if !found.is_empty() {
                return found.into_iter().collect();
            }
        }
        Vec::new()
    }

    /// The fewest known actions from a screen matching `from_query` to one matching `to_query`.
    ///
    /// Unreliable edges are used only when there is no way without them, and edges that never
    /// succeeded are never used.
    #[must_use]
    pub fn shortest_path(&self, from_query: &str, to_query: &str) -> Option<GraphPath> {
        let sources = self.matching_screens(from_query);
        let mut targets = self.matching_screens(to_query);
        if sources.is_empty() || targets.is_empty() {
            return None;
        }
        // The start often only links to the target by name, like a home screen with a `Settings`
        // button. Any other match is what the caller means.
        if targets.iter().any(|target| !sources.contains(target)) {
            targets.retain(|target| !sources.contains(target));
        } else {
            let screen = *targets.first()?;
            return Some(self.path_of(screen, screen, Vec::new()));
        }
        self.breadth_first(&sources, &targets, GraphEdge::is_reliable)
            .or_else(|| self.breadth_first(&sources, &targets, |edge| edge.success_count > 0))
    }

    fn breadth_first(
        &self,
        sources: &[&str],
        targets: &[&str],
        usable: impl Fn(&GraphEdge) -> bool,
    ) -> Option<GraphPath> {
        let mut outgoing: BTreeMap<&str, Vec<&GraphEdge>> = BTreeMap::new();
        for edge in &self.edges {
            if edge.from_screen != edge.to_screen && usable(edge) {
                outgoing.entry(&edge.from_screen).or_default().push(edge);
            }
        }
        for edges in outgoing.values_mut() {
            // The best-proven edge first; the key makes the order total.
            edges.sort_by(|a, b| {
                a.failure_count
                    .cmp(&b.failure_count)
                    .then(b.success_count.cmp(&a.success_count))
                    .then(a.avg_duration_ms.cmp(&b.avg_duration_ms))
                    .then_with(|| a.key().cmp(&b.key()))
            });
        }

        let mut reached_by: BTreeMap<&str, Option<&GraphEdge>> =
            sources.iter().map(|source| (*source, None)).collect();
        let mut queue: VecDeque<&str> = sources.iter().copied().collect();
        while let Some(screen) = queue.pop_front() {
            if targets.contains(&screen) {
                let mut steps = Vec::new();
                let mut start = screen;
                while let Some(edge) = reached_by.get(start).copied().flatten() {
                    steps.push(edge);
                    start = &edge.from_screen;
                }
                steps.reverse();
                return Some(self.path_of(start, screen, steps));
            }
            for edge in outgoing.get(screen).into_iter().flatten().copied() {
                if !reached_by.contains_key(edge.to_screen.as_str()) {
                    reached_by.insert(&edge.to_screen, Some(edge));
                    queue.push_back(&edge.to_screen);
                }
            }
        }
        None
    }

    fn path_of(&self, from: &str, to: &str, edges: Vec<&GraphEdge>) -> GraphPath {
        GraphPath {
            from_screen: from.to_string(),
            to_screen: to.to_string(),
            from_title: self.title_of(from),
            to_title: self.title_of(to),
            reliable: edges.iter().all(|edge| edge.is_reliable()),
            steps: edges
                .into_iter()
                .map(|edge| GraphPathStep {
                    from_title: self.title_of(&edge.from_screen),
                    to_title: self.title_of(&edge.to_screen),
                    edge: edge.clone(),
                })
                .collect(),
        }
    }

    fn title_of(&self, screen: &str) -> String {
        match self.node(screen) {
            Some(node) if !node.title.is_empty() => node.title.clone(),
            _ if screen == LAUNCH_SCREEN => LAUNCH_SCREEN.to_string(),
            _ => short(screen).to_string(),
        }
    }

    /// Interactive elements of a screen that no recorded action used yet, in screen order.
    #[must_use]
    pub fn frontier_candidates(&self, screen_fingerprint: &str) -> Vec<ObservedElement> {
        let Some(node) = self.node(screen_fingerprint) else {
            return Vec::new();
        };
        let tried: Vec<&GraphEdge> = self
            .edges
            .iter()
            .filter(|edge| edge.from_screen == screen_fingerprint)
            .collect();
        let mut seen = BTreeSet::new();
        node.elements
            .iter()
            .filter(|el| el.interactive && !tried.iter().any(|edge| edge.targets(el)))
            .filter(|el| seen.insert(el.element_key.as_str()))
            .cloned()
            .collect()
    }

    /// A Mermaid `flowchart LR`. Unreliable edges are dotted.
    #[must_use]
    pub fn to_mermaid(&self) -> String {
        let mut screens: BTreeSet<&str> = self
            .nodes
            .iter()
            .map(|node| node.screen_fingerprint.as_str())
            .collect();
        for edge in &self.edges {
            screens.extend([edge.from_screen.as_str(), edge.to_screen.as_str()]);
        }
        let ids: BTreeMap<&str, String> = screens
            .into_iter()
            .enumerate()
            .map(|(index, screen)| (screen, format!("s{index}")))
            .collect();

        let mut out = String::from("flowchart LR\n");
        for (screen, id) in &ids {
            let title = mermaid_text(&self.title_of(screen));
            let _ = if *screen == LAUNCH_SCREEN {
                writeln!(out, "  {id}([\"{title}\"])")
            } else {
                writeln!(out, "  {id}[\"{title}\"]")
            };
        }
        let mut edges: Vec<&GraphEdge> = self.edges.iter().collect();
        edges.sort_by_key(|edge| edge.key());
        for edge in edges {
            let arrow = if edge.is_reliable() { "-->" } else { "-.->" };
            let _ = writeln!(
                out,
                "  {} {arrow}|\"{}\"| {}",
                ids[edge.from_screen.as_str()],
                mermaid_text(&edge.describe()),
                ids[edge.to_screen.as_str()],
            );
        }
        out
    }

    /// The topology as short plain text for a language model: at most about 400 tokens, most visited
    /// screens first.
    #[must_use]
    pub fn to_agent_summary(&self) -> String {
        let mut nodes: Vec<&ScreenNode> = self.nodes.iter().collect();
        nodes.sort_by(|a, b| {
            b.visit_count
                .cmp(&a.visit_count)
                .then_with(|| a.screen_fingerprint.cmp(&b.screen_fingerprint))
        });
        let frontiers: Vec<Vec<ObservedElement>> = nodes
            .iter()
            .map(|node| self.frontier_candidates(&node.screen_fingerprint))
            .collect();

        let mut out = format!(
            "{}/{}: {} screens, {} edges, {} untested\n",
            clip(&self.app_id, 60),
            clip(&self.platform, 12),
            nodes.len(),
            self.edges.len(),
            frontiers.iter().map(Vec::len).sum::<usize>(),
        );
        let launches = self.summary_edges(LAUNCH_SCREEN);
        if !launches.is_empty() {
            let _ = writeln!(out, "launch: {launches}");
        }
        for (index, (node, frontier)) in nodes.iter().zip(&frontiers).enumerate() {
            let mut line = format!(
                "[{}] {} x{}",
                short(&node.screen_fingerprint),
                clip(&self.title_of(&node.screen_fingerprint), 24),
                node.visit_count
            );
            let edges = self.summary_edges(&node.screen_fingerprint);
            if !edges.is_empty() {
                let _ = write!(line, " | {edges}");
            }
            if !frontier.is_empty() {
                let names: Vec<String> = frontier
                    .iter()
                    .take(MAX_SUMMARY_FRONTIER_PER_SCREEN)
                    .map(|el| clip(first_non_empty(&[&el.label, &el.id, &el.role]), 18))
                    .collect();
                let _ = write!(line, " | untested {}: {}", frontier.len(), names.join(", "));
            }
            // Leaves room for the closing line.
            if out.chars().count() + line.chars().count() > MAX_SUMMARY_CHARS - 24 {
                let _ = writeln!(out, "+{} more screens", nodes.len() - index);
                break;
            }
            out.push_str(&line);
            out.push('\n');
        }
        out
    }

    fn summary_edges(&self, screen: &str) -> String {
        let mut edges: Vec<&GraphEdge> = self
            .edges
            .iter()
            .filter(|edge| edge.from_screen == screen)
            .collect();
        edges.sort_by(|a, b| {
            b.success_count
                .cmp(&a.success_count)
                .then_with(|| a.key().cmp(&b.key()))
        });
        let mut parts: Vec<String> = edges
            .iter()
            .take(MAX_SUMMARY_EDGES_PER_SCREEN)
            .map(|edge| {
                let action = if edge.action_kind == GraphActionKind::Launch {
                    String::new()
                } else {
                    clip(&edge.describe(), 22)
                };
                let mark = if edge.is_reliable() { "" } else { "!" };
                format!("{action}>{}{mark}", short(&edge.to_screen))
            })
            .collect();
        if edges.len() > parts.len() {
            parts.push(format!("+{}", edges.len() - parts.len()));
        }
        parts.join("; ")
    }
}

/// What changed from `baseline` to `current`. Every list has a stable order.
#[must_use]
pub fn diff_graphs(baseline: &UiTransitionGraph, current: &UiTransitionGraph) -> GraphDiff {
    let only_in = |a: &UiTransitionGraph, b: &UiTransitionGraph| {
        let mut nodes: Vec<ScreenNode> = a
            .nodes
            .iter()
            .filter(|node| b.node(&node.screen_fingerprint).is_none())
            .cloned()
            .collect();
        nodes.sort_by(|a, b| a.screen_fingerprint.cmp(&b.screen_fingerprint));
        nodes
    };
    let by_key = |graph: &'_ UiTransitionGraph| -> BTreeMap<_, GraphEdge> {
        graph
            .edges
            .iter()
            .map(|edge| {
                let (from, to, kind, selector) = edge.key();
                (
                    (from.to_string(), to.to_string(), kind, selector.to_string()),
                    edge.clone(),
                )
            })
            .collect()
    };
    let (before, after) = (by_key(baseline), by_key(current));
    GraphDiff {
        added_screens: only_in(current, baseline),
        missing_screens: only_in(baseline, current),
        broken_edges: before
            .iter()
            // An edge that did not work before cannot break.
            .filter(|(_, edge)| edge.is_reliable())
            .filter_map(|(key, edge)| {
                let (reason, edge) = match after.get(key) {
                    None => (BrokenEdgeReason::Missing, edge),
                    Some(now) if !now.is_reliable() => (BrokenEdgeReason::Failing, now),
                    Some(_) => return None,
                };
                Some(BrokenEdge {
                    reason,
                    edge: edge.clone(),
                })
            })
            .collect(),
        new_edges: after
            .into_iter()
            .filter(|(key, _)| !before.contains_key(key))
            .map(|(_, edge)| edge)
            .collect(),
    }
}

fn short(fingerprint: &str) -> &str {
    fingerprint.get(..SHORT_FINGERPRINT).unwrap_or(fingerprint)
}

fn first_non_empty<'a>(texts: &[&'a str]) -> &'a str {
    texts
        .iter()
        .copied()
        .find(|text| !text.is_empty())
        .unwrap_or_default()
}

/// One line of at most `max` characters.
fn clip(text: &str, max: usize) -> String {
    let line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if line.chars().count() <= max {
        return line;
    }
    let mut out: String = line.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// `text` for a quoted Mermaid label. Mermaid reads `#name;` and `#code;` as entities.
fn mermaid_text(text: &str) -> String {
    let mut out = String::new();
    for c in clip(text, 48).chars() {
        match c {
            '"' => out.push_str("#quot;"),
            '#' | '&' | '<' | '>' | '`' | '|' | ';' | '\\' | '[' | ']' | '{' | '}' => {
                let _ = write!(out, "#{};", u32::from(c));
            }
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}
