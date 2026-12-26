//! The exploration loop: look, choose, act, remember; then write the flow and verify it.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::Arc;
use std::time::{Duration, Instant};

use deja_core::{
    GraphActionKind, MAX_OBSERVED_ELEMENTS, ObservationSource, UiTransitionGraph,
    find_flow_references, find_flow_strings, holds_forbidden_value, normalize_volatile_text,
    redact_combined, trim_es_whitespace,
};
use deja_flow::{
    CancellationToken, DriverCapability, DriverError, FailedStepReport, FlowExecutionConfig,
    FlowExecutor, GraphObservations, ObservationContext, ObservedScreen, PlatformDriver,
    ScreenTexts, StepObservation, StepObservationLog, UiHierarchy, UiNode, UiPoint, UiSize,
    count_assertions_in_flow_yaml, find_element, graph_observations, literal_pattern,
    live_controls, observe_screen, parse_flow, redacted_line, static_texts,
    validate_flow_app_id_confinement,
};
use deja_store::{SqliteWalkStore, now_iso8601};
use serde::Serialize;
use thiserror::Error;
use tracing::debug;

use crate::ocr::{OcrError, OcrFallback, OcrScreenError, is_opaque, point_spec};
use crate::{ChooseContext, Chooser, ChooserError, ExploreAction, HistoryEntry};

pub const DEFAULT_MAX_STEPS: usize = 15;
pub const MAX_STEPS_LIMIT: usize = 500;

/// The exploration ends when this many actions in a row change nothing, or when it wants to do the
/// same thing in the same state for this many times.
const MAX_REPEATS: u32 = 3;
const MAX_INPUT_CHARS: usize = 500;
const MAX_NOTE_CHARS: usize = 200;
/// Polls until two in a row show the same screen. A screen that never settles is used as it is.
const SETTLE_POLLS: usize = 12;
/// Polls that must show a tree without any names before its pixels are read. An app that starts has one
/// for a moment, too.
const OPAQUE_POLLS: usize = 3;
/// Screenshots read for one look, at most. Something always moves in a game.
const MAX_PIXEL_READS: usize = 3;
/// Time limit for one action, which is a flow of its own.
const ACTION_TIMEOUT: Duration = Duration::from_secs(60);

/// What to explore and how.
#[derive(Debug, Clone)]
pub struct ExploreOptions {
    pub goal: String,
    pub app_id: String,
    /// Lowercase SHA-256 of the build the graph is recorded for.
    pub build_fingerprint: String,
    /// Actions to take at most, `1..=`[`MAX_STEPS_LIMIT`].
    pub max_steps: usize,
    /// Different screens that the way to the goal may lead through.
    pub max_depth: Option<usize>,
    /// Workspace, variables, redactors, and step timeouts, as for running a flow.
    pub flow: FlowExecutionConfig,
    /// Fixture credentials and secrets that no written flow may hold, also not encoded.
    pub forbidden_values: Vec<String>,
    pub verification_timeout: Duration,
    /// Time between two looks at a screen that is still moving.
    pub settle_interval: Duration,
    /// Reads text from screenshots while the accessibility tree is empty or unreadable. `None` never does.
    pub ocr: Option<OcrFallback>,
}

/// Why an exploration ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum StopReason {
    /// The chooser asserted the goal.
    Done,
    MaxSteps,
    MaxDepth,
    /// The app did not get anywhere anymore.
    Loop,
    NothingLeft,
    ModelFailed,
    LaunchFailed,
}

/// One action of an exploration, redacted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExploreStep {
    /// Title of the screen it was done on.
    pub screen: String,
    pub screen_fingerprint: String,
    #[serde(flatten)]
    pub action: ExploreAction,
    pub ok: bool,
    /// Where the screen of this action was read from.
    pub source: ObservationSource,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub note: String,
}

/// Result of [`explore_goal`]. All text is redacted.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExploreReport {
    pub goal: String,
    /// The written flow reached its assertion again on its own, from a clean state.
    pub passed: bool,
    pub stop_reason: StopReason,
    pub chooser: String,
    pub model_calls: u64,
    pub steps: Vec<ExploreStep>,
    /// The flow, also if its verification failed. `None` if the goal was not reached.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub yaml: Option<String>,
    pub assertions: u64,
    /// Screens that the graph did not know before.
    pub new_screens: usize,
    pub exploration_duration_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verification_duration_ms: Option<u64>,
    /// Where the verification failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failed_step: Option<FailedStepReport>,
    pub errors: Vec<String>,
}

#[derive(Debug, Error)]
pub enum ExploreError {
    #[error("invalid exploration: {0}")]
    InvalidOptions(String),
    /// Names neither value nor step: redaction does not know encoded values.
    #[error(
        "the written flow would contain a configured fixture credential or secret value, so it was discarded"
    )]
    ForbiddenValue,
    #[error("the OCR fallback failed: {0}")]
    Ocr(OcrError),
    #[error("exploration cancelled")]
    Cancelled,
    #[error(transparent)]
    Driver(DriverError),
}

impl From<DriverError> for ExploreError {
    fn from(err: DriverError) -> Self {
        match err {
            DriverError::Cancelled => Self::Cancelled,
            err => Self::Driver(err),
        }
    }
}

impl From<OcrScreenError> for ExploreError {
    fn from(err: OcrScreenError) -> Self {
        match err {
            OcrScreenError::Driver(err) => err.into(),
            OcrScreenError::Ocr(err) => Self::Ocr(err),
        }
    }
}

/// The app at one moment.
struct Shot {
    hierarchy: Arc<UiHierarchy>,
    screen: ObservedScreen,
    texts: Vec<String>,
    /// The names of all elements, for the many lookups of one step.
    names: ScreenTexts,
    /// Changes with anything on the screen, also with what was typed or selected.
    state: String,
    source: ObservationSource,
    /// `false` if the driver could not read a tree at all.
    tree_is_readable: bool,
}

/// An action as flow steps.
struct Plan {
    yaml: String,
    /// The part of `yaml` left to run after a tap on something that only pixels show.
    after_tap: Option<(UiPoint, String)>,
    /// `None` for an assertion, which leads nowhere.
    kind: Option<GraphActionKind>,
    target: Option<UiNode>,
}

/// A passed action on the way to the goal.
#[derive(Clone)]
struct TrailStep {
    yaml: String,
    /// The state it started in.
    state: String,
    screen: String,
    /// Going back to an earlier state does not undo an assertion or typed text.
    keep: bool,
}

struct Explorer<'a> {
    driver: &'a dyn PlatformDriver,
    graph: &'a mut UiTransitionGraph,
    store: Option<&'a SqliteWalkStore>,
    options: &'a ExploreOptions,
    cancel: &'a CancellationToken,
    new_screens: usize,
    /// Size of the screen, from the last tree that had it.
    viewport: Option<UiSize>,
}

/// Explores the app on `driver` for a way to `options.goal`.
///
/// Adds everything it sees to `graph`, and to `store` if there is one. Both start with what earlier
/// runs learned. Persisting the flow is up to the caller, and only for a report that `passed`.
pub async fn explore_goal(
    driver: &dyn PlatformDriver,
    chooser: &dyn Chooser,
    graph: &mut UiTransitionGraph,
    store: Option<&SqliteWalkStore>,
    options: &ExploreOptions,
    cancel: &CancellationToken,
) -> Result<ExploreReport, ExploreError> {
    if trim_es_whitespace(&options.goal).is_empty() {
        return Err(ExploreError::InvalidOptions("the goal is empty".into()));
    }
    if !(1..=MAX_STEPS_LIMIT).contains(&options.max_steps) {
        return Err(ExploreError::InvalidOptions(format!(
            "max steps must be between 1 and {MAX_STEPS_LIMIT}"
        )));
    }
    let mut explorer = Explorer {
        driver,
        graph,
        store,
        options,
        cancel,
        new_screens: 0,
        viewport: None,
    };
    // Earlier runs may not have known every secret of this one, and choosers see the graph.
    let known = std::mem::replace(explorer.graph, UiTransitionGraph::new("", ""));
    *explorer.graph = known.redacted(&|text| explorer.redact(text));
    explorer.run(chooser).await
}

/// `text` as a YAML string. JSON strings are YAML strings.
fn quoted(text: &str) -> String {
    serde_json::Value::from(text).to_string()
}

/// Undoes [`literal_pattern`].
fn without_escapes(pattern: &str) -> String {
    let mut chars = pattern.chars();
    let mut out = String::with_capacity(pattern.len());
    while let Some(c) = chars.next() {
        out.extend(if c == '\\' { chars.next() } else { Some(c) });
    }
    out
}

impl Explorer<'_> {
    fn redact(&self, text: &str) -> String {
        redact_combined(
            &self.options.flow.redactor,
            &self.options.flow.provider_redactor,
            text,
        )
    }

    fn redacted_line(&self, text: &str, max: usize) -> String {
        redacted_line(text, max, &|text| self.redact(text))
    }

    /// Whether `text` holds nothing that has to stay out of flows and prompts, also not in pieces on
    /// several lines.
    fn is_public(&self, text: &str) -> bool {
        let line = text.split_whitespace().collect::<Vec<_>>().join(" ");
        self.redact(text) == text && self.redact(&line) == line
    }

    async fn run(&mut self, chooser: &dyn Chooser) -> Result<ExploreReport, ExploreError> {
        let started = Instant::now();
        let goal = self.redacted_line(&self.options.goal, 500);
        let mut report = ExploreReport {
            goal: goal.clone(),
            passed: false,
            stop_reason: StopReason::MaxSteps,
            chooser: chooser.name().to_string(),
            model_calls: 0,
            steps: Vec::new(),
            yaml: None,
            assertions: 0,
            new_screens: 0,
            exploration_duration_ms: 0,
            verification_duration_ms: None,
            failed_step: None,
            errors: Vec::new(),
        };

        let calls_before = chooser.model_calls();
        let trails = self.explore(chooser, &goal, &mut report).await?;
        report.model_calls = chooser.model_calls() - calls_before;
        report.exploration_duration_ms = started.elapsed().as_millis() as u64;

        for trail in &trails {
            let yaml = self.write_flow(&goal, trail);
            if self.holds_forbidden(&yaml) {
                return Err(ExploreError::ForbiddenValue);
            }
            if let Err(reason) = self.check_flow(&yaml) {
                report.errors.push(self.redact(&reason));
                continue;
            }
            self.verify(yaml, &mut report).await?;
            if report.passed {
                report.errors.clear();
                break;
            }
        }
        report.new_screens = self.new_screens;
        Ok(report)
    }

    /// The ways to the goal worth verifying, best first. Empty if the goal was not reached.
    async fn explore(
        &mut self,
        chooser: &dyn Chooser,
        goal: &str,
        report: &mut ExploreReport,
    ) -> Result<Vec<Vec<TrailStep>>, ExploreError> {
        self.driver.ensure_session(self.cancel).await?;
        let launch_started = Instant::now();
        if let Err(message) = self.act(&self.launch_step()).await? {
            report.stop_reason = StopReason::LaunchFailed;
            report.errors.push(message);
            return Ok(Vec::new());
        }
        let mut shot = self.look().await?;
        self.record(
            None,
            Some(&shot),
            GraphActionKind::Launch,
            None,
            launch_started.elapsed(),
        );

        let variables: Vec<String> = {
            let flow = &self.options.flow;
            let mut names: Vec<String> = flow
                .env
                .keys()
                .chain(flow.env_overrides.keys())
                .cloned()
                .collect();
            names.sort();
            names.dedup();
            names
        };
        let can_go_back = self
            .driver
            .capabilities()
            .supports(DriverCapability::SystemBack);

        let mut history: Vec<HistoryEntry> = Vec::new();
        let mut trail: Vec<TrailStep> = Vec::new();
        let mut all_steps: Vec<TrailStep> = Vec::new();
        // The last screen that was a different one.
        let mut previous: Option<Shot> = None;
        let mut unchanged = 0;
        let mut done_before: HashMap<(String, ExploreAction), u32> = HashMap::new();

        // One more round after the last action: if that was a passed assertion, `Done` can still follow.
        for step in 0..=self.options.max_steps {
            let is_asserted = history.last().is_some_and(|last: &HistoryEntry| {
                last.ok && matches!(last.action, ExploreAction::AssertVisible { .. })
            });
            let is_over = step == self.options.max_steps;
            if is_over && !is_asserted {
                break;
            }
            let screen = self.usable_screen(&shot);
            let context = ChooseContext {
                goal,
                screen: &screen,
                texts: &shot.texts,
                graph: self.graph,
                history: &history,
                variables: &variables,
                can_go_back,
                steps_left: self.options.max_steps - step,
            };
            let choice = tokio::select! {
                biased;
                () = self.cancel.cancelled() => return Err(ExploreError::Cancelled),
                choice = chooser.choose(&context) => choice,
            };
            if is_over && !matches!(choice, Ok(ExploreAction::Done)) {
                break;
            }
            let action = match choice {
                Ok(action) => action,
                Err(ChooserError::NothingLeft) => {
                    report.stop_reason = StopReason::NothingLeft;
                    break;
                }
                Err(err @ ChooserError::InvalidAnswer(_)) => {
                    report.errors.push(self.redact(&err.to_string()));
                    unchanged += 1;
                    if unchanged >= MAX_REPEATS {
                        report.stop_reason = StopReason::Loop;
                        break;
                    }
                    continue;
                }
                Err(err) => {
                    report.stop_reason = StopReason::ModelFailed;
                    report.errors.push(self.redact(&err.to_string()));
                    break;
                }
            };

            if action == ExploreAction::Done && is_asserted {
                report.stop_reason = StopReason::Done;
                push_step(report, &shot, &action, true, "");
                // Leaving out detours can go wrong if the app keeps state that the screen does not
                // show, so the way as it was explored is the second choice.
                let is_shorter = trail.len() < all_steps.len();
                if let Some(proof) = self.arrival_proof(previous.as_ref(), &shot, &history) {
                    trail.push(proof.clone());
                    all_steps.push(proof);
                }
                let mut trails = vec![trail];
                if is_shorter {
                    trails.push(all_steps);
                }
                return Ok(trails);
            }

            let repeats = done_before
                .entry((shot.state.clone(), action.clone()))
                .or_default();
            *repeats += 1;
            if *repeats >= MAX_REPEATS {
                report.stop_reason = StopReason::Loop;
                push_step(report, &shot, &action, false, "repeated without effect");
                break;
            }

            let started = Instant::now();
            let (target, result) = match self.plan(&action, &shot) {
                Ok(plan) => {
                    let result = self.carry_out(&plan).await?;
                    (Some(plan), result)
                }
                Err(refusal) => (None, Err(refusal)),
            };
            let elapsed = started.elapsed();
            let next = match (&target, &result) {
                (Some(Plan { kind: Some(_), .. }), Ok(())) => Some(self.look().await?),
                _ => None,
            };
            if let Some(plan) = &target {
                if let Some(kind) = plan.kind {
                    self.record(
                        Some(&shot),
                        next.as_ref(),
                        kind,
                        plan.target.clone(),
                        elapsed,
                    );
                }
                if result.is_ok() {
                    let passed = TrailStep {
                        yaml: plan.yaml.clone(),
                        state: shot.state.clone(),
                        screen: shot.screen.fingerprint.clone(),
                        keep: matches!(
                            action,
                            ExploreAction::AssertVisible { .. } | ExploreAction::InputText { .. }
                        ),
                    };
                    drop_detour(&mut trail, &passed.state);
                    trail.push(passed.clone());
                    all_steps.push(passed);
                }
            }

            let changed = next.as_ref().is_some_and(|next| next.state != shot.state);
            let note = result
                .as_ref()
                .err()
                .map(String::as_str)
                .unwrap_or_default();
            push_step(report, &shot, &action, result.is_ok(), note);
            history.push(HistoryEntry {
                screen: shot.screen.fingerprint.clone(),
                target: target
                    .as_ref()
                    .and_then(|plan| plan.target.as_ref())
                    .map(|node| {
                        self.redact(&format!("{} {}", shot.names.name(node), node.identifier))
                    })
                    .unwrap_or_default(),
                ok: result.is_ok(),
                changed,
                note: note.to_string(),
                action,
            });
            // Typed text can be hidden from the tree, and an assertion is progress of its own.
            let is_progress = changed
                || history.last().is_some_and(|last| {
                    last.ok
                        && matches!(
                            last.action,
                            ExploreAction::AssertVisible { .. } | ExploreAction::InputText { .. }
                        )
                });
            if let Some(next) = next {
                let last = std::mem::replace(&mut shot, next);
                if last.screen.fingerprint != shot.screen.fingerprint {
                    previous = Some(last);
                }
            }
            unchanged = if is_progress { 0 } else { unchanged + 1 };
            if unchanged >= MAX_REPEATS {
                report.stop_reason = StopReason::Loop;
                break;
            }
            if let Some(max_depth) = self.options.max_depth {
                let mut screens: Vec<&str> = trail.iter().map(|s| s.screen.as_str()).collect();
                screens.push(&shot.screen.fingerprint);
                screens.sort_unstable();
                screens.dedup();
                if screens.len() > max_depth {
                    report.stop_reason = StopReason::MaxDepth;
                    break;
                }
            }
        }
        Ok(Vec::new())
    }

    /// One more assertion if the last one also holds on the screen before, like `Settings` on a menu
    /// that has a `Settings` button. Without it, the flow would pass even if it got stuck there.
    fn arrival_proof(
        &self,
        previous: Option<&Shot>,
        shot: &Shot,
        history: &[HistoryEntry],
    ) -> Option<TrailStep> {
        let previous = previous?;
        let was_shown = |text: &str| previous.names.find(text).is_some();
        let ExploreAction::AssertVisible { text } = &history.last()?.action else {
            return None;
        };
        if !was_shown(text) {
            return None;
        }
        let labels = shot.screen.elements.iter().map(|el| &el.label);
        let action = shot
            .texts
            .iter()
            .chain(labels)
            // A number or a date will not be the same on the next run.
            .filter(|text| normalize_volatile_text(text) == text.to_lowercase())
            .filter(|text| !text.is_empty() && !was_shown(text))
            .map(|text| ExploreAction::AssertVisible { text: text.clone() })
            .find_map(|action| self.plan(&action, shot).ok())?;
        Some(TrailStep {
            yaml: action.yaml,
            state: shot.state.clone(),
            screen: shot.screen.fingerprint.clone(),
            keep: true,
        })
    }

    /// The screen as choosers see it: without controls that are disabled or named by a secret, and with
    /// keys that each mean one control.
    fn usable_screen(&self, shot: &Shot) -> ObservedScreen {
        let redact = |text: &str| self.redact(text);
        let mut screen = shot.screen.clone();
        screen.elements.retain(|el| !el.interactive);
        screen.elements.extend(
            live_controls(&shot.hierarchy, &redact)
                .into_iter()
                .filter(|(element, node)| {
                    node.enabled && self.selector(shot, node, &element.element_key).is_some()
                })
                .map(|(element, _)| element)
                .take(MAX_OBSERVED_ELEMENTS),
        );
        screen
    }

    /// Looks until the screen stops moving and shows something.
    async fn look(&mut self) -> Result<Shot, ExploreError> {
        let mut last: Option<Shot> = None;
        let mut opaque_polls = 0;
        let mut pixel_reads = 0;
        for poll in 0..SETTLE_POLLS {
            if poll > 0 {
                tokio::select! {
                    biased;
                    () = self.cancel.cancelled() => return Err(ExploreError::Cancelled),
                    () = tokio::time::sleep(self.options.settle_interval) => {}
                }
            }
            let is_last_poll = poll + 1 == SETTLE_POLLS;
            let has_ocr = self.options.ocr.is_some();
            let captured = self
                .driver
                .hierarchy(&self.options.app_id, false, None, self.cancel)
                .await;
            let mut is_early = false;
            let (hierarchy, tree_is_readable) = match captured {
                Ok(tree) => {
                    self.viewport = tree.viewport.filter(|v| v.is_positive()).or(self.viewport);
                    if has_ocr && is_opaque(&tree) {
                        opaque_polls += 1;
                        is_early = opaque_polls < OPAQUE_POLLS;
                    } else {
                        opaque_polls = 0;
                    }
                    if opaque_polls >= OPAQUE_POLLS {
                        pixel_reads += 1;
                        let pixels = self.read_pixels().await?;
                        // Without any text, the tree is as good.
                        let is_blank = pixels.nodes.is_empty();
                        (if is_blank { tree } else { pixels }, true)
                    } else {
                        (tree, true)
                    }
                }
                Err(DriverError::Transport {
                    transient: true, ..
                }) if !is_last_poll => continue,
                Err(err) if has_ocr && err.is_unreadable_tree() => {
                    debug!(error = %self.redact(&err.to_string()), "reading the screenshot instead");
                    pixel_reads += 1;
                    (self.read_pixels().await?, false)
                }
                Err(err) => return Err(err.into()),
            };
            let shot = self.shot(hierarchy, tree_is_readable);
            let is_settled = last.as_ref().is_some_and(|last| {
                last.state == shot.state
                    && !(last.screen.elements.is_empty() && last.texts.is_empty())
            });
            last = Some(shot);
            if !is_early && (is_settled || pixel_reads >= MAX_PIXEL_READS) {
                break;
            }
        }
        last.ok_or_else(|| {
            ExploreError::Driver(DriverError::SessionClosed(
                "the driver returned no screen".to_string(),
            ))
        })
    }

    /// What the screenshot says, redacted. Only call it with [`ExploreOptions::ocr`].
    async fn read_pixels(&mut self) -> Result<UiHierarchy, ExploreError> {
        if self.viewport.is_none() {
            self.viewport = self.driver.last_viewport(self.cancel).await.unwrap_or(None);
        }
        let Some(ocr) = &self.options.ocr else {
            return Ok(UiHierarchy::default());
        };
        let redact = |text: &str| self.redact(text);
        let app_id = &self.options.app_id;
        Ok(ocr
            .read_screen(self.driver, app_id, self.viewport, &redact, self.cancel)
            .await?)
    }

    fn shot(&self, hierarchy: UiHierarchy, tree_is_readable: bool) -> Shot {
        let redact = |text: &str| self.redact(text);
        let is_pixels = hierarchy.has_pixel_nodes() || !tree_is_readable;
        let state = if is_pixels {
            // The boxes are never the same twice.
            let texts: Vec<&str> = hierarchy.nodes.iter().map(|n| n.label.as_str()).collect();
            format!("pixels\n{}", texts.join("\n"))
        } else {
            hierarchy.hierarchy_hash_hex()
        };
        Shot {
            screen: observe_screen(&hierarchy, &redact),
            texts: static_texts(&hierarchy, &redact),
            names: ScreenTexts::of(&hierarchy, &redact),
            hierarchy: Arc::new(hierarchy),
            state,
            source: if is_pixels {
                ObservationSource::Pixels
            } else {
                ObservationSource::Tree
            },
            tree_is_readable,
        }
    }

    /// Does what `plan` says. The inner error is a failure of the app, redacted.
    async fn carry_out(&self, plan: &Plan) -> Result<Result<(), String>, ExploreError> {
        let Some((point, rest)) = &plan.after_tap else {
            return self.act(&plan.yaml).await;
        };
        // The executor would look at the tree first, which says nothing here.
        let tapped = self
            .driver
            .tap_point(&self.options.app_id, *point, self.cancel)
            .await;
        match tapped {
            Ok(()) if rest.is_empty() => Ok(Ok(())),
            Ok(()) => self.act(rest).await,
            Err(DriverError::Cancelled) => Err(ExploreError::Cancelled),
            Err(err) => Ok(Err(self.redacted_line(&err.to_string(), MAX_NOTE_CHARS))),
        }
    }

    fn launch_step(&self) -> String {
        if self
            .driver
            .capabilities()
            .supports(DriverCapability::ClearState)
        {
            "- launchApp:\n    clearState: true\n".to_string()
        } else {
            "- launchApp\n".to_string()
        }
    }

    fn header(&self) -> String {
        format!("appId: {}\n---\n", quoted(&self.options.app_id))
    }

    /// Runs `steps` like any flow. The inner error is a failure of the app, redacted.
    async fn act(&self, steps: &str) -> Result<Result<(), String>, ExploreError> {
        let config = FlowExecutionConfig {
            flow_timeout: Some(ACTION_TIMEOUT),
            // One exploration is many flows on the same page.
            continue_session: true,
            ..self.flow_config()
        };
        let outcome = FlowExecutor::new(config)
            .execute_yaml(
                self.driver,
                &format!("{}{steps}", self.header()),
                self.cancel,
            )
            .await;
        if self.cancel.is_cancelled() {
            return Err(ExploreError::Cancelled);
        }
        if outcome.passed {
            return Ok(Ok(()));
        }
        let message = outcome
            .failed_step
            .map_or_else(|| "failed".to_string(), |step| step.message);
        Ok(Err(self.redacted_line(&message, MAX_NOTE_CHARS)))
    }

    /// The configured way to run flows, without what belongs to flows from files.
    fn flow_config(&self) -> FlowExecutionConfig {
        FlowExecutionConfig {
            closure_snapshot: None,
            workspace_hooks: None,
            checkpoints: None,
            step_observations: None,
            capture_final_visible_context: false,
            ..self.options.flow.clone()
        }
    }

    /// A selector for `node`, which choosers know as `key`, as indented YAML lines. `None` if only a
    /// secret names it, or if other elements have the same id and only a secret tells them apart.
    fn selector(&self, shot: &Shot, node: &UiNode, key: &str) -> Option<String> {
        let usable = |text: &str| !text.trim().is_empty() && self.is_public(text);
        let with_text = key.contains("&text=") || shot.names.shares_id(node);
        let name = shot.names.name(node);
        let id = Some(node.identifier.as_str()).filter(|id| usable(id));
        let text = Some(name).filter(|text| usable(text));
        if with_text && text.is_none() && !name.trim().is_empty() {
            return None;
        }
        let mut out = String::new();
        if let Some(id) = id {
            let _ = writeln!(out, "    id: {}", quoted(&literal_pattern(id)));
        }
        if let Some(text) = text.filter(|_| with_text || id.is_none()) {
            let _ = writeln!(out, "    text: {}", quoted(&literal_pattern(text)));
        }
        (!out.is_empty()).then_some(out)
    }

    /// Turns `action` into flow steps, or says why it is not possible.
    fn plan(&self, action: &ExploreAction, shot: &Shot) -> Result<Plan, String> {
        let redact = |text: &str| self.redact(text);
        let tap = |key: &str| {
            let node = find_element(&shot.hierarchy, key, &redact)
                .ok_or("there is no such element on the screen, or more than one")?;
            if !node.enabled {
                return Err("the element is disabled");
            }
            let selector = self
                .selector(shot, node, key)
                .ok_or("the element has no name that a flow can use")?;
            if node.observation_source.is_pixels() {
                // Replay never matches text from pixels, so the flow gets the place.
                let screen = shot.hierarchy.effective_viewport();
                let point = point_spec(node.frame, screen, shot.tree_is_readable);
                let yaml = format!("- tapOn:\n    point: {}\n", quoted(&point));
                return Ok((yaml, node.clone(), Some(node.tap_point())));
            }
            Ok((format!("- tapOn:\n{selector}"), node.clone(), None))
        };
        Ok(match action {
            ExploreAction::TapOn { element } => {
                let (yaml, node, pixels) = tap(element)?;
                Plan {
                    yaml,
                    after_tap: pixels.map(|point| (point, String::new())),
                    kind: Some(GraphActionKind::Tap),
                    target: Some(node),
                }
            }
            ExploreAction::InputText { element, text } => {
                self.check_input(text)?;
                let (yaml, target, pixels) = match element {
                    Some(element) => {
                        let (yaml, node, pixels) = tap(element)?;
                        (yaml, Some(node), pixels)
                    }
                    None => (String::new(), None, None),
                };
                let input = format!("- inputText: {}\n", quoted(text));
                Plan {
                    yaml: format!("{yaml}{input}"),
                    after_tap: pixels.map(|point| (point, input)),
                    kind: Some(GraphActionKind::Input),
                    target,
                }
            }
            ExploreAction::Scroll => Plan {
                yaml: "- scroll\n".to_string(),
                after_tap: None,
                kind: Some(GraphActionKind::Scroll),
                target: None,
            },
            ExploreAction::Back => Plan {
                yaml: "- back\n".to_string(),
                after_tap: None,
                kind: Some(GraphActionKind::Back),
                target: None,
            },
            ExploreAction::AssertVisible { .. } if shot.source.is_pixels() => {
                return Err(
                    "this screen was only read from pixels, which a flow can tap but never assert; go to a screen whose texts the accessibility tree has"
                        .to_string(),
                );
            }
            ExploreAction::AssertVisible { text } => {
                let shown = shot
                    .names
                    .find(text)
                    .ok_or("there is no such text on the screen")?;
                if !self.is_public(shown) {
                    return Err("the text holds a secret".to_string());
                }
                Plan {
                    yaml: format!("- assertVisible: {}\n", quoted(&literal_pattern(shown))),
                    after_tap: None,
                    kind: None,
                    target: None,
                }
            }
            ExploreAction::Done => {
                return Err("assert a text that proves the goal right before done".to_string());
            }
        })
    }

    /// `text` comes from a model, so it must not run scripts: flows evaluate `${...}`.
    fn check_input(&self, text: &str) -> Result<(), String> {
        if text.is_empty() || text.chars().count() > MAX_INPUT_CHARS {
            return Err(format!(
                "the text must have 1 to {MAX_INPUT_CHARS} characters"
            ));
        }
        let mut rest = text;
        while let Some(start) = rest.find("${") {
            let name = rest[start + 2..].split('}').next().unwrap_or_default();
            let flow = &self.options.flow;
            if !flow.env.contains_key(name) && !flow.env_overrides.contains_key(name) {
                return Err("the text uses a variable that is not configured".to_string());
            }
            rest = &rest[start + 2 + name.len()..];
        }
        if !self.is_public(text) {
            return Err("the text holds a secret; use a variable".to_string());
        }
        Ok(())
    }

    /// Adds an action to the graph. `after` is `None` if it failed.
    fn record(
        &mut self,
        before: Option<&Shot>,
        after: Option<&Shot>,
        action_kind: GraphActionKind,
        target: Option<UiNode>,
        elapsed: Duration,
    ) {
        let observation = StepObservation {
            app_id: self.options.app_id.clone(),
            before: before.map(|shot| Arc::clone(&shot.hierarchy)),
            action_kind: Some(action_kind),
            gesture: None,
            selector: None,
            target,
            after: after.map(|shot| Arc::clone(&shot.hierarchy)),
            succeeded: after.is_some(),
            duration_ms: elapsed.as_millis() as u64,
        };
        let already_counted = before.map(|shot| shot.screen.fingerprint.as_str());
        self.add_to_graph(&[observation], already_counted);
    }

    fn add_to_graph(&mut self, steps: &[StepObservation], already_counted: Option<&str>) {
        let at = now_iso8601();
        let context = ObservationContext {
            platform: self.driver.platform(),
            build_fingerprint: &self.options.build_fingerprint,
            at: &at,
        };
        let GraphObservations { mut screens, edges } =
            graph_observations(steps, context, &|text| self.redact(text));
        if screens
            .first()
            .is_some_and(|first| Some(first.screen_fingerprint.as_str()) == already_counted)
        {
            screens.remove(0);
        }
        for screen in &screens {
            self.new_screens += usize::from(self.graph.node(&screen.screen_fingerprint).is_none());
            self.graph.observe_screen(screen);
        }
        for seen in &edges {
            self.graph
                .observe_edge(&seen.edge, seen.succeeded, seen.duration_ms);
        }
        if let Some(store) = self.store
            && let Err(err) = store.record_graph_observations(&screens, &edges)
        {
            debug!(error = %self.redact(&err.to_string()), "could not save the UI graph");
        }
    }

    fn write_flow(&self, goal: &str, trail: &[TrailStep]) -> String {
        let mut yaml = format!("# Goal: {goal}\n{}{}", self.header(), self.launch_step());
        for step in trail {
            yaml.push_str(&step.yaml);
        }
        yaml
    }

    /// Whether `yaml` holds a forbidden value in any spelling. Selectors are patterns, so their escapes
    /// (`shopper%40example\.com`) have to go before an encoded value shows.
    fn holds_forbidden(&self, yaml: &str) -> bool {
        let values = &self.options.forbidden_values;
        holds_forbidden_value(yaml, values)
            || find_flow_strings(yaml)
                .unwrap_or_default()
                .iter()
                .any(|text| holds_forbidden_value(&without_escapes(text), values))
    }

    /// The checks every remembered flow has to pass, and that it is on its own and asserts something.
    fn check_flow(&self, yaml: &str) -> Result<(), String> {
        let flow = parse_flow(yaml).map_err(|err| err.to_string())?;
        validate_flow_app_id_confinement(&flow, &self.options.app_id, &self.options.flow.env)?;
        if !find_flow_references(yaml)
            .map_err(|err| err.to_string())?
            .is_empty()
        {
            return Err("the written flow refers to other files".to_string());
        }
        if count_assertions_in_flow_yaml(yaml).map_err(|err| err.to_string())? == 0 {
            return Err("the written flow asserts nothing".to_string());
        }
        Ok(())
    }

    /// Runs the written flow on its own, starting with a clean launch.
    async fn verify(
        &mut self,
        yaml: String,
        report: &mut ExploreReport,
    ) -> Result<(), ExploreError> {
        let log = StepObservationLog::default();
        let config = FlowExecutionConfig {
            flow_timeout: Some(self.options.verification_timeout),
            step_observations: Some(log.clone()),
            ..self.flow_config()
        };
        let outcome = FlowExecutor::new(config)
            .execute_yaml(self.driver, &yaml, self.cancel)
            .await;
        if self.cancel.is_cancelled() {
            return Err(ExploreError::Cancelled);
        }
        self.add_to_graph(&log.take(), None);
        report.passed = outcome.passed && outcome.assertions_executed > 0;
        report.assertions = outcome.assertions_executed;
        report.yaml = Some(yaml);
        report.verification_duration_ms =
            Some(report.verification_duration_ms.unwrap_or_default() + outcome.duration_ms);
        report.failed_step = outcome.failed_step.as_ref().map(|step| step.to_report());
        if let Some(step) = &outcome.failed_step {
            report.errors.push(self.redact(&format!(
                "the written flow failed its verification at `{}`: {}",
                step.command, step.message
            )));
        }
        Ok(())
    }
}

/// Removes what led from `state` back to `state`, unless it asserted or typed something.
fn drop_detour(trail: &mut Vec<TrailStep>, state: &str) {
    let start = (0..trail.len())
        .find(|&index| trail[index].state == state && !trail[index..].iter().any(|step| step.keep));
    if let Some(start) = start {
        trail.truncate(start);
    }
}

fn push_step(
    report: &mut ExploreReport,
    shot: &Shot,
    action: &ExploreAction,
    ok: bool,
    note: &str,
) {
    report.steps.push(ExploreStep {
        screen: shot.screen.title.clone(),
        screen_fingerprint: shot.screen.fingerprint.clone(),
        action: action.clone(),
        ok,
        source: shot.source,
        note: note.to_string(),
    });
}
