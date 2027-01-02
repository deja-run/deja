//! `maestro/v1` flow execution engine ([`FlowExecutor`]), scoped [`EnvStack`] interpolation,
//! workspace-confined subflow/media/screenshot path resolution, lifecycle hooks, and telemetry.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::future::Future;
use std::hash::{Hash, Hasher};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use deja_core::audit::{AuditCategories, SnapshotAudit, SnapshotAuditor};
use deja_core::screenshot_file_path;
use deja_core::{
    LaunchArgumentValue, MAX_DEPTH, MAX_FILE_BYTES, MAX_MEDIA_BYTES, ProviderKeyRedactor, Redactor,
    StepTraceError, StepTraceRecord, StepTraceStatus, TraceHierarchy, TraceTapPoint, WalkFailure,
    create_redactor, provider_key_redactor, redact_combined,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::audit::ScreenAudit;
use crate::backoff::{PollSchedule, SettleTracker};
use crate::capabilities::{DriverCapability, VisibleContext};
use crate::checkpoint::{
    ActiveCheckpoint, ActivePhase, AttemptAbort, AttemptInfo, AttemptMode, CheckpointReport,
    CheckpointSettings, CheckpointStatus, CheckpointStore, KeyInputs, Lookup, PrefixAudit,
    STATE_DIR, ScreenMatch, checkpoint_key, clear_state_covers_credentials, collect_subflow_paths,
    find_conditional_step, header_target, launch_subflow_path, match_prefix, ready_manifest,
    relaunch_steps, screen_signature, snapshot_subflow_files,
};
use crate::classifier::{
    ClassificationInput, FailedStepContext, FailureClassifier, StepFailureKind, StepSource,
};
use crate::driver::{
    ActAction, ActPayload, DeviceOrientation, DriverError, GeoPoint, KeyPress, LaunchOptions,
    OpenLinkOptions, PlatformDriver, SwipeParams, UiHierarchy, UiNode, UiPoint, UiSize,
    WaitSelectorRequest, is_valid_hex_hash,
};
use crate::js::{
    DEFAULT_SCRIPT_TIMEOUT, NoScriptHttp, RuntimeSecrets, ScriptError, ScriptFiles,
    ScriptHttpClient, ScriptInput, ScriptRuntime, ScriptValue,
};
use crate::observe::{StepObservationLog, StepRecorder};
use crate::parser::{
    AppTargetStep, AssertNotVisibleStep, AssertScreenshotStep, AssertTrueStep, AssertVisibleStep,
    Condition, CopyTextFromStep, DEFAULT_MAX_DIFF_PERCENT, EraseTextStep, EvalScriptStep,
    ExtendedWaitUntilStep, FlowParseError, FlowStep, InputRandomStep, InputTextStep, LaunchAppStep,
    OpenBrowserStep, OpenLinkStep, ParsedFlow, PressKeyStep, RepeatStep, RetryStep, RunFlowStep,
    RunFlowTarget, RunScriptStep, ScrollDirection, ScrollUntilVisibleStep, SetClipboardStep,
    SetLocationStep, SetOrientationStep, StepLines, SwipeStep, TakeScreenshotStep, TapStep,
    TravelStep, WaitForAnimationToEndStep, parse_flow, split_key_chord,
};
use crate::random::Random;
use crate::selector::{
    self, CompiledSelector, Selector, SelectorError, build_visible_context,
    build_visible_context_for_target,
};
use crate::staging::{StagingDir, create_private_file};
use crate::template::{Segment, has_expression, segments};
use crate::timing::{RunTimingBreakdown, StepTiming};
use crate::trace::{
    ActiveStepTrace, CAPTURE_TIMEOUT, StepScreen, StepTrace, StepTraceSink, capture,
    summarize_hierarchy,
};
use crate::visual_diff::{Comparison, DEFAULT_PIXEL_TOLERANCE, PixelDiff, Pixels};
use crate::workspace_config::WorkspaceHooks;

/// Maximum byte length produced by a single `${VAR}` interpolation pass (64 KiB).
pub const MAX_INTERPOLATED_BYTES: usize = 64 * 1024;

/// Maximum iterations allowed for a `repeat` loop (`times` or `while`).
pub const MAX_REPEAT_ITERATIONS: usize = 1_000;

/// Maximum retries allowed for a `retry` block (`maxRetries`).
pub const MAX_RETRIES: usize = 20;

/// Maximum nested `runFlow` / `retry` file depth (matches `deja_core::MAX_DEPTH`).
pub const MAX_FLOW_DEPTH: usize = MAX_DEPTH;

/// Default timeout for selector resolution on actions and assertions.
pub const DEFAULT_STEP_TIMEOUT: Duration = Duration::from_secs(5);

/// Default timeout for `waitForAnimationToEnd`.
pub const DEFAULT_ANIMATION_TIMEOUT: Duration = Duration::from_secs(5);

/// Default hold-before-lift duration in milliseconds for `scrollUntilVisible` on drivers
/// advertising [`DriverCapability::HoldScroll`].
pub const DEFAULT_HOLD_SCROLL_MS: u64 = 150;

/// Default number of consecutive identical non-truncated hierarchy polls before a missing
/// action selector (`tapOn`/`longPressOn`/`doubleTapOn`) fails fast.
pub const DEFAULT_ACTION_FAIL_FAST_SETTLE_POLLS: usize = 3;

/// Default minimum time a missing action selector keeps polling before settled fail-fast may
/// end the wait (DEJA-88): `Duration::MAX`, so a target that has never appeared waits the full
/// step timeout, like Maestro. Late elements such as an iOS tab bar right after `launchApp` can
/// enter the accessibility tree long after the screen already looks static. Callers that prefer
/// early failure on a static screen set a finite value (`DEJA_ACTION_FAIL_FAST_MIN_WAIT_MS`).
pub const DEFAULT_ACTION_FAIL_FAST_MIN_WAIT: Duration = Duration::MAX;

/// Default bound on the pre-tap settle wait for selector taps (DEJA-98). Once a tap target is
/// found, the executor waits until two consecutive non-truncated hierarchy hashes match (or this
/// timeout passes) and taps the target's frame from the settled screen, like Maestro's
/// settle-before-tap. A tap dispatched mid-transition (right after `launchApp`, or while a
/// dialog animates in) can land without effect, e.g. a text field that never gains keyboard
/// focus. A screen that never settles still gets its tap at the last seen position.
pub const DEFAULT_TAP_SETTLE_TIMEOUT: Duration = Duration::from_secs(3);

/// How long a hierarchy capture already in flight at the tap settle deadline may still run, when the
/// driver allows dropping it ([`PlatformDriver::can_drop_hierarchy_capture`]).
const TAP_SETTLE_CAPTURE_GRACE: Duration = Duration::from_secs(2);

/// How often a trace retakes the screenshot of a gesture whose target moved meanwhile.
const MAX_GESTURE_CAPTURES: usize = 2;

/// The point a selector tap dispatches to: the selector's relative `point` inside the target's
/// full frame when given, otherwise the target's visible center.
fn tap_dispatch_point(selector: &Selector, node: &UiNode) -> UiPoint {
    if let Some(rel_point) = selector.point {
        let offset = rel_point.resolve(UiSize::new(node.frame.width, node.frame.height));
        UiPoint::new(node.frame.x + offset.x, node.frame.y + offset.y)
    } else {
        node.tap_point()
    }
}

/// Errors emitted internally during interpolation, confinement, or execution limits.
#[derive(Debug, Error)]
pub enum FlowExecutionError {
    #[error("interpolated string exceeds maximum size of {limit} bytes")]
    InterpolationLimitExceeded { limit: usize },

    #[error("path confinement violation: {0}")]
    PathConfinement(String),

    #[error("execution limit exceeded: {0}")]
    LimitExceeded(String),

    #[error("script failed: {0}")]
    Script(String),

    #[error("flow execution cancelled")]
    Cancelled,

    #[error(transparent)]
    Parse(#[from] FlowParseError),

    #[error(transparent)]
    Driver(#[from] DriverError),
}

impl From<ScriptError> for FlowExecutionError {
    fn from(error: ScriptError) -> Self {
        match error {
            ScriptError::Failed(message) => Self::Script(message),
            ScriptError::Limit(message) => Self::LimitExceeded(message),
            ScriptError::Cancelled => Self::Cancelled,
        }
    }
}

impl FlowExecutionError {
    fn step_failure_kind(&self) -> StepFailureKind {
        match self {
            Self::InterpolationLimitExceeded { .. } | Self::LimitExceeded(_) => {
                StepFailureKind::LimitExceeded
            }
            Self::Script(_) => StepFailureKind::ScriptError,
            Self::Cancelled => StepFailureKind::Cancelled,
            Self::PathConfinement(_) | Self::Parse(_) => StepFailureKind::ParseOrConfinement,
            Self::Driver(_) => StepFailureKind::Transport,
        }
    }
}

/// Whether `optional: true` may ignore a failure. The others mean that the flow cannot run properly.
fn is_ignorable(kind: StepFailureKind) -> bool {
    !matches!(
        kind,
        StepFailureKind::Cancelled
            | StepFailureKind::ParseOrConfinement
            | StepFailureKind::UnsupportedCapability
            | StepFailureKind::LimitExceeded
            | StepFailureKind::AppCrash
    )
}

/// Scoped environment variable stack supporting single-pass, non-recursive `${VAR}` interpolation.
///
/// Child frames pushed for `runFlow`/`retry` are popped on exit so child variables never leak
/// back into the parent scope. Clones share the frames.
#[derive(Debug, Clone, Default)]
pub struct EnvStack {
    frames: Vec<Arc<EnvFrame>>,
    /// Shadow every frame, whatever is pushed later.
    overrides: Arc<EnvFrame>,
}

/// Names and values that an [`EnvSnapshot`] can share.
type EnvFrame = BTreeMap<Arc<str>, Arc<str>>;

fn env_frame(vars: BTreeMap<String, String>) -> Arc<EnvFrame> {
    let shared = |(name, value): (String, String)| (name.into(), value.into());
    Arc::new(vars.into_iter().map(shared).collect())
}

impl EnvStack {
    pub fn new(base: BTreeMap<String, String>) -> Self {
        Self::with_overrides(base, BTreeMap::new())
    }

    /// A stack whose `overrides` (command-line `-e KEY=VAL`) win over `base` and every pushed frame.
    pub fn with_overrides(
        base: BTreeMap<String, String>,
        overrides: BTreeMap<String, String>,
    ) -> Self {
        Self {
            frames: vec![env_frame(base)],
            overrides: env_frame(overrides),
        }
    }

    pub fn push(&mut self, frame: BTreeMap<String, String>) {
        self.frames.push(env_frame(frame));
    }

    /// Removes the frame that was pushed last.
    pub fn pop(&mut self) {
        self.frames.pop();
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.shared(key).map(|value| &**value)
    }

    fn shared(&self, key: &str) -> Option<&Arc<str>> {
        self.overrides
            .get(key)
            .or_else(|| self.frames.iter().rev().find_map(|frame| frame.get(key)))
    }

    /// Flattens the stack into a single map (innermost frames shadow outer frames).
    pub fn merged(&self) -> BTreeMap<String, String> {
        visible(self.frames.iter().chain([&self.overrides]))
            .into_iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect()
    }

    /// The variables that are visible now, as a key for sets and maps.
    pub(crate) fn snapshot(&self) -> EnvSnapshot {
        let base = self.frames.first().cloned().unwrap_or_default();
        let changed = visible(self.frames.iter().skip(1).chain([&self.overrides]))
            .into_iter()
            .filter(|(name, value)| base.get(*name) != Some(*value))
            .map(|(name, value)| (Arc::clone(name), Arc::clone(value)))
            .collect();
        EnvSnapshot { base, changed }
    }

    /// Performs single-pass, non-recursive `${VAR}` interpolation over `input`.
    ///
    /// Only variable names matching `^[A-Za-z_][A-Za-z0-9_]*$` are eligible for substitution,
    /// substituted values are never re-scanned, and output is capped at [`MAX_INTERPOLATED_BYTES`].
    /// JavaScript expressions and unknown variables stay as they are, so callers that check a flow
    /// before it runs can see that a value is not known yet.
    pub fn interpolate(&self, input: &str) -> Result<String, FlowExecutionError> {
        let mut out = String::with_capacity(input.len().min(MAX_INTERPOLATED_BYTES));
        for segment in segments(input) {
            push_bounded(&mut out, self.resolve(&segment))?;
        }
        Ok(out)
    }

    /// The text of `segment` without running JavaScript.
    fn resolve<'a>(&'a self, segment: &Segment<'a>) -> &'a str {
        match *segment {
            Segment::Literal(text) => text,
            Segment::Identifier { name, raw } => self.get(name).unwrap_or(raw),
            Segment::Expression { raw, .. } => raw,
        }
    }

    /// Interpolates every string field inside a [`Selector`] recursively.
    pub fn interpolate_selector(
        &self,
        selector: &Selector,
    ) -> Result<Selector, FlowExecutionError> {
        let mut out = selector.clone();
        for text in out.texts_mut() {
            *text = self.interpolate(text)?;
        }
        Ok(out)
    }
}

/// How many steps and files [`FlowExecutor::check_prefix_apps`] looks at. A file counts again for each new
/// set of variables, and nested files can make many of these.
const MAX_PREFIX_SCAN_STEPS: usize = 10_000;

/// What [`FlowExecutor::check_prefix_apps`] remembers, so that files that run the same files do not multiply
/// its work.
struct PrefixScan<'a> {
    /// The app of the checkpoint.
    app_id: &'a str,
    steps_left: usize,
    /// Files by key, with the app and the digest of the variables that they started with.
    seen: BTreeSet<(String, Option<String>, [u8; 32])>,
    flows: BTreeMap<String, Arc<ParsedFlow>>,
}

impl<'a> PrefixScan<'a> {
    fn new(app_id: &'a str) -> Self {
        Self {
            app_id,
            steps_left: MAX_PREFIX_SCAN_STEPS,
            seen: BTreeSet::new(),
            flows: BTreeMap::new(),
        }
    }

    fn count_step(&mut self) -> Result<(), String> {
        self.steps_left = self
            .steps_left
            .checked_sub(1)
            .ok_or("the prefix runs too many nested flows to check")?;
        Ok(())
    }
}

fn env_digest(env: &EnvStack) -> [u8; 32] {
    let mut digest = Sha256::new();
    for (name, value) in env.merged() {
        for text in [name, value] {
            digest.update((text.len() as u64).to_le_bytes());
            digest.update(text);
        }
    }
    digest.finalize().into()
}

/// Whether a step with this condition is always skipped on `platform`.
fn never_runs_on(platform: &str, when: Option<&Condition>) -> bool {
    let wanted = when.and_then(|when| when.platform.as_deref());
    wanted.is_some_and(|wanted| !wanted.eq_ignore_ascii_case(platform))
}

/// The variables of an `env` block with the values that they get in the scope around it.
fn interpolate_frame(
    env: &BTreeMap<String, String>,
    state: &RuntimeState,
) -> Result<BTreeMap<String, String>, String> {
    env.iter()
        .map(|(name, value)| match state.env.interpolate(value) {
            Ok(value) => Ok((name.clone(), value)),
            Err(err) => Err(err.to_string()),
        })
        .collect()
}

/// All variables of `frames`, where later ones shadow earlier ones.
fn visible<'a>(
    frames: impl Iterator<Item = &'a Arc<EnvFrame>>,
) -> BTreeMap<&'a Arc<str>, &'a Arc<str>> {
    frames.flat_map(|frame| frame.iter()).collect()
}

/// The variables of an [`EnvStack`] at one moment.
///
/// Snapshots of stacks with the same base are equal when [`EnvStack::merged`] is, no matter which frames
/// the values come from. They share the base and all texts with the stack, and do not keep values of
/// other frames that are shadowed. So many snapshots of a large environment need little memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EnvSnapshot {
    base: Arc<EnvFrame>,
    /// The visible variables that are not the same in `base`.
    changed: EnvFrame,
}

impl Hash for EnvSnapshot {
    fn hash<H: Hasher>(&self, state: &mut H) {
        // Snapshots in one set usually have the same base.
        self.changed.hash(state);
    }
}

#[cfg(test)]
impl EnvSnapshot {
    pub(crate) fn get(&self, key: &str) -> Option<&Arc<str>> {
        self.changed.get(key).or_else(|| self.base.get(key))
    }

    /// Every value that this keeps in memory.
    pub(crate) fn kept(&self) -> impl Iterator<Item = &Arc<str>> {
        self.base.values().chain(self.changed.values())
    }
}

#[cfg(test)]
mod env_tests {
    use super::*;

    #[test]
    fn a_snapshot_shares_visible_values_and_drops_shadowed_ones() {
        let frame = |vars: &[(&str, &str)]| -> BTreeMap<String, String> {
            vars.iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect()
        };
        let mut stack = EnvStack::with_overrides(
            frame(&[("BASE", "base")]),
            frame(&[("FIXED", "from the command line")]),
        );
        stack.push(frame(&[("OUTER", "outer"), ("A", "shadowed by a frame")]));
        stack.push(frame(&[("A", "a"), ("FIXED", "shadowed by an override")]));

        let value = |stack: &EnvStack, frame: usize, name| Arc::clone(&stack.frames[frame][name]);
        let visible = [
            ("BASE", value(&stack, 0, "BASE")),
            ("OUTER", value(&stack, 1, "OUTER")),
            ("A", value(&stack, 2, "A")),
            ("FIXED", Arc::clone(&stack.overrides["FIXED"])),
        ];
        let shadowed =
            [value(&stack, 1, "A"), value(&stack, 2, "FIXED")].map(|value| Arc::downgrade(&value));

        let snapshot = stack.snapshot();
        for (name, value) in &visible {
            assert!(Arc::ptr_eq(snapshot.get(name).unwrap(), value), "{name}");
        }
        assert!(shadowed.iter().all(|value| value.upgrade().is_some()));
        drop(stack);
        assert!(shadowed.iter().all(|value| value.upgrade().is_none()));
        assert_eq!(snapshot.kept().count(), visible.len());
    }
}

fn push_bounded(out: &mut String, s: &str) -> Result<(), FlowExecutionError> {
    if out.len().saturating_add(s.len()) > MAX_INTERPOLATED_BYTES {
        return Err(FlowExecutionError::InterpolationLimitExceeded {
            limit: MAX_INTERPOLATED_BYTES,
        });
    }
    out.push_str(s);
    Ok(())
}

/// Hierarchy polls used to read the settled screen a prefix ends on.
const CHECKPOINT_SETTLE_POLLS: usize = 12;
/// `console.log` lines kept per flow run, and characters kept per line.
const MAX_SCRIPT_LOG_LINES: usize = 1_000;
const MAX_SCRIPT_LOG_LINE_CHARS: usize = 4 * 1024;
/// Characters kept of a script's error message, and of the expression in front of it.
const MAX_SCRIPT_ERROR_CHARS: usize = 4 * 1024;
const MAX_SHOWN_EXPRESSION_CHARS: usize = 500;
/// Location updates `travel` sends between two points at most, like Maestro.
const TRAVEL_STEPS_PER_LEG: f64 = 50.0;
/// Longest time one `travel` may take.
const MAX_TRAVEL_TIME: Duration = Duration::from_secs(60 * 60);

/// Delay between checkpoint hierarchy polls.
const CHECKPOINT_POLL_INTERVAL: Duration = Duration::from_millis(300);
/// Upper bound on one hierarchy request while reading the settled prefix screen.
const CHECKPOINT_SETTLE_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Upper bound on [`FlowExecutionConfig::capture_final_screenshot`].
const FINAL_SCREENSHOT_TIMEOUT: Duration = Duration::from_secs(30);

/// Configuration for [`FlowExecutor`].
#[derive(Debug, Clone)]
pub struct FlowExecutionConfig {
    pub workspace_root: PathBuf,
    pub flow_dir: Option<PathBuf>,
    pub screenshot_dir: Option<PathBuf>,
    /// Optional per-run/per-goal screenshot base directory override taking precedence over
    /// `screenshot_dir` so parallel batch goals executing `takeScreenshot` stay isolated.
    pub screenshot_dir_override: Option<PathBuf>,
    /// When `true`, `takeScreenshot` targets are strictly confined inside `screenshot_dir`
    /// (rejecting `..`, absolute paths, symlinks, or writes anywhere else in the workspace).
    pub screenshot_confine_to_dir: bool,
    /// When `true`, `takeScreenshot` uses atomic create-new (`O_CREAT | O_EXCL`) and refuses
    /// to overwrite existing files or symbolic links.
    pub screenshot_no_clobber: bool,
    pub app_id_override: Option<String>,
    pub env: BTreeMap<String, String>,
    /// Command-line `-e KEY=VAL` values. They win over `env`, flow headers and `runFlow.env`.
    pub env_overrides: BTreeMap<String, String>,
    /// Suite-wide hooks from a workspace `config.yaml`, run around the root flow's own hooks.
    pub workspace_hooks: Option<Arc<WorkspaceHooks>>,
    pub default_step_timeout: Duration,
    pub default_animation_timeout: Duration,
    pub flow_timeout: Option<Duration>,
    /// When `Some(n)`, missing action selectors (`tapOn`, `longPressOn`, `doubleTapOn`, `swipe.from`)
    /// fail fast once the screen stays static & non-truncated for `n` consecutive polls.
    /// Explicit waits (`extendedWaitUntil`, `assertVisible`, `assertNotVisible`) ignore this and
    /// always wait up to their timeout.
    pub action_fail_fast_settle_polls: Option<usize>,
    /// Minimum time a missing action selector keeps polling before settled fail-fast applies.
    /// The step timeout always ends the wait first when it is shorter. Defaults to the full step
    /// timeout; see [`DEFAULT_ACTION_FAIL_FAST_MIN_WAIT`].
    pub action_fail_fast_min_wait: Duration,
    /// Upper bound on the pre-tap settle wait for selector taps (see
    /// [`DEFAULT_TAP_SETTLE_TIMEOUT`]). `Duration::ZERO` taps as soon as the target is found.
    pub tap_settle_timeout: Duration,
    pub include_system_ui: bool,
    pub redactor: Redactor,
    pub provider_redactor: ProviderKeyRedactor,
    pub raw_artifact_path: Option<String>,
    /// Optional immutable preflight closure snapshot keyed by workspace-relative `/` paths
    /// (matching [`deja_core::ClosureFile::source`]). When set, [`FlowExecutor::execute_file`]
    /// and nested `runFlow`/`retry` file steps read exclusively from this in-memory map and
    /// never reopen flow files from disk.
    pub closure_snapshot: Option<BTreeMap<String, Vec<u8>>>,
    /// When `true`, captures a scrubbed, bounded [`VisibleContext`] snapshot of the final screen
    /// on passing flows (reusing a fresh cached hierarchy observation or issuing one fresh
    /// `driver.hierarchy` call if none is fresh yet).
    pub capture_final_visible_context: bool,
    /// Opt-in verified app-state checkpoints for shared clean-launch prefixes. `None` (the
    /// default) always replays every step.
    pub checkpoints: Option<CheckpointSettings>,
    /// Sends the `http.*` requests of scripts. The default refuses all of them.
    pub script_http: Arc<dyn ScriptHttpClient>,
    /// How long one script may run, without the time it waits for HTTP responses.
    pub script_timeout: Duration,
    /// Whether clipboard commands may use the clipboard of the device. A simulator can share it with
    /// the host, so without this they only use the text that the flow itself copied.
    pub allow_system_clipboard: bool,
    /// Makes the `inputRandom*` commands type the same text on every run.
    pub random_seed: Option<u64>,
    /// Filled while flows run. Redact with these too when reporting anything about a run.
    pub runtime_secrets: RuntimeSecrets,
    /// Filled while flows run with what each action did, for the UI graph. Reuses the hierarchies that
    /// steps capture anyway, so it costs no driver calls. Not redacted.
    pub step_observations: Option<StepObservationLog>,
    /// Continue where the last flow on this driver stopped. Otherwise a flow starts with
    /// [`PlatformDriver::ensure_session`], which on the web closes the page the last flow used.
    pub continue_session: bool,
    /// Checks the screens that steps capture for accessibility and layout problems. Makes no extra
    /// driver calls.
    pub audit: Option<AuditCategories>,
    /// Takes a screenshot when the steps of the root flow have passed without a `takeScreenshot`, before
    /// any `onFlowComplete` hook can close the app. See [`FlowExecutionOutcome::final_screenshot`].
    pub capture_final_screenshot: bool,
    /// Takes a screenshot of a failure before `onFlowFailure` steps can change the screen. See
    /// [`FlowExecutionOutcome::failure_screenshot`].
    pub capture_failure_screenshot: bool,
    /// Receives what every step saw and did. `None` (the default) makes no extra device calls.
    pub trace: Option<Arc<dyn StepTraceSink>>,
}

impl FlowExecutionConfig {
    pub fn new(workspace_root: PathBuf) -> Self {
        let ws_str = workspace_root.to_string_lossy().into_owned();
        Self {
            workspace_root,
            flow_dir: None,
            screenshot_dir: None,
            screenshot_dir_override: None,
            screenshot_confine_to_dir: false,
            screenshot_no_clobber: false,
            app_id_override: None,
            env: BTreeMap::new(),
            env_overrides: BTreeMap::new(),
            workspace_hooks: None,
            default_step_timeout: DEFAULT_STEP_TIMEOUT,
            default_animation_timeout: DEFAULT_ANIMATION_TIMEOUT,
            flow_timeout: None,
            action_fail_fast_settle_polls: Some(DEFAULT_ACTION_FAIL_FAST_SETTLE_POLLS),
            action_fail_fast_min_wait: DEFAULT_ACTION_FAIL_FAST_MIN_WAIT,
            tap_settle_timeout: DEFAULT_TAP_SETTLE_TIMEOUT,
            include_system_ui: false,
            redactor: create_redactor(&ws_str, None, &[]),
            provider_redactor: provider_key_redactor(std::iter::empty::<(&str, &str)>()),
            raw_artifact_path: None,
            closure_snapshot: None,
            capture_final_visible_context: false,
            checkpoints: None,
            script_http: Arc::new(NoScriptHttp),
            script_timeout: DEFAULT_SCRIPT_TIMEOUT,
            allow_system_clipboard: true,
            random_seed: None,
            runtime_secrets: RuntimeSecrets::default(),
            step_observations: None,
            continue_session: false,
            audit: None,
            capture_final_screenshot: false,
            capture_failure_screenshot: false,
            trace: None,
        }
    }

    /// Populate an immutable in-memory snapshot of every file (flows, subflows, and media) from
    /// a preflight [`deja_core::FlowClosure`].
    #[must_use]
    pub fn with_closure_snapshot(mut self, closure: &deja_core::FlowClosure) -> Self {
        let mut map = BTreeMap::new();
        for file in &closure.files {
            map.insert(file.source.clone(), file.bytes.clone());
        }
        self.closure_snapshot = Some(map);
        self
    }

    /// Run `hooks` around the root flow, adding the files they read to the closure snapshot. Call this
    /// after [`Self::with_closure_snapshot`].
    #[must_use]
    pub fn with_workspace_hooks(mut self, hooks: Arc<WorkspaceHooks>) -> Self {
        if let Some(ref mut snapshot) = self.closure_snapshot {
            for file in &hooks.closure.files {
                snapshot
                    .entry(file.source.clone())
                    .or_insert_with(|| file.bytes.clone());
            }
        }
        self.workspace_hooks = Some(hooks);
        self
    }
}

/// Complete structured outcome of executing a `maestro/v1` flow.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FlowExecutionOutcome {
    pub passed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
    pub duration_ms: u64,
    pub timing: RunTimingBreakdown,
    pub assertions_executed: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_step: Option<FailedStepContext>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<WalkFailure>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hook_errors: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub screenshots: Vec<PathBuf>,
    /// What scripts wrote with `console.log`, redacted and shortened.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub script_logs: Vec<String>,
    /// `true` when [`FlowExecutor`] already ran `driver.check_app_crash` to completion
    /// (without timeout truncation or cancellation), so callers do not wait through a second
    /// crash-report grace window.
    #[serde(default)]
    pub crash_probe_completed: bool,
    /// Whether an `onFlowFailure` step ran. A crash that is found after that says nothing about the failure, so
    /// callers must not look for one, also if [`Self::crash_probe_completed`] is `false`.
    #[serde(skip)]
    pub failure_hooks_ran: bool,
    /// Whether the driver had a session and the flow began, also if it failed before its first step ended.
    #[serde(skip)]
    pub flow_started: bool,
    /// Optional scrubbed, bounded final visible context captured on passing flows when
    /// [`FlowExecutionConfig::capture_final_visible_context`] is enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_visible_context: Option<VisibleContext>,
    /// How the run used app-state checkpoints; `None` when checkpoints are disabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<CheckpointReport>,
    /// Last UI hierarchy seen before a failure. Not redacted, so it is never serialized with the
    /// outcome; callers must redact it before saving it.
    #[serde(skip)]
    pub last_hierarchy: Option<UiHierarchy>,
    /// Whether the failing step failed because the accessibility tree could not be read in time, as
    /// opposed to a flow that ran out of time. See [`DriverError::is_unreadable_tree`].
    #[serde(skip)]
    pub tree_was_unreadable: bool,
    /// What [`FlowExecutionConfig::audit`] found. Redacted with the secrets known at that time.
    #[serde(skip)]
    pub audit: SnapshotAudit,
    /// The PNG for [`FlowExecutionConfig::capture_final_screenshot`], or why there is none.
    #[serde(skip)]
    pub final_screenshot: Option<Result<Vec<u8>, String>>,
    /// The PNG for [`FlowExecutionConfig::capture_failure_screenshot`], or why there is none. `None` if no
    /// `onFlowFailure` step ran, so that the device may still show the failure.
    #[serde(skip)]
    pub failure_screenshot: Option<Result<Vec<u8>, String>>,
    /// What an `assertScreenshot` saw that failed the flow. Not redacted.
    #[serde(skip)]
    pub visual_mismatch: Option<VisualMismatch>,
}

/// The pictures of a failed `assertScreenshot`, as PNGs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VisualMismatch {
    /// The screen that was compared.
    pub current: Vec<u8>,
    /// The changed pixels in red. `None` if the sizes differ.
    pub diff: Option<Vec<u8>>,
}

/// Platform-neutral `maestro/v1` YAML flow executor.
#[derive(Debug, Clone)]
pub struct FlowExecutor {
    config: FlowExecutionConfig,
}

/// What is known about a failure before `onFlowFailure` steps change the screen, the app and the state of the
/// run.
struct FailureSnapshot {
    /// The step that failed. Each step of a run has its own index, so this tells whether a failure that ends
    /// the run is this one, or this one was only that of an optional or retried subflow.
    step_index: usize,
    crash_probe_completed: bool,
    tree_was_unreadable: bool,
    last_hierarchy: Option<UiHierarchy>,
    screenshot: Option<Result<Vec<u8>, String>>,
}

/// The `onFlowFailure` steps of a flow or of the workspace.
struct FailureHook<'a> {
    steps: &'a [FlowStep],
    lines: &'a [StepLines],
    dir: &'a Path,
    /// The workspace config, if it is the one that has the steps.
    source: Option<&'a Path>,
}

/// Why a checkpoint could not be created.
enum CreateError {
    /// The driver found out before it touched the app that its state cannot be saved.
    Unsupported(String),
    Failed(String),
}

struct TimeoutGuard {
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for TimeoutGuard {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

type StepResult<T = ()> = Result<T, Box<FailedStepContext>>;

/// Joins the components of a relative path with `/`. A literal `\` in a Unix file name is kept, so
/// exact-value redaction still matches it.
fn slash_path(rel: &Path) -> Option<String> {
    let parts = rel
        .components()
        .map(|part| match part {
            Component::Normal(name) => Some(name.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()?;
    (!parts.is_empty()).then(|| parts.join("/"))
}

/// Workspace-relative path of the flow that is running. A path outside the workspace is dropped rather
/// than reported as an absolute path.
fn current_flow_file(state: &RuntimeState) -> Option<String> {
    state
        .call_stack
        .last()
        .and_then(|path| path.strip_prefix(&state.canonical_workspace).ok())
        .and_then(slash_path)
}

fn trace_error(err: &FailedStepContext) -> StepTraceError {
    StepTraceError {
        message: err.message.clone(),
        category: FailureClassifier::classify(&ClassificationInput {
            passed: false,
            timed_out: false,
            failed_step: Some(err),
            crash_signal: None,
            raw_artifact_path: None,
        })
        .map(|failure| failure.category),
    }
}

/// Records where a failing step is written, unless a more deeply nested step already did.
///
/// Must run while the failing flow is still on top of `call_stack`.
fn attach_source(failed: &mut FailedStepContext, state: &RuntimeState, line: Option<&StepLines>) {
    if failed.source.is_some() {
        return;
    }
    failed.source = Some(StepSource {
        flow_file: current_flow_file(state),
        flow_line: line.and_then(|l| l.line),
    });
}

struct RuntimeState {
    canonical_workspace: PathBuf,
    /// The folder of the flow file that holds the running step.
    flow_dir: PathBuf,
    platform: &'static str,
    env: EnvStack,
    app_id: Option<String>,
    step_counter: usize,
    assertions_executed: u64,
    timing: RunTimingBreakdown,
    failure_hooks_ran: bool,
    flow_started: bool,
    call_stack: Vec<PathBuf>,
    last_hierarchy: Option<UiHierarchy>,
    last_hierarchy_is_fresh: bool,
    /// An action was not followed by a look at the tree, so the screen can have been rotated since
    /// `last_hierarchy`.
    viewport_may_have_changed: bool,
    /// `step_counter` when the last look at the tree failed with [`DriverError::is_unreadable_tree`], unless
    /// the step went on without it.
    unreadable_tree_at: Option<usize>,
    /// `step_counter` of the last look that could read the tree.
    readable_tree_at: Option<usize>,
    screenshots: Vec<PathBuf>,
    created_strict_screenshot_dir: bool,
    hook_errors: Vec<String>,
    run_started_epoch_ms: u64,
    checkpoint_mode: AttemptMode,
    checkpoint: Option<ActiveCheckpoint>,
    checkpoint_info: AttemptInfo,
    /// Fires only when the caller cancels, while the token of the attempt also fires on the flow
    /// timeout.
    caller_cancel: CancellationToken,
    scripts: ScriptRuntime,
    script_logs: Vec<String>,
    random: Random,
    recorder: StepRecorder,
    audit: Option<ScreenAudit>,
    final_screenshot: Option<Result<Vec<u8>, String>>,
    /// From the last `assertScreenshot`, if it failed.
    visual_mismatch: Option<VisualMismatch>,
    /// From before the first `onFlowFailure` steps that ran for the last such failure.
    failure_snapshot: Option<FailureSnapshot>,
    attempt_started: Instant,
    /// Whether the current step acted on the app, so that the last screen can be mid-transition.
    step_acted: bool,
    /// The running step, when [`FlowExecutionConfig::trace`] is set.
    trace: Option<Box<ActiveStepTrace>>,
}

impl RuntimeState {
    /// The current screen, if it was captured in full since the last action.
    fn fresh_hierarchy(&self) -> Option<&UiHierarchy> {
        self.last_hierarchy
            .as_ref()
            .filter(|h| self.last_hierarchy_is_fresh && !h.truncated && !h.unchanged)
    }

    /// Whether `failed` failed because the tree could not be read. Only known until another step runs.
    fn tree_was_unreadable_for(&self, failed: &FailedStepContext) -> bool {
        self.unreadable_tree_at == Some(failed.step_index.saturating_add(1))
    }

    /// Remembers whether the tree could be read, for the outcome of the current step.
    fn note_capture<T>(&mut self, captured: &Result<T, DriverError>) {
        let is_unreadable = matches!(captured, Err(err) if err.is_unreadable_tree());
        self.unreadable_tree_at = is_unreadable.then_some(self.step_counter);
        if captured.is_ok() {
            self.readable_tree_at = Some(self.step_counter);
        }
    }

    /// [`Self::note_capture`] for a wait, which can also end without any capture and without an error.
    fn note_wait(&mut self, waited: &Result<crate::driver::WaitSelectorOutcome, DriverError>) {
        match waited {
            // A look earlier in this step could read the tree, so it was only too late for another one.
            Ok(outcome) if !outcome.obtained_fresh_observation => {
                let was_readable = self.readable_tree_at == Some(self.step_counter);
                self.unreadable_tree_at = (!was_readable).then_some(self.step_counter);
            }
            _ => self.note_capture(waited),
        }
    }

    fn record_action_start(&mut self) {
        let mut recorder = std::mem::take(&mut self.recorder);
        recorder.before_action(self.fresh_hierarchy());
        self.recorder = recorder;
    }

    fn record_step_end(&mut self, step: &FlowStep, result: &StepResult, elapsed: Duration) {
        let failed = result.as_ref().err().map(|failed| {
            !matches!(
                failed.kind,
                StepFailureKind::Cancelled
                    | StepFailureKind::ParseOrConfinement
                    | StepFailureKind::UnsupportedCapability
                    | StepFailureKind::LimitExceeded
            )
        });
        let duration_ms = elapsed.as_millis() as u64;
        let mut recorder = std::mem::take(&mut self.recorder);
        recorder.finish_step(
            step,
            self.app_id.as_deref(),
            self.fresh_hierarchy(),
            failed,
            duration_ms,
        );
        self.recorder = recorder;
    }

    fn record_run_end(&mut self) {
        let mut recorder = std::mem::take(&mut self.recorder);
        recorder.finish_run(self.fresh_hierarchy());
        self.recorder = recorder;
    }

    /// Audits the last screen, if auditing is on.
    fn audit_screen(&mut self) {
        if let (Some(audit), Some(screen)) = (&mut self.audit, &self.last_hierarchy) {
            // The counter already points to the next step.
            let step_index = self.step_counter.saturating_sub(1);
            audit.observe(step_index, self.app_id.as_deref(), screen);
        }
    }

    /// Audits the last screen of the run and returns everything found.
    fn finish_audit(&mut self) -> SnapshotAudit {
        self.audit_screen();
        self.audit
            .take()
            .map(ScreenAudit::finish)
            .unwrap_or_default()
    }

    /// Notes that an optional step found nothing to do.
    fn mark_skipped(&mut self) {
        if let Some(ref mut trace) = self.trace {
            trace.skipped = true;
        }
    }
}

impl FlowExecutor {
    pub fn new(config: FlowExecutionConfig) -> Self {
        Self { config }
    }

    /// Parses and executes a `maestro/v1` YAML string.
    pub async fn execute_yaml<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        yaml: &str,
        cancel: &CancellationToken,
    ) -> FlowExecutionOutcome {
        let started = Instant::now();
        let canonical_workspace = match fs::canonicalize(&self.config.workspace_root) {
            Ok(p) => p,
            Err(err) => {
                return self.early_error_outcome(
                    started,
                    "parseFlow",
                    "Resolve workspace root",
                    StepFailureKind::ParseOrConfinement,
                    format!("cannot resolve workspace root: {err}"),
                );
            }
        };

        let parsed = match parse_flow(yaml) {
            Ok(p) => p,
            Err(err) => {
                return self.early_error_outcome(
                    started,
                    "parseFlow",
                    "Parse flow YAML",
                    StepFailureKind::ParseOrConfinement,
                    err.to_string(),
                );
            }
        };

        let flow_dir = self
            .config
            .flow_dir
            .as_deref()
            .and_then(|d| {
                let lexical = if d.is_relative() {
                    lexical_normalize(&canonical_workspace.join(d))
                } else if let Ok(rel) = d.strip_prefix(&self.config.workspace_root) {
                    lexical_normalize(&canonical_workspace.join(rel))
                } else {
                    lexical_normalize(d)
                };
                let canonical = fs::canonicalize(&lexical).ok()?;
                if (lexical == canonical_workspace || lexical.starts_with(&canonical_workspace))
                    && (canonical == canonical_workspace
                        || canonical.starts_with(&canonical_workspace))
                {
                    Some(lexical)
                } else {
                    None
                }
            })
            .unwrap_or_else(|| canonical_workspace.clone());

        self.run_root_flow(
            driver,
            canonical_workspace,
            flow_dir,
            None,
            parsed,
            cancel,
            started,
        )
        .await
    }

    /// Loads (with workspace confinement), parses, and executes a `maestro/v1` YAML file.
    pub async fn execute_file<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        flow_path: &Path,
        cancel: &CancellationToken,
    ) -> FlowExecutionOutcome {
        let started = Instant::now();
        let canonical_workspace = match fs::canonicalize(&self.config.workspace_root) {
            Ok(p) => p,
            Err(err) => {
                return self.early_error_outcome(
                    started,
                    "parseFlow",
                    "Resolve workspace root",
                    StepFailureKind::ParseOrConfinement,
                    format!("cannot resolve workspace root: {err}"),
                );
            }
        };

        // Resolve the root flow path lexically inside `canonical_workspace` (matching
        // `deja_core::collect_flow_closure`) so relative `runFlow`/`retry`/`addMedia` references
        // resolve against a symlink's own directory rather than its target's directory, while
        // still enforcing canonical workspace confinement and regular-file bounds.
        let lexical_file = if flow_path.is_relative() {
            lexical_normalize(&canonical_workspace.join(flow_path))
        } else if let Ok(rel) = flow_path.strip_prefix(&self.config.workspace_root) {
            lexical_normalize(&canonical_workspace.join(rel))
        } else {
            lexical_normalize(flow_path)
        };
        if lexical_file == canonical_workspace || !lexical_file.starts_with(&canonical_workspace) {
            return self.early_error_outcome(
                started,
                "parseFlow",
                "Load flow file",
                StepFailureKind::ParseOrConfinement,
                format!("flow file escapes workspace: {}", flow_path.display()),
            );
        }

        let (root_file, bytes) = if let Some(ref snapshot) = self.config.closure_snapshot {
            let rel_key = lexical_file
                .strip_prefix(&canonical_workspace)
                .map(|rel| rel.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            let Some(snap_bytes) = snapshot.get(&rel_key) else {
                return self.early_error_outcome(
                    started,
                    "parseFlow",
                    "Load flow file",
                    StepFailureKind::ParseOrConfinement,
                    format!("flow file missing from preflight closure snapshot: {rel_key}"),
                );
            };
            (lexical_file.clone(), snap_bytes.clone())
        } else {
            let canonical_file = match confine_existing_file(
                &canonical_workspace,
                &lexical_file,
                MAX_FILE_BYTES,
                "flow",
            ) {
                Ok(p) => p,
                Err(err) => {
                    return self.early_error_outcome(
                        started,
                        "parseFlow",
                        "Load flow file",
                        StepFailureKind::ParseOrConfinement,
                        err.to_string(),
                    );
                }
            };

            let bytes = match read_bounded_file(&canonical_file, MAX_FILE_BYTES) {
                Ok(b) => b,
                Err(err) => {
                    return self.early_error_outcome(
                        started,
                        "parseFlow",
                        "Read flow file",
                        StepFailureKind::ParseOrConfinement,
                        err.to_string(),
                    );
                }
            };
            (canonical_file, bytes)
        };
        let yaml = String::from_utf8_lossy(&bytes);
        let parsed = match parse_flow(&yaml) {
            Ok(p) => p,
            Err(err) => {
                return self.early_error_outcome(
                    started,
                    "parseFlow",
                    "Parse flow YAML",
                    StepFailureKind::ParseOrConfinement,
                    err.to_string(),
                );
            }
        };

        let flow_dir = lexical_file
            .parent()
            .unwrap_or(&canonical_workspace)
            .to_path_buf();

        self.run_root_flow(
            driver,
            canonical_workspace,
            flow_dir,
            Some(root_file),
            parsed,
            cancel,
            started,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_root_flow<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        canonical_workspace: PathBuf,
        flow_dir: PathBuf,
        root_file: Option<PathBuf>,
        parsed: ParsedFlow,
        parent_cancel: &CancellationToken,
        started: Instant,
    ) -> FlowExecutionOutcome {
        let Some(settings) = self.config.checkpoints.as_ref() else {
            let mut info = AttemptInfo::default();
            return self
                .run_root_flow_once(
                    driver,
                    canonical_workspace,
                    flow_dir,
                    root_file,
                    &parsed,
                    parent_cancel,
                    started,
                    AttemptMode::Off,
                    &mut info,
                )
                .await;
        };

        // At most two attempts run. Only a restore that failed before the first step of the flow is
        // followed by a cold replay, so no step is ever silently executed twice.
        let invalidate = |key: Option<&str>| {
            key.is_some_and(|key| {
                CheckpointStore::open(&settings.dir).is_ok_and(|store| store.invalidate(key))
            })
        };
        let mut mode = AttemptMode::Auto;
        let mut fallback_reason: Option<String> = None;
        let mut fallback_invalidated = false;
        loop {
            let mut info = AttemptInfo::default();
            let mut outcome = self
                .run_root_flow_once(
                    driver,
                    canonical_workspace.clone(),
                    flow_dir.clone(),
                    root_file.clone(),
                    &parsed,
                    parent_cancel,
                    started,
                    mode,
                    &mut info,
                )
                .await;
            let cancelled = parent_cancel.is_cancelled();
            if let Some(abort) = info.abort.take()
                && !matches!(abort, AttemptAbort::DeviceChanged(_))
            {
                if !cancelled {
                    fallback_invalidated = abort.invalidates() && invalidate(info.key.as_deref());
                    fallback_reason = Some(abort.into_reason());
                    mode = AttemptMode::Off;
                    continue;
                }
                fallback_reason =
                    Some("the run was cancelled while restoring the checkpoint".to_string());
            }
            let mut report = CheckpointReport {
                status: info.status.unwrap_or(CheckpointStatus::Replayed),
                invalidated: info.invalidated || fallback_invalidated,
                reason: info.reason.take().or(fallback_reason),
            };
            if !outcome.passed && !cancelled && info.used_checkpoint() {
                // The saved state may have caused the failure, but the steps that ran must not be
                // repeated here. The next run starts cold and creates the checkpoint again.
                report.invalidated = invalidate(info.key.as_deref());
                let reason = if report.invalidated {
                    "the run failed after using a checkpoint; invalidated without replaying cold"
                } else {
                    "the run failed after using a checkpoint; could not remove the checkpoint, and did \
                     not replay cold"
                };
                report.reason.get_or_insert_with(|| reason.to_string());
            }
            outcome.checkpoint = Some(report);
            return outcome;
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_root_flow_once<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        canonical_workspace: PathBuf,
        flow_dir: PathBuf,
        root_file: Option<PathBuf>,
        parsed: &ParsedFlow,
        parent_cancel: &CancellationToken,
        started: Instant,
        mode: AttemptMode,
        info_out: &mut AttemptInfo,
    ) -> FlowExecutionOutcome {
        let child_cancel = parent_cancel.child_token();
        let timed_out = Arc::new(AtomicBool::new(false));
        let _timeout_guard = if let Some(limit) = self.config.flow_timeout {
            let cancel_clone = child_cancel.clone();
            let flag = Arc::clone(&timed_out);
            let handle = tokio::spawn(async move {
                tokio::time::sleep(limit).await;
                flag.store(true, Ordering::SeqCst);
                cancel_clone.cancel();
            });
            TimeoutGuard {
                handle: Some(handle),
            }
        } else {
            TimeoutGuard { handle: None }
        };

        // Budgets inside one attempt (final context, crash probe) use the attempt's own start,
        // since each checkpoint fallback attempt gets a fresh flow timeout.
        let attempt_started = Instant::now();
        let run_started_epoch_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        let mut state = RuntimeState {
            canonical_workspace,
            flow_dir: flow_dir.clone(),
            platform: driver.platform(),
            env: EnvStack::with_overrides(
                self.config.env.clone(),
                self.config.env_overrides.clone(),
            ),
            app_id: self.config.app_id_override.clone(),
            step_counter: 0,
            assertions_executed: 0,
            timing: RunTimingBreakdown::default(),
            failure_hooks_ran: false,
            flow_started: false,
            call_stack: root_file.into_iter().collect(),
            last_hierarchy: None,
            last_hierarchy_is_fresh: false,
            viewport_may_have_changed: false,
            unreadable_tree_at: None,
            readable_tree_at: None,
            screenshots: Vec::new(),
            created_strict_screenshot_dir: false,
            hook_errors: Vec::new(),
            run_started_epoch_ms,
            checkpoint_mode: mode,
            checkpoint: None,
            checkpoint_info: AttemptInfo::default(),
            caller_cancel: parent_cancel.clone(),
            scripts: ScriptRuntime::new(
                Arc::clone(&self.config.script_http),
                self.config.script_timeout,
                self.config.runtime_secrets.clone(),
                self.config.random_seed,
            ),
            script_logs: Vec::new(),
            random: Random::new(self.config.random_seed),
            recorder: StepRecorder::new(self.config.step_observations.clone()),
            audit: self.screen_audit(driver.platform()),
            step_acted: false,
            final_screenshot: None,
            visual_mismatch: None,
            failure_snapshot: None,
            attempt_started,
            trace: self.config.trace.as_ref().map(|sink| {
                sink.begin();
                Box::default()
            }),
        };

        let exec_started = Instant::now();
        let session = if self.config.continue_session {
            Ok(())
        } else {
            driver.ensure_session(&child_cancel).await
        };
        let result = match session {
            Ok(()) => {
                state.flow_started = true;
                self.execute_root_flow(driver, parsed, &flow_dir, &mut state, &child_cancel)
                    .await
            }
            Err(err) => Err(self.driver_err_to_failed_step(
                0,
                "ensureSession",
                "Ensure driver session".to_string(),
                err,
            )),
        };
        *info_out = std::mem::take(&mut state.checkpoint_info);
        if let Some(AttemptAbort::DeviceChanged(ref reason)) = info_out.abort
            && !parent_cancel.is_cancelled()
        {
            return self.early_error_outcome(
                started,
                "checkpoint",
                "Checkpoint restore",
                StepFailureKind::Transport,
                format!("{reason}; the flow did not start"),
            );
        }
        if info_out.abort.is_some() && !parent_cancel.is_cancelled() {
            // The caller discards this attempt and replays cold; skip crash probes and context.
            return self.early_error_outcome(
                started,
                "checkpoint",
                "Checkpoint fallback",
                StepFailureKind::Cancelled,
                "checkpoint attempt aborted; replaying cold".to_string(),
            );
        }
        let flow_exec_ms = exec_started.elapsed().as_millis() as u64;
        let total_ms = started.elapsed().as_millis() as u64;
        state.timing.flow_exec_ms = flow_exec_ms;
        state.timing.total_ms = total_ms;

        let did_time_out = timed_out.load(Ordering::SeqCst) && !parent_cancel.is_cancelled();
        let scrubbed_app_id = state.app_id.as_deref().map(|id| self.scrub(id));

        if result.is_err() || did_time_out {
            state.record_run_end();
        }
        match result {
            Ok(()) if !did_time_out => {
                let final_visible_context = if self.config.capture_final_visible_context {
                    let final_hierarchy =
                        if state.last_hierarchy_is_fresh && state.last_hierarchy.is_some() {
                            state.last_hierarchy.clone()
                        } else if !child_cancel.is_cancelled()
                            && let Some(app_id) = state.app_id.clone().filter(|id| !id.is_empty())
                        {
                            let remaining = self
                                .config
                                .flow_timeout
                                .map(|limit| limit.saturating_sub(attempt_started.elapsed()));
                            match remaining {
                                Some(rem) if rem.is_zero() => None,
                                Some(rem) => tokio::select! {
                                    biased;
                                    _ = child_cancel.cancelled() => None,
                                    res = tokio::time::timeout(
                                        rem,
                                        self.fetch_fresh_hierarchy_with_cache(
                                            driver,
                                            &app_id,
                                            &[],
                                            false,
                                            &mut state,
                                            &child_cancel,
                                        ),
                                    ) => res.ok().and_then(Result::ok),
                                },
                                None => tokio::select! {
                                    biased;
                                    _ = child_cancel.cancelled() => None,
                                    res = self.fetch_fresh_hierarchy_with_cache(
                                        driver,
                                        &app_id,
                                        &[],
                                        false,
                                        &mut state,
                                        &child_cancel,
                                    ) => res.ok(),
                                },
                            }
                        } else {
                            None
                        };
                    final_hierarchy.map(|h| {
                        build_visible_context(
                            &h.nodes,
                            Some(&self.config.redactor),
                            Some(&self.provider_redactor()),
                            VisibleContext::DEFAULT_LIMIT,
                        )
                    })
                } else {
                    None
                };
                state.record_run_end();

                let audit = state.finish_audit();
                let total_ms = started.elapsed().as_millis() as u64;
                state.timing.total_ms = total_ms;

                FlowExecutionOutcome {
                    passed: true,
                    app_id: scrubbed_app_id,
                    duration_ms: total_ms,
                    timing: state.timing,
                    assertions_executed: state.assertions_executed,
                    failed_step: None,
                    failure: None,
                    hook_errors: state.hook_errors,
                    screenshots: state.screenshots,
                    script_logs: state.script_logs,
                    crash_probe_completed: false,
                    failure_hooks_ran: state.failure_hooks_ran,
                    flow_started: state.flow_started,
                    checkpoint: None,
                    final_visible_context,
                    last_hierarchy: None,
                    tree_was_unreadable: false,
                    audit,
                    final_screenshot: state.final_screenshot,
                    failure_screenshot: None,
                    visual_mismatch: None,
                }
            }
            Ok(()) => {
                let failed_step = FailedStepContext {
                    step_index: state.step_counter,
                    command: "flow".to_string(),
                    label: "Flow timeout".to_string(),
                    kind: StepFailureKind::Timeout,
                    message: "flow exceeded configured timeout".to_string(),
                    failed_app_id: scrubbed_app_id.clone(),
                    visible_context: None,
                    crash_signal: None,
                    source: None,
                };
                let failure = FailureClassifier::classify(&ClassificationInput {
                    passed: false,
                    timed_out: true,
                    failed_step: Some(&failed_step),
                    crash_signal: None,
                    raw_artifact_path: self.config.raw_artifact_path.clone(),
                });
                let audit = state.finish_audit();
                FlowExecutionOutcome {
                    passed: false,
                    app_id: scrubbed_app_id,
                    duration_ms: total_ms,
                    timing: state.timing,
                    assertions_executed: state.assertions_executed,
                    failed_step: Some(failed_step),
                    failure,
                    hook_errors: state.hook_errors,
                    screenshots: state.screenshots,
                    script_logs: state.script_logs,
                    crash_probe_completed: false,
                    failure_hooks_ran: state.failure_hooks_ran,
                    flow_started: state.flow_started,
                    checkpoint: None,
                    final_visible_context: None,
                    last_hierarchy: state.last_hierarchy,
                    tree_was_unreadable: false,
                    audit,
                    final_screenshot: state.final_screenshot,
                    failure_screenshot: None,
                    visual_mismatch: None,
                }
            }
            Err(mut failed_step) => {
                let snapshot = state
                    .failure_snapshot
                    .take()
                    .filter(|snapshot| snapshot.step_index == failed_step.step_index);
                // The flow had already failed when time ran out in a hook.
                let did_time_out = did_time_out && snapshot.is_none();
                if did_time_out && failed_step.kind == StepFailureKind::Cancelled {
                    failed_step.kind = StepFailureKind::Timeout;
                    failed_step.message = "flow exceeded configured timeout".to_string();
                }

                let snapshot = match snapshot {
                    Some(snapshot) => snapshot,
                    None => FailureSnapshot {
                        step_index: failed_step.step_index,
                        tree_was_unreadable: !did_time_out
                            && !child_cancel.is_cancelled()
                            && state.tree_was_unreadable_for(&failed_step),
                        crash_probe_completed: !did_time_out
                            && self
                                .probe_crash(driver, &mut failed_step, &state, &child_cancel)
                                .await,
                        last_hierarchy: state.last_hierarchy.clone(),
                        screenshot: None,
                    },
                };
                let FailureSnapshot {
                    crash_probe_completed,
                    tree_was_unreadable,
                    last_hierarchy,
                    screenshot: failure_screenshot,
                    ..
                } = snapshot;

                // Always scrub failure labels, messages, app_id, and crash detail before classification/serialization.
                self.scrub_failed_step(&mut failed_step);

                let failure = FailureClassifier::classify(&ClassificationInput {
                    passed: false,
                    timed_out: did_time_out,
                    failed_step: Some(&failed_step),
                    crash_signal: failed_step.crash_signal.as_ref(),
                    raw_artifact_path: self.config.raw_artifact_path.clone(),
                });

                // An optional or retried one can have failed before, without failing the flow.
                let visual_mismatch = state.visual_mismatch.take().filter(|_| {
                    failed_step.command == "assertScreenshot"
                        && failed_step.kind == StepFailureKind::AssertionFailed
                });
                let audit = state.finish_audit();
                FlowExecutionOutcome {
                    passed: false,
                    app_id: scrubbed_app_id,
                    duration_ms: total_ms,
                    timing: state.timing,
                    assertions_executed: state.assertions_executed,
                    failed_step: Some(*failed_step),
                    failure,
                    hook_errors: state.hook_errors,
                    screenshots: state.screenshots,
                    script_logs: state.script_logs,
                    crash_probe_completed,
                    failure_hooks_ran: state.failure_hooks_ran,
                    flow_started: state.flow_started,
                    checkpoint: None,
                    final_visible_context: None,
                    last_hierarchy,
                    tree_was_unreadable,
                    audit,
                    final_screenshot: state.final_screenshot,
                    failure_screenshot,
                    visual_mismatch,
                }
            }
        }
    }

    /// Asks the device whether the app that the failing step used has crashed, and notes that in `failed`.
    /// Stays within the time of the flow. Returns whether the check was completed.
    async fn probe_crash<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        failed: &mut FailedStepContext,
        state: &RuntimeState,
        cancel: &CancellationToken,
    ) -> bool {
        // The exact app of the failing step, such as the `appId` of a child flow or of a `launchApp`.
        let app_id = failed
            .failed_app_id
            .as_deref()
            .filter(|id| !id.is_empty())
            .or_else(|| state.app_id.as_deref().filter(|id| !id.is_empty()));
        let Some(app_id) = app_id else {
            return false;
        };
        let budget = self
            .config
            .flow_timeout
            .map(|limit| limit.saturating_sub(state.attempt_started.elapsed()));
        if cancel.is_cancelled()
            || budget.is_some_and(|left| left.is_zero())
            || failed.crash_signal.is_some()
            || matches!(
                failed.kind,
                StepFailureKind::Cancelled
                    | StepFailureKind::UnsupportedCapability
                    | StepFailureKind::ParseOrConfinement
                    | StepFailureKind::LimitExceeded
            )
            || !driver
                .capabilities()
                .supports(DriverCapability::AppCrashReports)
        {
            return false;
        }
        let probe_cancel = cancel.child_token();
        let probe = driver.check_app_crash(app_id, state.run_started_epoch_ms, &probe_cancel);
        let result = match budget {
            Some(left) => tokio::select! {
                biased;
                _ = probe_cancel.cancelled() => return false,
                timed = tokio::time::timeout(left, probe) => match timed {
                    Ok(result) => result,
                    Err(_) => {
                        probe_cancel.cancel();
                        return false;
                    }
                },
            },
            None => tokio::select! {
                biased;
                _ = probe_cancel.cancelled() => return false,
                result = probe => result,
            },
        };
        match result {
            Ok(signal) => {
                failed.crash_signal = signal;
                true
            }
            Err(_) => {
                probe_cancel.cancel();
                false
            }
        }
    }

    fn early_error_outcome(
        &self,
        started: Instant,
        command: &str,
        label: &str,
        kind: StepFailureKind,
        message: String,
    ) -> FlowExecutionOutcome {
        let elapsed = started.elapsed().as_millis() as u64;
        let failed_step = FailedStepContext {
            step_index: 0,
            command: command.to_string(),
            label: self.scrub(label),
            kind,
            message: self.scrub(&message),
            failed_app_id: None,
            visible_context: None,
            crash_signal: None,
            source: None,
        };
        let failure = FailureClassifier::classify(&ClassificationInput {
            passed: false,
            timed_out: false,
            failed_step: Some(&failed_step),
            crash_signal: None,
            raw_artifact_path: self.config.raw_artifact_path.clone(),
        });
        FlowExecutionOutcome {
            passed: false,
            app_id: self
                .config
                .app_id_override
                .as_deref()
                .map(|id| self.scrub(id)),
            duration_ms: elapsed,
            timing: RunTimingBreakdown {
                total_ms: elapsed,
                ..RunTimingBreakdown::default()
            },
            assertions_executed: 0,
            failed_step: Some(failed_step),
            failure,
            hook_errors: Vec::new(),
            screenshots: Vec::new(),
            script_logs: Vec::new(),
            crash_probe_completed: false,
            failure_hooks_ran: false,
            flow_started: false,
            checkpoint: None,
            final_visible_context: None,
            last_hierarchy: None,
            tree_was_unreadable: false,
            audit: SnapshotAudit::default(),
            final_screenshot: None,
            failure_screenshot: None,
            visual_mismatch: None,
        }
    }

    fn screen_audit(&self, platform: &'static str) -> Option<ScreenAudit> {
        let categories = self
            .config
            .audit
            .clone()
            .filter(AuditCategories::needs_snapshots)?;
        let redactor = self.config.redactor.clone();
        let provider = self.config.provider_redactor.clone();
        let secrets = self.config.runtime_secrets.clone();
        let redact = move |text: &str| redact_combined(&redactor, &secrets.add_to(&provider), text);
        Some(ScreenAudit::new(
            platform,
            SnapshotAuditor::new(categories, redact),
        ))
    }

    fn scrub(&self, text: &str) -> String {
        redact_combined(&self.config.redactor, &self.provider_redactor(), text)
    }

    /// Redacts all of `text` before shortening it, so that no part of a secret stays at the end.
    fn scrub_and_shorten(&self, text: &str, max_chars: usize) -> String {
        self.scrub(text).chars().take(max_chars).collect()
    }

    /// Also hides the secrets that scripts got so far.
    fn provider_redactor(&self) -> ProviderKeyRedactor {
        self.config
            .runtime_secrets
            .add_to(&self.config.provider_redactor)
    }

    fn failed_step(
        &self,
        step_index: usize,
        command: &str,
        label: impl Into<String>,
        kind: StepFailureKind,
        message: &str,
    ) -> Box<FailedStepContext> {
        let message = match kind {
            // Scripts choose these messages, so they can be very long.
            StepFailureKind::ScriptError | StepFailureKind::LimitExceeded => {
                self.scrub_and_shorten(message, MAX_SCRIPT_ERROR_CHARS)
            }
            _ => self.scrub(message),
        };
        Box::new(FailedStepContext {
            step_index,
            command: command.to_string(),
            label: self.scrub(&label.into()),
            kind,
            message,
            failed_app_id: None,
            visible_context: None,
            crash_signal: None,
            source: None,
        })
    }

    /// Resolves `${...}` in `text`, running JavaScript where a plain variable is not enough.
    async fn expand(
        &self,
        step_index: usize,
        command: &str,
        label: impl Into<String>,
        text: &str,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult<String> {
        self.expand_text(text, state, cancel).await.map_err(|err| {
            self.failed_step(
                step_index,
                command,
                label,
                err.step_failure_kind(),
                &err.to_string(),
            )
        })
    }

    /// [`Self::expand`] for every text in `selector`.
    async fn expand_selector(
        &self,
        step_index: usize,
        command: &str,
        label: impl Into<String>,
        selector: &Selector,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult<Selector> {
        let label = label.into();
        let mut out = selector.clone();
        for text in out.texts_mut() {
            *text = self
                .expand(step_index, command, label.as_str(), text, state, cancel)
                .await?;
        }
        Ok(out)
    }

    /// Boxed because it is a part of almost every step, but rarely has much to do.
    fn expand_text<'a>(
        &'a self,
        text: &'a str,
        state: &'a mut RuntimeState,
        cancel: &'a CancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<String, FlowExecutionError>> + Send + 'a>> {
        Box::pin(async move {
            if !has_expression(text) {
                return state.env.interpolate(text);
            }
            let mut out = String::new();
            for segment in segments(text) {
                if let Segment::Expression { source, .. } = segment {
                    let value = self
                        .run_script(source, None, true, state, cancel)
                        .await
                        .map_err(|err| match err {
                            FlowExecutionError::Script(message) => {
                                FlowExecutionError::Script(format!(
                                    "`${{{}}}`: {message}",
                                    self.scrub_and_shorten(
                                        source.trim(),
                                        MAX_SHOWN_EXPRESSION_CHARS
                                    )
                                ))
                            }
                            other => other,
                        })?;
                    push_bounded(&mut out, &value.text)?;
                } else {
                    push_bounded(&mut out, state.env.resolve(&segment))?;
                }
            }
            Ok(out)
        })
    }

    /// Runs JavaScript in the current scope. `file` is the workspace-relative path of a script file.
    async fn run_script(
        &self,
        source: &str,
        file: Option<&str>,
        needs_value: bool,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> Result<ScriptValue, FlowExecutionError> {
        // Paths in a script file start at that file, and all others at the flow.
        let base_dir = file
            .and_then(|file| {
                state
                    .canonical_workspace
                    .join(file)
                    .parent()
                    .map(Path::to_path_buf)
            })
            .unwrap_or_else(|| state.flow_dir.clone());
        let input = ScriptInput {
            source,
            file,
            env: state.env.merged().into_iter().collect(),
            platform: state.platform,
            app_id: state.app_id.as_deref(),
            needs_value,
            files: ScriptFiles {
                canonical_workspace: state.canonical_workspace.clone(),
                base_dir,
            },
        };
        let evaluation = state.scripts.evaluate(input, cancel).await;
        for line in evaluation.logs {
            let line = self.scrub_and_shorten(&line, MAX_SCRIPT_LOG_LINE_CHARS);
            info!(target: "deja::script", "{line}");
            if state.script_logs.len() < MAX_SCRIPT_LOG_LINES {
                state.script_logs.push(line);
            }
        }
        Ok(evaluation.result?)
    }

    /// Resolves the values of an `env` block in the scope around it.
    async fn expand_env(
        &self,
        step_index: usize,
        command: &str,
        env: &BTreeMap<String, String>,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult<BTreeMap<String, String>> {
        let mut frame = BTreeMap::new();
        for (name, value) in env {
            let label = format!("{command} env `{name}`");
            let value = self
                .expand(step_index, command, label, value, state, cancel)
                .await?;
            self.config.runtime_secrets.record(name, &value);
            frame.insert(name.clone(), value);
        }
        Ok(frame)
    }

    fn scrub_failed_step(&self, ctx: &mut FailedStepContext) {
        ctx.label = self.scrub(&ctx.label);
        ctx.message = self.scrub(&ctx.message);
        if let Some(ref app_id) = ctx.failed_app_id {
            ctx.failed_app_id = Some(self.scrub(app_id));
        }
        if let Some(ref vc) = ctx.visible_context {
            ctx.visible_context = Some(vc.map_items(|item| self.scrub(item)));
        }
        if let Some(ref mut sig) = ctx.crash_signal
            && let Some(ref detail) = sig.detail
        {
            sig.detail = Some(self.scrub(detail));
        }
        if let Some(ref mut source) = ctx.source
            && let Some(ref file) = source.flow_file
        {
            source.flow_file = Some(self.scrub(file));
        }
    }

    /// Combines a flow's result with that of its `onFlowComplete` steps. An earlier failure wins, and
    /// the hook's error is then only recorded. `primary_mismatch` is what `state` had before the hook.
    fn merge_complete_hook(
        &self,
        primary: StepResult,
        primary_mismatch: Option<VisualMismatch>,
        complete: StepResult,
        state: &mut RuntimeState,
    ) -> StepResult {
        if primary.is_err() {
            // An `assertScreenshot` of the hook replaced or cleared it.
            state.visual_mismatch = primary_mismatch;
        }
        let Err(mut hook_err) = complete else {
            return primary;
        };
        if hook_err.failed_app_id.is_none() {
            hook_err.failed_app_id = state.app_id.clone();
        }
        if primary.is_ok() {
            return Err(hook_err);
        }
        self.scrub_failed_step(&mut hook_err);
        warn!(
            command = %hook_err.command,
            "onFlowComplete hook failed after primary flow failure; preserving primary error"
        );
        state
            .hook_errors
            .push(format!("{}: {}", hook_err.label, hook_err.message));
        primary
    }

    /// Runs `onFlowFailure` steps after `failed`. Nothing they do changes how the flow failed: an error of
    /// theirs is only recorded, and what is known about the failure is kept from before the first step.
    ///
    /// Does nothing if the run was cancelled or timed out, or a checkpoint attempt will be replayed.
    fn run_failure_hook<'a, D: PlatformDriver + ?Sized>(
        &'a self,
        driver: &'a D,
        hook: FailureHook<'a>,
        failed: &'a mut FailedStepContext,
        state: &'a mut RuntimeState,
        cancel: &'a CancellationToken,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            let is_over = |state: &RuntimeState| {
                // The crash check can use up the time shortly before `cancel` is set.
                let is_late = self
                    .config
                    .flow_timeout
                    .is_some_and(|limit| state.attempt_started.elapsed() >= limit);
                is_late || cancel.is_cancelled() || state.checkpoint_info.abort.is_some()
            };
            if hook.steps.is_empty() || failed.kind == StepFailureKind::Cancelled || is_over(state)
            {
                return;
            }
            // The hook can leave the last screen of the flow.
            state.audit_screen();
            // The hooks of the flows around this one run for the same failure.
            let is_known = state
                .failure_snapshot
                .as_ref()
                .is_some_and(|snapshot| snapshot.step_index == failed.step_index);
            if !is_known {
                let mut snapshot = self.snapshot_failure(driver, failed, state, cancel).await;
                let is_over = is_over(state);
                if is_over {
                    // The hook does not run, so the device still shows the failure.
                    snapshot.screenshot = None;
                }
                state.failure_snapshot = Some(snapshot);
                if is_over {
                    return;
                }
            }

            info!(steps = hook.steps.len(), "running onFlowFailure steps");
            state.failure_hooks_ran = true;
            let app_id = state.app_id.clone();
            let mismatch = state.visual_mismatch.take();
            // A flow that the hook runs can fail too, and keep its own evidence.
            let snapshot = state.failure_snapshot.take();
            if let Some(source) = hook.source {
                state.call_stack.push(source.to_path_buf());
            }
            let result = self
                .execute_steps(driver, hook.steps, hook.lines, hook.dir, state, cancel)
                .await;
            if hook.source.is_some() {
                state.call_stack.pop();
            }
            state.app_id = app_id;
            state.visual_mismatch = mismatch;
            state.failure_snapshot = snapshot;
            if let Err(mut err) = result {
                self.scrub_failed_step(&mut err);
                warn!(
                    command = %err.command,
                    "onFlowFailure hook failed; preserving primary error"
                );
                state
                    .hook_errors
                    .push(format!("onFlowFailure: {}: {}", err.label, err.message));
            }
        })
    }

    async fn snapshot_failure<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        failed: &mut FailedStepContext,
        state: &RuntimeState,
        cancel: &CancellationToken,
    ) -> FailureSnapshot {
        let screenshot = if self.config.capture_failure_screenshot {
            let app_id = failed.failed_app_id.as_deref().unwrap_or_default();
            let taken = capture(cancel, |cancel| async move {
                driver.take_screenshot(app_id, &cancel).await
            });
            Some(
                taken
                    .await
                    .ok_or_else(|| "the device gave no screenshot".to_string()),
            )
        } else {
            None
        };
        FailureSnapshot {
            step_index: failed.step_index,
            tree_was_unreadable: state.tree_was_unreadable_for(failed),
            // The hook can start the app again, or crash it.
            crash_probe_completed: self.probe_crash(driver, failed, state, cancel).await,
            last_hierarchy: state.last_hierarchy.clone(),
            screenshot,
        }
    }

    /// Runs the root flow inside the workspace hooks: workspace `onFlowStart`, the flow with its own
    /// hooks, after a failure workspace `onFlowFailure`, then workspace `onFlowComplete` in any case.
    async fn execute_root_flow<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        flow: &ParsedFlow,
        flow_dir: &Path,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult {
        let Some(hooks) = self.config.workspace_hooks.as_deref() else {
            return self
                .execute_parsed_flow(driver, flow, flow_dir, false, state, cancel)
                .await;
        };
        let (header, lines) = (&hooks.flow.header, &hooks.flow.lines);
        let mut result = self
            .execute_workspace_hook(
                driver,
                hooks,
                &header.on_flow_start,
                &lines.on_flow_start,
                state,
                cancel,
            )
            .await;
        if result.is_ok() {
            result = self
                .execute_parsed_flow(driver, flow, flow_dir, false, state, cancel)
                .await;
        }
        if let Err(ref mut failed) = result
            && failed.failed_app_id.is_none()
        {
            failed.failed_app_id = state.app_id.clone();
        }
        if let Err(ref mut failed) = result {
            let hook = FailureHook {
                steps: &header.on_flow_failure,
                lines: &lines.on_flow_failure,
                dir: hooks.source.parent().unwrap_or(&hooks.source),
                source: Some(&hooks.source),
            };
            self.run_failure_hook(driver, hook, failed, state, cancel)
                .await;
        }
        if cancel.is_cancelled() || state.checkpoint_info.abort.is_some() {
            return result;
        }
        let mismatch = state.visual_mismatch.take();
        let complete = self
            .execute_workspace_hook(
                driver,
                hooks,
                &header.on_flow_complete,
                &lines.on_flow_complete,
                state,
                cancel,
            )
            .await;
        self.merge_complete_hook(result, mismatch, complete, state)
    }

    /// Runs hook steps with the workspace config on top of the call stack, so failures point at it.
    async fn execute_workspace_hook<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        hooks: &WorkspaceHooks,
        steps: &[FlowStep],
        lines: &[StepLines],
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult {
        let dir = hooks.source.parent().unwrap_or(&hooks.source);
        state.call_stack.push(hooks.source.clone());
        let result = self
            .execute_steps(driver, steps, lines, dir, state, cancel)
            .await;
        state.call_stack.pop();
        result
    }

    fn execute_parsed_flow<'a, D: PlatformDriver + ?Sized>(
        &'a self,
        driver: &'a D,
        flow: &'a ParsedFlow,
        flow_dir: &'a Path,
        is_child_flow: bool,
        state: &'a mut RuntimeState,
        cancel: &'a CancellationToken,
    ) -> Pin<Box<dyn Future<Output = StepResult> + Send + 'a>> {
        Box::pin(async move {
            // Push header env frame (interpolated in parent scope) BEFORE resolving header appId/url.
            let header_env = self
                .expand_env(state.step_counter, "env", &flow.header.env, state, cancel)
                .await?;
            let pushed_header_env = !header_env.is_empty();
            if pushed_header_env {
                state.env.push(header_env);
            }

            // Resolve header target (`appId` or URL-only Web `url`) using loaded header `env`.
            // Explicit `config.app_id_override` takes precedence for the root flow; child flows
            // temporarily scope their own header target and restore the parent on return.
            let prev_app_id = state.app_id.clone();
            let raw_header_target = flow.header.app_id.as_deref().or(flow.header.url.as_deref());
            let header_target = match raw_header_target {
                Some(raw) => {
                    let label = "Interpolate flow header target";
                    let index = state.step_counter;
                    match self
                        .expand(index, "header", label, raw, state, cancel)
                        .await
                    {
                        Ok(resolved) => Some(resolved),
                        Err(err) => {
                            if pushed_header_env {
                                state.env.pop();
                            }
                            return Err(err);
                        }
                    }
                }
                None => None,
            };

            if is_child_flow {
                if let Some(target) = header_target {
                    state.app_id = Some(target);
                }
            } else if self.config.app_id_override.is_none()
                && let Some(target) = header_target
            {
                state.app_id = Some(target);
            }

            // Root-only: decide checkpoint use before any step runs. The returned steps replace both
            // `onFlowStart` and the main steps: on a hit, they are the relaunch steps followed by the
            // steps after the prefix.
            let checkpoint_steps = if !is_child_flow
                && state.checkpoint_mode != AttemptMode::Off
                && self.config.checkpoints.is_some()
            {
                self.prepare_checkpoint(driver, flow, flow_dir, state, cancel)
                    .await
            } else {
                None
            };
            let (main_steps, main_lines): (&[FlowStep], &[StepLines]) = match checkpoint_steps {
                Some((ref steps, ref lines)) => (steps, lines),
                None => (&flow.steps, &flow.lines.steps),
            };

            // 1. onFlowStart -> 2. main steps. An attempt aborted while planning its checkpoint
            // runs nothing; the caller replays it cold.
            let mut primary_result = if !is_child_flow && state.checkpoint_info.abort.is_some() {
                Err(Box::new(FailedStepContext {
                    step_index: state.step_counter,
                    command: "checkpoint".to_string(),
                    label: "Checkpoint fallback".to_string(),
                    kind: StepFailureKind::Cancelled,
                    message: "checkpoint attempt aborted; replaying cold".to_string(),
                    failed_app_id: None,
                    visible_context: None,
                    crash_signal: None,
                    source: None,
                }))
            } else if checkpoint_steps.is_some() {
                Ok(())
            } else {
                self.execute_steps(
                    driver,
                    &flow.header.on_flow_start,
                    &flow.lines.on_flow_start,
                    flow_dir,
                    state,
                    cancel,
                )
                .await
            };
            if primary_result.is_ok() {
                primary_result = if !is_child_flow && state.checkpoint.is_some() {
                    self.execute_root_steps_with_checkpoint(
                        driver, main_steps, main_lines, flow_dir, state, cancel,
                    )
                    .await
                } else {
                    self.execute_steps(driver, main_steps, main_lines, flow_dir, state, cancel)
                        .await
                };
            }

            if self.config.capture_final_screenshot
                && !is_child_flow
                && primary_result.is_ok()
                && state.screenshots.is_empty()
                && !cancel.is_cancelled()
            {
                state.final_screenshot =
                    Some(self.take_final_screenshot(driver, state, cancel).await);
            }

            // Capture the primary failing app target BEFORE running any hook after the main steps so
            // a cleanup hook launching another app cannot overwrite the primary crash-probe target.
            if let Err(ref mut failed) = primary_result
                && failed.failed_app_id.is_none()
            {
                failed.failed_app_id = state.app_id.clone();
            }

            // 3. onFlowFailure runs only after a failure, and never changes it.
            if let Err(ref mut failed) = primary_result {
                let hook = FailureHook {
                    steps: &flow.header.on_flow_failure,
                    lines: &flow.lines.on_flow_failure,
                    dir: flow_dir,
                    source: None,
                };
                self.run_failure_hook(driver, hook, failed, state, cancel)
                    .await;
            }

            // 4. onFlowComplete acts like `finally` on non-cancelled runs, preserving primary error.
            // An aborted checkpoint attempt is discarded and replayed, so its hooks must not run.
            if !cancel.is_cancelled()
                && state.checkpoint_info.abort.is_none()
                && !flow.header.on_flow_complete.is_empty()
            {
                // The hooks can leave the last screen of the flow.
                state.audit_screen();
                let mismatch = state.visual_mismatch.take();
                let complete_result = self
                    .execute_steps(
                        driver,
                        &flow.header.on_flow_complete,
                        &flow.lines.on_flow_complete,
                        flow_dir,
                        state,
                        cancel,
                    )
                    .await;
                primary_result =
                    self.merge_complete_hook(primary_result, mismatch, complete_result, state);
            }

            if is_child_flow {
                state.app_id = prev_app_id;
            }
            if pushed_header_env {
                state.env.pop();
            }

            primary_result
        })
    }

    /// The workspace-relative `/` key and the lexical path of the file that a flow in `flow_dir` runs as
    /// `raw_rel`. Reads nothing.
    fn locate_checkpoint_subflow(
        &self,
        raw_rel: &str,
        flow_dir: &Path,
        state: &RuntimeState,
    ) -> Result<(String, PathBuf), String> {
        validate_relative_path_syntax(raw_rel, "subflow").map_err(|err| err.to_string())?;
        let lexical = lexical_normalize(&flow_dir.join(raw_rel));
        let rel = lexical
            .strip_prefix(&state.canonical_workspace)
            .ok()
            .filter(|rel| !rel.as_os_str().is_empty())
            .ok_or("the subflow escapes the workspace")?;
        let rel_key = rel.to_string_lossy().replace('\\', "/");
        Ok((rel_key, lexical))
    }

    /// Loads a root `runFlow` file for checkpoint planning from the closure snapshot or disk,
    /// returning the parsed flow, its workspace-relative `/` key, and its lexical path.
    fn load_checkpoint_subflow(
        &self,
        raw_rel: &str,
        flow_dir: &Path,
        state: &RuntimeState,
    ) -> Result<(ParsedFlow, String, PathBuf), String> {
        let (rel_key, lexical) = self.locate_checkpoint_subflow(raw_rel, flow_dir, state)?;
        let text = if let Some(ref snapshot) = self.config.closure_snapshot {
            let bytes = snapshot
                .get(&rel_key)
                .ok_or_else(|| "the subflow is missing from the closure snapshot".to_string())?;
            String::from_utf8_lossy(bytes).into_owned()
        } else {
            let confined = confine_relative_read_path(
                &state.canonical_workspace,
                flow_dir,
                raw_rel,
                MAX_FILE_BYTES,
                "subflow",
            )
            .map_err(|err| err.to_string())?;
            fs::read_to_string(&confined.canonical).map_err(|err| err.to_string())?
        };
        let parsed = parse_flow(&text).map_err(|err| err.to_string())?;
        Ok((parsed, rel_key, lexical))
    }

    /// Hashes every file that the steps `prefix` of the root flow run, by workspace-relative path.
    /// `flow_dir` is the directory of the root flow.
    fn hash_prefix_files(
        &self,
        prefix: &[FlowStep],
        flow_dir: &Path,
        state: &RuntimeState,
    ) -> Result<BTreeMap<String, String>, String> {
        let mut paths = BTreeSet::new();
        collect_subflow_paths(prefix, &mut paths)?;
        let mut files = BTreeMap::new();
        for path in paths {
            let (_, rel_key, lexical) = self.load_checkpoint_subflow(path, flow_dir, state)?;
            if let Some(ref snapshot) = self.config.closure_snapshot {
                files.extend(snapshot_subflow_files(snapshot, &rel_key)?);
            } else {
                let closure = deja_core::collect_flow_closure(&state.canonical_workspace, &lexical)
                    .map_err(|err| err.to_string())?;
                files.extend(closure.files.into_iter().map(|f| (f.source, f.sha256)));
            }
        }
        Ok(files)
    }

    /// The flow at `path`, a key of [`Self::hash_prefix_files`]. `None` for other files, such as media.
    fn parse_prefix_file(&self, path: &str, state: &RuntimeState) -> Option<ParsedFlow> {
        let bytes = match self.config.closure_snapshot {
            Some(ref snapshot) => snapshot.get(path).cloned(),
            None => fs::read(state.canonical_workspace.join(path)).ok(),
        }?;
        parse_flow(&String::from_utf8_lossy(&bytes)).ok()
    }

    /// Fails if one of the prefix steps `steps` launches, stops or clears another app than the one of
    /// `scan`. A hit would skip that, and the checkpoint has nothing of the other app. Follows the targets
    /// and variables like a run does, so the caller has to restore `state.app_id`.
    fn check_prefix_apps(
        &self,
        steps: &[FlowStep],
        flow_dir: &Path,
        depth: usize,
        scan: &mut PrefixScan<'_>,
        state: &mut RuntimeState,
    ) -> Result<(), String> {
        const OTHER_APP: &str = "the prefix launches, stops or clears another app";
        for step in steps {
            scan.count_step()?;
            let (body, env) = match step {
                FlowStep::LaunchApp(LaunchAppStep { app_id, .. })
                | FlowStep::StopApp(AppTargetStep { app_id })
                | FlowStep::KillApp(AppTargetStep { app_id })
                | FlowStep::ClearState(AppTargetStep { app_id }) => {
                    let app_id = match app_id {
                        Some(raw) => state.env.interpolate(raw).ok(),
                        None => state.app_id.clone(),
                    };
                    if app_id.as_deref() != Some(scan.app_id) {
                        return Err(OTHER_APP.to_string());
                    }
                    if matches!(step, FlowStep::LaunchApp(_)) {
                        state.app_id = app_id;
                    }
                    continue;
                }
                FlowStep::Repeat(step) => {
                    self.check_prefix_apps(&step.commands, flow_dir, depth, scan, state)?;
                    continue;
                }
                FlowStep::RunFlow(step) if never_runs_on(state.platform, step.when.as_ref()) => {
                    continue;
                }
                FlowStep::RunFlow(step) => (&step.target, &step.env),
                FlowStep::Retry(step) => (&step.target, &step.env),
                _ => continue,
            };
            let frame = interpolate_frame(env, state)?;
            state.env.push(frame);
            let result = match body {
                RunFlowTarget::Commands(commands) => {
                    self.check_prefix_apps(commands, flow_dir, depth, scan, state)
                }
                RunFlowTarget::File(path) => {
                    self.check_prefix_file_apps(path, flow_dir, depth + 1, scan, state)
                }
            };
            state.env.pop();
            result?;
        }
        Ok(())
    }

    /// [`Self::check_prefix_apps`] for the file at `path`, which has a scope of its own.
    fn check_prefix_file_apps(
        &self,
        path: &str,
        flow_dir: &Path,
        depth: usize,
        scan: &mut PrefixScan<'_>,
        state: &mut RuntimeState,
    ) -> Result<(), String> {
        if depth > MAX_FLOW_DEPTH {
            return Err("the prefix runs flows that are nested too deeply".to_string());
        }
        scan.count_step()?;
        let (key, file) = self.locate_checkpoint_subflow(path, flow_dir, state)?;
        // The same file with the same app and variables does the same again.
        let scope = (key.clone(), state.app_id.clone(), env_digest(&state.env));
        if !scan.seen.insert(scope) {
            return Ok(());
        }
        let flow = match scan.flows.get(&key) {
            Some(flow) => Arc::clone(flow),
            None => {
                let (flow, _, _) = self.load_checkpoint_subflow(path, flow_dir, state)?;
                let flow = Arc::new(flow);
                scan.flows.insert(key, Arc::clone(&flow));
                flow
            }
        };
        let dir = file.parent().unwrap_or(flow_dir);
        let frame = interpolate_frame(&flow.header.env, state)?;
        state.env.push(frame);
        let parent_app_id = state.app_id.clone();
        let mut result = Ok(());
        if let Some(raw) = header_target(&flow.header) {
            match state.env.interpolate(raw) {
                Ok(app_id) => state.app_id = Some(app_id),
                Err(err) => result = Err(err.to_string()),
            }
        }
        let header = &flow.header;
        for steps in [
            &header.on_flow_start,
            &flow.steps,
            &header.on_flow_failure,
            &header.on_flow_complete,
        ] {
            result = result.and_then(|()| self.check_prefix_apps(steps, dir, depth, scan, state));
        }
        state.app_id = parent_app_id;
        state.env.pop();
        result
    }

    /// Why `steps`, which run on the restored page of a Web app, may need the browser history of the
    /// prefix. `None` if none of them can go back. `seen` has the files that were already looked at, and
    /// `depth` is the number of files around `steps`.
    fn needs_history(
        &self,
        steps: &[FlowStep],
        flow_dir: &Path,
        depth: usize,
        seen: &mut BTreeSet<String>,
        state: &RuntimeState,
    ) -> Option<&'static str> {
        const GOES_BACK: &str = "a step after the prefix can go back in the browser history, which checkpoints do not save";
        const UNKNOWN: &str = "a flow that runs after the prefix cannot be read, so it is not known whether it goes back in the browser history";
        const TOO_DEEP: &str = "the flows that run after the prefix are nested too deeply to check whether they go back in the browser history";
        steps.iter().find_map(|step| {
            let target = match step {
                FlowStep::Back => return Some(GOES_BACK),
                // A variable can have any value here.
                FlowStep::PressKey(step) => {
                    let is_back = step.key.trim().eq_ignore_ascii_case("back");
                    return (is_back || step.key.contains("${")).then_some(GOES_BACK);
                }
                FlowStep::Repeat(step) => {
                    return self.needs_history(&step.commands, flow_dir, depth, seen, state);
                }
                FlowStep::RunFlow(step) if !never_runs_on("web", step.when.as_ref()) => {
                    &step.target
                }
                FlowStep::Retry(step) => &step.target,
                _ => return None,
            };
            let path = match target {
                RunFlowTarget::Commands(commands) => {
                    return self.needs_history(commands, flow_dir, depth, seen, state);
                }
                RunFlowTarget::File(path) => path,
            };
            let Ok((key, _)) = self.locate_checkpoint_subflow(path, flow_dir, state) else {
                return Some(UNKNOWN);
            };
            // First, because a file that was looked at needs no further look, however deep it is used.
            if seen.contains(&key) {
                return None;
            }
            if depth >= MAX_FLOW_DEPTH {
                return Some(TOO_DEEP);
            }
            seen.insert(key);
            let Ok((flow, _, file)) = self.load_checkpoint_subflow(path, flow_dir, state) else {
                return Some(UNKNOWN);
            };
            let dir = file.parent().unwrap_or(flow_dir);
            let header = &flow.header;
            [
                &header.on_flow_start,
                &flow.steps,
                &header.on_flow_failure,
                &header.on_flow_complete,
            ]
            .into_iter()
            .find_map(|steps| self.needs_history(steps, dir, depth + 1, seen, state))
        })
    }

    /// Plans checkpoint use for the root flow. Returns the steps to run instead of `onFlowStart` and the
    /// main steps on a restored hit, or when a checkpoint has to be created after a prefix with
    /// `onFlowStart` steps. Otherwise `None`, possibly scheduling checkpoint creation after the prefix.
    /// The returned line table is parallel to the steps; synthetic relaunch steps have no line.
    async fn prepare_checkpoint<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        flow: &ParsedFlow,
        flow_dir: &Path,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> Option<(Vec<FlowStep>, Vec<StepLines>)> {
        let settings = self.config.checkpoints.as_ref()?;
        let ineligible = |state: &mut RuntimeState, reason: String| {
            debug!(reason = %reason, "flow does not qualify for a checkpoint");
            state
                .checkpoint_info
                .set(CheckpointStatus::Ineligible, Some(reason));
        };

        if self
            .config
            .workspace_hooks
            .as_ref()
            .is_some_and(|hooks| !hooks.flow.header.on_flow_start.is_empty())
        {
            ineligible(state, "the workspace has onFlowStart hooks".to_string());
            return None;
        }

        let platform = driver.platform();
        let loaded = match launch_subflow_path(flow)
            .map(|path| self.load_checkpoint_subflow(path, flow_dir, state))
        {
            Some(Ok((subflow, _, _))) => Some(subflow),
            Some(Err(reason)) => {
                ineligible(
                    state,
                    format!("the prefix subflow cannot be read: {reason}"),
                );
                return None;
            }
            None => None,
        };
        let subflow = loaded.as_ref();
        let shape = match match_prefix(flow, subflow, platform) {
            Ok(shape) => shape,
            Err(reason) => {
                ineligible(state, reason.to_string());
                return None;
            }
        };

        // A hit starts on the last page of the prefix, with nothing before it in the history.
        if platform == "web" {
            let mut seen = BTreeSet::new();
            let rest = [
                &flow.steps[shape.main.len()..],
                flow.header.on_flow_failure.as_slice(),
                flow.header.on_flow_complete.as_slice(),
            ];
            let mut reason = rest
                .into_iter()
                .find_map(|steps| self.needs_history(steps, flow_dir, 0, &mut seen, state));
            if let Some(hooks) = self.config.workspace_hooks.as_deref() {
                let dir = hooks.source.parent().unwrap_or(&hooks.source);
                let header = &hooks.flow.header;
                for steps in [&header.on_flow_failure, &header.on_flow_complete] {
                    reason = reason.or_else(|| self.needs_history(steps, dir, 0, &mut seen, state));
                }
            }
            if let Some(reason) = reason {
                ineligible(state, reason.to_string());
                return None;
            }
        }

        let scope = match driver.checkpoint_scope(cancel).await {
            Ok(Some(scope)) => scope,
            Ok(None) => {
                state.checkpoint_info.set(
                    CheckpointStatus::Unsupported,
                    Some(format!("the {platform} driver cannot snapshot app state")),
                );
                return None;
            }
            Err(_) if cancel.is_cancelled() => {
                state.checkpoint_info.abort = Some(AttemptAbort::OutOfTime);
                return None;
            }
            Err(err) => {
                let reason = match err {
                    DriverError::Unsupported(err)
                        if err.capability == DriverCapability::StateCheckpoints =>
                    {
                        err.reason
                    }
                    err => format!("cannot identify the device: {err}"),
                };
                state
                    .checkpoint_info
                    .set(CheckpointStatus::Unsupported, Some(self.scrub(&reason)));
                return None;
            }
        };
        // Snapshots exclude the keychain, so every relaunch on saved state runs with a cleared
        // keychain; that needs a driver that can clear it.
        let clears_keychain = !clear_state_covers_credentials(platform);
        if clears_keychain
            && !driver
                .capabilities()
                .supports(DriverCapability::ClearKeychain)
        {
            state.checkpoint_info.set(
                CheckpointStatus::Unsupported,
                Some("the driver cannot clear the keychain".to_string()),
            );
            return None;
        }

        let hashed = self
            .hash_prefix_files(shape.hooks, flow_dir, state)
            .and_then(|hook_files| {
                let mut files = self.hash_prefix_files(shape.main, flow_dir, state)?;
                files.extend(hook_files.clone());
                Ok((hook_files, files))
            });
        let (hook_files, files) = match hashed {
            Ok(files) => files,
            Err(reason) => {
                ineligible(
                    state,
                    self.scrub(&format!("the prefix files cannot be hashed: {reason}")),
                );
                return None;
            }
        };

        // Reject prefixes a hit cannot reproduce: keychain clearing, extra launches with other
        // options, or screenshots. Checked over the root prefix steps and every reached flow.
        let mut audit = PrefixAudit::default();
        for steps in [shape.hooks, shape.main] {
            audit.add_steps(steps);
            audit.screenshots |= asserts_screenshot(steps);
            audit.add_expressions(&steps);
        }
        audit.add_expressions(&flow.header.env);
        for path in files.keys() {
            let Some(parsed) = self.parse_prefix_file(path, state) else {
                continue;
            };
            audit.add_flow(&parsed);
            let header = &parsed.header;
            let all_steps = [
                &parsed.steps,
                &header.on_flow_start,
                &header.on_flow_failure,
                &header.on_flow_complete,
            ];
            audit.screenshots |= all_steps.iter().any(|steps| asserts_screenshot(steps));
            if hook_files.contains_key(path)
                && all_steps.iter().any(|steps| find_conditional_step(steps))
            {
                ineligible(
                    state,
                    "onFlowStart runs a flow with optional or conditional steps".to_string(),
                );
                return None;
            }
        }
        if let Some(reason) = audit.ineligible_reason() {
            ineligible(state, reason.to_string());
            return None;
        }

        // Resolve the launch target in the scope the clean launch runs in during a cold replay.
        let app_id = {
            let mut pushed = 0usize;
            let mut frames: Vec<&BTreeMap<String, String>> = Vec::new();
            let launch_header = shape.launch_run_flow.and(subflow).map(|sub| &sub.header);
            frames.extend(shape.launch_run_flow.map(|run_flow| &run_flow.env));
            frames.extend(launch_header.map(|header| &header.env));
            let mut resolved: Option<String> = None;
            let mut failed = false;
            for frame in frames {
                let mut interp = BTreeMap::new();
                for (k, v) in frame {
                    match state.env.interpolate(v) {
                        Ok(value) => {
                            interp.insert(k.clone(), value);
                        }
                        Err(_) => failed = true,
                    }
                }
                state.env.push(interp);
                pushed += 1;
            }
            if !failed {
                let raw = shape
                    .launch
                    .app_id
                    .as_ref()
                    .or_else(|| launch_header.and_then(header_target));
                resolved = match raw {
                    Some(raw) => state.env.interpolate(raw).ok(),
                    None => state.app_id.clone(),
                };
            }
            for _ in 0..pushed {
                state.env.pop();
            }
            resolved.filter(|id| !id.is_empty())
        };
        let Some(app_id) = app_id else {
            ineligible(
                state,
                "the clean launch has no resolvable app id".to_string(),
            );
            return None;
        };

        let root_app_id = state.app_id.clone();
        let mut scan = PrefixScan::new(&app_id);
        let mut checked = Ok(());
        for steps in [shape.hooks, shape.main] {
            checked =
                checked.and_then(|()| self.check_prefix_apps(steps, flow_dir, 0, &mut scan, state));
        }
        state.app_id = root_app_id;
        if let Err(reason) = checked {
            ineligible(state, self.scrub(&reason));
            return None;
        }

        let env = state.env.merged();
        let mut execution = settings.execution.clone();
        // Decides which elements a screen signature covers.
        execution.insert(
            "includeSystemUi".to_string(),
            self.config.include_system_ui.to_string(),
        );
        let key = match checkpoint_key(&KeyInputs {
            salt: &settings.salt,
            scope: &scope,
            app_id: &app_id,
            hook_steps: shape.hooks,
            prefix_steps: shape.main,
            files: &files,
            env: &env,
            execution: &execution,
            volatile_env: &settings.volatile_env,
        }) {
            Ok(key) => key,
            Err(reason) => {
                ineligible(state, reason);
                return None;
            }
        };
        state.checkpoint_info.key = Some(key.clone());

        let store = match CheckpointStore::open(&settings.dir) {
            Ok(store) => store,
            Err(reason) => {
                state
                    .checkpoint_info
                    .set(CheckpointStatus::Replayed, Some(self.scrub(&reason)));
                return None;
            }
        };
        let relaunch = relaunch_steps(&shape, subflow);
        let restore_parent_app_id = shape.launch_run_flow.is_some();
        match store.lookup(&key) {
            Lookup::Unverifiable => {
                state.checkpoint_info.set(
                    CheckpointStatus::Replayed,
                    Some("this prefix was marked as not checkpointable".to_string()),
                );
                None
            }
            Lookup::Ready {
                screen_hash,
                state_dir,
            } => {
                // Clear the keychain first so a session another run left behind can never stand
                // in for the restored one; an app whose session lives in the keychain then
                // fails verification and replays cold.
                if clears_keychain && let Err(err) = driver.clear_keychain(cancel).await {
                    if cancel.is_cancelled() {
                        state.checkpoint_info.abort = Some(AttemptAbort::OutOfTime);
                    } else {
                        state.checkpoint_info.set(
                            CheckpointStatus::Replayed,
                            Some(self.scrub(&format!("clearing the keychain failed: {err}"))),
                        );
                    }
                    return None;
                }
                // Before the restore, so that a run in parallel does not evict it meanwhile.
                store.touch(&key);
                match driver.restore_app_state(&app_id, &state_dir, cancel).await {
                    Ok(()) => {
                        state.last_hierarchy = None;
                        state.last_hierarchy_is_fresh = false;
                        state.checkpoint = Some(ActiveCheckpoint {
                            key,
                            app_id,
                            restore_parent_app_id,
                            after_root_step: relaunch.len() - 1,
                            phase: ActivePhase::Verify {
                                expected: screen_hash,
                            },
                        });
                        let rest = shape.main.len();
                        let mut lines = vec![StepLines::default(); relaunch.len()];
                        lines.extend_from_slice(flow.lines.steps.get(rest..).unwrap_or_default());
                        let mut steps = relaunch;
                        steps.extend_from_slice(&flow.steps[rest..]);
                        Some((steps, lines))
                    }
                    Err(_) if cancel.is_cancelled() => {
                        // Out of time (or cancelled) mid-restore: keep the checkpoint and let
                        // the caller replay cold with a fresh budget.
                        state.checkpoint_info.abort = Some(AttemptAbort::OutOfTime);
                        None
                    }
                    Err(err) => {
                        // For example, another Android user can be active now. A cold replay would then
                        // work with the wrong app. Nothing is wrong with the checkpoint.
                        let changed = match driver.checkpoint_scope(cancel).await {
                            Ok(Some(now)) if now != scope => {
                                Some("the device changed during the restore".to_string())
                            }
                            Err(DriverError::Unsupported(err))
                                if err.capability == DriverCapability::StateCheckpoints =>
                            {
                                Some(err.reason)
                            }
                            _ => None,
                        };
                        if cancel.is_cancelled() {
                            state.checkpoint_info.abort = Some(AttemptAbort::OutOfTime);
                            return None;
                        }
                        if let Some(reason) = changed {
                            let reason =
                                self.scrub(&format!("restoring the checkpoint failed: {reason}"));
                            state
                                .checkpoint_info
                                .set(CheckpointStatus::Unsupported, Some(reason.clone()));
                            state.checkpoint_info.abort = Some(AttemptAbort::DeviceChanged(reason));
                            return None;
                        }
                        // The cold replay starts with its own clean launch, so a partial restore
                        // cannot leak into it.
                        state.checkpoint_info.invalidated = store.invalidate(&key);
                        state.checkpoint_info.set(
                            CheckpointStatus::Replayed,
                            Some(self.scrub(&format!("restoring the checkpoint failed: {err}"))),
                        );
                        None
                    }
                }
            }
            Lookup::Missing => {
                state.checkpoint = Some(ActiveCheckpoint {
                    key,
                    app_id,
                    restore_parent_app_id,
                    after_root_step: shape.len() - 1,
                    phase: ActivePhase::Create {
                        relaunch_steps: relaunch,
                    },
                });
                if shape.hooks.is_empty() {
                    return None;
                }
                // The checkpoint may be due right after `onFlowStart`, so both run in one sequence.
                let mut lines = flow.lines.on_flow_start.clone();
                lines.resize(shape.hooks.len(), StepLines::default());
                lines.extend_from_slice(&flow.lines.steps);
                Some(([shape.hooks, &flow.steps].concat(), lines))
            }
        }
    }

    /// Root step loop that runs the scheduled checkpoint hook right after its root step.
    #[allow(clippy::too_many_arguments)]
    async fn execute_root_steps_with_checkpoint<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        steps: &[FlowStep],
        lines: &[StepLines],
        flow_dir: &Path,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult {
        // A cold file-based subflow restores the parent's app target when it returns; the
        // synthetic inline relaunch of a subflow-owned launch must do the same.
        let parent_app_id = state.app_id.clone();
        for (index, step) in steps.iter().enumerate() {
            let result = self
                .execute_located_step(driver, step, lines.get(index), flow_dir, state, cancel)
                .await;
            if let Err(err) = result {
                // While a restore is unverified, only the synthetic relaunch has run.
                let is_restoring = state
                    .checkpoint
                    .as_ref()
                    .is_some_and(|active| matches!(active.phase, ActivePhase::Verify { .. }));
                return Err(if !is_restoring {
                    err
                } else if cancel.is_cancelled() {
                    self.checkpoint_abort(state, AttemptAbort::OutOfTime)
                } else {
                    let reason = self.scrub(&format!(
                        "relaunching on the restored state failed: {}",
                        err.message
                    ));
                    self.checkpoint_abort(state, AttemptAbort::RestoreRelaunchFailed(reason))
                });
            }
            if state
                .checkpoint
                .as_ref()
                .is_some_and(|active| active.after_root_step == index)
                && let Some(active) = state.checkpoint.take()
            {
                if active.restore_parent_app_id
                    && matches!(active.phase, ActivePhase::Verify { .. })
                {
                    state.app_id = parent_app_id.clone();
                }
                self.run_checkpoint_hook(driver, active, flow_dir, state, cancel)
                    .await?;
            }
        }
        Ok(())
    }

    /// Ends an attempt in which no step of the flow has run, so that the caller replays it cold.
    fn checkpoint_abort(
        &self,
        state: &mut RuntimeState,
        abort: AttemptAbort,
    ) -> Box<FailedStepContext> {
        state.checkpoint_info.abort = Some(abort);
        Box::new(FailedStepContext {
            step_index: state.step_counter,
            command: "checkpoint".to_string(),
            label: "Checkpoint fallback".to_string(),
            kind: StepFailureKind::Cancelled,
            message: "checkpoint attempt aborted; replaying cold".to_string(),
            failed_app_id: None,
            visible_context: None,
            crash_signal: None,
            source: None,
        })
    }

    /// Ends a run whose prefix ran but whose app was then stopped for a checkpoint that could not be
    /// made. The attempt is not discarded, because replaying it would repeat the prefix.
    fn checkpoint_create_failed(
        &self,
        state: &mut RuntimeState,
        app_id: String,
        reason: String,
        cancel: &CancellationToken,
    ) -> Box<FailedStepContext> {
        let (kind, reason) = if state.caller_cancel.is_cancelled() {
            (
                StepFailureKind::Cancelled,
                "checkpoint creation was cancelled".to_string(),
            )
        } else if cancel.is_cancelled() {
            (
                StepFailureKind::Timeout,
                "checkpoint creation ran into the flow timeout".to_string(),
            )
        } else {
            (StepFailureKind::Transport, reason)
        };
        let message = format!(
            "{reason}; prefix was not replayed automatically to avoid repeating side effects"
        );
        state
            .checkpoint_info
            .set(CheckpointStatus::CreateFailed, Some(reason));
        Box::new(FailedStepContext {
            step_index: state.step_counter,
            command: "checkpoint".to_string(),
            label: "Checkpoint creation".to_string(),
            kind,
            message,
            failed_app_id: Some(app_id),
            visible_context: None,
            crash_signal: None,
            source: None,
        })
    }

    /// Verifies a restored checkpoint, or snapshots and verifies a new one after the prefix.
    async fn run_checkpoint_hook<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        active: ActiveCheckpoint,
        flow_dir: &Path,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult {
        let Some(settings) = self.config.checkpoints.as_ref() else {
            return Ok(());
        };
        match active.phase.clone() {
            ActivePhase::Verify { expected } => {
                let matched = self
                    .wait_for_screen_signature(driver, &active.app_id, &expected, cancel)
                    .await;
                if cancel.is_cancelled() {
                    return Err(self.checkpoint_abort(state, AttemptAbort::OutOfTime));
                }
                match matched {
                    ScreenMatch::Matched => {
                        state.checkpoint_info.verified = true;
                        state.checkpoint_info.set(CheckpointStatus::Hit, None);
                        Ok(())
                    }
                    ScreenMatch::Mismatch => {
                        Err(self.checkpoint_abort(state, AttemptAbort::VerifyMismatch))
                    }
                    ScreenMatch::Inconclusive => {
                        Err(self.checkpoint_abort(state, AttemptAbort::Inconclusive))
                    }
                }
            }
            ActivePhase::Create { relaunch_steps } => {
                let store = match CheckpointStore::open(&settings.dir) {
                    Ok(store) => store,
                    Err(reason) => {
                        state
                            .checkpoint_info
                            .set(CheckpointStatus::Replayed, Some(self.scrub(&reason)));
                        return Ok(());
                    }
                };
                let before = self
                    .settled_screen_signature(driver, &active.app_id, cancel)
                    .await;
                if cancel.is_cancelled() {
                    let reason = "checkpoint creation was interrupted".to_string();
                    return Err(self.checkpoint_create_failed(
                        state,
                        active.app_id,
                        reason,
                        cancel,
                    ));
                }
                let Some(before) = before else {
                    // Nothing was touched yet, so the run continues exactly like a cold replay.
                    // Not remembered: a busy screen or a hierarchy error may be transient.
                    state.checkpoint_info.set(
                        CheckpointStatus::Replayed,
                        Some("the screen after the prefix never settled".to_string()),
                    );
                    return Ok(());
                };
                let staging = match store.staging(&active.key) {
                    Ok(staging) => staging,
                    Err(reason) => {
                        state
                            .checkpoint_info
                            .set(CheckpointStatus::Replayed, Some(self.scrub(&reason)));
                        return Ok(());
                    }
                };
                // From here the app is stopped or relaunched, so the run cannot go on like a cold
                // replay unless the checkpoint is verified.
                let created = self
                    .snapshot_and_relaunch(
                        driver,
                        &active,
                        &relaunch_steps,
                        &before,
                        &staging,
                        flow_dir,
                        state,
                        cancel,
                    )
                    .await;
                let failure = match created {
                    // The last capture can match just as the time runs out.
                    Ok(ScreenMatch::Matched) if !cancel.is_cancelled() => None,
                    // Not remembered: the driver may recover on a later run.
                    Ok(ScreenMatch::Matched | ScreenMatch::Inconclusive) => Some(
                        "the screen could not be read to verify the new checkpoint".to_string(),
                    ),
                    Ok(ScreenMatch::Mismatch) => {
                        let reason = "relaunching with the saved state lands on a different screen";
                        if !cancel.is_cancelled() {
                            store.mark_unverifiable(
                                &active.key,
                                driver.platform(),
                                &active.app_id,
                                reason,
                            );
                        }
                        Some(reason.to_string())
                    }
                    Err(CreateError::Unsupported(reason)) => {
                        // Nothing was touched, so the run goes on exactly like a cold replay.
                        CheckpointStore::discard(&staging);
                        state
                            .checkpoint_info
                            .set(CheckpointStatus::Unsupported, Some(reason));
                        return Ok(());
                    }
                    // Not remembered: a failed copy or launch may be transient.
                    Err(CreateError::Failed(reason)) => Some(reason),
                };
                if let Some(reason) = failure {
                    CheckpointStore::discard(&staging);
                    return Err(self.checkpoint_create_failed(
                        state,
                        active.app_id,
                        reason,
                        cancel,
                    ));
                }
                state.checkpoint_info.verified = true;
                let manifest = ready_manifest(driver.platform(), &active.app_id, &before);
                match store.commit(&active.key, &staging, &manifest) {
                    Ok(()) => {
                        state.checkpoint_info.set(CheckpointStatus::Created, None);
                        let limits = settings.limits;
                        let evicted =
                            tokio::task::spawn_blocking(move || store.evict(limits, &active.key))
                                .await;
                        match evicted {
                            Ok(Ok(report)) => debug!(?report, "checkpoint eviction"),
                            Ok(Err(reason)) => debug!(%reason, "checkpoint eviction"),
                            Err(err) => debug!(%err, "checkpoint eviction"),
                        }
                    }
                    Err(reason) => state
                        .checkpoint_info
                        .set(CheckpointStatus::Replayed, Some(self.scrub(&reason))),
                }
                Ok(())
            }
        }
    }

    /// Saves the state of the app in `staging` and relaunches on it exactly as a hit will, then waits
    /// for the screen `before`. The text of an error is scrubbed.
    #[allow(clippy::too_many_arguments)]
    async fn snapshot_and_relaunch<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        active: &ActiveCheckpoint,
        relaunch_steps: &[FlowStep],
        before: &str,
        staging: &Path,
        flow_dir: &Path,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> Result<ScreenMatch, CreateError> {
        let failed = |what: &str, err: &dyn std::fmt::Display| {
            CreateError::Failed(self.scrub(&format!("{what} failed: {err}")))
        };
        match driver
            .snapshot_app_state(&active.app_id, &staging.join(STATE_DIR), cancel)
            .await
        {
            Ok(()) => {}
            Err(DriverError::Unsupported(err))
                if err.capability == DriverCapability::StateCheckpoints =>
            {
                return Err(CreateError::Unsupported(self.scrub(&err.reason)));
            }
            Err(err) => return Err(failed("snapshotting app state", &err)),
        }
        // A hit clears the keychain too, so an app that keeps its session there is never
        // checkpointed.
        if !clear_state_covers_credentials(driver.platform()) {
            driver
                .clear_keychain(cancel)
                .await
                .map_err(|err| failed("clearing the keychain", &err))?;
        }
        state.last_hierarchy = None;
        state.last_hierarchy_is_fresh = false;
        let parent_app_id = state.app_id.clone();
        let relaunched = self
            .execute_steps(driver, relaunch_steps, &[], flow_dir, state, cancel)
            .await;
        if active.restore_parent_app_id {
            state.app_id = parent_app_id;
        }
        relaunched.map_err(|err| failed("relaunching after the snapshot", &err.message))?;
        Ok(self
            .wait_for_screen_signature(driver, &active.app_id, before, cancel)
            .await)
    }

    /// Reads the screen signature until two consecutive reads agree, tolerating hierarchy
    /// errors. Returns `None` when the screen never settles within the bounded poll budget.
    async fn settled_screen_signature<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        app_id: &str,
        cancel: &CancellationToken,
    ) -> Option<String> {
        let mut previous: Option<String> = None;
        for attempt in 0..CHECKPOINT_SETTLE_POLLS {
            if cancel.is_cancelled() {
                return None;
            }
            match tokio::time::timeout(
                CHECKPOINT_SETTLE_REQUEST_TIMEOUT,
                driver.hierarchy(app_id, self.config.include_system_ui, None, cancel),
            )
            .await
            {
                // A truncated capture omits part of the screen, so it never counts as settled.
                Ok(Ok(hierarchy)) if hierarchy.truncated => previous = None,
                Ok(Ok(hierarchy)) => {
                    let signature = screen_signature(&hierarchy);
                    if previous.as_deref() == Some(signature.as_str()) {
                        return Some(signature);
                    }
                    previous = Some(signature);
                }
                Ok(Err(_)) | Err(_) => previous = None,
            }
            if attempt + 1 < CHECKPOINT_SETTLE_POLLS {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return None,
                    _ = tokio::time::sleep(CHECKPOINT_POLL_INTERVAL) => {}
                }
            }
        }
        None
    }

    /// Polls until the screen signature equals `expected`, tolerating hierarchy errors and
    /// intermediate screens such as a splash or loading state after a relaunch. Truncated
    /// captures never match. Returns [`ScreenMatch::Inconclusive`] when no complete screen was
    /// read within [`CheckpointSettings::verify_wait`].
    async fn wait_for_screen_signature<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        app_id: &str,
        expected: &str,
        cancel: &CancellationToken,
    ) -> ScreenMatch {
        let wait = self
            .config
            .checkpoints
            .as_ref()
            .map_or(CheckpointSettings::DEFAULT_VERIFY_WAIT, |s| s.verify_wait);
        let deadline = Instant::now() + wait;
        let mut saw_complete_screen = false;
        loop {
            if cancel.is_cancelled() {
                return ScreenMatch::Inconclusive;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            if let Ok(Ok(hierarchy)) = tokio::time::timeout(
                remaining,
                driver.hierarchy(app_id, self.config.include_system_ui, None, cancel),
            )
            .await
                && !hierarchy.truncated
            {
                saw_complete_screen = true;
                if screen_signature(&hierarchy) == expected {
                    return ScreenMatch::Matched;
                }
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return ScreenMatch::Inconclusive,
                _ = tokio::time::sleep(CHECKPOINT_POLL_INTERVAL.min(remaining)) => {}
            }
        }
        if saw_complete_screen {
            ScreenMatch::Mismatch
        } else {
            ScreenMatch::Inconclusive
        }
    }

    fn execute_steps<'a, D: PlatformDriver + ?Sized>(
        &'a self,
        driver: &'a D,
        steps: &'a [FlowStep],
        lines: &'a [StepLines],
        flow_dir: &'a Path,
        state: &'a mut RuntimeState,
        cancel: &'a CancellationToken,
    ) -> Pin<Box<dyn Future<Output = StepResult> + Send + 'a>> {
        Box::pin(async move {
            for (index, step) in steps.iter().enumerate() {
                self.execute_located_step(driver, step, lines.get(index), flow_dir, state, cancel)
                    .await?;
            }
            Ok(())
        })
    }

    /// Runs one step and, on failure, records where that step is written.
    async fn execute_located_step<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        step: &FlowStep,
        lines: Option<&StepLines>,
        flow_dir: &Path,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult {
        let result = if cancel.is_cancelled() {
            Err(Box::new(FailedStepContext {
                step_index: state.step_counter,
                command: step.command_name().to_string(),
                label: step.display_label(),
                kind: StepFailureKind::Cancelled,
                message: "flow execution cancelled".to_string(),
                failed_app_id: None,
                visible_context: None,
                crash_signal: None,
                source: None,
            }))
        } else {
            if let Some(ref mut trace) = state.trace {
                trace.line = lines.and_then(|l| l.line);
            }
            let child_lines = lines.map_or(&[][..], |l| l.children.as_slice());
            let outer = std::mem::replace(&mut state.flow_dir, flow_dir.to_path_buf());
            let result = self
                .execute_step(driver, step, child_lines, flow_dir, state, cancel)
                .await;
            state.flow_dir = outer;
            result
        };
        result.map_err(|mut failed| {
            attach_source(&mut failed, state, lines);
            failed
        })
    }

    fn execute_step<'a, D: PlatformDriver + ?Sized>(
        &'a self,
        driver: &'a D,
        step: &'a FlowStep,
        child_lines: &'a [StepLines],
        flow_dir: &'a Path,
        state: &'a mut RuntimeState,
        cancel: &'a CancellationToken,
    ) -> Pin<Box<dyn Future<Output = StepResult> + Send + 'a>> {
        Box::pin(async move {
            match step {
                FlowStep::RunFlow(s) => {
                    return self
                        .exec_run_flow(driver, s, child_lines, flow_dir, state, cancel)
                        .await;
                }
                FlowStep::Repeat(s) => {
                    return self
                        .exec_repeat(driver, s, child_lines, flow_dir, state, cancel)
                        .await;
                }
                FlowStep::Retry(s) => {
                    return self
                        .exec_retry(driver, s, child_lines, flow_dir, state, cancel)
                        .await;
                }
                _ => {}
            }
            self.execute_leaf_step(driver, step, flow_dir, state, cancel)
                .await
        })
    }

    /// Runs a step that has no steps inside. Kept out of [`Self::execute_step`], whose future is on the
    /// stack once for every level of nested flows.
    fn execute_leaf_step<'a, D: PlatformDriver + ?Sized>(
        &'a self,
        driver: &'a D,
        step: &'a FlowStep,
        flow_dir: &'a Path,
        state: &'a mut RuntimeState,
        cancel: &'a CancellationToken,
    ) -> Pin<Box<dyn Future<Output = StepResult> + Send + 'a>> {
        Box::pin(async move {
            let step_index = state.step_counter;
            state.step_counter = state.step_counter.saturating_add(1);
            state.step_acted = false;
            let command = step.command_name();
            let started = Instant::now();
            let mut settled_early = false;
            let mut retries: u32 = 0;
            state.recorder.start_step();
            if let Some(ref mut trace) = state.trace {
                trace.start_step(matches!(
                    step,
                    FlowStep::TapOn(_)
                        | FlowStep::LongPressOn(_)
                        | FlowStep::DoubleTapOn(_)
                        | FlowStep::Swipe(_)
                ));
            }

            let res = match step {
                FlowStep::LaunchApp(s) => {
                    self.exec_launch_app(driver, s, step_index, state, cancel)
                        .await
                }
                FlowStep::StopApp(s) => {
                    self.exec_app_lifecycle(driver, s, "stopApp", step_index, state, cancel)
                        .await
                }
                FlowStep::KillApp(s) => {
                    self.exec_app_lifecycle(driver, s, "killApp", step_index, state, cancel)
                        .await
                }
                FlowStep::ClearState(s) => {
                    self.exec_app_lifecycle(driver, s, "clearState", step_index, state, cancel)
                        .await
                }
                FlowStep::ClearKeychain => {
                    self.exec_clear_keychain(driver, step_index, cancel).await
                }
                FlowStep::OpenLink(s) => {
                    self.exec_open_link(driver, s, step_index, state, cancel)
                        .await
                }
                FlowStep::AddMedia(s) => {
                    self.exec_add_media(driver, s, flow_dir, step_index, state, cancel)
                        .await
                }
                FlowStep::TapOn(s) => self
                    .exec_tap(driver, s, TapKind::Tap, step_index, state, cancel)
                    .await
                    .map(|(early, r)| {
                        settled_early = early;
                        retries = r;
                    }),
                FlowStep::LongPressOn(s) => self
                    .exec_tap(driver, s, TapKind::LongPress, step_index, state, cancel)
                    .await
                    .map(|(early, r)| {
                        settled_early = early;
                        retries = r;
                    }),
                FlowStep::DoubleTapOn(s) => self
                    .exec_tap(driver, s, TapKind::DoubleTap, step_index, state, cancel)
                    .await
                    .map(|(early, r)| {
                        settled_early = early;
                        retries = r;
                    }),
                FlowStep::InputText(s) => {
                    self.exec_input_text(driver, s, step_index, state, cancel)
                        .await
                }
                FlowStep::EraseText(s) => {
                    self.exec_erase_text(driver, s, step_index, state, cancel)
                        .await
                }
                FlowStep::PressKey(s) => {
                    self.exec_press_key(driver, s, step_index, state, cancel)
                        .await
                }
                FlowStep::HideKeyboard => {
                    self.exec_hide_keyboard(driver, step_index, state, cancel)
                        .await
                }
                FlowStep::Scroll => self.exec_scroll(driver, step_index, state, cancel).await,
                FlowStep::ScrollUntilVisible(s) => self
                    .exec_scroll_until_visible(driver, s, step_index, state, cancel)
                    .await
                    .map(|early| settled_early = early),
                FlowStep::Swipe(s) => self.exec_swipe(driver, s, step_index, state, cancel).await,
                FlowStep::WaitForAnimationToEnd(s) => self
                    .exec_wait_animation(driver, s, step_index, state, cancel)
                    .await
                    .map(|early| settled_early = early),
                FlowStep::TakeScreenshot(s) => {
                    self.exec_take_screenshot(driver, s, step_index, state, cancel)
                        .await
                }
                FlowStep::Back => self.exec_back(driver, step_index, state, cancel).await,
                FlowStep::AssertVisible(s) => {
                    state.assertions_executed = state.assertions_executed.saturating_add(1);
                    self.exec_assert_visible(driver, s, step_index, state, cancel)
                        .await
                        .map(|early| settled_early = early)
                }
                FlowStep::AssertNotVisible(s) => {
                    state.assertions_executed = state.assertions_executed.saturating_add(1);
                    self.exec_assert_not_visible(driver, s, step_index, state, cancel)
                        .await
                        .map(|early| settled_early = early)
                }
                FlowStep::ExtendedWaitUntil(s) => self
                    .exec_extended_wait(driver, s, step_index, state, cancel)
                    .await
                    .map(|early| settled_early = early),
                FlowStep::AssertTrue(s) => {
                    state.assertions_executed = state.assertions_executed.saturating_add(1);
                    self.exec_assert_true(s, step, step_index, state, cancel)
                        .await
                }
                FlowStep::AssertScreenshot(s) => {
                    state.assertions_executed = state.assertions_executed.saturating_add(1);
                    self.exec_assert_screenshot(
                        driver, s, step, flow_dir, step_index, state, cancel,
                    )
                    .await
                }
                FlowStep::EvalScript(EvalScriptStep { script, .. }) => self
                    .run_script(script, None, false, state, cancel)
                    .await
                    .map(|_| ())
                    .map_err(|err| self.script_step_error(step, step_index, &err)),
                FlowStep::RunScript(s) => {
                    self.exec_run_script(driver, s, step, flow_dir, step_index, state, cancel)
                        .await
                }
                FlowStep::CopyTextFrom(s) => {
                    self.exec_copy_text_from(driver, s, step_index, state, cancel)
                        .await
                }
                FlowStep::SetClipboard(s) => {
                    self.exec_set_clipboard(driver, s, step, step_index, state, cancel)
                        .await
                }
                FlowStep::PasteText(_) => {
                    self.exec_paste_text(driver, step, step_index, state, cancel)
                        .await
                }
                FlowStep::InputRandom(InputRandomStep { input, .. }) => {
                    let text = state.random.generate(*input);
                    self.input_generated_text(driver, text, step, step_index, state, cancel)
                        .await
                }
                FlowStep::SetLocation(s) => {
                    self.exec_set_location(driver, s, step, step_index, state, cancel)
                        .await
                }
                FlowStep::SetOrientation(s) => {
                    self.exec_set_orientation(driver, s, step, step_index, state, cancel)
                        .await
                }
                FlowStep::OpenBrowser(s) => {
                    self.exec_open_browser(driver, s, step, step_index, state, cancel)
                        .await
                }
                FlowStep::Travel(s) => {
                    self.exec_travel(driver, s, step, step_index, state, cancel)
                        .await
                }
                FlowStep::AirplaneMode(s) => driver
                    .set_airplane_mode(s.enabled, cancel)
                    .await
                    .map_err(|err| {
                        self.driver_err_to_failed_step(
                            step_index,
                            command,
                            step.display_label(),
                            err,
                        )
                    }),
                FlowStep::RunFlow(_) | FlowStep::Repeat(_) | FlowStep::Retry(_) => unreachable!(),
            };
            let trace_overhead = state.trace.as_ref().map_or(Duration::ZERO, |t| t.overhead);
            let elapsed = started.elapsed().saturating_sub(trace_overhead);
            if self.config.trace.is_some() {
                let error = res.as_ref().err().map(AsRef::as_ref);
                Box::pin(self.trace_step(
                    driver, step, step_index, started, elapsed, error, state, cancel,
                ))
                .await;
            }
            // The app failed here even if the flow goes on.
            state.record_step_end(step, &res, elapsed);
            let res = match res {
                Err(err) if step.is_optional() && is_ignorable(err.kind) => {
                    warn!(command, error = %self.scrub(&err.message), "ignoring the failure of an optional step");
                    Ok(())
                }
                res => res,
            };

            state.timing.steps.push(StepTiming {
                step_index,
                command: command.to_string(),
                duration_ms: elapsed.as_millis() as u64,
                retries,
                settled_early,
            });
            if !state.step_acted {
                state.audit_screen();
            }

            res
        })
    }

    /// Hands a finished step to the trace sink. Gestures were captured before they were sent, and every
    /// other step is captured now. The flow itself never uses what is read here.
    #[allow(clippy::too_many_arguments)]
    async fn trace_step<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        step: &FlowStep,
        step_index: usize,
        started: Instant,
        elapsed: Duration,
        error: Option<&FailedStepContext>,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) {
        let Some(sink) = self.config.trace.as_deref() else {
            return;
        };
        // Without a gesture, the target was lost again and its screen is out of date.
        let before_gesture = state
            .trace
            .as_mut()
            .and_then(|t| t.before_gesture.take().filter(|_| t.gesture_sent));
        let screen = match before_gesture {
            Some(screen) => screen,
            None => {
                let app_id = state.app_id.clone().unwrap_or_default();
                let is_full = sink.is_full();
                let screenshot = self.trace_screenshot(driver, &app_id, state, cancel).await;
                let app_is_gone = matches!(
                    step,
                    FlowStep::StopApp(_) | FlowStep::KillApp(_) | FlowStep::ClearState(_)
                );
                let hierarchy = if app_is_gone || is_full {
                    None
                } else if error.is_some() {
                    // The app may have crashed, so show what the failing step itself saw.
                    state.last_hierarchy.as_ref().map(summarize_hierarchy)
                } else {
                    self.trace_hierarchy(driver, &app_id, state, cancel).await
                };
                StepScreen {
                    tap_point: None,
                    screenshot,
                    hierarchy,
                }
            }
        };
        let trace = state.trace.as_deref();
        let status = match error {
            Some(err) if !(step.is_optional() && is_ignorable(err.kind)) => StepTraceStatus::Failed,
            Some(_) => StepTraceStatus::Skipped,
            None if trace.is_some_and(|t| t.skipped) => StepTraceStatus::Skipped,
            None => StepTraceStatus::Passed,
        };
        sink.record(StepTrace {
            step_index,
            started,
            record: StepTraceRecord {
                index: 0,
                attempt: 0,
                command: error.map_or_else(|| step.display_label(), |err| err.label.clone()),
                action: step.command_name().to_string(),
                status,
                started_at_ms: 0,
                duration_ms: elapsed.as_millis() as u64,
                flow_file: current_flow_file(state),
                flow_line: trace.and_then(|t| t.line),
                tap_point: screen.tap_point,
                screenshot: None,
                hierarchy: screen.hierarchy,
                error: error.map(trace_error),
            },
            screenshot: screen.screenshot,
        });
    }

    /// Records a `runFlow` that did not run, or whose failure was ignored because of `ignored`. Its own
    /// `line` is needed because the steps inside it have replaced the current one. It takes no time of its
    /// own: those steps have theirs.
    fn trace_skipped_run_flow(
        &self,
        step: &RunFlowStep,
        step_index: usize,
        line: Option<u32>,
        ignored: Option<&FailedStepContext>,
        state: &RuntimeState,
    ) {
        let Some(sink) = self.config.trace.as_deref() else {
            return;
        };
        sink.record(StepTrace {
            step_index,
            started: Instant::now(),
            record: StepTraceRecord {
                index: 0,
                attempt: 0,
                command: FlowStep::RunFlow(step.clone()).display_label(),
                action: "runFlow".to_string(),
                status: StepTraceStatus::Skipped,
                started_at_ms: 0,
                duration_ms: 0,
                flow_file: current_flow_file(state),
                flow_line: line,
                tap_point: None,
                screenshot: None,
                hierarchy: None,
                error: ignored.map(trace_error),
            },
            screenshot: None,
        });
    }

    /// Captures the screen for a gesture on `target`, which was just found, and then looks where the
    /// target is now: taking a screenshot can be slow. Returns `None` if it is gone, so that the caller
    /// looks it up again. Without a trace, `target` comes back as it is.
    ///
    /// The screenshot is kept only if the target was still in the same place after it. A tap point drawn
    /// on any other would be beside the target.
    #[allow(clippy::too_many_arguments)]
    async fn trace_gesture_target<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        app_id: &str,
        selector: &Selector,
        target: UiNode,
        require_hittable: bool,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> Result<Option<UiNode>, DriverError> {
        if state.trace.is_none() {
            return Ok(Some(target));
        }
        let started = Instant::now();
        let result = self
            .capture_and_revalidate(
                driver,
                app_id,
                selector,
                target,
                require_hittable,
                state,
                cancel,
            )
            .await;
        self.trace_target_screen(state);
        if let Some(ref mut trace) = state.trace {
            trace.overhead += started.elapsed();
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    async fn capture_and_revalidate<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        app_id: &str,
        selector: &Selector,
        mut target: UiNode,
        require_hittable: bool,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> Result<Option<UiNode>, DriverError> {
        if let Some(ref mut trace) = state.trace {
            // From an earlier lookup of a target that was lost again.
            trace.before_gesture = Some(StepScreen::default());
        }
        let Ok(compiled) = CompiledSelector::compile_for(selector, driver.platform()) else {
            return Ok(Some(target));
        };
        let css = selector.css_queries();
        for _ in 0..MAX_GESTURE_CAPTURES {
            if !self.may_take_trace_screenshot(state) {
                break;
            }
            let screenshot = self.trace_screenshot(driver, app_id, state, cancel).await;
            let fetched = tokio::time::timeout(
                CAPTURE_TIMEOUT,
                self.fetch_fresh_hierarchy_with_cache(driver, app_id, &css, false, state, cancel),
            );
            let tree = match fetched.await {
                Ok(Ok(tree)) => tree,
                Ok(Err(
                    err @ (DriverError::Cancelled
                    | DriverError::AppCrashed(_)
                    | DriverError::SessionClosed(_)),
                )) => return Err(err),
                // Nobody knows where it is by now.
                Ok(Err(_)) | Err(_) => return Ok(None),
            };
            let Some(node) = compiled
                .match_one(&tree.nodes)
                .filter(|node| !require_hittable || node.hittable)
            else {
                return Ok(None);
            };
            let has_moved = tap_dispatch_point(selector, node)
                != tap_dispatch_point(selector, &target)
                || node.frame != target.frame;
            target = node.clone();
            if !has_moved {
                if let Some(ref mut trace) = state.trace {
                    trace
                        .before_gesture
                        .get_or_insert_with(StepScreen::default)
                        .screenshot = screenshot;
                }
                break;
            }
        }
        Ok(Some(target))
    }

    /// Uses the hierarchy that a gesture's target was found in for the trace. From here on, nothing is
    /// captured before the gesture.
    fn trace_target_screen(&self, state: &mut RuntimeState) {
        let is_full = self.config.trace.as_deref().is_none_or(|t| t.is_full());
        if let Some(ref mut trace) = state.trace {
            trace
                .before_gesture
                .get_or_insert_with(StepScreen::default)
                .hierarchy = state
                .last_hierarchy
                .as_ref()
                .filter(|_| !is_full)
                .map(summarize_hierarchy);
        }
    }

    /// Notes the point of the first tap or swipe of a step, so that it is shown on the element it was
    /// meant for and not on the screen that follows. A gesture at fixed coordinates is captured here; one
    /// on an element was captured by [`Self::trace_gesture_target`].
    async fn trace_before_gesture<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        app_id: &str,
        action: &ActAction,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) {
        let point = match *action {
            ActAction::Tap { x, y }
            | ActAction::LongPress { x, y, .. }
            | ActAction::DoubleTap { x, y } => UiPoint::new(x, y),
            ActAction::Swipe { start, .. } => start,
            _ => return,
        };
        if !state
            .trace
            .as_deref()
            .is_some_and(|t| t.is_gesture && !t.gesture_sent)
        {
            return;
        }
        let started = Instant::now();
        let captured = state.trace.as_mut().and_then(|t| t.before_gesture.take());
        let mut screen = match captured {
            Some(screen) => screen,
            None => StepScreen {
                tap_point: None,
                hierarchy: self.trace_hierarchy(driver, app_id, state, cancel).await,
                screenshot: self.trace_screenshot(driver, app_id, state, cancel).await,
            },
        };
        // Without a known viewport, the point would have no meaning on the screenshot.
        screen.tap_point = screen
            .hierarchy
            .as_ref()
            .filter(|_| point.x.is_finite() && point.y.is_finite())
            .map(|tree| TraceTapPoint {
                x: point.x,
                y: point.y,
                viewport_width: tree.viewport_width,
                viewport_height: tree.viewport_height,
            });
        if let Some(ref mut trace) = state.trace {
            trace.before_gesture = Some(screen);
            trace.gesture_sent = true;
            trace.overhead += started.elapsed();
        }
    }

    fn may_take_trace_screenshot(&self, state: &RuntimeState) -> bool {
        self.config
            .trace
            .as_deref()
            .is_some_and(|sink| !sink.is_full() && sink.wants_screenshots())
            && state.trace.as_deref().is_some_and(|t| t.may_capture())
    }

    async fn trace_screenshot<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        app_id: &str,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> Option<Vec<u8>> {
        if !self.may_take_trace_screenshot(state) {
            return None;
        }
        let trace = state.trace.as_deref_mut()?;
        let started = Instant::now();
        let png = capture(cancel, |cancel| async move {
            driver.take_trace_screenshot(app_id, &cancel).await
        })
        .await
        .filter(|png| !png.is_empty());
        trace.note_capture(png.is_some(), started.elapsed());
        png
    }

    /// The current screen. Reads it only if the flow did not just do so, and leaves the flow's own
    /// `last_hierarchy` alone, so that a traced run takes the same decisions as any other.
    async fn trace_hierarchy<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        app_id: &str,
        state: &RuntimeState,
        cancel: &CancellationToken,
    ) -> Option<TraceHierarchy> {
        if self.config.trace.as_deref().is_none_or(|t| t.is_full()) {
            return None;
        }
        if state.last_hierarchy_is_fresh
            && let Some(ref last) = state.last_hierarchy
        {
            return Some(summarize_hierarchy(last));
        }
        if app_id.is_empty()
            || !driver
                .capabilities()
                .supports(DriverCapability::AccessibilityTree)
        {
            return None;
        }
        let include_system_ui = self.config.include_system_ui;
        capture(cancel, |cancel| async move {
            driver
                .hierarchy(app_id, include_system_ui, None, &cancel)
                .await
        })
        .await
        .filter(|tree| !tree.unchanged)
        .map(|tree| summarize_hierarchy(&tree))
    }

    async fn resolve_app_id(
        &self,
        override_id: Option<&str>,
        state: &mut RuntimeState,
        step_index: usize,
        command: &str,
        cancel: &CancellationToken,
    ) -> StepResult<String> {
        if let Some(raw) = override_id {
            let interpolated = self
                .expand(
                    step_index,
                    command,
                    format!("{command} (interpolate appId)"),
                    raw,
                    state,
                    cancel,
                )
                .await?;
            return Ok(interpolated);
        }
        if let Some(ref current) = state.app_id {
            return Ok(current.clone());
        }
        if state.platform.eq_ignore_ascii_case("web") {
            return Ok(String::new());
        }
        Err(Box::new(FailedStepContext {
            step_index,
            command: command.to_string(),
            label: command.to_string(),
            kind: StepFailureKind::ParseOrConfinement,
            message: format!("`{command}` requires an `appId` in header or step parameters"),
            failed_app_id: None,
            visible_context: None,
            crash_signal: None,
            source: None,
        }))
    }

    fn require_capability<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        cap: DriverCapability,
        reason: &str,
        step_index: usize,
        command: &str,
        label: String,
    ) -> StepResult {
        driver
            .capabilities()
            .require(cap, driver.platform(), reason)
            .map_err(|err| {
                Box::new(FailedStepContext {
                    step_index,
                    command: command.to_string(),
                    label,
                    kind: StepFailureKind::UnsupportedCapability,
                    message: self.scrub(&err.to_string()),
                    failed_app_id: None,
                    visible_context: None,
                    crash_signal: None,
                    source: None,
                })
            })
    }

    fn driver_err_to_failed_step(
        &self,
        step_index: usize,
        command: &str,
        label: String,
        err: DriverError,
    ) -> Box<FailedStepContext> {
        let (kind, crash_signal) = match &err {
            DriverError::Cancelled => (StepFailureKind::Cancelled, None),
            DriverError::Unsupported(_) => (StepFailureKind::UnsupportedCapability, None),
            DriverError::Timeout { .. } => (StepFailureKind::Timeout, None),
            DriverError::LaunchFailed { .. } | DriverError::NavigationFailed { .. } => {
                (StepFailureKind::NavigationFailed, None)
            }
            DriverError::AppCrashed(sig) => (StepFailureKind::AppCrash, Some(sig.clone())),
            DriverError::Transport { .. } | DriverError::SessionClosed(_) => {
                (StepFailureKind::Transport, None)
            }
            DriverError::TreeBusy { .. } => (StepFailureKind::TreeBusy, None),
            DriverError::NoKeyboardFocus { .. } => (StepFailureKind::NoKeyboardFocus, None),
            DriverError::InvalidArgument(_) => (StepFailureKind::ParseOrConfinement, None),
            DriverError::Io(_) => (StepFailureKind::Transport, None),
        };
        Box::new(FailedStepContext {
            step_index,
            command: command.to_string(),
            label: self.scrub(&label),
            kind,
            message: self.scrub(&err.to_string()),
            failed_app_id: None,
            visible_context: None,
            crash_signal,
            source: None,
        })
    }

    async fn exec_launch_app<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        step: &LaunchAppStep,
        step_index: usize,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult {
        let app_id = self
            .resolve_app_id(
                step.app_id.as_deref(),
                state,
                step_index,
                "launchApp",
                cancel,
            )
            .await?;
        let label = format!("Launch app \"{app_id}\"");

        if step.clear_state {
            self.require_capability(
                driver,
                DriverCapability::ClearState,
                "launchApp with clearState requires ClearState capability",
                step_index,
                "launchApp",
                label.clone(),
            )?;
        }
        if step.clear_keychain {
            self.require_capability(
                driver,
                DriverCapability::ClearKeychain,
                "launchApp with clearKeychain requires ClearKeychain capability",
                step_index,
                "launchApp",
                label.clone(),
            )?;
        }

        let mut args = BTreeMap::new();
        for (k, v) in &step.arguments {
            let resolved_v = match v {
                LaunchArgumentValue::String(s) => {
                    let interp = self
                        .expand(step_index, "launchApp", label.clone(), s, state, cancel)
                        .await?;
                    LaunchArgumentValue::String(interp)
                }
                other => other.clone(),
            };
            args.insert(k.clone(), resolved_v);
        }

        let opts = LaunchOptions {
            clear_state: step.clear_state,
            clear_keychain: step.clear_keychain,
            stop_app: step.stop_app,
            permissions: step.permissions.clone(),
            arguments: args,
            env: state.env.merged(),
        };

        state.record_action_start();
        driver
            .launch_app(&app_id, &opts, cancel)
            .await
            .map_err(|err| {
                let mut ctx = self.driver_err_to_failed_step(step_index, "launchApp", label, err);
                ctx.failed_app_id = Some(app_id.clone());
                ctx
            })?;

        state.app_id = Some(app_id);
        state.last_hierarchy = None;
        state.last_hierarchy_is_fresh = false;
        Ok(())
    }

    async fn exec_app_lifecycle<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        step: &AppTargetStep,
        command: &str,
        step_index: usize,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult {
        let app_id = self
            .resolve_app_id(step.app_id.as_deref(), state, step_index, command, cancel)
            .await?;
        let label = format!("{command} \"{app_id}\"");

        if command == "clearState" {
            self.require_capability(
                driver,
                DriverCapability::ClearState,
                "clearState requires ClearState capability",
                step_index,
                command,
                label.clone(),
            )?;
        }

        let res = match command {
            "stopApp" => driver.stop_app(&app_id, cancel).await,
            "killApp" => driver.kill_app(&app_id, cancel).await,
            "clearState" => driver.clear_state(&app_id, cancel).await,
            _ => unreachable!(),
        };
        res.map_err(|err| {
            let mut ctx = self.driver_err_to_failed_step(step_index, command, label, err);
            ctx.failed_app_id = Some(app_id.clone());
            ctx
        })?;
        state.last_hierarchy = None;
        state.last_hierarchy_is_fresh = false;
        Ok(())
    }

    async fn exec_clear_keychain<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        step_index: usize,
        cancel: &CancellationToken,
    ) -> StepResult {
        let label = "Clear keychain".to_string();
        self.require_capability(
            driver,
            DriverCapability::ClearKeychain,
            "clearKeychain is not supported on this platform",
            step_index,
            "clearKeychain",
            label.clone(),
        )?;
        driver
            .clear_keychain(cancel)
            .await
            .map_err(|err| self.driver_err_to_failed_step(step_index, "clearKeychain", label, err))
    }

    async fn exec_open_link<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        step: &OpenLinkStep,
        step_index: usize,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult {
        let url = self
            .expand(
                step_index,
                "openLink",
                "Open link",
                &step.link,
                state,
                cancel,
            )
            .await?;
        let label = format!("Open link \"{}\"", self.scrub(&url));
        let opts = OpenLinkOptions {
            auto_verify: step.auto_verify,
            browser: step.browser,
        };
        driver
            .open_link(state.app_id.as_deref(), &url, &opts, cancel)
            .await
            .map_err(|err| self.driver_err_to_failed_step(step_index, "openLink", label, err))?;
        state.last_hierarchy = None;
        state.last_hierarchy_is_fresh = false;
        Ok(())
    }

    fn script_step_error(
        &self,
        step: &FlowStep,
        step_index: usize,
        err: &FlowExecutionError,
    ) -> Box<FailedStepContext> {
        self.failed_step(
            step_index,
            step.command_name(),
            step.display_label(),
            err.step_failure_kind(),
            &err.to_string(),
        )
    }

    async fn exec_assert_true(
        &self,
        params: &AssertTrueStep,
        step: &FlowStep,
        step_index: usize,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult {
        let value = self
            .run_script(&params.condition, None, true, state, cancel)
            .await
            .map_err(|err| self.script_step_error(step, step_index, &err))?;
        if value.truthy {
            return Ok(());
        }
        let actual = self.scrub_and_shorten(&value.text, 200);
        Err(self.failed_step(
            step_index,
            step.command_name(),
            step.display_label(),
            StepFailureKind::AssertionFailed,
            &format!(
                "assertion failed: expected `{}` to be true, but it is \"{actual}\"",
                params.condition.trim()
            ),
        ))
    }

    /// Compares the screen with the baseline once, without waiting for it to match.
    #[allow(clippy::too_many_arguments)]
    async fn exec_assert_screenshot<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        params: &AssertScreenshotStep,
        step: &FlowStep,
        flow_dir: &Path,
        step_index: usize,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult {
        const COMMAND: &str = "assertScreenshot";
        state.visual_mismatch = None;
        let fail = |kind, message: &str| {
            self.failed_step(step_index, COMMAND, step.display_label(), kind, message)
        };
        let max_diff = match &params.threshold {
            None => DEFAULT_MAX_DIFF_PERCENT,
            Some(threshold) => {
                let text = self
                    .expand(
                        step_index,
                        COMMAND,
                        step.display_label(),
                        threshold.text(),
                        state,
                        cancel,
                    )
                    .await?;
                threshold
                    .max_diff_percent(&text)
                    .map_err(|err| fail(StepFailureKind::ParseOrConfinement, &err))?
            }
        };
        let baseline = self
            .read_baseline(&params.path, flow_dir, state)
            .map_err(|err| fail(StepFailureKind::ParseOrConfinement, &err.to_string()))?;
        let app_id = self
            .resolve_app_id(None, state, step_index, COMMAND, cancel)
            .await?;
        let current = driver
            .take_screenshot(&app_id, cancel)
            .await
            .map_err(|err| {
                self.driver_err_to_failed_step(step_index, COMMAND, step.display_label(), err)
            })?;

        let compared = tokio::task::spawn_blocking(move || {
            let baseline = Pixels::decode(&baseline).ok_or("the baseline is not a readable PNG")?;
            let screen = Pixels::decode(&current)
                .ok_or("the screenshot of the device is not a readable PNG")?;
            let comparison = Comparison::allowing(
                max_diff,
                Some(&baseline),
                Some(&screen),
                DEFAULT_PIXEL_TOLERANCE,
            );
            let overlay = comparison.overlay.and_then(|overlay| overlay.encode());
            Ok::<_, &str>((comparison.diff, overlay, current))
        })
        .await
        .map_err(|err| fail(StepFailureKind::Other, &err.to_string()))?;
        let (diff, overlay, current) =
            compared.map_err(|err| fail(StepFailureKind::ParseOrConfinement, err))?;
        if diff.is_within(max_diff) {
            return Ok(());
        }
        let path = &params.path;
        let message = match diff {
            PixelDiff::SizeDiffers {
                baseline_size,
                current_size,
            } => format!(
                "assertion failed: the screen is {current_size} pixels, but `{path}` is {baseline_size}"
            ),
            PixelDiff::Compared {
                changed_pct,
                changed_pixels,
                total_pixels,
            } => format!(
                "assertion failed: {changed_pct:.4}% of the screen differs from `{path}` ({changed_pixels} of {total_pixels} pixels), more than the allowed {max_diff}%"
            ),
            PixelDiff::Missing | PixelDiff::Unreadable => {
                format!("assertion failed: the screen cannot be compared with `{path}`")
            }
        };
        state.visual_mismatch = Some(VisualMismatch {
            current,
            diff: overlay,
        });
        Err(fail(StepFailureKind::AssertionFailed, &message))
    }

    /// The baseline of `assertScreenshot`: from the closure if there is one, or else from a file inside the
    /// workspace.
    fn read_baseline(
        &self,
        raw_path: &str,
        flow_dir: &Path,
        state: &RuntimeState,
    ) -> Result<Vec<u8>, FlowExecutionError> {
        let workspace = &state.canonical_workspace;
        if let Some(ref snapshot) = self.config.closure_snapshot {
            return snapshot_media(workspace, flow_dir, raw_path, snapshot)
                .map(|(_, bytes)| bytes.to_vec());
        }
        let confined =
            confine_relative_read_path(workspace, flow_dir, raw_path, MAX_MEDIA_BYTES, "baseline")?;
        read_bounded_file(&confined.canonical, MAX_MEDIA_BYTES)
    }

    #[allow(clippy::too_many_arguments)]
    async fn exec_run_script<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        params: &RunScriptStep,
        step: &FlowStep,
        flow_dir: &Path,
        step_index: usize,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult {
        let command = step.command_name();
        if let Some(ref cond) = params.when
            && !self
                .evaluate_condition(driver, cond, step_index, command, state, cancel)
                .await?
        {
            debug!("skipping runScript because `when` condition was false");
            return Ok(());
        }
        let (path, source) = self
            .read_script(&params.file, flow_dir, state)
            .map_err(|err| self.script_step_error(step, step_index, &err))?;
        let env = self
            .expand_env(step_index, command, &params.env, state, cancel)
            .await?;
        state.env.push(env);
        let result = self
            .run_script(&source, Some(&path), false, state, cancel)
            .await;
        state.env.pop();
        result
            .map(|_| ())
            .map_err(|err| self.script_step_error(step, step_index, &err))
    }

    /// The workspace-relative path and the text of a script file, from the closure snapshot if there is
    /// one. The path rules are those of [`deja_core::collect_flow_closure`].
    fn read_script(
        &self,
        raw_rel: &str,
        flow_dir: &Path,
        state: &RuntimeState,
    ) -> Result<(String, String), FlowExecutionError> {
        if raw_rel.contains('$') || raw_rel.contains('{') {
            return Err(FlowExecutionError::PathConfinement(format!(
                "script path must be static (no variable interpolation): {raw_rel}"
            )));
        }
        validate_relative_path_syntax(raw_rel, "script")?;
        let lexical = lexical_normalize(&flow_dir.join(raw_rel));
        let path = lexical
            .strip_prefix(&state.canonical_workspace)
            .ok()
            .and_then(slash_path)
            .ok_or_else(|| {
                FlowExecutionError::PathConfinement(format!(
                    "script path escapes workspace: {raw_rel}"
                ))
            })?;
        let bytes = if let Some(ref snapshot) = self.config.closure_snapshot {
            snapshot.get(&path).cloned().ok_or_else(|| {
                FlowExecutionError::PathConfinement(format!(
                    "script missing from preflight closure snapshot: {path}"
                ))
            })?
        } else {
            let canonical = confine_existing_file(
                &state.canonical_workspace,
                &lexical,
                MAX_FILE_BYTES,
                "script",
            )?;
            read_bounded_file(&canonical, MAX_FILE_BYTES)?
        };
        let source = String::from_utf8(bytes)
            .map_err(|_| FlowExecutionError::Script(format!("{path} is not UTF-8 text")))?;
        Ok((path, source))
    }

    async fn exec_copy_text_from<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        step: &CopyTextFromStep,
        step_index: usize,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult {
        let command = "copyTextFrom";
        let app_id = self
            .resolve_app_id(None, state, step_index, command, cancel)
            .await?;
        let default_label = step.label.as_deref().unwrap_or("Copy text");
        let selector = self
            .expand_selector(
                step_index,
                command,
                default_label,
                &step.selector,
                state,
                cancel,
            )
            .await?;
        let label = step
            .label
            .clone()
            .unwrap_or_else(|| format!("Copy text from {}", selector.describe()));
        self.require_capability(
            driver,
            DriverCapability::AccessibilityTree,
            "copyTextFrom requires AccessibilityTree capability",
            step_index,
            command,
            label.clone(),
        )?;
        let wait = self
            .wait_selector(
                driver,
                &app_id,
                selector.clone(),
                false,
                self.config.default_step_timeout,
                self.config.action_fail_fast_settle_polls,
                state,
                cancel,
            )
            .await
            .map_err(|err| {
                self.driver_err_to_failed_step(step_index, command, label.clone(), err)
            })?;
        let Some(node) = wait.matched_node else {
            let mut failed = self.failed_step(
                step_index,
                command,
                label,
                StepFailureKind::SelectorNotFound,
                &format!(
                    "element not found for {}: {}",
                    selector.describe(),
                    wait.visible_context.format_summary()
                ),
            );
            failed.visible_context = Some(wait.visible_context);
            return Err(failed);
        };
        // The same order as Maestro: visible text, then the placeholder, then the accessibility label.
        let label_text = Some(node.label.as_str());
        let title = Some(node.title.as_str());
        let value = node.value.as_deref();
        let placeholder = node.placeholder_value.as_deref();
        let candidates = if driver.platform() == "android" {
            // Here `title` is the accessibility label, and `label` the visible text. Without visible text,
            // `label` is the same as `title`. `value` only describes a state, such as "On".
            let visible = label_text.filter(|_| node.label != node.title);
            [visible, placeholder, label_text, value]
        } else {
            [title, value, placeholder, label_text]
        };
        let text = candidates
            .into_iter()
            .flatten()
            .find(|text| !text.trim().is_empty());
        let Some(text) = text else {
            return Err(self.failed_step(
                step_index,
                command,
                label,
                StepFailureKind::Other,
                &format!("{} has no text to copy", selector.describe()),
            ));
        };
        self.copy(driver, text.to_string(), state, cancel)
            .await
            .map_err(|err| self.driver_err_to_failed_step(step_index, command, label, err))
    }

    /// Remembers `text` for `pasteText` and `maestro.copiedText`, and puts it on the device clipboard
    /// if there is one that the flow may use.
    async fn copy<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        text: String,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> Result<(), DriverError> {
        let copied = if self.config.allow_system_clipboard {
            match driver.set_clipboard(&text, cancel).await {
                Err(DriverError::Unsupported(_)) => Ok(()),
                other => other,
            }
        } else {
            Ok(())
        };
        state.scripts.copied_text = Some(text);
        copied
    }

    async fn exec_set_clipboard<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        params: &SetClipboardStep,
        step: &FlowStep,
        step_index: usize,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult {
        let (command, label) = (step.command_name(), step.display_label());
        let text = self
            .expand(
                step_index,
                command,
                label.as_str(),
                &params.text,
                state,
                cancel,
            )
            .await?;
        self.copy(driver, text, state, cancel)
            .await
            .map_err(|err| self.driver_err_to_failed_step(step_index, command, label, err))
    }

    async fn exec_paste_text<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        step: &FlowStep,
        step_index: usize,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult {
        let (command, label) = (step.command_name(), step.display_label());
        let text = match state.scripts.copied_text.clone() {
            Some(text) => Some(text),
            None if !self.config.allow_system_clipboard => {
                return Err(self.failed_step(
                    step_index,
                    command,
                    label,
                    StepFailureKind::Other,
                    "nothing to paste: no earlier step copied text, and this run may not read the device clipboard",
                ));
            }
            None => match driver.get_clipboard(cancel).await {
                Err(DriverError::Unsupported(_)) => None,
                other => other
                    .map_err(|err| {
                        self.driver_err_to_failed_step(step_index, command, label.clone(), err)
                    })?
                    .filter(|text| !text.is_empty()),
            },
        };
        let Some(text) = text else {
            return Err(self.failed_step(
                step_index,
                command,
                label,
                StepFailureKind::Other,
                "nothing to paste: the clipboard is empty, and no earlier step copied text",
            ));
        };
        if text.len() > MAX_INTERPOLATED_BYTES {
            let limit = MAX_INTERPOLATED_BYTES;
            return Err(self.failed_step(
                step_index,
                command,
                label,
                StepFailureKind::LimitExceeded,
                &format!("the copied text is larger than {limit} bytes"),
            ));
        }
        if text.is_empty() {
            return Ok(());
        }
        self.input_generated_text(driver, text, step, step_index, state, cancel)
            .await
    }

    /// Types text that does not come from the step itself.
    async fn input_generated_text<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        text: String,
        step: &FlowStep,
        step_index: usize,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult {
        let command = step.command_name();
        let app_id = self
            .resolve_app_id(None, state, step_index, command, cancel)
            .await?;
        self.dispatch_action(
            driver,
            &app_id,
            ActAction::InputText { text },
            state,
            cancel,
        )
        .await
        .map_err(|err| {
            self.driver_err_to_failed_step(step_index, command, step.display_label(), err)
        })
    }

    async fn exec_set_location<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        params: &SetLocationStep,
        step: &FlowStep,
        step_index: usize,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult {
        let (command, label) = (step.command_name(), step.display_label());
        let mut degrees = Vec::with_capacity(2);
        for text in [&params.latitude, &params.longitude] {
            let text = self
                .expand(step_index, command, label.as_str(), text, state, cancel)
                .await?;
            degrees.push(text);
        }
        let point = GeoPoint::parse(&degrees[0], &degrees[1])
            .map_err(|err| self.invalid_value(step, step_index, &err))?;
        self.move_device(driver, point, state, cancel)
            .await
            .map_err(|err| self.driver_err_to_failed_step(step_index, command, label, err))
    }

    /// Sets the location. The app can show something else there, so what was on screen is outdated.
    async fn move_device<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        point: GeoPoint,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> Result<(), DriverError> {
        driver.set_location(point, cancel).await?;
        state.last_hierarchy = None;
        state.last_hierarchy_is_fresh = false;
        Ok(())
    }

    fn invalid_value(
        &self,
        step: &FlowStep,
        step_index: usize,
        message: &str,
    ) -> Box<FailedStepContext> {
        self.failed_step(
            step_index,
            step.command_name(),
            step.display_label(),
            StepFailureKind::ParseOrConfinement,
            message,
        )
    }

    async fn exec_set_orientation<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        params: &SetOrientationStep,
        step: &FlowStep,
        step_index: usize,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult {
        let (command, label) = (step.command_name(), step.display_label());
        let app_id = self
            .resolve_app_id(None, state, step_index, command, cancel)
            .await?;
        let name = self
            .expand(
                step_index,
                command,
                label.as_str(),
                &params.orientation,
                state,
                cancel,
            )
            .await?;
        let orientation = DeviceOrientation::parse(&name)
            .map_err(|err| self.invalid_value(step, step_index, &err))?;
        driver
            .set_orientation(&app_id, orientation, cancel)
            .await
            .map_err(|err| self.driver_err_to_failed_step(step_index, command, label, err))?;
        state.last_hierarchy = None;
        state.last_hierarchy_is_fresh = false;
        Ok(())
    }

    async fn exec_open_browser<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        params: &OpenBrowserStep,
        step: &FlowStep,
        step_index: usize,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult {
        let (command, label) = (step.command_name(), step.display_label());
        let url = self
            .expand(
                step_index,
                command,
                label.as_str(),
                &params.url,
                state,
                cancel,
            )
            .await?;
        let url = url.trim();
        let is_web_url = url.split_once("://").is_some_and(|(scheme, rest)| {
            ["http", "https"]
                .iter()
                .any(|known| scheme.eq_ignore_ascii_case(known))
                && !rest.is_empty()
        });
        if !is_web_url {
            return Err(self.invalid_value(
                step,
                step_index,
                "openBrowser needs an http:// or https:// URL",
            ));
        }
        let opts = OpenLinkOptions {
            auto_verify: None,
            browser: Some(true),
        };
        driver
            .open_link(state.app_id.as_deref(), url, &opts, cancel)
            .await
            .map_err(|err| self.driver_err_to_failed_step(step_index, command, label, err))?;
        state.last_hierarchy = None;
        state.last_hierarchy_is_fresh = false;
        Ok(())
    }

    async fn exec_travel<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        params: &TravelStep,
        step: &FlowStep,
        step_index: usize,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult {
        let (command, label) = (step.command_name(), step.display_label());
        let mut points = Vec::with_capacity(params.points.len());
        for text in &params.points {
            let text = self
                .expand(step_index, command, label.as_str(), text, state, cancel)
                .await?;
            points.push(
                GeoPoint::parse_pair(&text)
                    .map_err(|err| self.invalid_value(step, step_index, &err))?,
            );
        }
        let meters_per_second = params.speed_kmh / 3.6;
        let leg_seconds = |leg: &[GeoPoint]| leg[0].meters_to(leg[1]) / meters_per_second;
        let total: f64 = points.windows(2).map(leg_seconds).sum();
        if total > MAX_TRAVEL_TIME.as_secs_f64() {
            return Err(self.failed_step(
                step_index,
                command,
                label,
                StepFailureKind::LimitExceeded,
                &format!(
                    "the trip would take {total:.0} s, and at most {} s are allowed; use a higher `speed` or closer points",
                    MAX_TRAVEL_TIME.as_secs()
                ),
            ));
        }

        let driver_error =
            |err| self.driver_err_to_failed_step(step_index, command, label.clone(), err);
        self.move_device(driver, points[0], state, cancel)
            .await
            .map_err(driver_error)?;
        for leg in points.windows(2) {
            let started = Instant::now();
            let seconds = leg_seconds(leg);
            let steps = seconds.ceil().clamp(1.0, TRAVEL_STEPS_PER_LEG);
            for step in 1..=steps as u32 {
                let part = f64::from(step) / steps;
                let due = Duration::from_secs_f64(seconds * part);
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => return Err(driver_error(DriverError::Cancelled)),
                    () = tokio::time::sleep(due.saturating_sub(started.elapsed())) => {}
                }
                let position = leg[0].toward(leg[1], part);
                self.move_device(driver, position, state, cancel)
                    .await
                    .map_err(driver_error)?;
            }
        }
        Ok(())
    }

    async fn exec_add_media<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        step: &crate::parser::AddMediaStep,
        flow_dir: &Path,
        step_index: usize,
        state: &RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult {
        let label = format!("Add media ({} file(s))", step.files.len());
        if let Some(ref snapshot) = self.config.closure_snapshot {
            let staging = StagingDir::create("deja-media").map_err(|err| FailedStepContext {
                step_index,
                command: "addMedia".to_string(),
                label: label.clone(),
                kind: StepFailureKind::ParseOrConfinement,
                message: self.scrub(&format!("failed to create media staging directory: {err}")),
                failed_app_id: None,
                visible_context: None,
                crash_signal: None,
                source: None,
            })?;
            let mut resolved = Vec::with_capacity(step.files.len());
            for (idx, raw_path) in step.files.iter().enumerate() {
                let staged_path = stage_snapshot_media_file(
                    &staging,
                    idx,
                    &state.canonical_workspace,
                    flow_dir,
                    raw_path,
                    snapshot,
                )
                .map_err(|err| FailedStepContext {
                    step_index,
                    command: "addMedia".to_string(),
                    label: label.clone(),
                    kind: StepFailureKind::ParseOrConfinement,
                    message: self.scrub(&err.to_string()),
                    failed_app_id: None,
                    visible_context: None,
                    crash_signal: None,
                    source: None,
                })?;
                resolved.push(staged_path);
            }
            let res = driver
                .add_media(&resolved, cancel)
                .await
                .map_err(|err| self.driver_err_to_failed_step(step_index, "addMedia", label, err));
            drop(staging);
            return res;
        }

        let mut resolved = Vec::with_capacity(step.files.len());
        for raw_path in &step.files {
            let confined = confine_relative_read_path(
                &state.canonical_workspace,
                flow_dir,
                raw_path,
                MAX_MEDIA_BYTES,
                "media",
            )
            .map_err(|err| FailedStepContext {
                step_index,
                command: "addMedia".to_string(),
                label: label.clone(),
                kind: StepFailureKind::ParseOrConfinement,
                message: self.scrub(&err.to_string()),
                failed_app_id: None,
                visible_context: None,
                crash_signal: None,
                source: None,
            })?;
            resolved.push(confined.canonical);
        }
        driver
            .add_media(&resolved, cancel)
            .await
            .map_err(|err| self.driver_err_to_failed_step(step_index, "addMedia", label, err))
    }

    async fn dispatch_action<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        app_id: &str,
        action: ActAction,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> Result<(), DriverError> {
        self.dispatch_action_observed(driver, app_id, action, true, state, cancel)
            .await
            .map(|_| ())
    }

    /// Dispatches an action primitive (or compound `act_and_observe`), returning `true` when
    /// `CompoundAct` updated `state.last_hierarchy` with a fresh, non-truncated observation. Without
    /// `look_after`, it does not ask for one.
    async fn dispatch_action_observed<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        app_id: &str,
        action: ActAction,
        look_after: bool,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> Result<bool, DriverError> {
        // The screen that the step waited for, before the action changes it.
        state.audit_screen();
        state.step_acted = true;
        if state.trace.is_some() {
            Box::pin(self.trace_before_gesture(driver, app_id, &action, state, cancel)).await;
        }
        state.record_action_start();
        // The step goes on without a look that failed, so an error from here on has another reason.
        state.unreadable_tree_at = None;
        if driver
            .capabilities()
            .supports(DriverCapability::CompoundAct)
        {
            let known_hash = if self.config.include_system_ui {
                None
            } else {
                state
                    .last_hierarchy
                    .as_ref()
                    .filter(|h| !h.unchanged && !h.truncated)
                    .map(|h| {
                        if is_valid_hex_hash(&h.hierarchy_hash) {
                            h.hierarchy_hash.to_ascii_lowercase()
                        } else {
                            h.hierarchy_hash_hex()
                        }
                    })
            };
            let payload = ActPayload {
                app_id: app_id.to_string(),
                action,
                post_action_delay_ms: None,
                return_hierarchy: look_after
                    && driver
                        .capabilities()
                        .supports(DriverCapability::AccessibilityTree),
                include_system_ui: self.config.include_system_ui,
                known_hash,
            };
            let outcome = driver.act_and_observe(&payload, cancel).await?;
            if !outcome.action_ok {
                state.last_hierarchy_is_fresh = false;
                return Err(DriverError::Transport {
                    operation: "act_and_observe".to_string(),
                    detail: outcome
                        .hierarchy_error
                        .unwrap_or_else(|| "compound action reported action_ok=false".to_string()),
                    transient: false,
                });
            }
            let mut got_complete_hierarchy = false;
            if let Some(h) = outcome.hierarchy {
                if h.unchanged {
                    if let Some(ref cached) = state.last_hierarchy {
                        let merged = h.merge_unchanged_with_cached_nodes(cached);
                        got_complete_hierarchy = !merged.truncated;
                        state.last_hierarchy = Some(merged);
                    } else {
                        state.last_hierarchy = None;
                    }
                } else {
                    got_complete_hierarchy = !h.truncated;
                    state.last_hierarchy = Some(h);
                }
            } else if outcome.hierarchy_error.is_some() {
                state.last_hierarchy = None;
            }
            state.viewport_may_have_changed |= !look_after;
            state.last_hierarchy_is_fresh = got_complete_hierarchy;
            return Ok(got_complete_hierarchy);
        }

        match action {
            ActAction::Tap { x, y } => driver.tap_point(app_id, UiPoint::new(x, y), cancel).await?,
            ActAction::LongPress { x, y, duration_ms } => {
                driver
                    .long_press_point(app_id, UiPoint::new(x, y), duration_ms, cancel)
                    .await?;
            }
            ActAction::DoubleTap { x, y } => {
                driver
                    .double_tap_point(app_id, UiPoint::new(x, y), cancel)
                    .await?;
            }
            ActAction::Swipe {
                start,
                end,
                duration_ms,
                hold_duration_ms,
            } => {
                driver
                    .swipe(
                        &SwipeParams {
                            app_id: app_id.to_string(),
                            start,
                            end,
                            duration_ms,
                            hold_duration_ms,
                        },
                        cancel,
                    )
                    .await?;
            }
            ActAction::InputText { text } => driver.input_text(app_id, &text, cancel).await?,
            ActAction::EraseText { count } => driver.erase_text(app_id, count, cancel).await?,
            ActAction::PressKey {
                key,
                modifiers,
                count,
            } => {
                driver
                    .press_key(
                        app_id,
                        &KeyPress {
                            key,
                            modifiers,
                            count,
                        },
                        cancel,
                    )
                    .await?;
            }
            ActAction::HideKeyboard => driver.hide_keyboard(app_id, cancel).await?,
            ActAction::Back => driver.back(app_id, cancel).await?,
        }
        state.last_hierarchy_is_fresh = false;
        Ok(false)
    }

    #[allow(clippy::too_many_arguments)]
    async fn wait_selector<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        app_id: &str,
        selector: Selector,
        not_visible: bool,
        timeout: Duration,
        fail_fast_on_settle_polls: Option<usize>,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> Result<crate::driver::WaitSelectorOutcome, DriverError> {
        self.wait_selector_with_options(
            driver,
            app_id,
            selector,
            not_visible,
            false,
            timeout,
            fail_fast_on_settle_polls,
            Duration::ZERO,
            state,
            cancel,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn wait_selector_with_options<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        app_id: &str,
        selector: Selector,
        not_visible: bool,
        require_hittable: bool,
        timeout: Duration,
        fail_fast_on_settle_polls: Option<usize>,
        fail_fast_min_wait: Duration,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> Result<crate::driver::WaitSelectorOutcome, DriverError> {
        let req = WaitSelectorRequest {
            app_id: app_id.to_string(),
            selector: selector.clone(),
            not_visible,
            require_hittable,
            wait_stable: false,
            stable_polls: 2,
            fail_fast_on_settle_polls,
            fail_fast_min_wait,
            timeout,
            include_system_ui: self.config.include_system_ui,
            return_hierarchy: true,
            initial_hierarchy: state.last_hierarchy.clone(),
            redactor: Some(self.config.redactor.clone()),
            provider_redactor: Some(self.provider_redactor()),
        };

        // Regex, relational, indexed, state-filtered, and hittable-required selectors ALWAYS
        // execute locally.
        let waited = if driver
            .capabilities()
            .supports(DriverCapability::ServerSideWait)
            && !require_hittable
            && selector.is_simple_literal_for_server_wait()
        {
            driver.wait_for_selector(&req, cancel).await
        } else {
            selector::wait_local(driver, &req, cancel).await
        };
        state.note_wait(&waited);
        let outcome = waited?;

        if let Some(ref h) = outcome.hierarchy
            && !h.unchanged
        {
            state.last_hierarchy_is_fresh = outcome.obtained_fresh_observation && !h.truncated;
            state.last_hierarchy = Some(h.clone());
        } else {
            state.last_hierarchy_is_fresh = false;
        }
        Ok(outcome)
    }

    async fn fetch_fresh_hierarchy<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        app_id: &str,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> Result<UiHierarchy, DriverError> {
        self.fetch_fresh_hierarchy_with_cache(
            driver,
            app_id,
            &[],
            !self.config.include_system_ui,
            state,
            cancel,
        )
        .await
    }

    /// `css` are the CSS selectors that the caller looks for in the result.
    async fn fetch_fresh_hierarchy_with_cache<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        app_id: &str,
        css: &[String],
        allow_known_hash: bool,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> Result<UiHierarchy, DriverError> {
        let known_hash = if allow_known_hash {
            state
                .last_hierarchy
                .as_ref()
                .filter(|h| !h.unchanged && !h.truncated)
                .map(|h| {
                    if is_valid_hex_hash(&h.hierarchy_hash) {
                        h.hierarchy_hash.to_ascii_lowercase()
                    } else {
                        h.hierarchy_hash_hex()
                    }
                })
        } else {
            None
        };
        let captured = selector::observe(
            driver,
            app_id,
            self.config.include_system_ui,
            css,
            known_hash.as_deref(),
            cancel,
        )
        .await;
        state.note_capture(&captured);
        let resp = captured?;

        if resp.unchanged {
            if let Some(ref cached) = state.last_hierarchy {
                let merged = resp.merge_unchanged_with_cached_nodes(cached);
                state.last_hierarchy_is_fresh = !merged.truncated;
                state.last_hierarchy = Some(merged.clone());
                return Ok(merged);
            }
            // No cached nodes yet; re-fetch uncached.
            let captured = driver
                .hierarchy(app_id, self.config.include_system_ui, None, cancel)
                .await;
            state.note_capture(&captured);
            let fresh = captured?;
            if !fresh.unchanged {
                state.last_hierarchy_is_fresh = !fresh.truncated;
                state.last_hierarchy = Some(fresh.clone());
            } else {
                state.last_hierarchy_is_fresh = false;
            }
            return Ok(fresh);
        }

        state.last_hierarchy_is_fresh = !resp.truncated;
        state.last_hierarchy = Some(resp.clone());
        Ok(resp)
    }

    async fn exec_tap<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        step: &TapStep,
        kind: TapKind,
        step_index: usize,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult<(bool, u32)> {
        let command = kind.command_name();
        let app_id = self
            .resolve_app_id(None, state, step_index, command, cancel)
            .await?;
        let selector = self
            .expand_selector(
                step_index,
                command,
                self.scrub(step.label.as_deref().unwrap_or(command)),
                &step.selector,
                state,
                cancel,
            )
            .await?;
        let label = self.scrub(
            &step
                .label
                .clone()
                .unwrap_or_else(|| format!("{} {}", kind.label_prefix(), selector.describe())),
        );

        let mut settled_early = false;
        let mut retries: u32 = 0;
        let target_point = if selector.has_element_criteria() {
            self.require_capability(
                driver,
                DriverCapability::AccessibilityTree,
                "selector-based tap requires AccessibilityTree capability",
                step_index,
                command,
                label.clone(),
            )?;

            let require_hittable = driver.platform() == "web";
            // DEJA-98: a target that is gone, or no longer hittable, on the settled screen is
            // looked up again instead of being tapped at stale coordinates, and the reacquired
            // target settles again within the same deadline. The deadline starts at the first
            // match, so a late target keeps its full settle; lookups after a miss only wait for
            // what is left of it. A third lookup taps its match as is.
            let mut settle_deadline: Option<Instant> = None;
            let mut lookups = 0;
            let node = loop {
                let lookup_timeout = match settle_deadline {
                    None => self.config.default_step_timeout,
                    Some(deadline) => deadline
                        .saturating_duration_since(Instant::now())
                        .min(self.config.default_step_timeout),
                };
                let wait = self
                    .wait_selector_with_options(
                        driver,
                        &app_id,
                        selector.clone(),
                        false,
                        require_hittable,
                        lookup_timeout,
                        self.config.action_fail_fast_settle_polls,
                        // DEJA-88: only tap lookups wait for late targets; swipe keeps fail-fast.
                        self.config.action_fail_fast_min_wait,
                        state,
                        cancel,
                    )
                    .await
                    .map_err(|err| {
                        self.driver_err_to_failed_step(step_index, command, label.clone(), err)
                    })?;
                settled_early = wait.settled_early;

                let Some(found) = wait.matched_node else {
                    if selector.optional {
                        debug!(command, selector = %self.scrub(&selector.describe()), "skipping optional tap miss");
                        state.mark_skipped();
                        return Ok((false, 0));
                    }
                    let occluded = require_hittable
                        && wait.hierarchy.as_ref().is_some_and(|h| {
                            CompiledSelector::compile_for(&selector, driver.platform())
                                .ok()
                                .and_then(|c| c.match_one(&h.nodes))
                                .is_some_and(|n| !n.hittable)
                        });
                    let detail_msg = if occluded {
                        format!(
                            "element is occluded / not hittable for {}: {}",
                            selector.describe(),
                            wait.visible_context.format_summary()
                        )
                    } else {
                        format!(
                            "element not found for {}: {}",
                            selector.describe(),
                            wait.visible_context.format_summary()
                        )
                    };
                    return Err(Box::new(FailedStepContext {
                        step_index,
                        command: command.to_string(),
                        label,
                        kind: StepFailureKind::SelectorNotFound,
                        message: self.scrub(&detail_msg),
                        failed_app_id: None,
                        visible_context: Some(wait.visible_context),
                        crash_signal: None,
                        source: None,
                    }));
                };

                let deadline = *settle_deadline
                    .get_or_insert_with(|| Instant::now() + self.config.tap_settle_timeout);
                lookups += 1;
                if lookups > 2 {
                    // It was found just now, so nothing may be captured in between.
                    self.trace_target_screen(state);
                    break found;
                }
                let settled = self
                    .settle_tap_target(
                        driver,
                        &app_id,
                        &selector,
                        found,
                        require_hittable,
                        deadline,
                        state,
                        cancel,
                    )
                    .await
                    .map_err(|err| {
                        self.driver_err_to_failed_step(step_index, command, label.clone(), err)
                    })?;
                if let Some(settled) = settled {
                    let trace_started = Instant::now();
                    let target = Box::pin(self.trace_gesture_target(
                        driver,
                        &app_id,
                        &selector,
                        settled,
                        require_hittable,
                        state,
                        cancel,
                    ))
                    .await
                    .map_err(|err| {
                        self.driver_err_to_failed_step(step_index, command, label.clone(), err)
                    })?;
                    if let Some(target) = target {
                        break target;
                    }
                    // The flow gets back the time that the trace took.
                    settle_deadline = Some(deadline + trace_started.elapsed());
                }
                debug!(
                    command,
                    "tap target left the settled screen; looking it up again"
                );
            };

            state.recorder.set_target(&node);
            tap_dispatch_point(&selector, &node)
        } else if let Some(pt_spec) = selector.point {
            let viewport = if pt_spec.uses_percent() {
                self.current_viewport(driver, &app_id, state, cancel).await
            } else {
                UiSize::new(
                    crate::driver::DEFAULT_VIEWPORT_WIDTH,
                    crate::driver::DEFAULT_VIEWPORT_HEIGHT,
                )
            };
            pt_spec.resolve(viewport)
        } else {
            return Err(Box::new(FailedStepContext {
                step_index,
                command: command.to_string(),
                label,
                kind: StepFailureKind::ParseOrConfinement,
                message: "tap selector has neither element criteria nor point".to_string(),
                failed_app_id: None,
                visible_context: None,
                crash_signal: None,
                source: None,
            }));
        };

        let repeats = selector.repeat.unwrap_or(1).max(1) as usize;
        if repeats > MAX_REPEAT_ITERATIONS {
            return Err(Box::new(FailedStepContext {
                step_index,
                command: command.to_string(),
                label,
                kind: StepFailureKind::LimitExceeded,
                message: format!(
                    "tap repeat count {repeats} exceeds limit {MAX_REPEAT_ITERATIONS}"
                ),
                failed_app_id: None,
                visible_context: None,
                crash_signal: None,
                source: None,
            }));
        }

        let retry_if_no_change = selector.retry_tap_if_no_change.unwrap_or(false)
            && driver
                .capabilities()
                .supports(DriverCapability::AccessibilityTree);

        // A place is mostly tapped where the tree says nothing, and reading it there can take very long. The
        // next step that needs the tree reads it anyway.
        let look_after =
            selector.has_element_criteria() || retry_if_no_change || state.audit.is_some();

        for rep in 0..repeats {
            let pre_tap_hash = if retry_if_no_change {
                if state.last_hierarchy_is_fresh
                    && let Some(h) = state.last_hierarchy.as_ref().filter(|h| !h.truncated)
                {
                    Some(h.hash_without_css_only())
                } else {
                    match self
                        .fetch_fresh_hierarchy(driver, &app_id, state, cancel)
                        .await
                    {
                        Ok(h) if !h.truncated => Some(h.hash_without_css_only()),
                        Ok(_) => None,
                        Err(err) => {
                            return Err(
                                self.driver_err_to_failed_step(step_index, command, label, err)
                            );
                        }
                    }
                }
            } else {
                None
            };

            let action = match kind {
                TapKind::Tap => ActAction::Tap {
                    x: target_point.x,
                    y: target_point.y,
                },
                TapKind::LongPress => ActAction::LongPress {
                    x: target_point.x,
                    y: target_point.y,
                    duration_ms: step.duration_ms,
                },
                TapKind::DoubleTap => ActAction::DoubleTap {
                    x: target_point.x,
                    y: target_point.y,
                },
            };
            let got_complete_post = self
                .dispatch_action_observed(
                    driver,
                    &app_id,
                    action.clone(),
                    look_after,
                    state,
                    cancel,
                )
                .await
                .map_err(|err| {
                    self.driver_err_to_failed_step(step_index, command, label.clone(), err)
                })?;

            // Bounded single retry when `retryTapIfNoChange: true` and the chrome-stripped
            // non-truncated hierarchy hash did not change after the tap.
            if let Some(before_hash) = pre_tap_hash {
                let post_hash = if got_complete_post
                    && let Some(ref h) = state.last_hierarchy
                    && !h.truncated
                {
                    Some(h.hash_without_css_only())
                } else {
                    match self
                        .fetch_fresh_hierarchy(driver, &app_id, state, cancel)
                        .await
                    {
                        Ok(h) if !h.truncated => Some(h.hash_without_css_only()),
                        Ok(_) => None,
                        Err(err) => {
                            return Err(
                                self.driver_err_to_failed_step(step_index, command, label, err)
                            );
                        }
                    }
                };
                if post_hash == Some(before_hash) {
                    debug!(
                        command,
                        "retryTapIfNoChange detected unchanged hierarchy; retrying tap once"
                    );
                    retries = retries.saturating_add(1);
                    self.dispatch_action(driver, &app_id, action, state, cancel)
                        .await
                        .map_err(|err| {
                            self.driver_err_to_failed_step(step_index, command, label.clone(), err)
                        })?;
                }
            }

            if rep + 1 < repeats
                && let Some(delay_ms) = selector.delay_ms
                && delay_ms > 0
            {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => {
                        return Err(self.driver_err_to_failed_step(
                            step_index,
                            command,
                            label,
                            DriverError::Cancelled,
                        ));
                    }
                    _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
                }
            }
        }

        if let Some(settle_ms) = selector.wait_to_settle_timeout_ms
            && settle_ms > 0
            && driver
                .capabilities()
                .supports(DriverCapability::AccessibilityTree)
        {
            self.wait_for_hierarchy_settle(
                driver,
                &app_id,
                Duration::from_millis(settle_ms),
                state,
                cancel,
            )
            .await
            .map_err(|err| self.driver_err_to_failed_step(step_index, command, label, err))?;
        }

        Ok((settled_early, retries))
    }

    async fn exec_input_text<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        step: &InputTextStep,
        step_index: usize,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult {
        let app_id = self
            .resolve_app_id(None, state, step_index, "inputText", cancel)
            .await?;
        let text = self
            .expand(
                step_index,
                "inputText",
                "Input text",
                &step.text,
                state,
                cancel,
            )
            .await?;
        self.dispatch_action(
            driver,
            &app_id,
            ActAction::InputText { text },
            state,
            cancel,
        )
        .await
        .map_err(|err| {
            self.driver_err_to_failed_step(step_index, "inputText", "Input text".into(), err)
        })
    }

    async fn exec_erase_text<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        step: &EraseTextStep,
        step_index: usize,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult {
        let app_id = self
            .resolve_app_id(None, state, step_index, "eraseText", cancel)
            .await?;
        self.dispatch_action(
            driver,
            &app_id,
            ActAction::EraseText {
                count: step.characters_to_erase,
            },
            state,
            cancel,
        )
        .await
        .map_err(|err| {
            self.driver_err_to_failed_step(
                step_index,
                "eraseText",
                format!("Erase {} character(s)", step.characters_to_erase),
                err,
            )
        })
    }

    async fn exec_press_key<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        step: &PressKeyStep,
        step_index: usize,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult {
        let app_id = self
            .resolve_app_id(None, state, step_index, "pressKey", cancel)
            .await?;
        let key = self
            .expand(
                step_index,
                "pressKey",
                "Press key",
                &step.key,
                state,
                cancel,
            )
            .await?;
        // A variable can hold a whole chord, which the parser did not see.
        let (mut modifiers, key) = split_key_chord(&key);
        modifiers.extend_from_slice(&step.modifiers);
        let label = format!("Press key \"{key}\"");
        if key.eq_ignore_ascii_case("back") {
            self.require_capability(
                driver,
                DriverCapability::SystemBack,
                "pressKey Back requires SystemBack capability",
                step_index,
                "pressKey",
                label.clone(),
            )?;
        }
        self.dispatch_action(
            driver,
            &app_id,
            ActAction::PressKey {
                key,
                modifiers,
                count: step.count,
            },
            state,
            cancel,
        )
        .await
        .map_err(|err| self.driver_err_to_failed_step(step_index, "pressKey", label, err))
    }

    async fn exec_hide_keyboard<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        step_index: usize,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult {
        let app_id = self
            .resolve_app_id(None, state, step_index, "hideKeyboard", cancel)
            .await?;
        self.dispatch_action(driver, &app_id, ActAction::HideKeyboard, state, cancel)
            .await
            .map_err(|err| {
                self.driver_err_to_failed_step(
                    step_index,
                    "hideKeyboard",
                    "Hide keyboard".into(),
                    err,
                )
            })
    }

    async fn exec_back<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        step_index: usize,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult {
        let label = "Back".to_string();
        self.require_capability(
            driver,
            DriverCapability::SystemBack,
            "system back is not supported on this platform",
            step_index,
            "back",
            label.clone(),
        )?;
        let app_id = self
            .resolve_app_id(None, state, step_index, "back", cancel)
            .await?;
        self.dispatch_action(driver, &app_id, ActAction::Back, state, cancel)
            .await
            .map_err(|err| self.driver_err_to_failed_step(step_index, "back", label, err))
    }

    async fn exec_scroll<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        step_index: usize,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult {
        let app_id = self
            .resolve_app_id(None, state, step_index, "scroll", cancel)
            .await?;
        let viewport = self.current_viewport(driver, &app_id, state, cancel).await;
        let (start, end) = scroll_endpoints(ScrollDirection::Down, viewport);
        self.dispatch_action(
            driver,
            &app_id,
            ActAction::Swipe {
                start,
                end,
                duration_ms: 400,
                hold_duration_ms: None,
            },
            state,
            cancel,
        )
        .await
        .map_err(|err| self.driver_err_to_failed_step(step_index, "scroll", "Scroll".into(), err))
    }

    async fn exec_swipe<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        step: &SwipeStep,
        step_index: usize,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult {
        let app_id = self
            .resolve_app_id(None, state, step_index, "swipe", cancel)
            .await?;
        let label = step.label.clone().unwrap_or_else(|| "Swipe".to_string());

        let bounds = if let Some(ref from_sel) = step.from {
            self.require_capability(
                driver,
                DriverCapability::AccessibilityTree,
                "swipe `from` selector requires AccessibilityTree capability",
                step_index,
                "swipe",
                label.clone(),
            )?;
            let interpolated = self
                .expand_selector(step_index, "swipe", label.clone(), from_sel, state, cancel)
                .await?;
            // As for a tap: a target that moved during a trace capture is looked up again, once.
            let mut lookups = 0;
            let node = loop {
                let wait = self
                    .wait_selector(
                        driver,
                        &app_id,
                        interpolated.clone(),
                        false,
                        self.config.default_step_timeout,
                        self.config.action_fail_fast_settle_polls,
                        state,
                        cancel,
                    )
                    .await
                    .map_err(|err| {
                        self.driver_err_to_failed_step(step_index, "swipe", label.clone(), err)
                    })?;
                let Some(found) = wait.matched_node else {
                    return Err(Box::new(FailedStepContext {
                        step_index,
                        command: "swipe".to_string(),
                        label,
                        kind: StepFailureKind::SelectorNotFound,
                        message: self.scrub(&format!(
                            "swipe `from` element not found ({}): {}",
                            interpolated.describe(),
                            wait.visible_context.format_summary()
                        )),
                        failed_app_id: None,
                        visible_context: Some(wait.visible_context),
                        crash_signal: None,
                        source: None,
                    }));
                };
                lookups += 1;
                if lookups > 1 {
                    self.trace_target_screen(state);
                    break found;
                }
                let target = Box::pin(self.trace_gesture_target(
                    driver,
                    &app_id,
                    &interpolated,
                    found,
                    false,
                    state,
                    cancel,
                ))
                .await
                .map_err(|err| {
                    self.driver_err_to_failed_step(step_index, "swipe", label.clone(), err)
                })?;
                if let Some(target) = target {
                    break target;
                }
            };
            node.frame
        } else {
            let vp = self.current_viewport(driver, &app_id, state, cancel).await;
            crate::driver::UiRect::new(0.0, 0.0, vp.width, vp.height)
        };

        let size = UiSize::new(bounds.width, bounds.height);
        let (start, end) = if let (Some(s), Some(e)) = (step.start, step.end) {
            let sp = s.resolve(size);
            let ep = e.resolve(size);
            (
                UiPoint::new(bounds.x + sp.x, bounds.y + sp.y),
                UiPoint::new(bounds.x + ep.x, bounds.y + ep.y),
            )
        } else if let Some(dir) = step.direction {
            let (sp, ep) = swipe_direction_endpoints(dir, size);
            (
                UiPoint::new(bounds.x + sp.x, bounds.y + sp.y),
                UiPoint::new(bounds.x + ep.x, bounds.y + ep.y),
            )
        } else {
            unreachable!("validated in parser");
        };

        self.dispatch_action(
            driver,
            &app_id,
            ActAction::Swipe {
                start,
                end,
                duration_ms: step.duration_ms,
                hold_duration_ms: None,
            },
            state,
            cancel,
        )
        .await
        .map_err(|err| self.driver_err_to_failed_step(step_index, "swipe", label, err))
    }

    async fn exec_scroll_until_visible<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        step: &ScrollUntilVisibleStep,
        step_index: usize,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult<bool> {
        let app_id = self
            .resolve_app_id(None, state, step_index, "scrollUntilVisible", cancel)
            .await?;
        let selector = self
            .expand_selector(
                step_index,
                "scrollUntilVisible",
                step.label
                    .clone()
                    .unwrap_or_else(|| "Scroll until visible".to_string()),
                &step.element,
                state,
                cancel,
            )
            .await?;
        let label = step
            .label
            .clone()
            .unwrap_or_else(|| format!("Scroll until visible {}", selector.describe()));

        self.require_capability(
            driver,
            DriverCapability::AccessibilityTree,
            "scrollUntilVisible requires AccessibilityTree capability",
            step_index,
            "scrollUntilVisible",
            label.clone(),
        )?;

        let compiled =
            CompiledSelector::compile_for(&selector, driver.platform()).map_err(|err| {
                FailedStepContext {
                    step_index,
                    command: "scrollUntilVisible".to_string(),
                    label: label.clone(),
                    kind: selector_failure_kind(&err),
                    message: self.scrub(&err.to_string()),
                    failed_app_id: None,
                    visible_context: None,
                    crash_signal: None,
                    source: None,
                }
            })?;

        let started = Instant::now();
        let timeout = Duration::from_millis(step.timeout_ms);
        let single_probe = timeout.is_zero();
        let deadline = started + timeout;
        let mut settle = SettleTracker::new(2);
        let swipe_duration_ms = scroll_speed_to_duration_ms(step.speed);
        let hold_duration_ms = driver
            .capabilities()
            .supports(DriverCapability::HoldScroll)
            .then_some(DEFAULT_HOLD_SCROLL_MS);
        let min_vis_fraction = f64::from(step.visibility_percentage) / 100.0;
        let allow_known_hash = !self.config.include_system_ui
            && !selector.uses_unhashed_fields()
            && selector.requires_enabled_everywhere();

        let css = selector.css_queries();
        let mut end_of_scroll = false;
        let mut timed_out = false;

        loop {
            if cancel.is_cancelled() {
                return Err(self.driver_err_to_failed_step(
                    step_index,
                    "scrollUntilVisible",
                    label,
                    DriverError::Cancelled,
                ));
            }

            let remaining_for_fetch = if single_probe {
                None
            } else {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    timed_out = true;
                    break;
                }
                Some(rem)
            };

            let hierarchy = match remaining_for_fetch {
                None => {
                    self.fetch_fresh_hierarchy_with_cache(
                        driver,
                        &app_id,
                        &css,
                        allow_known_hash,
                        state,
                        cancel,
                    )
                    .await
                }
                Some(rem) => match tokio::time::timeout(
                    rem,
                    self.fetch_fresh_hierarchy_with_cache(
                        driver,
                        &app_id,
                        &css,
                        allow_known_hash,
                        state,
                        cancel,
                    ),
                )
                .await
                {
                    Ok(res) => res,
                    Err(_) => {
                        timed_out = true;
                        break;
                    }
                },
            }
            .map_err(|err| {
                self.driver_err_to_failed_step(step_index, "scrollUntilVisible", label.clone(), err)
            })?;

            // Reject any late observation completed after the deadline before accepting or nudging.
            if !single_probe && Instant::now() > deadline {
                timed_out = true;
                break;
            }

            let viewport = hierarchy.effective_viewport();
            if let Some(node) = compiled.match_one(&hierarchy.nodes) {
                let vis_fraction = node.visible_fraction(viewport);
                if node.is_on_screen && vis_fraction + 1e-6 >= min_vis_fraction {
                    if step.center_element
                        && let Some((nudge_start, nudge_end)) =
                            compute_center_nudge(node.frame.center(), viewport, step.direction)
                    {
                        let nudge_action = ActAction::Swipe {
                            start: nudge_start,
                            end: nudge_end,
                            duration_ms: swipe_duration_ms.min(400),
                            hold_duration_ms,
                        };
                        let nudge_res = if single_probe {
                            self.dispatch_action(driver, &app_id, nudge_action, state, cancel)
                                .await
                        } else {
                            let rem = deadline.saturating_duration_since(Instant::now());
                            if rem.is_zero() {
                                timed_out = true;
                                break;
                            }
                            match tokio::time::timeout(
                                rem,
                                self.dispatch_action(driver, &app_id, nudge_action, state, cancel),
                            )
                            .await
                            {
                                Ok(res) => res,
                                Err(_) => {
                                    timed_out = true;
                                    break;
                                }
                            }
                        };
                        nudge_res.map_err(|err| {
                            self.driver_err_to_failed_step(
                                step_index,
                                "scrollUntilVisible",
                                label.clone(),
                                err,
                            )
                        })?;
                        if !single_probe && Instant::now() > deadline {
                            timed_out = true;
                            break;
                        }
                    }
                    return Ok(!single_probe && started.elapsed() < timeout);
                }
            }

            // End-of-scroll bailout over non-truncated captures.
            if hierarchy.truncated {
                settle.reset();
            } else if settle
                .observe_hash(hierarchy.hierarchy_hash_u64())
                .is_settled()
            {
                end_of_scroll = true;
                break;
            }

            if single_probe {
                break;
            }
            let remaining_for_swipe = deadline.saturating_duration_since(Instant::now());
            if remaining_for_swipe.is_zero() {
                timed_out = true;
                break;
            }

            let (start, end) = scroll_endpoints(step.direction, viewport);
            let swipe_action = ActAction::Swipe {
                start,
                end,
                duration_ms: swipe_duration_ms,
                hold_duration_ms,
            };
            match tokio::time::timeout(
                remaining_for_swipe,
                self.dispatch_action(driver, &app_id, swipe_action, state, cancel),
            )
            .await
            {
                Ok(res) => res.map_err(|err| {
                    self.driver_err_to_failed_step(
                        step_index,
                        "scrollUntilVisible",
                        label.clone(),
                        err,
                    )
                })?,
                Err(_) => {
                    timed_out = true;
                    break;
                }
            }
            if Instant::now() > deadline {
                timed_out = true;
                break;
            }
        }

        let visible_context = state
            .last_hierarchy
            .as_ref()
            .map(|h| {
                build_visible_context_for_target(
                    &h.nodes,
                    &selector,
                    Some(&self.config.redactor),
                    Some(&self.provider_redactor()),
                    VisibleContext::DEFAULT_LIMIT,
                )
            })
            .unwrap_or_default();

        let reason = if end_of_scroll {
            format!(
                "reached end of scroll without finding {}: {}",
                selector.describe(),
                visible_context.format_summary()
            )
        } else {
            format!(
                "timed out scrolling for {}: {}",
                selector.describe(),
                visible_context.format_summary()
            )
        };

        Err(Box::new(FailedStepContext {
            step_index,
            command: "scrollUntilVisible".to_string(),
            label,
            kind: if timed_out {
                StepFailureKind::Timeout
            } else {
                StepFailureKind::SelectorNotFound
            },
            message: self.scrub(&reason),
            failed_app_id: Some(app_id),
            visible_context: Some(visible_context),
            crash_signal: None,
            source: None,
        }))
    }

    async fn exec_wait_animation<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        step: &WaitForAnimationToEndStep,
        step_index: usize,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult<bool> {
        let app_id = self
            .resolve_app_id(None, state, step_index, "waitForAnimationToEnd", cancel)
            .await?;
        let label = "Wait for animation to end".to_string();
        self.require_capability(
            driver,
            DriverCapability::AccessibilityTree,
            "waitForAnimationToEnd requires AccessibilityTree capability",
            step_index,
            "waitForAnimationToEnd",
            label.clone(),
        )?;
        let timeout = step
            .timeout_ms
            .map(Duration::from_millis)
            .unwrap_or(self.config.default_animation_timeout);
        self.wait_for_hierarchy_settle(driver, &app_id, timeout, state, cancel)
            .await
            .map_err(|err| {
                self.driver_err_to_failed_step(step_index, "waitForAnimationToEnd", label, err)
            })
    }

    /// Pre-tap settle (DEJA-98): waits up to `tap_settle_timeout` until two consecutive
    /// non-truncated hierarchy captures have the same hash and put the target's tap point in the
    /// same place, then returns the target as it appears on the settled screen. The capture the
    /// selector wait just made seeds the comparison, so a screen that is already static costs one
    /// extra hierarchy fetch. Captures follow the same `knownHash` rules as the selector wait.
    ///
    /// Returns `None` when the latest complete capture no longer has the target (or, when
    /// `require_hittable`, no longer has it hittable): the caller looks it up again rather than
    /// tapping stale coordinates. When the budget runs out, or an observation fails, the last
    /// seen match is returned and tapped as before.
    ///
    /// A capture already in flight at the deadline gets up to `TAP_SETTLE_CAPTURE_GRACE` to finish
    /// and is then dropped, so a hung capture cannot hold the tap. A driver whose captures cannot be
    /// dropped (DEJA-101) ends the capture itself. Such a late capture still gives the target's
    /// position; if it fails or is truncated without the target, the target is looked up again.
    #[allow(clippy::too_many_arguments)]
    async fn settle_tap_target<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        app_id: &str,
        selector: &Selector,
        found: UiNode,
        require_hittable: bool,
        deadline: Instant,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> Result<Option<UiNode>, DriverError> {
        if self.config.tap_settle_timeout.is_zero()
            || !driver
                .capabilities()
                .supports(DriverCapability::AccessibilityTree)
        {
            return Ok(Some(found));
        }
        let Ok(compiled) = CompiledSelector::compile_for(selector, driver.platform()) else {
            return Ok(Some(found));
        };
        // Same cache eligibility as `selector::wait_local`: selectors that read unhashed fields,
        // or that can match disabled nodes, need full captures every time.
        let allow_known_hash = !self.config.include_system_ui
            && !selector.uses_unhashed_fields()
            && selector.requires_enabled_everywhere();
        let css = selector.css_queries();
        let mut schedule = PollSchedule::default();
        let mut settle = SettleTracker::new(2);
        let mut previous_point = None;
        if state.last_hierarchy_is_fresh
            && let Some(h) = state.last_hierarchy.as_ref().filter(|h| !h.truncated)
        {
            settle.observe_hash(h.hierarchy_hash_u64());
            previous_point = Some(tap_dispatch_point(selector, &found));
        }
        let mut target = found;
        let can_drop_capture = driver.can_drop_hierarchy_capture();
        let hard_stop = deadline + TAP_SETTLE_CAPTURE_GRACE;

        while Instant::now() < deadline {
            let capture = self.fetch_fresh_hierarchy_with_cache(
                driver,
                app_id,
                &css,
                allow_known_hash,
                state,
                cancel,
            );
            let bounded_capture = async {
                if can_drop_capture {
                    tokio::time::timeout_at(hard_stop.into(), capture)
                        .await
                        .ok()
                } else {
                    Some(capture.await)
                }
            };
            let fetched = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(DriverError::Cancelled),
                res = bounded_capture => match res {
                    Some(res) => res,
                    None => break,
                },
            };
            // By now the target may be anywhere, unless this capture shows it.
            let is_stale = !can_drop_capture && Instant::now() > hard_stop;
            let h = match fetched {
                Ok(h) => h,
                // Cancellation, a crash or a closed session end the step as they would anywhere
                // else (a crash keeps its `app_crash` classification). Any other observation
                // error only ends the settle early: the tap still runs as it did before, unless the
                // failed capture took so long that the last seen position is too old.
                Err(
                    err @ (DriverError::Cancelled
                    | DriverError::AppCrashed(_)
                    | DriverError::SessionClosed(_)),
                ) => return Err(err),
                Err(err) => {
                    debug!(
                        app_id,
                        is_stale,
                        error = %self.scrub(&err.to_string()),
                        "tap settle observation failed"
                    );
                    if is_stale {
                        return Ok(None);
                    }
                    break;
                }
            };
            let matched = compiled
                .match_one(&h.nodes)
                .filter(|n| !require_hittable || n.hittable)
                .cloned();
            if h.truncated {
                settle.reset();
                previous_point = None;
                match matched {
                    Some(node) => target = node,
                    None if is_stale => return Ok(None),
                    None => {}
                }
            } else {
                let Some(node) = matched else {
                    return Ok(None);
                };
                let point = tap_dispatch_point(selector, &node);
                let hash_settled = settle.observe_hash(h.hierarchy_hash_u64()).is_settled();
                let point_settled = previous_point == Some(point);
                previous_point = Some(point);
                target = node;
                if hash_settled && point_settled {
                    debug!(app_id, "tap target settled");
                    break;
                }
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
        Ok(Some(target))
    }

    async fn wait_for_hierarchy_settle<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        app_id: &str,
        timeout: Duration,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> Result<bool, DriverError> {
        let started = Instant::now();
        let single_probe = timeout.is_zero();
        let deadline = started + timeout;
        let mut schedule = PollSchedule::default();
        let mut settle = SettleTracker::new(2);

        loop {
            if cancel.is_cancelled() {
                return Err(DriverError::Cancelled);
            }
            let h = if single_probe {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Err(DriverError::Cancelled),
                    res = self.fetch_fresh_hierarchy(driver, app_id, state, cancel) => res?,
                }
            } else {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return Ok(false);
                }
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Err(DriverError::Cancelled),
                    timed = tokio::time::timeout(
                        rem,
                        self.fetch_fresh_hierarchy(driver, app_id, state, cancel),
                    ) => match timed {
                        Ok(res) => res?,
                        Err(_) => return Ok(false),
                    },
                }
            };
            if !single_probe && Instant::now() > deadline {
                return Ok(false);
            }
            if h.truncated {
                settle.reset();
            } else if settle.observe_hash(h.hierarchy_hash_u64()).is_settled() {
                return Ok(!single_probe && started.elapsed() < timeout);
            }
            if single_probe {
                return Ok(false);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            let Some(delay) = schedule.next_delay(remaining) else {
                return Ok(false);
            };
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(DriverError::Cancelled),
                _ = tokio::time::sleep(delay) => {}
            }
        }
    }

    async fn take_final_screenshot<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        state: &RuntimeState,
        cancel: &CancellationToken,
    ) -> Result<Vec<u8>, String> {
        let app_id = state.app_id.as_deref().unwrap_or_default();
        tokio::select! {
            biased;
            () = cancel.cancelled() => Err("cancelled".to_string()),
            taken = tokio::time::timeout(
                FINAL_SCREENSHOT_TIMEOUT,
                driver.take_screenshot(app_id, cancel),
            ) => taken
                .map_err(|_| "the device did not answer in time".to_string())?
                .map_err(|err| self.scrub(&err.to_string())),
        }
    }

    async fn exec_take_screenshot<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        step: &TakeScreenshotStep,
        step_index: usize,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult {
        let app_id = self
            .resolve_app_id(None, state, step_index, "takeScreenshot", cancel)
            .await?;
        let raw_path = self
            .expand(
                step_index,
                "takeScreenshot",
                "Take screenshot",
                &step.path,
                state,
                cancel,
            )
            .await?;
        // Resolved before any check, so confinement, symlink and no-clobber checks all see the file
        // that is written.
        let with_ext = screenshot_file_path(&raw_path).into_owned();
        let label = format!("Take screenshot \"{}\"", self.scrub(&with_ext));

        let fail = |(kind, message): ScreenshotError| {
            Box::new(FailedStepContext {
                step_index,
                command: "takeScreenshot".to_string(),
                label: label.clone(),
                kind,
                message: self.scrub(&message),
                failed_app_id: None,
                visible_context: None,
                crash_signal: None,
                source: None,
            })
        };
        let target = self
            .resolve_screenshot_target(&state.canonical_workspace, &with_ext)
            .map_err(fail)?;

        if self.config.screenshot_no_clobber && fs::symlink_metadata(&target).is_ok() {
            return Err(fail((
                StepFailureKind::ParseOrConfinement,
                format!(
                    "refusing to overwrite existing screenshot file: {}",
                    target.display()
                ),
            )));
        }

        let png_bytes = driver
            .take_screenshot(&app_id, cancel)
            .await
            .map_err(|err| {
                self.driver_err_to_failed_step(step_index, "takeScreenshot", label.clone(), err)
            })?;

        let written = self
            .write_screenshot(
                &state.canonical_workspace,
                target,
                &png_bytes,
                &mut state.created_strict_screenshot_dir,
            )
            .map_err(fail)?;
        state.screenshots.push(written);
        Ok(())
    }

    /// The confined file for the `takeScreenshot` path `raw_path`, which has its extension.
    fn resolve_screenshot_target(
        &self,
        canonical_workspace: &Path,
        raw_path: &str,
    ) -> Result<PathBuf, ScreenshotError> {
        if let Some(ref dir) = self.config.screenshot_dir_override {
            let override_resolved = if dir.is_absolute() {
                dir.clone()
            } else {
                canonical_workspace.join(dir)
            };
            confine_write_path(
                canonical_workspace,
                &override_resolved,
                Some(&override_resolved),
                raw_path,
                "screenshot",
            )
        } else if self.config.screenshot_confine_to_dir {
            let Some(ref strict_dir) = self.config.screenshot_dir else {
                return Err((
                    StepFailureKind::ParseOrConfinement,
                    "screenshot output directory is not configured".to_string(),
                ));
            };
            confine_write_path_strict_dir(canonical_workspace, strict_dir, raw_path, "screenshot")
        } else {
            let base_dir = self
                .config
                .screenshot_dir
                .as_deref()
                .unwrap_or(canonical_workspace);
            confine_write_path(canonical_workspace, base_dir, None, raw_path, "screenshot")
        }
        .map_err(|err| (StepFailureKind::ParseOrConfinement, err.to_string()))
    }

    /// Writes a screenshot to `target` from [`Self::resolve_screenshot_target`] and returns the path
    /// of the file.
    fn write_screenshot(
        &self,
        canonical_workspace: &Path,
        target: PathBuf,
        png: &[u8],
        created_strict_dir: &mut bool,
    ) -> Result<PathBuf, ScreenshotError> {
        let unsafe_dir = |message: String| (StepFailureKind::ParseOrConfinement, message);
        let target = if self.config.screenshot_confine_to_dir {
            let strict_dir = self
                .config
                .screenshot_dir
                .as_ref()
                .expect("validated strict screenshot dir");
            ensure_strict_screenshot_dir(canonical_workspace, strict_dir, created_strict_dir)
                .map_err(|err| unsafe_dir(err.to_string()))?;

            // Re-verify `strict_dir` directly before atomic file creation; `target` is a single
            // flat filename directly inside `strict_dir` (zero intermediate subdirectories).
            let strict_meta = fs::symlink_metadata(strict_dir)
                .map_err(|err| unsafe_dir(format!("cannot inspect screenshot directory: {err}")))?;
            if strict_meta.file_type().is_symlink() || !strict_meta.file_type().is_dir() {
                return Err(unsafe_dir(
                    "screenshot output directory is not a safe regular directory".to_string(),
                ));
            }
            let canon_strict = fs::canonicalize(strict_dir)
                .map_err(|err| unsafe_dir(format!("cannot resolve screenshot directory: {err}")))?;
            if canon_strict == canonical_workspace || !canon_strict.starts_with(canonical_workspace)
            {
                return Err(unsafe_dir(
                    "screenshot output directory escaped confinement via symlink".to_string(),
                ));
            }
            let flat_name = target
                .file_name()
                .ok_or_else(|| unsafe_dir("screenshot target has no filename".to_string()))?;
            canon_strict.join(flat_name)
        } else {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)
                    .map_err(|err| (StepFailureKind::Transport, err.to_string()))?;
            }
            target
        };

        if self.config.screenshot_confine_to_dir || self.config.screenshot_no_clobber {
            create_new_screenshot(&target, png).map_err(|err| {
                let kind = if err.kind() == std::io::ErrorKind::AlreadyExists {
                    StepFailureKind::ParseOrConfinement
                } else {
                    StepFailureKind::Transport
                };
                let message = format!("refusing to write screenshot {}: {err}", target.display());
                (kind, message)
            })?;
        } else {
            fs::write(&target, png).map_err(|err| (StepFailureKind::Transport, err.to_string()))?;
        }
        Ok(target)
    }

    async fn exec_assert_visible<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        step: &AssertVisibleStep,
        step_index: usize,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult<bool> {
        let app_id = self
            .resolve_app_id(None, state, step_index, "assertVisible", cancel)
            .await?;
        let selector = self
            .expand_selector(
                step_index,
                "assertVisible",
                step.label
                    .clone()
                    .unwrap_or_else(|| "Assert visible".to_string()),
                &step.selector,
                state,
                cancel,
            )
            .await?;
        let label = self.scrub(
            &step
                .label
                .clone()
                .unwrap_or_else(|| format!("Assert that {} is visible", selector.describe())),
        );

        self.require_capability(
            driver,
            DriverCapability::AccessibilityTree,
            "assertVisible requires AccessibilityTree capability",
            step_index,
            "assertVisible",
            label.clone(),
        )?;

        let timeout = step
            .timeout_ms
            .map(Duration::from_millis)
            .unwrap_or(self.config.default_step_timeout);
        let wait = self
            .wait_selector(
                driver,
                &app_id,
                selector.clone(),
                false,
                timeout,
                None,
                state,
                cancel,
            )
            .await
            .map_err(|err| {
                self.driver_err_to_failed_step(step_index, "assertVisible", label.clone(), err)
            })?;

        if wait.matched {
            return Ok(wait.settled_early);
        }
        if selector.optional {
            debug!(selector = %self.scrub(&selector.describe()), "skipping optional assertVisible miss");
            state.mark_skipped();
            return Ok(false);
        }

        Err(Box::new(FailedStepContext {
            step_index,
            command: "assertVisible".to_string(),
            label,
            kind: StepFailureKind::AssertionFailed,
            message: self.scrub(&format!(
                "assertion failed: expected {} to be visible ({})",
                selector.describe(),
                wait.visible_context.format_summary()
            )),
            failed_app_id: None,
            visible_context: Some(wait.visible_context),
            crash_signal: None,
            source: None,
        }))
    }

    async fn exec_assert_not_visible<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        step: &AssertNotVisibleStep,
        step_index: usize,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult<bool> {
        let app_id = self
            .resolve_app_id(None, state, step_index, "assertNotVisible", cancel)
            .await?;
        let selector = self
            .expand_selector(
                step_index,
                "assertNotVisible",
                step.label
                    .clone()
                    .unwrap_or_else(|| "Assert not visible".to_string()),
                &step.selector,
                state,
                cancel,
            )
            .await?;
        let label = self.scrub(
            &step
                .label
                .clone()
                .unwrap_or_else(|| format!("Assert that {} is not visible", selector.describe())),
        );

        self.require_capability(
            driver,
            DriverCapability::AccessibilityTree,
            "assertNotVisible requires AccessibilityTree capability",
            step_index,
            "assertNotVisible",
            label.clone(),
        )?;

        let timeout = step
            .timeout_ms
            .map(Duration::from_millis)
            .unwrap_or(self.config.default_step_timeout);
        let wait = self
            .wait_selector(
                driver,
                &app_id,
                selector.clone(),
                true,
                timeout,
                None,
                state,
                cancel,
            )
            .await
            .map_err(|err| {
                self.driver_err_to_failed_step(step_index, "assertNotVisible", label.clone(), err)
            })?;

        if wait.matched {
            return Ok(wait.settled_early);
        }
        if selector.optional {
            debug!(selector = %self.scrub(&selector.describe()), "skipping optional assertNotVisible miss");
            state.mark_skipped();
            return Ok(false);
        }

        Err(Box::new(FailedStepContext {
            step_index,
            command: "assertNotVisible".to_string(),
            label,
            kind: StepFailureKind::AssertionFailed,
            message: self.scrub(&format!(
                "assertion failed: expected {} to not be visible ({})",
                selector.describe(),
                wait.visible_context.format_summary()
            )),
            failed_app_id: None,
            visible_context: Some(wait.visible_context),
            crash_signal: None,
            source: None,
        }))
    }

    async fn exec_extended_wait<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        step: &ExtendedWaitUntilStep,
        step_index: usize,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult<bool> {
        let app_id = self
            .resolve_app_id(None, state, step_index, "extendedWaitUntil", cancel)
            .await?;
        let (raw_sel, not_visible) = match (&step.visible, &step.not_visible) {
            (Some(s), None) => (s, false),
            (None, Some(s)) => (s, true),
            _ => unreachable!("validated in parser"),
        };
        let selector = self
            .expand_selector(
                step_index,
                "extendedWaitUntil",
                step.label
                    .clone()
                    .unwrap_or_else(|| "Extended wait until".to_string()),
                raw_sel,
                state,
                cancel,
            )
            .await?;
        let label = self.scrub(&step.label.clone().unwrap_or_else(|| {
            if not_visible {
                format!("Extended wait until {} is not visible", selector.describe())
            } else {
                format!("Extended wait until {} is visible", selector.describe())
            }
        }));

        self.require_capability(
            driver,
            DriverCapability::AccessibilityTree,
            "extendedWaitUntil requires AccessibilityTree capability",
            step_index,
            "extendedWaitUntil",
            label.clone(),
        )?;

        let wait = self
            .wait_selector(
                driver,
                &app_id,
                selector.clone(),
                not_visible,
                Duration::from_millis(step.timeout_ms),
                None,
                state,
                cancel,
            )
            .await
            .map_err(|err| {
                self.driver_err_to_failed_step(step_index, "extendedWaitUntil", label.clone(), err)
            })?;

        if wait.matched {
            return Ok(wait.settled_early);
        }

        Err(Box::new(FailedStepContext {
            step_index,
            command: "extendedWaitUntil".to_string(),
            label,
            kind: StepFailureKind::Timeout,
            message: self.scrub(&format!(
                "extendedWaitUntil timed out after {}ms waiting for {}: {}",
                step.timeout_ms,
                selector.describe(),
                wait.visible_context.format_summary()
            )),
            failed_app_id: None,
            visible_context: Some(wait.visible_context),
            crash_signal: None,
            source: None,
        }))
    }

    async fn evaluate_condition<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        cond: &Condition,
        step_index: usize,
        command: &str,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult<bool> {
        if let Some(ref platform) = cond.platform
            && !driver.platform().eq_ignore_ascii_case(platform)
        {
            return Ok(false);
        }
        if let Some(ref script) = cond.script {
            let value = Box::pin(self.run_script(script, None, true, state, cancel))
                .await
                .map_err(|err| {
                    self.failed_step(
                        step_index,
                        command,
                        format!("{command} condition"),
                        err.step_failure_kind(),
                        &format!("`{}`: {err}", script.trim()),
                    )
                })?;
            if !value.truthy {
                return Ok(false);
            }
        }
        if cond.visible.is_none() && cond.not_visible.is_none() {
            return Ok(true);
        }

        let app_id = self
            .resolve_app_id(None, state, step_index, command, cancel)
            .await?;
        self.require_capability(
            driver,
            DriverCapability::AccessibilityTree,
            "visible/notVisible condition requires AccessibilityTree capability",
            step_index,
            command,
            format!("{command} condition"),
        )?;

        let mut css = Vec::new();
        let compiled_vis = if let Some(ref vis_sel) = cond.visible {
            let interpolated = self
                .expand_selector(
                    step_index,
                    command,
                    format!("{command} condition"),
                    vis_sel,
                    state,
                    cancel,
                )
                .await?;
            css.extend(interpolated.css_queries());
            let allows_known_hash =
                !interpolated.uses_unhashed_fields() && interpolated.requires_enabled_everywhere();
            let compiled = CompiledSelector::compile_for(&interpolated, driver.platform())
                .map_err(|err| FailedStepContext {
                    step_index,
                    command: command.to_string(),
                    label: format!("{command} condition"),
                    kind: selector_failure_kind(&err),
                    message: self.scrub(&err.to_string()),
                    failed_app_id: None,
                    visible_context: None,
                    crash_signal: None,
                    source: None,
                })?;
            Some((compiled, allows_known_hash))
        } else {
            None
        };

        let compiled_not_vis = if let Some(ref not_vis_sel) = cond.not_visible {
            let interpolated = self
                .expand_selector(
                    step_index,
                    command,
                    format!("{command} condition"),
                    not_vis_sel,
                    state,
                    cancel,
                )
                .await?;
            css.extend(interpolated.css_queries());
            let allows_known_hash =
                !interpolated.uses_unhashed_fields() && interpolated.requires_enabled_everywhere();
            let compiled = CompiledSelector::compile_for(&interpolated, driver.platform())
                .map_err(|err| FailedStepContext {
                    step_index,
                    command: command.to_string(),
                    label: format!("{command} condition"),
                    kind: selector_failure_kind(&err),
                    message: self.scrub(&err.to_string()),
                    failed_app_id: None,
                    visible_context: None,
                    crash_signal: None,
                    source: None,
                })?;
            Some((compiled, allows_known_hash))
        } else {
            None
        };

        let allow_known_hash = !self.config.include_system_ui
            && compiled_vis.as_ref().is_none_or(|(_, ok)| *ok)
            && compiled_not_vis.as_ref().is_none_or(|(_, ok)| *ok);

        let hierarchy = self
            .fetch_fresh_hierarchy_with_cache(
                driver,
                &app_id,
                &css,
                allow_known_hash,
                state,
                cancel,
            )
            .await
            .map_err(|err| {
                self.driver_err_to_failed_step(
                    step_index,
                    command,
                    format!("{command} condition"),
                    err,
                )
            })?;

        if let Some((ref compiled, _)) = compiled_vis
            && compiled.match_one(&hierarchy.nodes).is_none()
        {
            return Ok(false);
        }

        if let Some((ref compiled, _)) = compiled_not_vis {
            if hierarchy.truncated || hierarchy.has_pixel_nodes() {
                // Never falsely satisfy `notVisible` on a truncated hierarchy capture, or on pixels.
                return Ok(false);
            }
            if compiled.match_one(&hierarchy.nodes).is_some() {
                return Ok(false);
            }
        }

        Ok(true)
    }

    async fn exec_run_flow<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        step: &RunFlowStep,
        child_lines: &[StepLines],
        flow_dir: &Path,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult {
        let step_index = state.step_counter;
        let line = state.trace.as_deref().and_then(|t| t.line);
        if let Some(ref cond) = step.when {
            let should_run = self
                .evaluate_condition(driver, cond, step_index, "runFlow", state, cancel)
                .await?;
            if !should_run {
                debug!("skipping runFlow because `when` condition was false");
                self.trace_skipped_run_flow(step, step_index, line, None, state);
                return Ok(());
            }
        }

        let res = self
            .exec_subflow_target(
                driver,
                &step.target,
                child_lines,
                &step.env,
                flow_dir,
                "runFlow",
                state,
                cancel,
            )
            .await;

        if let Err(err) = res {
            if step.optional && is_ignorable(err.kind) {
                debug!(error = %self.scrub(&err.message), "ignoring failure of optional runFlow");
                self.trace_skipped_run_flow(step, step_index, line, Some(&err), state);
                return Ok(());
            }
            return Err(err);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn exec_subflow_target<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        target: &RunFlowTarget,
        child_lines: &[StepLines],
        child_env_raw: &BTreeMap<String, String>,
        flow_dir: &Path,
        command: &str,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult {
        let step_index = state.step_counter;

        // Evaluate child env values in the PARENT scope before pushing child frame.
        let child_env = self
            .expand_env(step_index, command, child_env_raw, state, cancel)
            .await?;

        let pushed = !child_env.is_empty();
        if pushed {
            state.env.push(child_env);
        }

        let result = match target {
            RunFlowTarget::Commands(commands) => {
                self.execute_steps(driver, commands, child_lines, flow_dir, state, cancel)
                    .await
            }
            RunFlowTarget::File(raw_rel) => {
                if raw_rel.contains('$') || raw_rel.contains('{') {
                    Err(Box::new(FailedStepContext {
                        step_index,
                        command: command.to_string(),
                        label: format!("{command} \"{raw_rel}\""),
                        kind: StepFailureKind::ParseOrConfinement,
                        message: format!(
                            "subflow path must be static (no variable interpolation): {raw_rel}"
                        ),
                        failed_app_id: None,
                        visible_context: None,
                        crash_signal: None,
                        source: None,
                    }))
                } else if let Some(ref snapshot) = self.config.closure_snapshot {
                    match validate_relative_path_syntax(raw_rel, "subflow").and_then(|()| {
                        let lexical = lexical_normalize(&flow_dir.join(raw_rel));
                        if lexical == state.canonical_workspace
                            || !lexical.starts_with(&state.canonical_workspace)
                        {
                            return Err(FlowExecutionError::PathConfinement(format!(
                                "subflow escapes workspace: {raw_rel}"
                            )));
                        }
                        Ok(lexical)
                    }) {
                        Err(err) => Err(Box::new(FailedStepContext {
                            step_index,
                            command: command.to_string(),
                            label: format!("{command} \"{raw_rel}\""),
                            kind: StepFailureKind::ParseOrConfinement,
                            message: self.scrub(&err.to_string()),
                            failed_app_id: None,
                            visible_context: None,
                            crash_signal: None,
                            source: None,
                        })),
                        Ok(lexical_subflow) => {
                            if state.call_stack.contains(&lexical_subflow) {
                                Err(Box::new(FailedStepContext {
                                    step_index,
                                    command: command.to_string(),
                                    label: format!("{command} \"{raw_rel}\""),
                                    kind: StepFailureKind::ParseOrConfinement,
                                    message: format!("subflow cycle detected: {raw_rel}"),
                                    failed_app_id: None,
                                    visible_context: None,
                                    crash_signal: None,
                                    source: None,
                                }))
                            } else if state.call_stack.len() >= MAX_FLOW_DEPTH {
                                Err(Box::new(FailedStepContext {
                                    step_index,
                                    command: command.to_string(),
                                    label: format!("{command} \"{raw_rel}\""),
                                    kind: StepFailureKind::ParseOrConfinement,
                                    message: format!(
                                        "subflow nesting exceeds maximum depth of {MAX_FLOW_DEPTH}"
                                    ),
                                    failed_app_id: None,
                                    visible_context: None,
                                    crash_signal: None,
                                    source: None,
                                }))
                            } else {
                                let rel_key = lexical_subflow
                                    .strip_prefix(&state.canonical_workspace)
                                    .map(|rel| rel.to_string_lossy().replace('\\', "/"))
                                    .unwrap_or_default();
                                match snapshot.get(&rel_key).ok_or_else(|| {
                                    FlowExecutionError::PathConfinement(format!(
                                        "subflow missing from preflight closure snapshot: {rel_key}"
                                    ))
                                }).and_then(|bytes| {
                                    let text = String::from_utf8_lossy(bytes);
                                    parse_flow(&text).map_err(FlowExecutionError::from)
                                }) {
                                    Err(err) => Err(Box::new(FailedStepContext {
                                        step_index,
                                        command: command.to_string(),
                                        label: format!("{command} \"{raw_rel}\""),
                                        kind: StepFailureKind::ParseOrConfinement,
                                        message: self.scrub(&err.to_string()),
                                        failed_app_id: None,
                                        visible_context: None,
                                        crash_signal: None,
                                        source: None,
                                    })),
                                    Ok(sub_parsed) => {
                                        let sub_dir = lexical_subflow
                                            .parent()
                                            .unwrap_or(&state.canonical_workspace)
                                            .to_path_buf();
                                        state.call_stack.push(lexical_subflow);
                                        let sub_res = self
                                            .execute_parsed_flow(
                                                driver,
                                                &sub_parsed,
                                                &sub_dir,
                                                true,
                                                state,
                                                cancel,
                                            )
                                            .await;
                                        state.call_stack.pop();
                                        sub_res
                                    }
                                }
                            }
                        }
                    }
                } else {
                    match confine_relative_read_path(
                        &state.canonical_workspace,
                        flow_dir,
                        raw_rel,
                        MAX_FILE_BYTES,
                        "subflow",
                    ) {
                        Err(err) => Err(Box::new(FailedStepContext {
                            step_index,
                            command: command.to_string(),
                            label: format!("{command} \"{raw_rel}\""),
                            kind: StepFailureKind::ParseOrConfinement,
                            message: self.scrub(&err.to_string()),
                            failed_app_id: None,
                            visible_context: None,
                            crash_signal: None,
                            source: None,
                        })),
                        Ok(confined_subflow) => {
                            if state.call_stack.contains(&confined_subflow.canonical) {
                                Err(Box::new(FailedStepContext {
                                    step_index,
                                    command: command.to_string(),
                                    label: format!("{command} \"{raw_rel}\""),
                                    kind: StepFailureKind::ParseOrConfinement,
                                    message: format!("subflow cycle detected: {raw_rel}"),
                                    failed_app_id: None,
                                    visible_context: None,
                                    crash_signal: None,
                                    source: None,
                                }))
                            } else if state.call_stack.len() >= MAX_FLOW_DEPTH {
                                Err(Box::new(FailedStepContext {
                                    step_index,
                                    command: command.to_string(),
                                    label: format!("{command} \"{raw_rel}\""),
                                    kind: StepFailureKind::ParseOrConfinement,
                                    message: format!(
                                        "subflow nesting exceeds maximum depth of {MAX_FLOW_DEPTH}"
                                    ),
                                    failed_app_id: None,
                                    visible_context: None,
                                    crash_signal: None,
                                    source: None,
                                }))
                            } else {
                                match read_bounded_file(&confined_subflow.canonical, MAX_FILE_BYTES)
                                    .and_then(|bytes| {
                                        let text = String::from_utf8_lossy(&bytes);
                                        parse_flow(&text).map_err(FlowExecutionError::from)
                                    }) {
                                    Err(err) => Err(Box::new(FailedStepContext {
                                        step_index,
                                        command: command.to_string(),
                                        label: format!("{command} \"{raw_rel}\""),
                                        kind: StepFailureKind::ParseOrConfinement,
                                        message: self.scrub(&err.to_string()),
                                        failed_app_id: None,
                                        visible_context: None,
                                        crash_signal: None,
                                        source: None,
                                    })),
                                    Ok(sub_parsed) => {
                                        // Keep the lexical parent directory (matching
                                        // `deja_core::collect_flow_closure`) so nested relative
                                        // `runFlow`/`retry`/`addMedia` resolve from a symlink's own
                                        // directory rather than its canonical target directory.
                                        let sub_dir = confined_subflow
                                            .lexical
                                            .parent()
                                            .unwrap_or(&state.canonical_workspace)
                                            .to_path_buf();
                                        state.call_stack.push(confined_subflow.canonical);
                                        let sub_res = self
                                            .execute_parsed_flow(
                                                driver,
                                                &sub_parsed,
                                                &sub_dir,
                                                true,
                                                state,
                                                cancel,
                                            )
                                            .await;
                                        state.call_stack.pop();
                                        sub_res
                                    }
                                }
                            }
                        }
                    }
                }
            }
        };

        // Always pop child env so it never leaks to the parent scope.
        if pushed {
            state.env.pop();
        }
        result
    }

    async fn exec_repeat<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        step: &RepeatStep,
        child_lines: &[StepLines],
        flow_dir: &Path,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult {
        let step_index = state.step_counter;
        if let Some(times) = step.times
            && (times as usize) > MAX_REPEAT_ITERATIONS
        {
            return Err(Box::new(FailedStepContext {
                step_index,
                command: "repeat".to_string(),
                label: step.label.clone().unwrap_or_else(|| "Repeat".to_string()),
                kind: StepFailureKind::LimitExceeded,
                message: format!(
                    "`repeat.times` ({times}) exceeds maximum of {MAX_REPEAT_ITERATIONS}"
                ),
                failed_app_id: None,
                visible_context: None,
                crash_signal: None,
                source: None,
            }));
        }

        let max_iters = step
            .times
            .map(|t| t as usize)
            .unwrap_or(MAX_REPEAT_ITERATIONS);
        let mut iteration: usize = 0;

        while iteration < max_iters {
            if cancel.is_cancelled() {
                return Err(Box::new(FailedStepContext {
                    step_index: state.step_counter,
                    command: "repeat".to_string(),
                    label: step.label.clone().unwrap_or_else(|| "Repeat".to_string()),
                    kind: StepFailureKind::Cancelled,
                    message: "repeat loop cancelled".to_string(),
                    failed_app_id: None,
                    visible_context: None,
                    crash_signal: None,
                    source: None,
                }));
            }
            if let Some(ref cond) = step.while_cond {
                let keep_going = self
                    .evaluate_condition(driver, cond, state.step_counter, "repeat", state, cancel)
                    .await?;
                if !keep_going {
                    return Ok(());
                }
            }
            self.execute_steps(driver, &step.commands, child_lines, flow_dir, state, cancel)
                .await?;
            iteration += 1;
        }

        // If `while` was unbounded by `times` and still holds after MAX_REPEAT_ITERATIONS, fail closed.
        if step.times.is_none()
            && let Some(ref cond) = step.while_cond
            && self
                .evaluate_condition(driver, cond, state.step_counter, "repeat", state, cancel)
                .await?
        {
            return Err(Box::new(FailedStepContext {
                step_index: state.step_counter,
                command: "repeat".to_string(),
                label: step.label.clone().unwrap_or_else(|| "Repeat".to_string()),
                kind: StepFailureKind::LimitExceeded,
                message: format!(
                    "`repeat.while` condition still held after {MAX_REPEAT_ITERATIONS} iterations"
                ),
                failed_app_id: None,
                visible_context: None,
                crash_signal: None,
                source: None,
            }));
        }

        Ok(())
    }

    async fn exec_retry<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        step: &RetryStep,
        child_lines: &[StepLines],
        flow_dir: &Path,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> StepResult {
        let step_index = state.step_counter;
        if (step.max_retries as usize) > MAX_RETRIES {
            return Err(Box::new(FailedStepContext {
                step_index,
                command: "retry".to_string(),
                label: step.label.clone().unwrap_or_else(|| "Retry".to_string()),
                kind: StepFailureKind::LimitExceeded,
                message: format!(
                    "`retry.maxRetries` ({}) exceeds maximum of {MAX_RETRIES}",
                    step.max_retries
                ),
                failed_app_id: None,
                visible_context: None,
                crash_signal: None,
                source: None,
            }));
        }

        let total_attempts = step.max_retries.saturating_add(1);
        let mut last_err: Option<Box<FailedStepContext>> = None;

        for attempt in 0..total_attempts {
            if cancel.is_cancelled() {
                return Err(Box::new(FailedStepContext {
                    step_index: state.step_counter,
                    command: "retry".to_string(),
                    label: step.label.clone().unwrap_or_else(|| "Retry".to_string()),
                    kind: StepFailureKind::Cancelled,
                    message: "retry block cancelled".to_string(),
                    failed_app_id: None,
                    visible_context: None,
                    crash_signal: None,
                    source: None,
                }));
            }
            match self
                .exec_subflow_target(
                    driver,
                    &step.target,
                    child_lines,
                    &step.env,
                    flow_dir,
                    "retry",
                    state,
                    cancel,
                )
                .await
            {
                Ok(()) => return Ok(()),
                Err(err) => {
                    // Never retry fatal runner/parse/capability/crash/cancel errors.
                    if matches!(
                        err.kind,
                        StepFailureKind::Cancelled
                            | StepFailureKind::UnsupportedCapability
                            | StepFailureKind::ParseOrConfinement
                            | StepFailureKind::LimitExceeded
                            | StepFailureKind::AppCrash
                    ) {
                        return Err(err);
                    }
                    debug!(
                        attempt = attempt + 1,
                        total_attempts,
                        error = %self.scrub(&err.message),
                        "retry attempt failed"
                    );
                    last_err = Some(err);
                }
            }
        }

        Err(last_err.expect("total_attempts >= 1 always records last_err on failure"))
    }

    async fn current_viewport<D: PlatformDriver + ?Sized>(
        &self,
        driver: &D,
        app_id: &str,
        state: &mut RuntimeState,
        cancel: &CancellationToken,
    ) -> UiSize {
        let known = state
            .last_hierarchy
            .as_ref()
            .map(UiHierarchy::effective_viewport);
        if let Some(known) = known
            && (state.last_hierarchy_is_fresh || !state.viewport_may_have_changed)
        {
            return known;
        }
        if driver
            .capabilities()
            .supports(DriverCapability::AccessibilityTree)
            && let Ok(h) = self
                .fetch_fresh_hierarchy(driver, app_id, state, cancel)
                .await
        {
            state.viewport_may_have_changed = false;
            return h.effective_viewport();
        }
        // The last known size is a better guess than any other.
        known.unwrap_or(UiSize::new(
            crate::driver::DEFAULT_VIEWPORT_WIDTH,
            crate::driver::DEFAULT_VIEWPORT_HEIGHT,
        ))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TapKind {
    Tap,
    LongPress,
    DoubleTap,
}

impl TapKind {
    const fn command_name(self) -> &'static str {
        match self {
            Self::Tap => "tapOn",
            Self::LongPress => "longPressOn",
            Self::DoubleTap => "doubleTapOn",
        }
    }

    const fn label_prefix(self) -> &'static str {
        match self {
            Self::Tap => "Tap on",
            Self::LongPress => "Long press on",
            Self::DoubleTap => "Double tap on",
        }
    }
}

fn selector_failure_kind(err: &SelectorError) -> StepFailureKind {
    match err {
        SelectorError::CssUnsupported(_) => StepFailureKind::UnsupportedCapability,
        _ => StepFailureKind::ParseOrConfinement,
    }
}

fn scroll_speed_to_duration_ms(speed: u8) -> u64 {
    let clamped = u64::from(speed.clamp(1, 100));
    1200_u64.saturating_sub(clamped * 10).clamp(150, 1500)
}

/// Computes swipe endpoints for content scrolling (`direction: DOWN` moves finger UP).
fn scroll_endpoints(direction: ScrollDirection, viewport: UiSize) -> (UiPoint, UiPoint) {
    let cx = viewport.width * 0.5;
    let cy = viewport.height * 0.5;
    match direction {
        ScrollDirection::Down => (
            UiPoint::new(cx, viewport.height * 0.75),
            UiPoint::new(cx, viewport.height * 0.25),
        ),
        ScrollDirection::Up => (
            UiPoint::new(cx, viewport.height * 0.25),
            UiPoint::new(cx, viewport.height * 0.75),
        ),
        ScrollDirection::Right => (
            UiPoint::new(viewport.width * 0.80, cy),
            UiPoint::new(viewport.width * 0.20, cy),
        ),
        ScrollDirection::Left => (
            UiPoint::new(viewport.width * 0.20, cy),
            UiPoint::new(viewport.width * 0.80, cy),
        ),
    }
}

/// Computes finger movement endpoints for explicit `swipe: { direction }`.
fn swipe_direction_endpoints(direction: ScrollDirection, size: UiSize) -> (UiPoint, UiPoint) {
    let cx = size.width * 0.5;
    let cy = size.height * 0.5;
    match direction {
        ScrollDirection::Up => (
            UiPoint::new(cx, size.height * 0.80),
            UiPoint::new(cx, size.height * 0.20),
        ),
        ScrollDirection::Down => (
            UiPoint::new(cx, size.height * 0.20),
            UiPoint::new(cx, size.height * 0.80),
        ),
        ScrollDirection::Left => (
            UiPoint::new(size.width * 0.85, cy),
            UiPoint::new(size.width * 0.15, cy),
        ),
        ScrollDirection::Right => (
            UiPoint::new(size.width * 0.15, cy),
            UiPoint::new(size.width * 0.85, cy),
        ),
    }
}

/// If `center` lies outside the `[20%, 80%]` band along the scroll axis, returns a bounded
/// nudge swipe that moves the element toward the 50% center line.
fn compute_center_nudge(
    center: UiPoint,
    viewport: UiSize,
    direction: ScrollDirection,
) -> Option<(UiPoint, UiPoint)> {
    match direction {
        ScrollDirection::Down | ScrollDirection::Up => {
            let low = viewport.height * 0.20;
            let high = viewport.height * 0.80;
            if center.y >= low && center.y <= high {
                return None;
            }
            let cx = viewport.width * 0.5;
            let target_y = viewport.height * 0.5;
            let delta =
                (target_y - center.y).clamp(-viewport.height * 0.35, viewport.height * 0.35);
            let start_y = (viewport.height * 0.5 - delta * 0.5)
                .clamp(viewport.height * 0.15, viewport.height * 0.85);
            let end_y = (start_y + delta).clamp(viewport.height * 0.15, viewport.height * 0.85);
            Some((UiPoint::new(cx, start_y), UiPoint::new(cx, end_y)))
        }
        ScrollDirection::Left | ScrollDirection::Right => {
            let low = viewport.width * 0.20;
            let high = viewport.width * 0.80;
            if center.x >= low && center.x <= high {
                return None;
            }
            let cy = viewport.height * 0.5;
            let target_x = viewport.width * 0.5;
            let delta = (target_x - center.x).clamp(-viewport.width * 0.35, viewport.width * 0.35);
            let start_x = (viewport.width * 0.5 - delta * 0.5)
                .clamp(viewport.width * 0.15, viewport.width * 0.85);
            let end_x = (start_x + delta).clamp(viewport.width * 0.15, viewport.width * 0.85);
            Some((UiPoint::new(start_x, cy), UiPoint::new(end_x, cy)))
        }
    }
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() && !out.has_root() {
                    out.push("..");
                }
            }
            Component::Normal(part) => out.push(part),
        }
    }
    out
}

fn validate_relative_path_syntax(raw: &str, kind: &str) -> Result<(), FlowExecutionError> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(FlowExecutionError::PathConfinement(format!(
            "{kind} path is empty or contains NUL byte"
        )));
    }
    if raw.starts_with('/') || raw.contains('\\') {
        return Err(FlowExecutionError::PathConfinement(format!(
            "{kind} path must be a relative POSIX path: {raw}"
        )));
    }
    if raw.len() >= 2 && raw.as_bytes()[0].is_ascii_alphabetic() && raw.as_bytes()[1] == b':' {
        return Err(FlowExecutionError::PathConfinement(format!(
            "{kind} path must not use a Windows drive prefix: {raw}"
        )));
    }
    Ok(())
}

struct ConfinedReadPath {
    lexical: PathBuf,
    canonical: PathBuf,
}

fn confine_relative_read_path(
    canonical_workspace: &Path,
    base_dir: &Path,
    raw_rel: &str,
    max_bytes: u64,
    kind: &str,
) -> Result<ConfinedReadPath, FlowExecutionError> {
    validate_relative_path_syntax(raw_rel, kind)?;
    let lexical = lexical_normalize(&base_dir.join(raw_rel));
    if lexical == canonical_workspace || !lexical.starts_with(canonical_workspace) {
        return Err(FlowExecutionError::PathConfinement(format!(
            "{kind} path escapes workspace: {raw_rel}"
        )));
    }
    let canonical = confine_existing_file(canonical_workspace, &lexical, max_bytes, kind)?;
    Ok(ConfinedReadPath { lexical, canonical })
}

fn confine_existing_file(
    canonical_workspace: &Path,
    candidate: &Path,
    max_bytes: u64,
    kind: &str,
) -> Result<PathBuf, FlowExecutionError> {
    let canonical = fs::canonicalize(candidate).map_err(|err| {
        FlowExecutionError::PathConfinement(format!(
            "{kind} file does not exist or cannot be resolved: {err}"
        ))
    })?;
    if canonical == canonical_workspace || !canonical.starts_with(canonical_workspace) {
        return Err(FlowExecutionError::PathConfinement(format!(
            "{kind} file escapes workspace after symlink resolution"
        )));
    }
    let meta = fs::metadata(&canonical).map_err(|err| {
        FlowExecutionError::PathConfinement(format!("cannot stat {kind} file: {err}"))
    })?;
    if !meta.is_file() {
        return Err(FlowExecutionError::PathConfinement(format!(
            "{kind} target is not a regular file"
        )));
    }
    if meta.len() > max_bytes {
        return Err(FlowExecutionError::PathConfinement(format!(
            "{kind} file exceeds maximum size of {max_bytes} bytes"
        )));
    }
    Ok(canonical)
}

fn resolve_with_nearest_existing_ancestor(path: &Path) -> Result<PathBuf, FlowExecutionError> {
    let normalized = lexical_normalize(path);
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = normalized.as_path();
    while !cur.exists() {
        let Some(name) = cur.file_name() else {
            return Err(FlowExecutionError::PathConfinement(
                "output path has no existing ancestor".to_string(),
            ));
        };
        suffix.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            return Err(FlowExecutionError::PathConfinement(
                "output path has no existing ancestor".to_string(),
            ));
        };
        cur = parent;
    }
    let mut resolved = fs::canonicalize(cur).map_err(|err| {
        FlowExecutionError::PathConfinement(format!("cannot resolve output ancestor: {err}"))
    })?;
    for comp in suffix.into_iter().rev() {
        resolved.push(comp);
    }
    Ok(resolved)
}

/// Why a screenshot was not written, before scrubbing.
type ScreenshotError = (StepFailureKind, String);

/// Whether `steps` compare the screen with a picture, also in nested commands. A restored checkpoint would
/// skip that.
fn asserts_screenshot(steps: &[FlowStep]) -> bool {
    steps.iter().any(|step| match step {
        FlowStep::AssertScreenshot(_) => true,
        FlowStep::RunFlow(RunFlowStep {
            target: RunFlowTarget::Commands(commands),
            ..
        })
        | FlowStep::Retry(RetryStep {
            target: RunFlowTarget::Commands(commands),
            ..
        }) => asserts_screenshot(commands),
        FlowStep::Repeat(repeat) => asserts_screenshot(&repeat.commands),
        _ => false,
    })
}

fn create_new_screenshot(target: &Path, png: &[u8]) -> std::io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(target)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "screenshot target is not a regular file",
        ));
    }
    let written = std::io::Write::write_all(&mut file, png).and_then(|()| file.sync_all());
    if written.is_err() {
        // An incomplete file would block every later attempt.
        let _ = fs::remove_file(target);
    }
    written
}

fn confine_write_path(
    canonical_workspace: &Path,
    base_dir: &Path,
    strict_root: Option<&Path>,
    raw_rel: &str,
    kind: &str,
) -> Result<PathBuf, FlowExecutionError> {
    validate_relative_path_syntax(raw_rel, kind)?;
    let canonical_base = resolve_with_nearest_existing_ancestor(base_dir)?;
    if canonical_base != canonical_workspace && !canonical_base.starts_with(canonical_workspace) {
        return Err(FlowExecutionError::PathConfinement(format!(
            "{kind} output base directory escapes workspace"
        )));
    }
    let resolved_strict_root = match strict_root {
        Some(root) => {
            let resolved = resolve_with_nearest_existing_ancestor(root)?;
            if resolved != canonical_workspace && !resolved.starts_with(canonical_workspace) {
                return Err(FlowExecutionError::PathConfinement(format!(
                    "{kind} output root directory escapes workspace"
                )));
            }
            Some(resolved)
        }
        None => None,
    };

    let lexical = lexical_normalize(&canonical_base.join(raw_rel));
    if lexical == canonical_workspace || !lexical.starts_with(canonical_workspace) {
        return Err(FlowExecutionError::PathConfinement(format!(
            "{kind} output path escapes workspace: {raw_rel}"
        )));
    }
    if let Some(ref root) = resolved_strict_root
        && (lexical == *root || !lexical.starts_with(root))
    {
        return Err(FlowExecutionError::PathConfinement(format!(
            "{kind} output path escapes goal attempt screenshot directory: {raw_rel}"
        )));
    }

    // Walk up to nearest existing ancestor and verify canonical confinement (no symlink escape).
    let mut ancestor = lexical.as_path();
    while !ancestor.exists() {
        let Some(parent) = ancestor.parent() else {
            return Err(FlowExecutionError::PathConfinement(format!(
                "{kind} output path has no existing ancestor inside workspace"
            )));
        };
        ancestor = parent;
    }
    let canonical_ancestor = fs::canonicalize(ancestor).map_err(|err| {
        FlowExecutionError::PathConfinement(format!("cannot resolve {kind} output ancestor: {err}"))
    })?;
    if canonical_ancestor != canonical_workspace
        && !canonical_ancestor.starts_with(canonical_workspace)
    {
        return Err(FlowExecutionError::PathConfinement(format!(
            "{kind} output ancestor escapes workspace via symlink"
        )));
    }
    if let Some(ref root) = resolved_strict_root {
        // If the nearest existing ancestor lies at or inside `root`, its canonical target MUST
        // stay inside `root` (preventing symlinks inside the attempt directory from escaping to a
        // sibling goal directory or elsewhere in the workspace). If `root` does not exist yet,
        // the nearest existing ancestor must be an ancestor of `root` itself.
        let within_root = canonical_ancestor == *root || canonical_ancestor.starts_with(root);
        let ancestor_of_uncreated_root = !root.exists() && root.starts_with(&canonical_ancestor);
        if !within_root && !ancestor_of_uncreated_root {
            return Err(FlowExecutionError::PathConfinement(format!(
                "{kind} output ancestor escapes goal attempt screenshot directory via symlink"
            )));
        }
    }
    if let Ok(lmeta) = fs::symlink_metadata(&lexical)
        && lmeta.file_type().is_symlink()
    {
        return Err(FlowExecutionError::PathConfinement(format!(
            "{kind} output target must not be a symlink"
        )));
    }
    Ok(lexical)
}

fn confine_write_path_strict_dir(
    canonical_workspace: &Path,
    strict_dir: &Path,
    raw_rel: &str,
    kind: &str,
) -> Result<PathBuf, FlowExecutionError> {
    validate_relative_path_syntax(raw_rel, kind)?;
    if raw_rel.contains('\\') || raw_rel.contains('\0') {
        return Err(FlowExecutionError::PathConfinement(format!(
            "{kind} output path contains invalid characters: {raw_rel}"
        )));
    }
    let mut flat_segments: Vec<String> = Vec::new();
    for component in Path::new(raw_rel).components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(FlowExecutionError::PathConfinement(format!(
                    "{kind} output path cannot traverse outside its artifact directory: {raw_rel}"
                )));
            }
            Component::Normal(seg) => {
                let seg_str = seg.to_str().ok_or_else(|| {
                    FlowExecutionError::PathConfinement(format!(
                        "{kind} output path contains invalid UTF-8"
                    ))
                })?;
                if seg_str.is_empty() {
                    continue;
                }
                if seg_str.starts_with('.') {
                    return Err(FlowExecutionError::PathConfinement(format!(
                        "{kind} output path cannot contain hidden path segments: {raw_rel}"
                    )));
                }
                flat_segments.push(seg_str.to_string());
            }
        }
    }
    if flat_segments.is_empty() {
        return Err(FlowExecutionError::PathConfinement(format!(
            "{kind} output path must name a file: {raw_rel}"
        )));
    }

    // Flatten relative subpaths (e.g. `sub/checkout.png` -> `sub__checkout.png`) into a single
    // leaf filename directly inside the private `0o700` per-attempt directory so ZERO
    // intermediate subdirectories are ever created beneath `strict_dir`.
    let flat_filename = flat_segments.join("__");
    if flat_filename.is_empty()
        || flat_filename.starts_with('.')
        || flat_filename.contains('/')
        || flat_filename.contains('\\')
        || flat_filename.contains('\0')
    {
        return Err(FlowExecutionError::PathConfinement(format!(
            "{kind} output filename is not safe: {raw_rel}"
        )));
    }

    let norm_strict = lexical_normalize(strict_dir);
    if norm_strict == canonical_workspace || !norm_strict.starts_with(canonical_workspace) {
        return Err(FlowExecutionError::PathConfinement(format!(
            "{kind} artifact directory escapes workspace"
        )));
    }

    // Walk every existing component from `canonical_workspace` down to `norm_strict` refusing symlinks.
    let rel_from_ws = norm_strict
        .strip_prefix(canonical_workspace)
        .map_err(|_| FlowExecutionError::PathConfinement(format!("{kind} escapes workspace")))?;
    let mut cursor = canonical_workspace.to_path_buf();
    for comp in rel_from_ws.components() {
        if let Component::Normal(seg) = comp {
            cursor.push(seg);
            if let Ok(lmeta) = fs::symlink_metadata(&cursor)
                && lmeta.file_type().is_symlink()
            {
                return Err(FlowExecutionError::PathConfinement(format!(
                    "{kind} output directory traverses or targets a symlink"
                )));
            }
        }
    }

    let target = norm_strict.join(&flat_filename);
    if let Ok(lmeta) = fs::symlink_metadata(&target)
        && lmeta.file_type().is_symlink()
    {
        return Err(FlowExecutionError::PathConfinement(format!(
            "{kind} output path targets a symlink"
        )));
    }

    Ok(target)
}

/// Ensure `strict_dir` exists as a confined private (`0o700` on Unix) directory strictly inside
/// `canonical_workspace`, creating missing parent components step-by-step refusing symlinks and
/// atomically creating `strict_dir` with `DirBuilder::mode(0o700)` on first use.
fn ensure_strict_screenshot_dir(
    canonical_workspace: &Path,
    strict_dir: &Path,
    already_initialized: &mut bool,
) -> Result<(), FlowExecutionError> {
    let norm_strict = lexical_normalize(strict_dir);
    if norm_strict == canonical_workspace || !norm_strict.starts_with(canonical_workspace) {
        return Err(FlowExecutionError::PathConfinement(
            "screenshot artifact directory escapes workspace".to_string(),
        ));
    }
    let rel = norm_strict.strip_prefix(canonical_workspace).map_err(|_| {
        FlowExecutionError::PathConfinement(
            "screenshot artifact directory escapes workspace".to_string(),
        )
    })?;
    let comps: Vec<String> = rel
        .components()
        .map(|c| match c {
            Component::Normal(s) => s.to_str().map(ToString::to_string).ok_or_else(|| {
                FlowExecutionError::PathConfinement(
                    "screenshot directory contains non-UTF-8 segment".to_string(),
                )
            }),
            _ => Err(FlowExecutionError::PathConfinement(
                "screenshot directory contains invalid path component".to_string(),
            )),
        })
        .collect::<Result<Vec<_>, _>>()?;
    if comps.is_empty() {
        return Err(FlowExecutionError::PathConfinement(
            "screenshot artifact directory must be inside workspace".to_string(),
        ));
    }

    let mut cursor = canonical_workspace.to_path_buf();
    for seg in &comps[..comps.len() - 1] {
        cursor.push(seg);
        match fs::symlink_metadata(&cursor) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(FlowExecutionError::PathConfinement(
                        "screenshot directory ancestor is a symlink".to_string(),
                    ));
                }
                if !meta.file_type().is_dir() {
                    return Err(FlowExecutionError::PathConfinement(
                        "screenshot directory ancestor is not a directory".to_string(),
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                match fs::DirBuilder::new().create(&cursor) {
                    Ok(()) => {}
                    Err(create_err) if create_err.kind() == std::io::ErrorKind::AlreadyExists => {
                        let meta = fs::symlink_metadata(&cursor).map_err(|e| {
                            FlowExecutionError::PathConfinement(format!(
                                "cannot inspect screenshot ancestor: {e}"
                            ))
                        })?;
                        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                            return Err(FlowExecutionError::PathConfinement(
                                "screenshot ancestor is not a safe directory".to_string(),
                            ));
                        }
                    }
                    Err(create_err) => {
                        return Err(FlowExecutionError::PathConfinement(format!(
                            "cannot create screenshot parent directory: {create_err}"
                        )));
                    }
                }
            }
            Err(err) => {
                return Err(FlowExecutionError::PathConfinement(format!(
                    "cannot inspect screenshot ancestor: {err}"
                )));
            }
        }
    }

    cursor.push(&comps[comps.len() - 1]);
    if !*already_initialized {
        match fs::symlink_metadata(&cursor) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let mut builder = fs::DirBuilder::new();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    builder.mode(0o700);
                }
                builder.create(&cursor).map_err(|e| {
                    FlowExecutionError::PathConfinement(format!(
                        "cannot create private screenshot attempt directory: {e}"
                    ))
                })?;
            }
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(FlowExecutionError::PathConfinement(
                        "screenshot attempt directory is a symlink or non-directory".to_string(),
                    ));
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if (meta.mode() & 0o077) != 0 {
                        return Err(FlowExecutionError::PathConfinement(
                            "screenshot attempt directory must have private 0700 permissions"
                                .to_string(),
                        ));
                    }
                }
            }
            Err(err) => {
                return Err(FlowExecutionError::PathConfinement(format!(
                    "cannot inspect screenshot attempt directory: {err}"
                )));
            }
        }
        *already_initialized = true;
    }

    Ok(())
}

/// The absolute path and content of a media file in the closure `snapshot`.
fn snapshot_media<'a>(
    canonical_workspace: &Path,
    flow_dir: &Path,
    raw_path: &str,
    snapshot: &'a BTreeMap<String, Vec<u8>>,
) -> Result<(PathBuf, &'a [u8]), FlowExecutionError> {
    validate_relative_path_syntax(raw_path, "media")?;
    let lexical = lexical_normalize(&flow_dir.join(raw_path));
    if lexical == canonical_workspace || !lexical.starts_with(canonical_workspace) {
        return Err(FlowExecutionError::PathConfinement(format!(
            "media file escapes workspace: {raw_path}"
        )));
    }
    let rel_key = lexical
        .strip_prefix(canonical_workspace)
        .map(|rel| rel.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default();
    let Some(bytes) = snapshot.get(&rel_key) else {
        return Err(FlowExecutionError::PathConfinement(format!(
            "media file missing from preflight closure snapshot: {rel_key}"
        )));
    };
    if (bytes.len() as u64) > MAX_MEDIA_BYTES {
        return Err(FlowExecutionError::PathConfinement(format!(
            "media file exceeds maximum size of {MAX_MEDIA_BYTES} bytes: {rel_key}"
        )));
    }
    Ok((lexical, bytes))
}

fn stage_snapshot_media_file(
    staging: &StagingDir,
    idx: usize,
    canonical_workspace: &Path,
    flow_dir: &Path,
    raw_path: &str,
    snapshot: &BTreeMap<String, Vec<u8>>,
) -> Result<PathBuf, FlowExecutionError> {
    let (lexical, bytes) = snapshot_media(canonical_workspace, flow_dir, raw_path, snapshot)?;
    let file_name = lexical.file_name().ok_or_else(|| {
        FlowExecutionError::PathConfinement(format!("media file has no filename: {raw_path}"))
    })?;
    let slot_dir = staging.path().join(idx.to_string());
    fs::create_dir(&slot_dir).map_err(|err| {
        FlowExecutionError::PathConfinement(format!("failed to create media staging slot: {err}"))
    })?;
    let dest = slot_dir.join(file_name);
    create_private_file(&dest, bytes).map_err(|err| {
        FlowExecutionError::PathConfinement(format!("failed to write staged media file: {err}"))
    })?;
    Ok(dest)
}

/// Reads a file that a script names, which must be inside the workspace, also after symlinks.
pub(crate) fn read_workspace_file(
    canonical_workspace: &Path,
    base_dir: &Path,
    raw_rel: &str,
    max_bytes: u64,
    kind: &str,
) -> Result<Vec<u8>, FlowExecutionError> {
    let path = confine_relative_read_path(canonical_workspace, base_dir, raw_rel, max_bytes, kind)?;
    read_bounded_file(&path.canonical, max_bytes)
}

pub(crate) fn read_bounded_file(path: &Path, limit: u64) -> Result<Vec<u8>, FlowExecutionError> {
    let file = File::open(path).map_err(|err| {
        FlowExecutionError::PathConfinement(format!("failed to open file: {err}"))
    })?;
    let meta = file.metadata().map_err(|err| {
        FlowExecutionError::PathConfinement(format!("failed to stat file: {err}"))
    })?;
    if !meta.is_file() || meta.len() > limit {
        return Err(FlowExecutionError::PathConfinement(format!(
            "file is not a regular file under {limit} bytes"
        )));
    }
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len().min(limit)).unwrap_or(0));
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|err| {
            FlowExecutionError::PathConfinement(format!("failed to read file: {err}"))
        })?;
    if (bytes.len() as u64) > limit {
        return Err(FlowExecutionError::PathConfinement(format!(
            "file exceeds {limit} byte limit"
        )));
    }
    Ok(bytes)
}

#[cfg(test)]
mod scrub_tests {
    use super::{FlowExecutionConfig, FlowExecutor};
    use crate::capabilities::VisibleContext;
    use crate::classifier::{FailedStepContext, StepFailureKind};
    use deja_core::{create_redactor, provider_key_redactor};
    use std::path::PathBuf;

    #[test]
    fn scrub_failed_step_redacts_visible_context_fixture_and_provider_secrets() {
        let secret_token = ["sk", "-1234567890abcdefghijklmnop"].concat();
        let fixture_pw = "fixture-secret-pw-99";
        let mut cfg = FlowExecutionConfig::new(PathBuf::from("/tmp/fake-ws"));
        cfg.redactor = create_redactor("/tmp/fake-ws", None, &[fixture_pw.to_string()]);
        cfg.provider_redactor = provider_key_redactor(std::iter::empty::<(&str, &str)>());
        let executor = FlowExecutor::new(cfg);

        let mut failed = FailedStepContext {
            step_index: 1,
            command: "assertVisible".to_string(),
            label: format!("Assert {fixture_pw}"),
            kind: StepFailureKind::AssertionFailed,
            message: format!("token {secret_token}"),
            failed_app_id: None,
            visible_context: Some(VisibleContext::from_candidates(
                [
                    "Sign in",
                    &format!("Email: {fixture_pw}"),
                    &format!("Header: {secret_token}"),
                    "Workspace: /tmp/fake-ws/flows/a.yaml",
                ],
                3,
            )),
            crash_signal: None,
            source: None,
        };

        executor.scrub_failed_step(&mut failed);

        assert!(!failed.label.contains(fixture_pw));
        assert!(!failed.message.contains(&secret_token));
        let vc = failed.visible_context.expect("visible context preserved");
        assert!(vc.is_truncated(), "truncated flag must be preserved");
        assert_eq!(vc.items().len(), 3);
        let joined = vc.items().join(" | ");
        assert!(joined.contains("Sign in"));
        assert!(joined.contains("<redacted-fixture-value>"));
        assert!(!joined.contains(fixture_pw));
        assert!(!joined.contains(&secret_token));
    }

    #[tokio::test]
    async fn capture_final_visible_context_populates_scrubbed_bounded_snapshot_on_pass() {
        use crate::capabilities::{DriverCapabilities, DriverCapability};
        use crate::driver::{
            DriverCrashSignal, DriverError, DriverFuture, KeyPress, LaunchOptions, OpenLinkOptions,
            PlatformDriver, SwipeParams, UiHierarchy, UiNode, UiPoint, UiRect, UiSize,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio_util::sync::CancellationToken;

        struct MiniDriver {
            caps: DriverCapabilities,
            hierarchy: UiHierarchy,
            hierarchy_calls: AtomicUsize,
        }

        impl PlatformDriver for MiniDriver {
            fn platform(&self) -> &'static str {
                "ios"
            }
            fn capabilities(&self) -> &DriverCapabilities {
                &self.caps
            }
            fn ensure_session<'a>(&'a self, _c: &'a CancellationToken) -> DriverFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
            fn launch_app<'a>(
                &'a self,
                _a: &'a str,
                _o: &'a LaunchOptions,
                _c: &'a CancellationToken,
            ) -> DriverFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
            fn stop_app<'a>(
                &'a self,
                _a: &'a str,
                _c: &'a CancellationToken,
            ) -> DriverFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
            fn kill_app<'a>(
                &'a self,
                _a: &'a str,
                _c: &'a CancellationToken,
            ) -> DriverFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
            fn clear_state<'a>(
                &'a self,
                _a: &'a str,
                _c: &'a CancellationToken,
            ) -> DriverFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
            fn clear_keychain<'a>(&'a self, _c: &'a CancellationToken) -> DriverFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
            fn open_link<'a>(
                &'a self,
                _a: Option<&'a str>,
                _u: &'a str,
                _o: &'a OpenLinkOptions,
                _c: &'a CancellationToken,
            ) -> DriverFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
            fn add_media<'a>(
                &'a self,
                _p: &'a [PathBuf],
                _c: &'a CancellationToken,
            ) -> DriverFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
            fn hierarchy<'a>(
                &'a self,
                _a: &'a str,
                _s: bool,
                _k: Option<&'a str>,
                _c: &'a CancellationToken,
            ) -> DriverFuture<'a, UiHierarchy> {
                Box::pin(async move {
                    self.hierarchy_calls.fetch_add(1, Ordering::SeqCst);
                    Ok(self.hierarchy.clone())
                })
            }
            fn tap_point<'a>(
                &'a self,
                _a: &'a str,
                _p: UiPoint,
                _c: &'a CancellationToken,
            ) -> DriverFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
            fn long_press_point<'a>(
                &'a self,
                _a: &'a str,
                _p: UiPoint,
                _d: Option<u64>,
                _c: &'a CancellationToken,
            ) -> DriverFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
            fn double_tap_point<'a>(
                &'a self,
                _a: &'a str,
                _p: UiPoint,
                _c: &'a CancellationToken,
            ) -> DriverFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
            fn swipe<'a>(
                &'a self,
                _p: &'a SwipeParams,
                _c: &'a CancellationToken,
            ) -> DriverFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
            fn input_text<'a>(
                &'a self,
                _a: &'a str,
                _t: &'a str,
                _c: &'a CancellationToken,
            ) -> DriverFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
            fn erase_text<'a>(
                &'a self,
                _a: &'a str,
                _n: u32,
                _c: &'a CancellationToken,
            ) -> DriverFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
            fn press_key<'a>(
                &'a self,
                _a: &'a str,
                _k: &'a KeyPress,
                _c: &'a CancellationToken,
            ) -> DriverFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
            fn hide_keyboard<'a>(
                &'a self,
                _a: &'a str,
                _c: &'a CancellationToken,
            ) -> DriverFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
            fn back<'a>(&'a self, _a: &'a str, _c: &'a CancellationToken) -> DriverFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
            fn take_screenshot<'a>(
                &'a self,
                _a: &'a str,
                _c: &'a CancellationToken,
            ) -> DriverFuture<'a, Vec<u8>> {
                Box::pin(async { Err(DriverError::InvalidArgument("unused".to_string())) })
            }
            fn check_app_crash<'a>(
                &'a self,
                _a: &'a str,
                _s: u64,
                _c: &'a CancellationToken,
            ) -> DriverFuture<'a, Option<DriverCrashSignal>> {
                Box::pin(async { Ok(None) })
            }
            fn shutdown<'a>(&'a self) -> DriverFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
        }

        let secret = ["sk", "-1234567890abcdefghijklmnop"].concat();
        let mut nodes = Vec::new();
        for i in 0..35 {
            nodes.push(UiNode {
                index: i,
                label: if i == 0 {
                    format!("Token {secret}")
                } else {
                    format!("Row {i:02}")
                },
                enabled: true,
                hittable: true,
                is_on_screen: true,
                frame: UiRect::new(0.0, i as f64 * 10.0, 100.0, 10.0),
                ..UiNode::default()
            });
        }
        let mut h = UiHierarchy {
            app_id: "dev.deja.app".to_string(),
            viewport: Some(UiSize::new(390.0, 844.0)),
            nodes,
            ..UiHierarchy::default()
        };
        h.hierarchy_hash = h.hierarchy_hash_hex();

        let driver = MiniDriver {
            caps: DriverCapabilities::with([DriverCapability::AccessibilityTree]),
            hierarchy: h,
            hierarchy_calls: AtomicUsize::new(0),
        };
        let ws = std::env::temp_dir();
        let mut cfg = FlowExecutionConfig::new(ws);
        cfg.app_id_override = Some("dev.deja.app".to_string());
        cfg.capture_final_visible_context = true;
        let exec = FlowExecutor::new(cfg);

        // Flow with only `launchApp` has no cached hierarchy yet -> must fetch 1 fresh hierarchy.
        let outcome = exec
            .execute_yaml(&driver, "- launchApp\n", &CancellationToken::new())
            .await;
        assert!(outcome.passed);
        assert_eq!(driver.hierarchy_calls.load(Ordering::SeqCst), 1);
        let vc = outcome
            .final_visible_context
            .expect("final_visible_context populated");
        assert_eq!(vc.items().len(), VisibleContext::DEFAULT_LIMIT);
        assert!(vc.is_truncated());
        assert!(!vc.items().join(" ").contains(&secret));
    }

    #[tokio::test]
    async fn capture_final_visible_context_omits_stale_hierarchy_when_fresh_fetch_fails() {
        use crate::capabilities::{DriverCapabilities, DriverCapability};
        use crate::driver::{
            DriverCrashSignal, DriverError, DriverFuture, KeyPress, LaunchOptions, OpenLinkOptions,
            PlatformDriver, SwipeParams, UiHierarchy, UiNode, UiPoint, UiRect, UiSize,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio_util::sync::CancellationToken;

        struct FailSecondHierarchyDriver {
            caps: DriverCapabilities,
            hierarchy: UiHierarchy,
            calls: AtomicUsize,
        }

        impl PlatformDriver for FailSecondHierarchyDriver {
            fn platform(&self) -> &'static str {
                "ios"
            }
            fn capabilities(&self) -> &DriverCapabilities {
                &self.caps
            }
            fn ensure_session<'a>(&'a self, _c: &'a CancellationToken) -> DriverFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
            fn launch_app<'a>(
                &'a self,
                _a: &'a str,
                _o: &'a LaunchOptions,
                _c: &'a CancellationToken,
            ) -> DriverFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
            fn stop_app<'a>(
                &'a self,
                _a: &'a str,
                _c: &'a CancellationToken,
            ) -> DriverFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
            fn kill_app<'a>(
                &'a self,
                _a: &'a str,
                _c: &'a CancellationToken,
            ) -> DriverFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
            fn clear_state<'a>(
                &'a self,
                _a: &'a str,
                _c: &'a CancellationToken,
            ) -> DriverFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
            fn clear_keychain<'a>(&'a self, _c: &'a CancellationToken) -> DriverFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
            fn open_link<'a>(
                &'a self,
                _a: Option<&'a str>,
                _u: &'a str,
                _o: &'a OpenLinkOptions,
                _c: &'a CancellationToken,
            ) -> DriverFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
            fn add_media<'a>(
                &'a self,
                _p: &'a [PathBuf],
                _c: &'a CancellationToken,
            ) -> DriverFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
            fn hierarchy<'a>(
                &'a self,
                _a: &'a str,
                _s: bool,
                _k: Option<&'a str>,
                _c: &'a CancellationToken,
            ) -> DriverFuture<'a, UiHierarchy> {
                Box::pin(async move {
                    let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
                    if n == 1 {
                        Ok(self.hierarchy.clone())
                    } else {
                        Err(DriverError::Transport {
                            operation: "hierarchy".to_string(),
                            detail: "simulated transient hierarchy failure".to_string(),
                            transient: true,
                        })
                    }
                })
            }
            fn tap_point<'a>(
                &'a self,
                _a: &'a str,
                _p: UiPoint,
                _c: &'a CancellationToken,
            ) -> DriverFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
            fn long_press_point<'a>(
                &'a self,
                _a: &'a str,
                _p: UiPoint,
                _d: Option<u64>,
                _c: &'a CancellationToken,
            ) -> DriverFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
            fn double_tap_point<'a>(
                &'a self,
                _a: &'a str,
                _p: UiPoint,
                _c: &'a CancellationToken,
            ) -> DriverFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
            fn swipe<'a>(
                &'a self,
                _p: &'a SwipeParams,
                _c: &'a CancellationToken,
            ) -> DriverFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
            fn input_text<'a>(
                &'a self,
                _a: &'a str,
                _t: &'a str,
                _c: &'a CancellationToken,
            ) -> DriverFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
            fn erase_text<'a>(
                &'a self,
                _a: &'a str,
                _n: u32,
                _c: &'a CancellationToken,
            ) -> DriverFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
            fn press_key<'a>(
                &'a self,
                _a: &'a str,
                _k: &'a KeyPress,
                _c: &'a CancellationToken,
            ) -> DriverFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
            fn hide_keyboard<'a>(
                &'a self,
                _a: &'a str,
                _c: &'a CancellationToken,
            ) -> DriverFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
            fn back<'a>(&'a self, _a: &'a str, _c: &'a CancellationToken) -> DriverFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
            fn take_screenshot<'a>(
                &'a self,
                _a: &'a str,
                _c: &'a CancellationToken,
            ) -> DriverFuture<'a, Vec<u8>> {
                Box::pin(async { Ok(vec![0x89, b'P', b'N', b'G']) })
            }
            fn check_app_crash<'a>(
                &'a self,
                _a: &'a str,
                _s: u64,
                _c: &'a CancellationToken,
            ) -> DriverFuture<'a, Option<DriverCrashSignal>> {
                Box::pin(async { Ok(None) })
            }
            fn shutdown<'a>(&'a self) -> DriverFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
        }

        let mut h = UiHierarchy {
            app_id: "dev.deja.app".to_string(),
            viewport: Some(UiSize::new(390.0, 844.0)),
            nodes: vec![UiNode {
                index: 0,
                label: "StalePreTapButton".to_string(),
                enabled: true,
                hittable: true,
                is_on_screen: true,
                frame: UiRect::new(10.0, 10.0, 100.0, 44.0),
                ..UiNode::default()
            }],
            ..UiHierarchy::default()
        };
        h.hierarchy_hash = h.hierarchy_hash_hex();

        let driver = FailSecondHierarchyDriver {
            caps: DriverCapabilities::with([DriverCapability::AccessibilityTree]),
            hierarchy: h,
            calls: AtomicUsize::new(0),
        };
        let mut cfg = FlowExecutionConfig::new(std::env::temp_dir());
        cfg.app_id_override = Some("dev.deja.app".to_string());
        cfg.capture_final_visible_context = true;
        // This test counts hierarchy calls around the final capture; no pre-tap settle fetch.
        cfg.tap_settle_timeout = std::time::Duration::ZERO;
        let exec = FlowExecutor::new(cfg);

        // `tapOn` succeeds on call #1 and invalidates `last_hierarchy_is_fresh`;
        // the post-flow fresh fetch (call #2) fails -> must NOT return stale pre-tap context!
        let outcome = exec
            .execute_yaml(
                &driver,
                "- tapOn: StalePreTapButton\n",
                &CancellationToken::new(),
            )
            .await;
        assert!(outcome.passed);
        assert_eq!(driver.calls.load(Ordering::SeqCst), 2);
        assert!(
            outcome.final_visible_context.is_none(),
            "stale pre-action hierarchy must never be returned when final fresh fetch fails"
        );
    }
}
