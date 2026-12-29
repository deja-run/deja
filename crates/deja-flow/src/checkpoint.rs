//! Verified app-state checkpoints for shared clean-launch prefixes (`--checkpoints`).
//!
//! A root flow qualifies when it starts from a clean launch and then runs one subflow file
//! (the *prefix*), in either shape:
//!
//! - `launchApp: {clearState: true, clearKeychain: true}` followed by `runFlow: <file>`, or
//! - `runFlow: <file>` whose own first step is that clean launch.
//!
//! On Android and Web, `clearState` alone is a clean launch, because it also deletes the credentials
//! of the app; see [`clear_state_covers_credentials`].
//!
//! The `onFlowStart` steps of the flow run first, so with them the clean launch has to be the first of
//! those, and the prefix is all of them. If the clean launch is the only one, the prefix also has the
//! `runFlow: <file>` that the flow starts with. All of these steps, and all flows that they run, must
//! be unconditional; see [`find_conditional_step`].
//!
//! The first qualifying run replays the prefix, stops the app, snapshots its persistent state,
//! relaunches it with the same `launchApp` options (without `clearState`), and keeps the
//! snapshot only when the relaunched screen matches the screen the prefix ended on. Later runs
//! restore the snapshot and relaunch instead of replaying the prefix, and continue only when
//! the screen again matches.
//!
//! No step of a flow is ever silently executed twice. A restore that fails before the first step of the
//! flow falls back to one ordinary cold replay. Once a step ran, whether of the prefix or after it, a
//! failure ends the run: when saving a new checkpoint fails after the app was stopped, and when a
//! later step fails on verified state, which also invalidates the checkpoint. Callers that want a cold
//! second opinion retry the run without checkpoints.
//!
//! Checkpoints are keyed by the caller's salt (engine version, platform, build fingerprint),
//! the driver's device/runtime scope, the app id, the prefix steps, every file the prefix
//! subflow transitively references, the run's environment, and the settings of the run that can
//! change what the app shows or stores, so any change replays cold.
//!
//! The store is bounded: publishing a checkpoint removes the ones that were not used for longer than
//! [`CheckpointLimits::ttl`], and then the least recently used ones above
//! [`CheckpointLimits::max_bytes`].

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use deja_core::FlowReferenceKind;
pub use deja_core::{CheckpointReport, CheckpointStatus};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::driver::{UiHierarchy, UiNode};
use crate::parser::{
    Condition, FlowHeader, FlowStep, LaunchAppStep, ParsedFlow, RunFlowStep, RunFlowTarget,
};
use crate::template::has_expression;

/// Opt-in checkpoint configuration supplied by the composition root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointSettings {
    /// Absolute directory holding checkpoint entries (for example `$DEJA_HOME/checkpoints`).
    pub dir: PathBuf,
    /// Caller identity mixed into every key: engine version, platform, and build fingerprint.
    pub salt: String,
    /// How long a relaunch on saved state may take to reach the recorded screen.
    pub verify_wait: Duration,
    /// Settings of the run that can change what the app shows or stores, such as disabled animations
    /// or a network replay. They are part of every key.
    pub execution: BTreeMap<String, String>,
    /// Environment values that differ on every run although nothing changed, such as the port of the
    /// network proxy. A variable with exactly this value is left out of the key, so `execution` must
    /// describe what it stands for.
    pub volatile_env: BTreeMap<String, String>,
    /// How much the store may keep.
    pub limits: CheckpointLimits,
}

/// How much a checkpoint store may keep.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointLimits {
    /// Total size of all checkpoints.
    pub max_bytes: u64,
    /// How long a checkpoint stays after it was last used.
    pub ttl: Duration,
}

impl CheckpointLimits {
    pub const DEFAULT_MAX_BYTES: u64 = 512 * 1024 * 1024;
    pub const DEFAULT_TTL_DAYS: u64 = 7;

    /// A TTL of `days` days.
    #[must_use]
    pub const fn days(days: u64) -> Duration {
        Duration::from_secs(days.saturating_mul(24 * 60 * 60))
    }
}

impl Default for CheckpointLimits {
    fn default() -> Self {
        Self {
            max_bytes: Self::DEFAULT_MAX_BYTES,
            ttl: Self::days(Self::DEFAULT_TTL_DAYS),
        }
    }
}

impl CheckpointSettings {
    /// Default wait for a relaunch on saved state to reach the recorded screen.
    pub const DEFAULT_VERIFY_WAIT: Duration = Duration::from_secs(10);

    #[must_use]
    pub fn new(dir: PathBuf, salt: String) -> Self {
        Self {
            dir,
            salt,
            verify_wait: Self::DEFAULT_VERIFY_WAIT,
            execution: BTreeMap::new(),
            volatile_env: BTreeMap::new(),
            limits: CheckpointLimits::default(),
        }
    }
}

/// What a single execution attempt may do with checkpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttemptMode {
    /// Restore when a verified checkpoint exists, otherwise create one.
    Auto,
    /// Plain cold replay.
    Off,
}

/// Why an attempt stopped before any step of the flow ran, so that a cold replay repeats nothing. It
/// follows after all of these but [`Self::DeviceChanged`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AttemptAbort {
    /// The restored app did not land on the recorded screen.
    VerifyMismatch,
    /// The app could not be launched on the restored state.
    RestoreRelaunchFailed(String),
    /// The flow timeout fired while restoring; replay cold with a fresh timeout.
    OutOfTime,
    /// The screen could not be read to verify; replay cold and keep the checkpoint.
    Inconclusive,
    /// The restore failed because the device is no longer in the state that the run was planned for. The
    /// run fails, since a cold replay could change the data of another user.
    DeviceChanged(String),
}

impl AttemptAbort {
    /// Whether the checkpoint itself is at fault, so that later runs must not use it.
    pub fn invalidates(&self) -> bool {
        matches!(self, Self::VerifyMismatch | Self::RestoreRelaunchFailed(_))
    }

    pub fn into_reason(self) -> String {
        match self {
            Self::VerifyMismatch => {
                "the restored app did not land on the recorded screen".to_string()
            }
            Self::RestoreRelaunchFailed(reason) | Self::DeviceChanged(reason) => reason,
            Self::OutOfTime => "checkpoint work ran into the flow timeout".to_string(),
            Self::Inconclusive => {
                "the screen could not be read to verify the checkpoint".to_string()
            }
        }
    }
}

/// Per-attempt checkpoint bookkeeping returned with the attempt outcome.
#[derive(Debug, Default)]
pub(crate) struct AttemptInfo {
    pub key: Option<String>,
    pub status: Option<CheckpointStatus>,
    pub reason: Option<String>,
    /// The attempt removed the checkpoint and went on cold.
    pub invalidated: bool,
    /// Set only while no step of the flow has run. The caller then discards the attempt,
    /// or fails the run for [`AttemptAbort::DeviceChanged`].
    pub abort: Option<AttemptAbort>,
    /// See [`Self::used_checkpoint`].
    pub verified: bool,
}

impl AttemptInfo {
    /// `true` once the app runs on restored or snapshotted state that was verified, so that later steps
    /// may run on it. From then on the attempt decides the result and is never replayed.
    pub fn used_checkpoint(&self) -> bool {
        self.verified
    }

    pub fn set(&mut self, status: CheckpointStatus, reason: Option<String>) {
        self.status = Some(status);
        self.reason = reason;
    }
}

/// Phase of an active checkpoint inside an attempt.
#[derive(Debug, Clone)]
pub(crate) enum ActivePhase {
    /// After the relaunch step, the screen must match `expected`.
    Verify { expected: String },
    /// After the prefix, snapshot, relaunch with `relaunch_steps`, and verify.
    Create { relaunch_steps: Vec<FlowStep> },
}

/// Checkpoint work scheduled to run right after step `after_root_step` of the steps that the attempt runs.
#[derive(Debug, Clone)]
pub(crate) struct ActiveCheckpoint {
    pub key: String,
    pub app_id: String,
    pub after_root_step: usize,
    pub phase: ActivePhase,
    /// `true` when the relaunch runs a subflow-owned launch, whose app target must not leak
    /// into the parent flow (a cold file-based subflow restores the parent target on return).
    pub restore_parent_app_id: bool,
}

/// Structural match of a qualifying prefix, before keys and app ids are resolved.
#[derive(Debug, Clone)]
pub(crate) struct PrefixShape<'a> {
    /// The `onFlowStart` steps of the flow. All of them belong to the prefix.
    pub hooks: &'a [FlowStep],
    /// The main steps that belong to the prefix, at most two.
    pub main: &'a [FlowStep],
    /// The clean `launchApp` step.
    pub launch: &'a LaunchAppStep,
    /// The root step that runs the subflow whose first step is the clean launch. `None` when the clean
    /// launch is a root step itself.
    pub launch_run_flow: Option<&'a RunFlowStep>,
}

impl PrefixShape<'_> {
    /// Number of steps, of `onFlowStart` and the main steps together.
    pub fn len(&self) -> usize {
        self.hooks.len() + self.main.len()
    }
}

/// Whether `clearState` on `platform` also deletes the credentials of the app, so that a clean launch
/// does not have to clear a keychain. Android deletes the Keystore keys of an app with its data, and
/// everything that a web app keeps is in its browser context. On any other platform a clean launch must
/// also set `clearKeychain`.
pub(crate) fn clear_state_covers_credentials(platform: &str) -> bool {
    matches!(platform, "android" | "web")
}

fn static_file(target: &RunFlowTarget) -> Option<&str> {
    match target {
        RunFlowTarget::File(path) if !path.contains('$') && !path.contains('{') => Some(path),
        _ => None,
    }
}

fn plain_file_run_flow(step: &FlowStep) -> Option<(&RunFlowStep, &str)> {
    match step {
        FlowStep::RunFlow(rf) if rf.when.is_none() && !rf.optional => {
            static_file(&rf.target).map(|path| (rf, path))
        }
        _ => None,
    }
}

fn clean_launch<'a>(step: &'a FlowStep, platform: &str) -> Option<&'a LaunchAppStep> {
    match step {
        // Where there is a keychain, the clean launch must also clear it. Snapshots do not include the
        // simulator-wide keychain, so every relaunch on saved state clears it first; requiring
        // `clearKeychain` means checkpoints only ever do a reset the flow itself performs, and a
        // session left by another run can never stand in for the saved one.
        FlowStep::LaunchApp(launch)
            if launch.clear_state
                && (launch.clear_keychain || clear_state_covers_credentials(platform)) =>
        {
            Some(launch)
        }
        _ => None,
    }
}

/// The subflow that [`match_prefix`] needs: the file that the first step of `root` runs, if it is a plain
/// `runFlow` file step.
pub(crate) fn launch_subflow_path(root: &ParsedFlow) -> Option<&str> {
    let first = root.header.on_flow_start.first().or(root.steps.first())?;
    plain_file_run_flow(first).map(|(_, path)| path)
}

/// Matches the shape of the root flow. `subflow` is the parsed file of [`launch_subflow_path`].
pub(crate) fn match_prefix<'a>(
    root: &'a ParsedFlow,
    subflow: Option<&'a ParsedFlow>,
    platform: &str,
) -> Result<PrefixShape<'a>, &'static str> {
    let hooks = root.header.on_flow_start.as_slice();
    if find_conditional_step(hooks) {
        return Err("onFlowStart has optional or conditional steps");
    }
    let first = hooks
        .first()
        .or(root.steps.first())
        .ok_or("the flow has no steps")?;
    if let Some(launch) = clean_launch(first, platform) {
        // Saving the state right after the launch would skip nothing, so a step has to follow. More
        // `onFlowStart` steps are enough, and flows that share them can then share the checkpoint.
        let main_len = if hooks.len() > 1 {
            0
        } else {
            let next = 1 - hooks.len();
            root.steps
                .get(next)
                .and_then(plain_file_run_flow)
                .ok_or("the clean launch is not followed by a plain runFlow file step")?;
            next + 1
        };
        return Ok(PrefixShape {
            hooks,
            main: &root.steps[..main_len],
            launch,
            launch_run_flow: None,
        });
    }
    let (run_flow, _) = plain_file_run_flow(first).ok_or(if hooks.is_empty() {
        "the flow does not start with a clean launch or a plain runFlow file step"
    } else {
        "onFlowStart does not start with a clean launch or a plain runFlow file step"
    })?;
    let sub = subflow.ok_or("the subflow could not be loaded")?;
    if !sub.header.on_flow_start.is_empty() || !sub.header.on_flow_complete.is_empty() {
        return Err("the subflow has onFlowStart or onFlowComplete hooks");
    }
    if !sub.header.on_flow_failure.is_empty() {
        return Err("the subflow has an onFlowFailure hook");
    }
    let launch = sub
        .steps
        .first()
        .and_then(|step| clean_launch(step, platform))
        .ok_or("the subflow does not start with launchApp clearState")?;
    Ok(PrefixShape {
        hooks,
        main: &root.steps[..usize::from(hooks.is_empty())],
        launch,
        launch_run_flow: Some(run_flow),
    })
}

/// Whether one of `steps`, or of the steps in their inline commands, may be skipped, may fail without
/// failing the flow, or runs as often as the app needs it. What such a step did can differ on every run,
/// and a restored checkpoint would hide that. Files that the steps run are not read.
pub(crate) fn find_conditional_step(steps: &[FlowStep]) -> bool {
    let in_target = |target: &RunFlowTarget| match target {
        RunFlowTarget::Commands(commands) => find_conditional_step(commands),
        RunFlowTarget::File(_) => false,
    };
    steps.iter().any(|step| {
        step.is_optional()
            || match step {
                FlowStep::TapOn(s) | FlowStep::LongPressOn(s) | FlowStep::DoubleTapOn(s) => {
                    s.selector.optional
                }
                FlowStep::AssertVisible(s) => s.selector.optional,
                FlowStep::AssertNotVisible(s) => s.selector.optional,
                FlowStep::Swipe(s) => s.from.as_ref().is_some_and(|from| from.optional),
                FlowStep::ExtendedWaitUntil(s) => [&s.visible, &s.not_visible]
                    .into_iter()
                    .flatten()
                    .any(|selector| selector.optional),
                FlowStep::RunScript(s) => s.when.is_some(),
                FlowStep::RunFlow(s) => s.optional || s.when.is_some() || in_target(&s.target),
                FlowStep::Repeat(s) => s.while_cond.is_some() || find_conditional_step(&s.commands),
                FlowStep::Retry(_) => true,
                _ => false,
            }
    })
}

/// Adds the files that `steps` run, also from inline commands, relative to the file of the steps. Fails
/// for a path that is only known when the step runs.
pub(crate) fn collect_subflow_paths<'a>(
    steps: &'a [FlowStep],
    paths: &mut BTreeSet<&'a str>,
) -> Result<(), &'static str> {
    for step in steps {
        let target = match step {
            FlowStep::RunFlow(step) => &step.target,
            FlowStep::Retry(step) => &step.target,
            FlowStep::Repeat(step) => {
                collect_subflow_paths(&step.commands, paths)?;
                continue;
            }
            _ => continue,
        };
        if let RunFlowTarget::Commands(commands) = target {
            collect_subflow_paths(commands, paths)?;
        } else {
            paths.insert(static_file(target).ok_or("the prefix runs a file with a variable path")?);
        }
    }
    Ok(())
}

/// The app id, or for Web the URL, that the header of a flow gives to its steps.
pub(crate) fn header_target(header: &FlowHeader) -> Option<&String> {
    header.app_id.as_ref().or(header.url.as_ref())
}

/// Steps that relaunch the app on restored state with the prefix's own launch options.
///
/// For the subflow shape, the launch runs in the same scope it has during a cold replay: the
/// root `runFlow.env` frame, then the subflow header `env`, with the subflow header `appId` or `url`.
pub(crate) fn relaunch_steps(
    shape: &PrefixShape<'_>,
    subflow: Option<&ParsedFlow>,
) -> Vec<FlowStep> {
    let mut launch = shape.launch.clone();
    // The executor clears the keychain itself right before this relaunch.
    launch.clear_state = false;
    launch.clear_keychain = false;
    let Some(run_flow) = shape.launch_run_flow else {
        return vec![FlowStep::LaunchApp(launch)];
    };
    let header = subflow.map(|s| &s.header);
    if launch.app_id.is_none() {
        launch.app_id = header.and_then(header_target).cloned();
    }
    let inner = FlowStep::RunFlow(RunFlowStep {
        target: RunFlowTarget::Commands(vec![FlowStep::LaunchApp(launch)]),
        env: header.map(|h| h.env.clone()).unwrap_or_default(),
        when: None,
        optional: false,
        label: None,
    });
    vec![FlowStep::RunFlow(RunFlowStep {
        target: RunFlowTarget::Commands(vec![inner]),
        env: run_flow.env.clone(),
        when: None,
        optional: false,
        label: None,
    })]
}

/// What a prefix does that a checkpoint hit could not reproduce, collected over the root prefix
/// steps and every flow file the prefix reaches (steps, inline bodies, and header hooks).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct PrefixAudit {
    /// `launchApp` steps; a hit only reproduces the single clean launch's options.
    pub launches: usize,
    /// Keychain clears, including the clean launch's own; any other one is a reset a hit would
    /// skip.
    pub keychain_clears: usize,
    /// A hit would skip the screenshots and their artifacts.
    pub screenshots: bool,
    /// `addMedia` changes the device-wide media library, which snapshots do not include.
    pub adds_media: bool,
    /// Scripts keep state in `output`, and expressions can give another value on every run.
    pub scripts: bool,
    /// Clipboard, location, and similar steps change something outside the saved app state, and random
    /// input differs on every run.
    pub other_state: bool,
}

impl PrefixAudit {
    /// Looks for JavaScript in every string of `value`, which is a part of a flow.
    pub fn add_expressions(&mut self, value: &impl Serialize) {
        fn any_expression(value: &serde_json::Value) -> bool {
            match value {
                serde_json::Value::String(text) => has_expression(text),
                serde_json::Value::Array(items) => items.iter().any(any_expression),
                serde_json::Value::Object(fields) => fields.values().any(any_expression),
                _ => false,
            }
        }
        self.scripts |= serde_json::to_value(value).map_or(true, |value| any_expression(&value));
    }

    fn add_condition(&mut self, condition: Option<&Condition>) {
        self.scripts |= condition.is_some_and(|condition| condition.script.is_some());
    }

    pub fn add_steps(&mut self, steps: &[FlowStep]) {
        for step in steps {
            match step {
                FlowStep::RunFlow(step) => self.add_condition(step.when.as_ref()),
                FlowStep::Repeat(step) => self.add_condition(step.while_cond.as_ref()),
                _ => {}
            }
            match step {
                FlowStep::ClearKeychain => self.keychain_clears += 1,
                FlowStep::LaunchApp(launch) => {
                    self.launches += 1;
                    self.keychain_clears += usize::from(launch.clear_keychain);
                }
                FlowStep::TakeScreenshot(_) => self.screenshots = true,
                FlowStep::AddMedia(_) => self.adds_media = true,
                FlowStep::RunFlow(RunFlowStep {
                    target: RunFlowTarget::Commands(cmds),
                    ..
                }) => self.add_steps(cmds),
                FlowStep::Retry(retry) => {
                    if let RunFlowTarget::Commands(cmds) = &retry.target {
                        self.add_steps(cmds);
                    }
                }
                FlowStep::Repeat(repeat) => self.add_steps(&repeat.commands),
                FlowStep::EvalScript(_) | FlowStep::RunScript(_) | FlowStep::AssertTrue(_) => {
                    self.scripts = true;
                }
                FlowStep::CopyTextFrom(_)
                | FlowStep::SetClipboard(_)
                | FlowStep::PasteText(_)
                | FlowStep::InputRandom(_)
                | FlowStep::SetLocation(_)
                | FlowStep::SetOrientation(_)
                | FlowStep::OpenBrowser(_)
                | FlowStep::Travel(_)
                | FlowStep::AirplaneMode(_) => self.other_state = true,
                _ => {}
            }
        }
    }

    pub fn add_flow(&mut self, flow: &ParsedFlow) {
        self.add_expressions(flow);
        self.add_steps(&flow.steps);
        self.add_steps(&flow.header.on_flow_start);
        self.add_steps(&flow.header.on_flow_failure);
        self.add_steps(&flow.header.on_flow_complete);
    }

    /// Why the prefix cannot be checkpointed, if it cannot.
    pub fn ineligible_reason(&self) -> Option<&'static str> {
        if self.keychain_clears > 1 {
            Some("the prefix clears the keychain again after its clean launch")
        } else if self.launches > 1 {
            Some("the prefix launches the app more than once")
        } else if self.screenshots {
            Some("the prefix takes screenshots, which every run must produce")
        } else if self.adds_media {
            Some("the prefix adds media to the device, which checkpoints do not save")
        } else if self.scripts {
            Some("the prefix runs JavaScript, which can do something else on every run")
        } else if self.other_state {
            Some(
                "the prefix changes the device or types random text, which checkpoints do not save",
            )
        } else {
            None
        }
    }
}

/// Result of waiting for a relaunched screen to match a recorded signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScreenMatch {
    Matched,
    /// Complete screens were read and none matched.
    Mismatch,
    /// No complete (non-truncated) screen could be read, so nothing is known.
    Inconclusive,
}

/// Inputs that make up a checkpoint key.
pub(crate) struct KeyInputs<'a> {
    pub salt: &'a str,
    pub scope: &'a str,
    pub app_id: &'a str,
    /// The `onFlowStart` steps of the prefix.
    pub hook_steps: &'a [FlowStep],
    pub prefix_steps: &'a [FlowStep],
    /// Workspace-relative `/` path to sha256 of every file the prefix references.
    pub files: &'a BTreeMap<String, String>,
    pub env: &'a BTreeMap<String, String>,
    /// See [`CheckpointSettings::execution`].
    pub execution: &'a BTreeMap<String, String>,
    /// See [`CheckpointSettings::volatile_env`].
    pub volatile_env: &'a BTreeMap<String, String>,
}

/// Deterministic 64-hex checkpoint key. Environment values are hashed, never stored.
pub(crate) fn checkpoint_key(inputs: &KeyInputs<'_>) -> Result<String, String> {
    let serialize = |steps: &[FlowStep]| {
        serde_json::to_string(steps).map_err(|err| format!("cannot serialize prefix steps: {err}"))
    };
    let steps = serialize(inputs.prefix_steps)?;
    let hook_steps = serialize(inputs.hook_steps)?;
    let mut hasher = Sha256::new();
    let mut field = |name: &str, value: &str| {
        hasher.update(name.as_bytes());
        hasher.update([0u8]);
        hasher.update((value.len() as u64).to_le_bytes());
        hasher.update(value.as_bytes());
    };
    field("v", "deja-checkpoint-v2");
    field("salt", inputs.salt);
    field("scope", inputs.scope);
    field("app", inputs.app_id);
    field("steps", &steps);
    if !inputs.hook_steps.is_empty() {
        field("onFlowStart", &hook_steps);
    }
    for (path, sha) in inputs.files {
        field("file", path);
        field("sha", sha);
    }
    for (k, v) in inputs.execution {
        field("execk", k);
        field("execv", v);
    }
    for (k, v) in inputs.env {
        if inputs.volatile_env.get(k) == Some(v) {
            continue;
        }
        field("envk", k);
        field("envv", v);
    }
    Ok(hex(&hasher.finalize()))
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Stable signature of what a screen shows, used to verify that a relaunch on saved state lands
/// where the prefix ended.
///
/// Covers every element with selector-visible text (identifier, label, title, value, or
/// placeholder) and all its ancestors, in tree order, with everything the selector
/// engine can read: type, identifier, label, title, value, placeholder, on-screen, focused,
/// enabled, checked, selected and hittable state, rounded frames, and the direct parent.
/// Subtrees without any such text are ignored, since a dismissed keyboard can leave
/// empty windows behind; anything else that differs replays cold.
///
/// A screen with fewer than [`SPARSE_LABELS`] such elements, for example one made of icons, could look
/// like many others. There, the visible elements without text that a selector can still find count
/// too; see [`is_unlabelled_target`].
const SPARSE_LABELS: usize = 5;

/// Size in points that positions of elements without text are rounded to.
const BOUNDS_BUCKET: f64 = 8.0;

fn has_selector_text(node: &UiNode) -> bool {
    let filled = |text: &Option<String>| text.as_deref().is_some_and(|text| !text.is_empty());
    !node.identifier.is_empty()
        || !node.label.is_empty()
        || !node.title.is_empty()
        || filled(&node.value)
        || filled(&node.placeholder_value)
}

fn is_window(node: &UiNode) -> bool {
    let is = |name: &str| node.element_type.eq_ignore_ascii_case(name);
    is("Application") || is("Window")
}

/// Whether an element without text is on the screen and can be told apart by its type, position, state
/// or index. Plain containers only count once they have a state, because the ones that a dismissed
/// keyboard leaves behind must not.
fn is_unlabelled_target(node: &UiNode) -> bool {
    let visible = node.visible_frame.as_ref().unwrap_or(&node.frame);
    let has_state = node.checked || node.selected || node.has_focus;
    let is_container = node.element_type.is_empty()
        || ["Other", "View", "Group"]
            .iter()
            .any(|name| node.element_type.eq_ignore_ascii_case(name));
    !has_selector_text(node)
        && !is_window(node)
        && node.is_on_screen
        && visible.width > 0.0
        && visible.height > 0.0
        && (has_state || !is_container)
}

/// Adds the unlabelled targets of `hierarchy` to a signature: type, state, rounded position, and the
/// type and index among same-type siblings of the element and of each of its ancestors. The ancestors
/// tell apart screens where the same icon sits at the same place in a different container.
fn hash_unlabelled_targets(hierarchy: &UiHierarchy, hasher: &mut Sha256) {
    let mut siblings: BTreeMap<(Option<usize>, &str), u64> = BTreeMap::new();
    let mut places: BTreeMap<usize, (&UiNode, u64)> = BTreeMap::new();
    for node in &hierarchy.nodes {
        let index = siblings
            .entry((node.parent_index, node.element_type.as_str()))
            .or_default();
        places.insert(node.index, (node, *index));
        *index += 1;
    }
    for node in &hierarchy.nodes {
        if !is_unlabelled_target(node) {
            continue;
        }
        hasher.update(b"unlabelled");
        hasher.update([
            u8::from(node.enabled),
            u8::from(node.checked),
            u8::from(node.selected),
            u8::from(node.has_focus),
        ]);
        let mut cursor = Some(node.index);
        // A malformed tree could have a cycle.
        for _ in 0..=hierarchy.nodes.len() {
            let Some((place, sibling_index)) = cursor.and_then(|index| places.get(&index)) else {
                break;
            };
            hasher.update(b"in");
            hasher.update((place.element_type.len() as u64).to_le_bytes());
            hasher.update(place.element_type.as_bytes());
            hasher.update(sibling_index.to_le_bytes());
            cursor = place.parent_index;
        }
        let frame = &node.frame;
        for v in [frame.x, frame.y, frame.width, frame.height] {
            hasher.update(((v / BOUNDS_BUCKET).round() as i64).to_le_bytes());
        }
    }
}

pub(crate) fn screen_signature(hierarchy: &UiHierarchy) -> String {
    use std::collections::{HashMap, HashSet};

    let by_index: HashMap<usize, &UiNode> = hierarchy.nodes.iter().map(|n| (n.index, n)).collect();
    // Keep every labelled node and all of its ancestors, so direct parent/child relationships
    // (which `childOf`/`containsChild` selectors read) are compared exactly. Only subtrees with
    // no labelled node at all, such as windows a dismissed keyboard leaves behind, are dropped.
    let mut kept: HashSet<usize> = HashSet::new();
    for node in &hierarchy.nodes {
        if !has_selector_text(node) {
            continue;
        }
        let mut cursor = Some(node.index);
        let mut hops = 0usize;
        while let Some(idx) = cursor {
            if !kept.insert(idx) || hops > hierarchy.nodes.len() {
                break;
            }
            hops += 1;
            cursor = by_index.get(&idx).and_then(|n| n.parent_index);
        }
    }
    let positions: HashMap<usize, u64> = hierarchy
        .nodes
        .iter()
        .filter(|n| kept.contains(&n.index))
        .enumerate()
        .map(|(pos, n)| (n.index, pos as u64))
        .collect();
    let rect = |r: &crate::driver::UiRect| -> [i64; 4] {
        [r.x, r.y, r.width, r.height].map(|v| v.round() as i64)
    };

    let mut hasher = Sha256::new();
    for node in hierarchy.nodes.iter().filter(|n| kept.contains(&n.index)) {
        let value = node.value.as_deref().unwrap_or("");
        let placeholder = node.placeholder_value.as_deref().unwrap_or("");
        for part in [
            node.element_type.as_str(),
            node.identifier.as_str(),
            node.label.as_str(),
            node.title.as_str(),
            value,
            placeholder,
        ] {
            hasher.update((part.len() as u64).to_le_bytes());
            hasher.update(part.as_bytes());
        }
        hasher.update([
            u8::from(node.value.is_some()),
            u8::from(node.placeholder_value.is_some()),
            u8::from(node.is_on_screen),
            u8::from(node.has_focus),
            u8::from(node.enabled),
            u8::from(node.checked),
            u8::from(node.selected),
            u8::from(node.hittable),
            u8::from(node.visible_frame.is_some()),
        ]);
        let parent = node
            .parent_index
            .and_then(|p| positions.get(&p).copied())
            .unwrap_or(u64::MAX);
        hasher.update(parent.to_le_bytes());
        for v in rect(&node.frame)
            .into_iter()
            .chain(node.visible_frame.as_ref().map(rect).into_iter().flatten())
        {
            hasher.update(v.to_le_bytes());
        }
    }
    let labelled = hierarchy
        .nodes
        .iter()
        .filter(|node| node.is_on_screen && has_selector_text(node) && !is_window(node))
        .count();
    if labelled < SPARSE_LABELS {
        hash_unlabelled_targets(hierarchy, &mut hasher);
    }
    hex(&hasher.finalize())
}

/// Walks the prefix subflow's references through an in-memory closure snapshot keyed by
/// workspace-relative `/` paths, returning path -> sha256 for every reachable file.
pub(crate) fn snapshot_subflow_files(
    snapshot: &BTreeMap<String, Vec<u8>>,
    start: &str,
) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    // Traverse by reference kind (like the closure collector), never by file extension: a
    // `runFlow: setup` without `.yaml` is still a flow whose own references matter.
    let mut queue = vec![(start.to_string(), FlowReferenceKind::Flow)];
    let mut seen = BTreeSet::new();
    while let Some((rel, kind)) = queue.pop() {
        if !seen.insert(rel.clone()) {
            continue;
        }
        let bytes = snapshot
            .get(&rel)
            .ok_or_else(|| format!("{rel} is missing from the closure snapshot"))?;
        out.insert(rel.clone(), sha256_hex(bytes));
        if kind != FlowReferenceKind::Flow {
            continue;
        }
        let text = String::from_utf8_lossy(bytes);
        let refs = deja_core::find_flow_references(&text).map_err(|err| err.to_string())?;
        let parent = Path::new(&rel).parent().unwrap_or(Path::new(""));
        for reference in refs {
            let joined = normalize_rel(&parent.join(&reference.path))
                .ok_or_else(|| format!("reference escapes the workspace: {}", reference.path))?;
            queue.push((joined, reference.kind));
        }
    }
    Ok(out)
}

/// Lexically normalizes a workspace-relative path, rejecting escapes above the root.
fn normalize_rel(path: &Path) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    for comp in path.components() {
        match comp {
            std::path::Component::Normal(seg) => parts.push(seg.to_string_lossy().into_owned()),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                parts.pop()?;
            }
            _ => return None,
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

/// Stored checkpoint metadata (`manifest.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Manifest {
    pub version: u32,
    pub status: ManifestStatus,
    /// Absent in entries from when only iOS had checkpoints.
    #[serde(default = "legacy_platform")]
    pub platform: String,
    /// Only for display; see [`display_app_id`].
    pub app_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screen_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum ManifestStatus {
    /// `state/` holds a verified snapshot.
    Ready,
    /// This key cannot be checkpointed (relaunch lands elsewhere, or snapshot failed); replay cold.
    Unverifiable,
}

fn legacy_platform() -> String {
    "ios".to_string()
}

/// `app_id` without anything that can be a secret. The app of a Web flow is a URL, whose user info, path,
/// query and fragment can have a token, so only its scheme and host are left. Other ids have none of these.
pub(crate) fn display_app_id(app_id: &str) -> String {
    let (scheme, rest) = match app_id.find("://") {
        Some(at) => app_id.split_at(at + 3),
        None => ("", app_id),
    };
    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or("");
    let host = authority.rsplit('@').next().unwrap_or("");
    format!("{scheme}{host}")
}

const MANIFEST_VERSION: u32 = 1;
const MANIFEST_FILE: &str = "manifest.json";
/// Subdirectory of an entry holding the driver's snapshot.
pub(crate) const STATE_DIR: &str = "state";

/// Filesystem store of checkpoint entries: `<dir>/<key>/{manifest.json,state/}`.
#[derive(Debug, Clone)]
pub(crate) struct CheckpointStore {
    dir: PathBuf,
}

/// Lookup result for one key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Lookup {
    Missing,
    Ready {
        screen_hash: String,
        state_dir: PathBuf,
    },
    Unverifiable,
}

impl CheckpointStore {
    /// Opens (creating when needed) the absolute store directory, refusing symlinks.
    pub fn open(dir: &Path) -> Result<Self, String> {
        if !dir.is_absolute() {
            return Err("checkpoint directory must be absolute".to_string());
        }
        create_private_dir_all(dir)
            .map_err(|err| format!("cannot create checkpoint dir: {err}"))?;
        let meta = fs::symlink_metadata(dir)
            .map_err(|err| format!("cannot stat checkpoint dir: {err}"))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err("checkpoint dir is not a real directory".to_string());
        }
        // Snapshots hold real app data (sessions, databases), so only the owner may read them.
        ensure_owner_only(dir, &meta)?;
        Ok(Self {
            dir: dir.to_path_buf(),
        })
    }

    fn entry(&self, key: &str) -> PathBuf {
        self.dir.join(key)
    }

    /// Marks `key` as just used, so that eviction takes older checkpoints first.
    pub fn touch(&self, key: &str) {
        let manifest = self.entry(key).join(MANIFEST_FILE);
        if fs::symlink_metadata(&manifest).is_ok_and(|meta| meta.is_file())
            && let Ok(file) = fs::File::options().write(true).open(&manifest)
        {
            let _ = file.set_modified(SystemTime::now());
        }
    }

    pub fn lookup(&self, key: &str) -> Lookup {
        let entry = self.entry(key);
        let Ok(meta) = fs::symlink_metadata(&entry) else {
            return Lookup::Missing;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Lookup::Missing;
        }
        let manifest = fs::read(entry.join(MANIFEST_FILE))
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Manifest>(&bytes).ok());
        match manifest {
            Some(m) if m.version == MANIFEST_VERSION => match (m.status, m.screen_hash) {
                (ManifestStatus::Ready, Some(screen_hash)) => {
                    let state_dir = entry.join(STATE_DIR);
                    if state_dir.is_dir() {
                        Lookup::Ready {
                            screen_hash,
                            state_dir,
                        }
                    } else {
                        Lookup::Missing
                    }
                }
                (ManifestStatus::Unverifiable, _) => Lookup::Unverifiable,
                _ => Lookup::Missing,
            },
            _ => Lookup::Missing,
        }
    }

    /// Fresh private staging directory for a new entry (not yet visible to lookups).
    pub fn staging(&self, key: &str) -> Result<PathBuf, String> {
        let path = self.dir.join(format!(".tmp-{key}-{}", unique_suffix()));
        private_dir_builder()
            .create(&path)
            .map_err(|err| format!("cannot create staging dir: {err}"))?;
        Ok(path)
    }

    /// Writes the manifest into `staging` and publishes it atomically as the entry for `key`.
    /// When another run published the same key first, the staging copy is discarded.
    pub fn commit(&self, key: &str, staging: &Path, manifest: &Manifest) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(manifest)
            .map_err(|err| format!("cannot encode manifest: {err}"))?;
        write_private_file(&staging.join(MANIFEST_FILE), &bytes)
            .map_err(|err| format!("cannot write manifest: {err}"))?;
        if fs::rename(staging, self.entry(key)).is_ok() {
            return Ok(());
        }
        // Another run published first: keep its entry when it is usable. An unusable entry
        // (corrupt manifest, missing state) is replaced instead of blocking every later run.
        if self.lookup(key) != Lookup::Missing {
            let _ = fs::remove_dir_all(staging);
            return Ok(());
        }
        self.invalidate(key);
        fs::rename(staging, self.entry(key)).map_err(|err| {
            let _ = fs::remove_dir_all(staging);
            format!("cannot publish checkpoint: {err}")
        })
    }

    /// Records that `key` cannot be checkpointed, so later runs replay cold without retrying.
    pub fn mark_unverifiable(&self, key: &str, platform: &str, app_id: &str, reason: &str) {
        let Ok(staging) = self.staging(key) else {
            return;
        };
        let manifest = Manifest {
            version: MANIFEST_VERSION,
            status: ManifestStatus::Unverifiable,
            platform: platform.to_string(),
            app_id: display_app_id(app_id),
            screen_hash: None,
            reason: Some(reason.to_string()),
            created_at_ms: now_ms(),
        };
        let _ = self.commit(key, &staging, &manifest);
    }

    /// Removes the entry for `key` (atomically hidden first, then deleted). Returns whether later runs
    /// can no longer find it, which is also the case when it was already gone.
    pub fn invalidate(&self, key: &str) -> bool {
        let trash = self.dir.join(format!(".trash-{key}-{}", unique_suffix()));
        match fs::rename(self.entry(key), &trash) {
            Ok(()) => {
                let _ = fs::remove_dir_all(&trash);
                true
            }
            Err(err) => err.kind() == std::io::ErrorKind::NotFound,
        }
    }

    /// Enforces `limits` after `published` was saved.
    pub fn evict(&self, limits: CheckpointLimits, published: &str) -> Result<PruneReport, String> {
        prune_store(&self.dir, PruneScope::Limits(limits), Some(published))
    }

    pub fn discard(staging: &Path) {
        let _ = fs::remove_dir_all(staging);
    }
}

/// Whether a listed checkpoint can be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum CheckpointEntryStatus {
    /// Holds a verified snapshot.
    Ready,
    /// Remembers that this prefix cannot be checkpointed.
    Unverifiable,
    /// Damaged or not a checkpoint. The next eviction removes it.
    Corrupt,
}

/// One entry of a checkpoint store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckpointEntry {
    pub key: String,
    pub status: CheckpointEntryStatus,
    /// `ios`, `android` or `web`. Unknown for a damaged entry, like the app id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
    pub size_bytes: u64,
    pub created_at_ms: u64,
    pub last_used_at_ms: u64,
}

/// What [`prune_checkpoints`] removes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PruneScope {
    /// Every entry and leftover.
    All,
    /// What is over the limits, damaged entries, and old leftovers.
    Limits(CheckpointLimits),
}

/// Result of [`prune_checkpoints`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PruneReport {
    /// Keys of the removed entries.
    pub removed: Vec<String>,
    /// The removed entries, in the order of `removed`.
    pub removed_entries: Vec<CheckpointEntry>,
    /// Number of removed leftovers of interrupted runs.
    pub removed_leftovers: usize,
    pub freed_bytes: u64,
    pub kept: usize,
    pub kept_bytes: u64,
    /// Number of entries and leftovers that could not be removed.
    pub failed: usize,
}

/// Prefixes of names that only exist while a run works on the store.
const LEFTOVER_PREFIXES: [&str; 3] = [".tmp-", ".trash-", ".owner-probe-"];

/// A younger leftover may belong to a run that is still going.
const LEFTOVER_GRACE: Duration = Duration::from_secs(60 * 60);

/// Whether `name` is one that [`checkpoint_key`] makes. Nothing else in the directory is ours.
fn is_checkpoint_key(name: &str) -> bool {
    name.len() == 64 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Lists the checkpoints in `dir`, most recently used first. A missing directory has none.
pub fn list_checkpoints(dir: &Path) -> Result<Vec<CheckpointEntry>, String> {
    Ok(scan_store(dir)?.map_or_else(Vec::new, |contents| contents.entries))
}

/// Removes checkpoints from `dir`. Nothing outside `dir` is ever touched: `dir` itself must be a real
/// directory, only names that Déjà makes are considered, and symbolic links are never followed.
pub fn prune_checkpoints(dir: &Path, scope: PruneScope) -> Result<PruneReport, String> {
    prune_store(dir, scope, None)
}

struct StoreContents {
    entries: Vec<CheckpointEntry>,
    leftovers: Vec<(PathBuf, SystemTime)>,
}

fn scan_store(dir: &Path) -> Result<Option<StoreContents>, String> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("cannot stat checkpoint dir: {err}")),
    };
    if !meta.is_dir() {
        return Err("checkpoint dir is not a real directory".to_string());
    }
    let mut contents = StoreContents {
        entries: Vec::new(),
        leftovers: Vec::new(),
    };
    let listing = fs::read_dir(dir).map_err(|err| format!("cannot read checkpoint dir: {err}"))?;
    for item in listing.filter_map(Result::ok) {
        let name = item.file_name().to_string_lossy().into_owned();
        // Does not follow a symbolic link. The item is gone if another run just removed it.
        let Ok(meta) = item.metadata() else { continue };
        let modified = meta.modified().unwrap_or(UNIX_EPOCH);
        if is_checkpoint_key(&name) {
            contents
                .entries
                .push(describe_entry(&item.path(), name, &meta, modified));
        } else if LEFTOVER_PREFIXES.iter().any(|p| name.starts_with(p)) {
            contents.leftovers.push((item.path(), modified));
        }
    }
    contents
        .entries
        .sort_by(|a, b| (b.last_used_at_ms, &a.key).cmp(&(a.last_used_at_ms, &b.key)));
    Ok(Some(contents))
}

fn describe_entry(
    path: &Path,
    key: String,
    meta: &fs::Metadata,
    modified: SystemTime,
) -> CheckpointEntry {
    let manifest_path = path.join(MANIFEST_FILE);
    let manifest_meta = meta
        .is_dir()
        .then(|| fs::symlink_metadata(&manifest_path).ok())
        .flatten()
        .filter(fs::Metadata::is_file);
    let manifest = manifest_meta
        .as_ref()
        .and_then(|_| fs::read(&manifest_path).ok())
        .and_then(|bytes| serde_json::from_slice::<Manifest>(&bytes).ok())
        .filter(|manifest| manifest.version == MANIFEST_VERSION);
    let has_state = || fs::symlink_metadata(path.join(STATE_DIR)).is_ok_and(|state| state.is_dir());
    let status = match &manifest {
        Some(m) if m.status == ManifestStatus::Unverifiable => CheckpointEntryStatus::Unverifiable,
        Some(m) if m.screen_hash.is_some() && has_state() => CheckpointEntryStatus::Ready,
        _ => CheckpointEntryStatus::Corrupt,
    };
    let last_used = manifest_meta
        .and_then(|meta| meta.modified().ok())
        .unwrap_or(modified);
    CheckpointEntry {
        size_bytes: size_without_links(path, meta),
        created_at_ms: manifest
            .as_ref()
            .map_or_else(|| epoch_ms(modified), |m| m.created_at_ms),
        last_used_at_ms: epoch_ms(last_used),
        platform: manifest.as_ref().map(|m| m.platform.clone()),
        // Older entries have the whole URL.
        app_id: manifest.map(|m| display_app_id(&m.app_id)),
        key,
        status,
    }
}

/// Size of all files under `path`. Symbolic links count as themselves.
fn size_without_links(path: &Path, meta: &fs::Metadata) -> u64 {
    if !meta.is_dir() {
        return meta.len();
    }
    let mut total = 0_u64;
    let mut pending = vec![path.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let Ok(listing) = fs::read_dir(&dir) else {
            continue;
        };
        for item in listing.filter_map(Result::ok) {
            match item.metadata() {
                Ok(meta) if meta.is_dir() => pending.push(item.path()),
                Ok(meta) => total = total.saturating_add(meta.len()),
                Err(_) => {}
            }
        }
    }
    total
}

/// Deletes `path` without following it when it is a symbolic link.
fn remove_no_follow(path: &Path) -> std::io::Result<()> {
    if fs::symlink_metadata(path)?.is_dir() {
        // Does not follow links inside the directory either.
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    }
}

/// [`prune_checkpoints`] that never removes the entry `protected`, which was just published.
fn prune_store(
    dir: &Path,
    scope: PruneScope,
    protected: Option<&str>,
) -> Result<PruneReport, String> {
    let mut report = PruneReport::default();
    let Some(contents) = scan_store(dir)? else {
        return Ok(report);
    };
    let now = SystemTime::now();
    for (path, modified) in contents.leftovers {
        let is_old = now
            .duration_since(modified)
            .is_ok_and(|age| age >= LEFTOVER_GRACE);
        if scope == PruneScope::All || is_old {
            match remove_no_follow(&path) {
                Ok(()) => report.removed_leftovers += 1,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => report.failed += 1,
            }
        }
    }

    // The most recently used entries come first, so the size limit takes the oldest ones. The protected
    // entry counts before all others.
    let mut entries = contents.entries;
    entries.sort_by_key(|entry| Some(entry.key.as_str()) != protected);
    let now_ms = epoch_ms(now);
    for entry in entries {
        let evict = match scope {
            PruneScope::All => true,
            _ if Some(entry.key.as_str()) == protected => false,
            PruneScope::Limits(limits) => {
                let unused_ms = u128::from(now_ms.saturating_sub(entry.last_used_at_ms));
                entry.status == CheckpointEntryStatus::Corrupt
                    || unused_ms >= limits.ttl.as_millis()
                    || report.kept_bytes.saturating_add(entry.size_bytes) > limits.max_bytes
            }
        };
        if evict {
            // Hide it first, so that no run finds half an entry.
            let trash = dir.join(format!(".trash-{}-{}", entry.key, unique_suffix()));
            let removed = fs::rename(dir.join(&entry.key), &trash);
            match removed.and_then(|()| remove_no_follow(&trash)) {
                Ok(()) => {
                    report.freed_bytes = report.freed_bytes.saturating_add(entry.size_bytes);
                    report.removed.push(entry.key.clone());
                    report.removed_entries.push(entry);
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => report.failed += 1,
            }
        } else {
            report.kept += 1;
            report.kept_bytes = report.kept_bytes.saturating_add(entry.size_bytes);
        }
    }
    Ok(report)
}

fn private_dir_builder() -> fs::DirBuilder {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
}

/// Writes a new file that only its owner can read, whatever the directory allows.
fn write_private_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)?.write_all(bytes)
}

fn create_private_dir_all(dir: &Path) -> std::io::Result<()> {
    let mut builder = private_dir_builder();
    builder.recursive(true);
    builder.create(dir)
}

/// Requires the store to be owned by this user and closed to everyone else, tightening a
/// store this user owns and refusing one owned by someone else.
#[cfg(unix)]
fn ensure_owner_only(dir: &Path, meta: &fs::Metadata) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    // A file this process creates is owned by this user; compare that with the store's owner.
    let probe = dir.join(format!(".owner-probe-{}", unique_suffix()));
    let own_uid = fs::File::create(&probe)
        .and_then(|file| file.metadata())
        .map(|m| m.uid());
    let _ = fs::remove_file(&probe);
    let own_uid = own_uid.map_err(|err| format!("cannot probe checkpoint dir owner: {err}"))?;
    if meta.uid() != own_uid {
        return Err("checkpoint dir is owned by another user".to_string());
    }
    if meta.mode() & 0o077 != 0 {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|err| format!("cannot restrict checkpoint dir permissions: {err}"))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn ensure_owner_only(_dir: &Path, _meta: &fs::Metadata) -> Result<(), String> {
    Ok(())
}

pub(crate) fn ready_manifest(platform: &str, app_id: &str, screen_hash: &str) -> Manifest {
    Manifest {
        version: MANIFEST_VERSION,
        status: ManifestStatus::Ready,
        platform: platform.to_string(),
        app_id: display_app_id(app_id),
        screen_hash: Some(screen_hash.to_string()),
        reason: None,
        created_at_ms: now_ms(),
    }
}

fn now_ms() -> u64 {
    epoch_ms(SystemTime::now())
}

fn epoch_ms(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn unique_suffix() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}-{nanos}", std::process::id())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_flow;

    fn parse(yaml: &str) -> ParsedFlow {
        parse_flow(yaml).expect("parse")
    }

    #[test]
    fn root_clean_launch_then_run_flow_matches() {
        let root = parse(
            "appId: a.b\n---\n- launchApp:\n    clearState: true\n    clearKeychain: true\n- runFlow: login.yaml\n- tapOn: Go\n",
        );
        let shape = match_prefix(&root, None, "ios").expect("match");
        assert_eq!((shape.hooks.len(), shape.main.len()), (0, 2));
        assert_eq!(launch_subflow_path(&root), None);
        assert!(shape.launch_run_flow.is_none());
        let relaunch = relaunch_steps(&shape, None);
        match &relaunch[..] {
            [FlowStep::LaunchApp(l)] => assert!(!l.clear_state),
            other => panic!("unexpected relaunch steps: {other:?}"),
        }
    }

    #[test]
    fn subflow_owning_clean_launch_matches_and_keeps_scope() {
        let root = parse(
            "appId: a.b\n---\n- runFlow:\n    file: login.yaml\n    env:\n      USER: me\n- tapOn: Go\n",
        );
        let sub = parse(
            "appId: c.d\nenv:\n  PASS: x\n---\n- launchApp:\n    clearState: true\n    clearKeychain: true\n    arguments:\n      flag: on\n- tapOn: Sign in\n",
        );
        let shape = match_prefix(&root, Some(&sub), "ios").expect("match");
        assert_eq!((shape.hooks.len(), shape.main.len()), (0, 1));
        assert_eq!(launch_subflow_path(&root), Some("login.yaml"));
        assert!(shape.launch_run_flow.is_some());
        let relaunch = relaunch_steps(&shape, Some(&sub));
        let FlowStep::RunFlow(outer) = &relaunch[0] else {
            panic!("outer runFlow expected");
        };
        assert_eq!(outer.env.get("USER").map(String::as_str), Some("me"));
        let RunFlowTarget::Commands(cmds) = &outer.target else {
            panic!("commands expected");
        };
        let FlowStep::RunFlow(inner) = &cmds[0] else {
            panic!("inner runFlow expected");
        };
        assert_eq!(inner.env.get("PASS").map(String::as_str), Some("x"));
        let RunFlowTarget::Commands(inner_cmds) = &inner.target else {
            panic!("inner commands expected");
        };
        let FlowStep::LaunchApp(l) = &inner_cmds[0] else {
            panic!("launch expected");
        };
        assert!(!l.clear_state);
        assert_eq!(l.app_id.as_deref(), Some("c.d"));
        assert_eq!(l.arguments.len(), 1);
    }

    #[test]
    fn non_qualifying_shapes_are_rejected() {
        for yaml in [
            "appId: a\n---\n- launchApp\n- runFlow: login.yaml\n",
            "appId: a\n---\n- launchApp:\n    clearState: true\n- tapOn: X\n",
            "appId: a\n---\n- launchApp:\n    clearState: true\n- runFlow: l.yaml\n",
            "appId: a\n---\n- launchApp:\n    clearState: true\n    clearKeychain: true\n- runFlow:\n    file: l.yaml\n    optional: true\n",
            "appId: a\n---\n- launchApp:\n    clearState: true\n    clearKeychain: true\n- runFlow:\n    file: l.yaml\n    when:\n      visible: X\n",
            "appId: a\nonFlowStart:\n  - tapOn: X\n---\n- launchApp:\n    clearState: true\n    clearKeychain: true\n- runFlow: l.yaml\n",
        ] {
            assert!(
                match_prefix(&parse(yaml), None, "ios").is_err(),
                "should reject: {yaml}"
            );
        }
        let root = parse("appId: a\n---\n- runFlow: l.yaml\n");
        let sub = parse("appId: a\n---\n- tapOn: X\n");
        assert!(match_prefix(&root, Some(&sub), "ios").is_err());
    }

    #[test]
    fn prefix_audit_finds_keychain_extra_launches_and_screenshots_anywhere() {
        let audit = |yaml: &str| {
            let mut a = PrefixAudit::default();
            a.add_flow(&parse(yaml));
            a
        };
        let clean = audit(
            "appId: a\n---\n- launchApp:\n    clearState: true\n    clearKeychain: true\n- tapOn: X\n",
        );
        assert_eq!(clean.ineligible_reason(), None);
        for yaml in [
            "appId: a\n---\n- clearKeychain\n",
            "appId: a\n---\n- tapOn: X\n- launchApp:\n    clearKeychain: true\n",
            "appId: a\n---\n- runFlow:\n    commands:\n      - clearKeychain\n",
            "appId: a\n---\n- repeat:\n    times: 2\n    commands:\n      - clearKeychain\n",
            "appId: a\nonFlowComplete:\n  - clearKeychain\n---\n- tapOn: X\n",
        ] {
            assert!(audit(yaml).keychain_clears >= 1, "should detect: {yaml}");
        }
        let relaunching = audit(
            "appId: a\n---\n- launchApp:\n    clearState: true\n- runFlow:\n    commands:\n      - launchApp:\n          arguments:\n            mode: b\n",
        );
        assert_eq!(relaunching.launches, 2);
        assert!(relaunching.ineligible_reason().is_some());
        let shooting = audit("appId: a\nonFlowStart:\n  - takeScreenshot: s\n---\n- tapOn: X\n");
        assert!(shooting.screenshots);
        assert!(shooting.ineligible_reason().is_some());
        let media = audit("appId: a\n---\n- addMedia:\n    - a.png\n");
        assert!(media.adds_media);
        assert!(media.ineligible_reason().is_some());
    }

    #[test]
    fn key_changes_with_every_input() {
        let steps = parse("appId: a\n---\n- runFlow: l.yaml\n").steps;
        let other_steps = parse("appId: a\n---\n- runFlow: m.yaml\n").steps;
        let files: BTreeMap<String, String> = [("l.yaml".to_string(), "aa".to_string())].into();
        let other_files: BTreeMap<String, String> =
            [("l.yaml".to_string(), "bb".to_string())].into();
        let env: BTreeMap<String, String> = [("K".to_string(), "v".to_string())].into();
        let other_env: BTreeMap<String, String> = [("K".to_string(), "w".to_string())].into();
        let execution: BTreeMap<String, String> =
            [("network".to_string(), "live".to_string())].into();
        let replayed: BTreeMap<String, String> =
            [("network".to_string(), "replay:aa".to_string())].into();
        let none = BTreeMap::new();
        let base = KeyInputs {
            salt: "s",
            scope: "ios:u:r",
            app_id: "a",
            hook_steps: &[],
            prefix_steps: &steps,
            files: &files,
            env: &env,
            execution: &execution,
            volatile_env: &none,
        };
        let k = checkpoint_key(&base).expect("key");
        assert_eq!(k.len(), 64);
        assert_eq!(k, checkpoint_key(&base).expect("key"));
        let variants = [
            KeyInputs { salt: "t", ..base },
            KeyInputs {
                scope: "ios:v:r",
                ..base
            },
            KeyInputs {
                app_id: "b",
                ..base
            },
            KeyInputs {
                prefix_steps: &other_steps,
                ..base
            },
            KeyInputs {
                hook_steps: &steps,
                ..base
            },
            KeyInputs {
                hook_steps: &other_steps,
                ..base
            },
            KeyInputs {
                hook_steps: &steps,
                prefix_steps: &[],
                ..base
            },
            KeyInputs {
                files: &other_files,
                ..base
            },
            KeyInputs {
                env: &other_env,
                ..base
            },
            KeyInputs {
                execution: &replayed,
                ..base
            },
            KeyInputs {
                execution: &none,
                ..base
            },
        ];
        let keys: BTreeSet<String> = variants
            .iter()
            .map(|v| checkpoint_key(v).expect("key"))
            .collect();
        assert_eq!(keys.len(), variants.len(), "every input counts on its own");
        assert!(!keys.contains(&k));

        // A new proxy port on every run must not change the key, but the user's own value must.
        let with_env = |env: &BTreeMap<String, String>, volatile: &BTreeMap<String, String>| {
            checkpoint_key(&KeyInputs {
                env,
                volatile_env: volatile,
                ..base
            })
            .expect("key")
        };
        assert_eq!(with_env(&env, &env), with_env(&other_env, &other_env));
        assert_eq!(with_env(&env, &env), with_env(&none, &none));
        assert_ne!(with_env(&other_env, &env), with_env(&env, &env));
    }

    #[test]
    fn key_ignores_the_lines_steps_are_written_on() {
        let flow = parse("appId: a\n---\n- runFlow:\n    commands:\n      - back\n");
        let moved = parse(
            "# note\n\nappId: a\n---\n\n- runFlow:\n    # note\n    commands:\n\n      - back\n",
        );
        assert_ne!(flow.lines, moved.lines);
        let empty = BTreeMap::new();
        let key = |steps: &[FlowStep]| {
            checkpoint_key(&KeyInputs {
                salt: "s",
                scope: "ios:u:r",
                app_id: "a",
                hook_steps: &[],
                prefix_steps: steps,
                files: &empty,
                env: &empty,
                execution: &empty,
                volatile_env: &empty,
            })
            .expect("key")
        };
        assert_eq!(key(&flow.steps), key(&moved.steps));

        let launch = |permission: &str| {
            parse(&format!(
                "appId: a\n---\n- launchApp:\n    permissions:\n      camera: {permission}\n"
            ))
            .steps
        };
        assert_ne!(key(&launch("allow")), key(&launch("deny")));
    }

    #[test]
    fn snapshot_walk_follows_nested_references() {
        let mut snap = BTreeMap::new();
        snap.insert(
            "flows/login.yaml".to_string(),
            b"appId: a\n---\n- runFlow: common/otp.yaml\n- addMedia:\n    - ../media/a.png\n"
                .to_vec(),
        );
        snap.insert(
            "flows/common/otp.yaml".to_string(),
            b"appId: a\n---\n- tapOn: OK\n".to_vec(),
        );
        snap.insert("media/a.png".to_string(), b"png".to_vec());
        snap.insert("flows/unrelated.yaml".to_string(), b"x".to_vec());
        let files = snapshot_subflow_files(&snap, "flows/login.yaml").expect("walk");
        let keys: Vec<&str> = files.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            ["flows/common/otp.yaml", "flows/login.yaml", "media/a.png"]
        );

        // A flow referenced without a YAML extension is still traversed.
        let mut snap = BTreeMap::new();
        snap.insert(
            "login.yaml".to_string(),
            b"appId: a\n---\n- runFlow: setup\n".to_vec(),
        );
        snap.insert(
            "setup".to_string(),
            b"appId: a\n---\n- runFlow: nested.yaml\n".to_vec(),
        );
        snap.insert(
            "nested.yaml".to_string(),
            b"appId: a\n---\n- tapOn: X\n".to_vec(),
        );
        let files = snapshot_subflow_files(&snap, "login.yaml").expect("walk");
        assert!(files.contains_key("nested.yaml"), "{files:?}");
    }

    #[test]
    fn screen_signature_ignores_empty_containers_and_geometry() {
        use crate::driver::UiRect;
        let node = |ty: &str, id: &str, label: &str| UiNode {
            element_type: ty.to_string(),
            identifier: id.to_string(),
            label: label.to_string(),
            ..UiNode::default()
        };
        let base = vec![
            node("Application", "", "Shop"),
            node("Other", "", ""),
            node("StaticText", "screen_catalog", "Catalog"),
            node("Button", "add_to_cart", "Add to cart"),
        ];
        // Tree: Application(0) > Other(1) > {Catalog(2), Add to cart(3)}.
        let mut base = base;
        for (i, n) in base.iter_mut().enumerate() {
            n.index = i;
            n.parent_index = match i {
                0 => None,
                1 => Some(0),
                _ => Some(1),
            };
        }
        let sig = |nodes: Vec<UiNode>| {
            screen_signature(&UiHierarchy {
                nodes,
                ..UiHierarchy::default()
            })
        };
        let reference = sig(base.clone());

        // A dismissed keyboard leaves empty windows behind after a relaunch.
        let mut relaunched = base.clone();
        let mut window = node("Window", "", "");
        window.index = 4;
        let mut other = node("Other", "", "");
        other.index = 5;
        other.parent_index = Some(4);
        relaunched.push(window);
        relaunched.push(other);
        assert_eq!(sig(relaunched), reference);

        // Moving an element, re-parenting it, or changing hittability changes the signature.
        let mut moved = base.clone();
        moved[2].frame = UiRect::new(1.0, 2.0, 3.0, 4.0);
        assert_ne!(sig(moved), reference);
        let mut reparented = base.clone();
        reparented[3].parent_index = Some(2);
        assert_ne!(sig(reparented), reference);

        // An unlabelled field is still compared through its placeholder.
        let mut field = node("TextField", "", "");
        field.index = 7;
        field.parent_index = Some(1);
        field.placeholder_value = Some("Email".to_string());
        let mut with_field = base.clone();
        with_field.push(field.clone());
        let with_placeholder = sig(with_field.clone());
        with_field[4].placeholder_value = None;
        assert_ne!(sig(with_field), with_placeholder);

        // Inserting an unlabelled wrapper between a labelled node and its parent changes the
        // direct-child structure, so it changes the signature.
        let mut wrapped = base.clone();
        let mut wrapper = node("Other", "", "");
        wrapper.index = 9;
        wrapper.parent_index = Some(1);
        wrapped[3].parent_index = Some(9);
        wrapped.insert(3, wrapper);
        assert_ne!(sig(wrapped), reference);
        let mut toggled_hit = base.clone();
        toggled_hit[3].hittable = !toggled_hit[3].hittable;
        assert_ne!(sig(toggled_hit), reference);

        // A different screen, label, or element type changes the signature.
        let mut other = base.clone();
        other[2].label = "Login".to_string();
        assert_ne!(sig(other), reference);
        let mut retyped = base.clone();
        retyped[3].element_type = "StaticText".to_string();
        assert_ne!(sig(retyped), reference);

        // Control state that selectors and assertions can read changes it too.
        let mut toggled = base.clone();
        toggled[3].checked = true;
        assert_ne!(sig(toggled), reference);
        let mut disabled = base.clone();
        disabled[3].enabled = false;
        assert_ne!(sig(disabled), reference);
        let mut typed = base.clone();
        typed[2].value = Some("qa@example.com".to_string());
        assert_ne!(sig(typed), reference);
        let mut focused = base.clone();
        focused[3].has_focus = true;
        assert_ne!(sig(focused), reference);
        let mut scrolled_away = base;
        scrolled_away[3].is_on_screen = false;
        assert_ne!(sig(scrolled_away), reference);
    }

    #[test]
    fn store_commit_lookup_invalidate_round_trip() {
        let tmp = std::env::temp_dir().join(format!("deja-ckpt-test-{}", unique_suffix()));
        let store = CheckpointStore::open(&tmp).expect("open");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| fs::metadata(p).expect("stat").permissions().mode() & 0o777;
            assert_eq!(mode(&tmp), 0o700, "the store must be owner-only");
            let staging = store.staging("perm").expect("staging");
            assert_eq!(mode(&staging), 0o700, "staging must be owner-only");
            CheckpointStore::discard(&staging);
            // An existing store with loose permissions is tightened on open.
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755)).expect("loosen");
            CheckpointStore::open(&tmp).expect("reopen");
            assert_eq!(mode(&tmp), 0o700);
        }
        assert_eq!(store.lookup("k1"), Lookup::Missing);
        let staging = store.staging("k1").expect("staging");
        fs::create_dir(staging.join(STATE_DIR)).expect("state");
        store
            .commit("k1", &staging, &ready_manifest("ios", "a", "h1"))
            .expect("commit");
        match store.lookup("k1") {
            Lookup::Ready { screen_hash, .. } => assert_eq!(screen_hash, "h1"),
            other => panic!("expected ready, got {other:?}"),
        }
        // A second publisher for the same key loses quietly and leaves no staging behind.
        let staging2 = store.staging("k1").expect("staging2");
        fs::create_dir(staging2.join(STATE_DIR)).expect("state2");
        store
            .commit("k1", &staging2, &ready_manifest("ios", "a", "h2"))
            .expect("commit2");
        assert!(!staging2.exists());
        assert!(store.invalidate("k1"));
        assert!(store.invalidate("k1"), "already gone");
        assert_eq!(store.lookup("k1"), Lookup::Missing);

        // A corrupt entry is replaced by the next publisher instead of blocking it.
        fs::create_dir_all(tmp.join("k3").join("junk")).expect("corrupt entry");
        let staging3 = store.staging("k3").expect("staging3");
        fs::create_dir(staging3.join(STATE_DIR)).expect("state3");
        store
            .commit("k3", &staging3, &ready_manifest("ios", "a", "h3"))
            .expect("commit over corrupt entry");
        assert!(matches!(store.lookup("k3"), Lookup::Ready { .. }));
        assert!(store.invalidate("k3"));
        store.mark_unverifiable("k2", "web", "a", "relaunch differs");
        assert_eq!(store.lookup("k2"), Lookup::Unverifiable);
        let leftovers: Vec<_> = fs::read_dir(&tmp)
            .expect("read")
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with('.'))
            .collect();
        assert!(leftovers.is_empty(), "leftovers: {leftovers:?}");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn sparse_screens_compare_elements_without_text() {
        use crate::driver::UiRect;
        let icon = |index: usize, x: f64| UiNode {
            element_type: "Button".to_string(),
            index,
            parent_index: Some(0),
            is_on_screen: true,
            enabled: true,
            frame: UiRect::new(x, 40.0, 48.0, 48.0),
            ..UiNode::default()
        };
        let app = UiNode {
            element_type: "Application".to_string(),
            label: "Shop".to_string(),
            is_on_screen: true,
            ..UiNode::default()
        };
        let sig = |nodes: &[UiNode]| {
            screen_signature(&UiHierarchy {
                nodes: nodes.to_vec(),
                ..UiHierarchy::default()
            })
        };
        let base = [app, icon(1, 0.0), icon(2, 80.0)];
        let reference = sig(&base);
        let changed = |change: fn(&mut UiNode)| {
            let mut nodes = base.clone();
            change(&mut nodes[2]);
            sig(&nodes)
        };
        assert_ne!(changed(|n| n.element_type = "Image".into()), reference);
        assert_ne!(changed(|n| n.enabled = false), reference);
        assert_ne!(changed(|n| n.selected = true), reference);
        assert_ne!(changed(|n| n.frame.x = 160.0), reference);
        assert_ne!(changed(|n| n.is_on_screen = false), reference);
        assert_eq!(changed(|n| n.frame.x = 81.0), reference, "within a bucket");
        assert_ne!(sig(&base[..2]), reference);

        // The same icon at the same place, but in another container.
        let in_row = |row: usize| {
            let mut nodes = vec![base[0].clone()];
            for index in 1..=2 {
                let mut container = icon(index, 0.0);
                container.element_type = "Other".to_string();
                nodes.push(container);
            }
            let mut button = icon(3, 0.0);
            button.parent_index = Some(row);
            nodes.push(button);
            sig(&nodes)
        };
        assert_ne!(in_row(1), in_row(2));

        // What a dismissed keyboard leaves behind still does not count.
        let mut with_window = base.to_vec();
        for (index, element_type) in [(3, "Window"), (4, "Other")] {
            let mut node = icon(index, 0.0);
            node.element_type = element_type.to_string();
            with_window.push(node);
        }
        assert_eq!(sig(&with_window), reference);

        // With enough labels, those alone decide.
        let mut labelled = base.to_vec();
        for index in 3..3 + SPARSE_LABELS {
            let mut node = icon(index, 0.0);
            node.label = format!("Item {index}");
            labelled.push(node);
        }
        let before = sig(&labelled);
        labelled[2].selected = true;
        assert_eq!(sig(&labelled), before);
    }

    struct TempStore {
        root: PathBuf,
        store: CheckpointStore,
    }

    impl TempStore {
        fn new(name: &str) -> Self {
            let root = std::env::temp_dir().join(format!("deja-ckpt-{name}-{}", unique_suffix()));
            let store = CheckpointStore::open(&root.join("checkpoints")).expect("open");
            Self { root, store }
        }

        fn dir(&self) -> &Path {
            &self.store.dir
        }

        /// Publishes a checkpoint of about `size` bytes that was last used `age` ago.
        fn publish(&self, key: &str, size: usize, age: Duration) {
            let staging = self.store.staging(key).expect("staging");
            fs::create_dir(staging.join(STATE_DIR)).expect("state");
            fs::write(staging.join(STATE_DIR).join("db"), vec![0; size]).expect("db");
            self.store
                .commit(key, &staging, &ready_manifest("ios", "a.b", "hash"))
                .expect("commit");
            set_age(&self.dir().join(key).join(MANIFEST_FILE), age);
        }

        fn keys(&self) -> Vec<String> {
            let entries = list_checkpoints(self.dir()).expect("list");
            entries.into_iter().map(|entry| entry.key).collect()
        }
    }

    impl Drop for TempStore {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn set_age(path: &Path, age: Duration) {
        fs::File::open(path)
            .and_then(|file| file.set_modified(SystemTime::now() - age))
            .expect("set age");
    }

    fn key(digit: char) -> String {
        digit.to_string().repeat(64)
    }

    const HOUR: Duration = Duration::from_secs(60 * 60);

    #[test]
    fn eviction_removes_unused_and_then_least_recently_used_checkpoints() {
        let temp = TempStore::new("lru");
        temp.publish(&key('a'), 10_000, HOUR * 24 * 8);
        temp.publish(&key('b'), 10_000, HOUR * 3);
        temp.publish(&key('c'), 10_000, HOUR * 2);
        temp.publish(&key('d'), 10_000, HOUR);
        assert_eq!(temp.keys(), [key('d'), key('c'), key('b'), key('a')]);

        // Using the oldest one that is still valid saves it.
        temp.store.touch(&key('b'));
        let limits = CheckpointLimits {
            max_bytes: 25_000,
            ..CheckpointLimits::default()
        };
        let report = prune_checkpoints(temp.dir(), PruneScope::Limits(limits)).expect("prune");
        assert_eq!(report.removed, [key('c'), key('a')]);
        assert_eq!((report.kept, report.failed), (2, 0));
        assert!(report.freed_bytes >= 20_000 && report.kept_bytes <= 25_000);
        assert_eq!(temp.keys(), [key('b'), key('d')]);

        // A run never evicts what it just published, even when that alone is too large.
        let none = CheckpointLimits {
            max_bytes: 0,
            ..limits
        };
        temp.store.evict(none, &key('d')).expect("evict");
        assert_eq!(temp.keys(), [key('d')]);
        prune_checkpoints(temp.dir(), PruneScope::All).expect("prune");
        assert!(temp.keys().is_empty());
    }

    #[test]
    fn eviction_cleans_leftovers_and_damaged_entries_but_nothing_else() {
        let temp = TempStore::new("orphans");
        temp.publish(&key('a'), 10, Duration::ZERO);
        let old = temp.store.staging("old").expect("staging");
        fs::write(old.join("x"), "x").expect("write");
        set_age(&old, HOUR * 2);
        let active = temp.store.staging("active").expect("staging");
        fs::create_dir(temp.dir().join(key('b'))).expect("damaged");
        fs::write(temp.dir().join("notes.txt"), "mine").expect("notes");

        let limits = PruneScope::Limits(CheckpointLimits::default());
        let report = prune_checkpoints(temp.dir(), limits).expect("prune");
        assert_eq!(report.removed, [key('b')]);
        assert_eq!(report.removed_leftovers, 1);
        assert!(!old.exists() && active.exists());

        prune_checkpoints(temp.dir(), PruneScope::All).expect("prune");
        let left: Vec<_> = fs::read_dir(temp.dir())
            .expect("read")
            .map(|item| item.expect("item").file_name())
            .collect();
        assert_eq!(left, ["notes.txt"]);

        let missing = temp.root.join("missing");
        assert_eq!(list_checkpoints(&missing), Ok(Vec::new()));
        assert_eq!(
            prune_checkpoints(&missing, PruneScope::All),
            Ok(PruneReport::default())
        );
        assert!(!missing.exists());
    }

    #[cfg(unix)]
    #[test]
    fn eviction_never_follows_symbolic_links() {
        use std::os::unix::fs::symlink;
        let temp = TempStore::new("links");
        let outside = temp.root.join("outside");
        fs::create_dir(&outside).expect("outside");
        fs::write(outside.join("precious"), vec![0; 50_000]).expect("precious");

        temp.publish(&key('a'), 10, Duration::ZERO);
        symlink(
            &outside,
            temp.dir().join(key('a')).join(STATE_DIR).join("l"),
        )
        .expect("link");
        symlink(&outside, temp.dir().join(key('b'))).expect("link");
        symlink(&outside, temp.dir().join(".tmp-x")).expect("link");
        let entries = list_checkpoints(temp.dir()).expect("list");
        assert!(entries.iter().all(|entry| entry.size_bytes < 10_000));

        let report = prune_checkpoints(temp.dir(), PruneScope::All).expect("prune");
        assert_eq!((report.removed.len(), report.removed_leftovers), (2, 1));
        assert_eq!(report.failed, 0);
        assert!(outside.join("precious").exists());

        let linked = temp.root.join("linked");
        symlink(&outside, &linked).expect("link");
        assert!(prune_checkpoints(&linked, PruneScope::All).is_err());
        assert!(list_checkpoints(&linked).is_err());
    }
}
