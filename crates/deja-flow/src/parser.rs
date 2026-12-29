//! `maestro/v1` YAML flow parser built on `deja_core::parse_yaml_documents_located`.
//!
//! Enforces strict fail-closed rejection of unsupported AI/recording/reference-image commands and
//! unknown commands so unsupported flows never silently succeed.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;

use deja_core::{
    CoreError, FlowClosure, FlowReferenceKind, LaunchArgumentValue, YamlCursor, YamlValue,
    js_number_to_string, parse_yaml_documents, parse_yaml_documents_located, trim_es_whitespace,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::data::FlowData;
use crate::driver::{DeviceOrientation, GeoPoint};
use deja_core::screenshot_file_path;

use crate::executor::{EnvSnapshot, EnvStack};
use crate::selector::{PointSpec, Selector, SelectorError};
use crate::template::strip_wrapper;
use crate::traits::Trait;
use crate::workspace_config::WorkspaceHooks;

/// Maximum AST nesting depth for inline control-flow blocks (`runFlow`/`repeat`/`retry`).
const MAX_PARSE_DEPTH: usize = 64;

/// Default character count erased by bare `eraseText` in Maestro.
pub const DEFAULT_ERASE_TEXT_CHARS: u32 = 50;

/// Default timeout for `scrollUntilVisible` in milliseconds.
pub const DEFAULT_SCROLL_TIMEOUT_MS: u64 = 20_000;

/// Default scroll speed (`1..=100`) for `scrollUntilVisible`.
pub const DEFAULT_SCROLL_SPEED: u8 = 40;

/// Default visibility percentage (`1..=100`) for `scrollUntilVisible`.
pub const DEFAULT_VISIBILITY_PERCENTAGE: u8 = 100;

/// Default swipe duration in milliseconds.
pub const DEFAULT_SWIPE_DURATION_MS: u64 = 400;

/// Default timeout for `extendedWaitUntil` in milliseconds.
pub const DEFAULT_EXTENDED_WAIT_TIMEOUT_MS: u64 = 5_000;

/// Default `length` of `inputRandomText` and `inputRandomNumber`.
pub const DEFAULT_RANDOM_LENGTH: u32 = 8;

/// Longest `length` of `inputRandomText` and `inputRandomNumber`.
pub const MAX_RANDOM_LENGTH: u32 = 4_096;

/// Default speed of `travel`: 4 m/s, like Maestro.
pub const DEFAULT_TRAVEL_SPEED_KMH: f64 = 14.4;

/// Share of pixels, in percent, that may differ in `assertScreenshot`. Maestro's default is a match of 95%.
pub const DEFAULT_MAX_DIFF_PERCENT: f64 = 5.0;

/// Commands explicitly rejected by the native Rust interpreter (fail closed).
const EXPLICIT_UNSUPPORTED_COMMANDS: &[(&str, &str)] = &[
    (
        "assertWithAI",
        "AI assertions via `assertWithAI` are not supported",
    ),
    (
        "assertNoDefectsWithAi",
        "AI visual defect assertions via `assertNoDefectsWithAi` are not supported",
    ),
    (
        "startRecording",
        "video recording via `startRecording` is not supported",
    ),
    (
        "stopRecording",
        "video recording via `stopRecording` is not supported",
    ),
];

/// Errors emitted while parsing a `maestro/v1` YAML flow.
#[derive(Debug, Error)]
pub enum FlowParseError {
    #[error(transparent)]
    Yaml(#[from] CoreError),

    #[error("flow contains {0} YAML documents (at most 2 are allowed: optional header + commands)")]
    TooManyDocuments(usize),

    #[error("invalid flow structure: {0}")]
    InvalidStructure(String),

    #[error("invalid `{command}` step: {detail}")]
    InvalidStep { command: String, detail: String },

    #[error("unsupported Maestro command `{command}`: {reason}")]
    UnsupportedCommand { command: String, reason: String },

    #[error(transparent)]
    Selector(#[from] SelectorError),
}

/// Scroll or swipe direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum ScrollDirection {
    Down,
    Up,
    Left,
    Right,
}

impl ScrollDirection {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Down => "down",
            Self::Up => "up",
            Self::Left => "left",
            Self::Right => "right",
        }
    }

    fn parse(raw: &str, command: &str) -> Result<Self, FlowParseError> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "DOWN" => Ok(Self::Down),
            "UP" => Ok(Self::Up),
            "LEFT" => Ok(Self::Left),
            "RIGHT" => Ok(Self::Right),
            other => Err(FlowParseError::InvalidStep {
                command: command.to_string(),
                detail: format!("invalid direction `{other}` (expected DOWN, UP, LEFT, or RIGHT)"),
            }),
        }
    }
}

/// Optional YAML front-matter header (document 1 of a 2-document `maestro/v1` flow).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FlowHeader {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub on_flow_start: Vec<FlowStep>,
    /// Runs only after a failure, before `on_flow_complete`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub on_flow_failure: Vec<FlowStep>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub on_flow_complete: Vec<FlowStep>,
    /// `data` or `matrix`: the variables that `deja test` runs the flow with, once for each row. Not
    /// serialized, because it is not part of what one run does.
    #[serde(skip)]
    pub data: Option<FlowData>,
}

/// Parsed `maestro/v1` flow ready for execution by [`crate::executor::FlowExecutor`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParsedFlow {
    pub header: FlowHeader,
    pub steps: Vec<FlowStep>,
    /// Source lines parallel to the steps. Kept out of [`FlowStep`] and never serialized, so
    /// moving a step to another line cannot change a checkpoint key.
    #[serde(skip)]
    pub lines: FlowLines,
}

/// Source line of one step, and of the steps in its inline `commands` block.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StepLines {
    /// 1-based line, or `None` when the step arrived through a `<<` merge or is synthetic.
    pub line: Option<u32>,
    pub children: Vec<StepLines>,
}

/// Source lines of every step in a [`ParsedFlow`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FlowLines {
    pub on_flow_start: Vec<StepLines>,
    pub on_flow_failure: Vec<StepLines>,
    pub on_flow_complete: Vec<StepLines>,
    pub steps: Vec<StepLines>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LaunchAppStep {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
    pub clear_state: bool,
    pub clear_keychain: bool,
    pub stop_app: bool,
    /// `None` when omitted in YAML (preserving platform default permissions, e.g. Maestro's
    /// `all: allow` on iOS); `Some(empty)` when explicitly written as `permissions: {}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub arguments: BTreeMap<String, LaunchArgumentValue>,
}

impl Default for LaunchAppStep {
    fn default() -> Self {
        Self {
            app_id: None,
            clear_state: false,
            clear_keychain: false,
            stop_app: true,
            permissions: None,
            arguments: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppTargetStep {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenLinkStep {
    pub link: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_verify: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddMediaStep {
    pub files: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TapStep {
    pub selector: Selector,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InputTextStep {
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EraseTextStep {
    pub characters_to_erase: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PressKeyStep {
    pub key: String,
    #[serde(default)]
    pub modifiers: Vec<String>,
    pub count: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScrollUntilVisibleStep {
    pub element: Selector,
    pub direction: ScrollDirection,
    pub timeout_ms: u64,
    pub speed: u8,
    pub visibility_percentage: u8,
    pub center_element: bool,
    /// Go on with the next step if the element does not show up.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub optional: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SwipeStep {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direction: Option<ScrollDirection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<PointSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<PointSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<Selector>,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WaitForAnimationToEndStep {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TakeScreenshotStep {
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssertVisibleStep {
    pub selector: Selector,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssertNotVisibleStep {
    pub selector: Selector,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtendedWaitUntilStep {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visible: Option<Selector>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_visible: Option<Selector>,
    pub timeout_ms: u64,
    /// Go on with the next step if the wait times out.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub optional: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// `label` and `optional`, which the script, clipboard, and device commands share.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StepOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// A failure of the step is ignored, unless it means that the flow cannot run properly.
    #[serde(default)]
    pub optional: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvalScriptStep {
    /// JavaScript, without a `${...}` around it.
    pub script: String,
    #[serde(default)]
    pub options: StepOptions,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunScriptStep {
    /// Path relative to the flow file.
    pub file: String,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<Condition>,
    #[serde(default)]
    pub options: StepOptions,
}

/// How much a screenshot may differ. The text is a number, or has `${...}` that becomes one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ScreenshotThreshold {
    /// `thresholdPercentage`, as in Maestro: how much of the picture has to match.
    Match(String),
    /// `maxDiffPercent`: how much of it may differ.
    MaxDiff(String),
}

impl ScreenshotThreshold {
    pub(crate) fn text(&self) -> &str {
        match self {
            Self::Match(text) | Self::MaxDiff(text) => text,
        }
    }

    /// The share of pixels that may differ, once `text` has no expressions left.
    pub(crate) fn max_diff_percent(&self, text: &str) -> Result<f64, String> {
        let name = match self {
            Self::Match(_) => "thresholdPercentage",
            Self::MaxDiff(_) => "maxDiffPercent",
        };
        let percent = text
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|percent| (0.0..=100.0).contains(percent))
            .ok_or_else(|| format!("`{name}` must be a number from 0 to 100"))?;
        Ok(match self {
            Self::Match(_) => crate::visual_diff::remaining_percent(percent),
            Self::MaxDiff(_) => percent,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssertScreenshotStep {
    /// The baseline, relative to the flow file, with its `.png`.
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold: Option<ScreenshotThreshold>,
    #[serde(default)]
    pub options: StepOptions,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssertTrueStep {
    /// JavaScript, without a `${...}` around it.
    pub condition: String,
    #[serde(default)]
    pub options: StepOptions,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CopyTextFromStep {
    pub selector: Selector,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetClipboardStep {
    pub text: String,
    #[serde(default)]
    pub options: StepOptions,
}

/// What an `inputRandom*` command types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RandomInput {
    Text { length: u32 },
    Number { length: u32 },
    Email,
    PersonName,
    CityName,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InputRandomStep {
    pub input: RandomInput,
    #[serde(default)]
    pub options: StepOptions,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetLocationStep {
    pub latitude: String,
    pub longitude: String,
    #[serde(default)]
    pub options: StepOptions,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetOrientationStep {
    /// Name of a [`DeviceOrientation`], or text with `${...}`.
    pub orientation: String,
    #[serde(default)]
    pub options: StepOptions,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenBrowserStep {
    pub url: String,
    #[serde(default)]
    pub options: StepOptions,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TravelStep {
    /// `latitude,longitude`
    pub points: Vec<String>,
    pub speed_kmh: f64,
    #[serde(default)]
    pub options: StepOptions,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AirplaneModeStep {
    /// `None` switches to the other state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub options: StepOptions,
}

/// Declarative guard condition for `runFlow.when`, `runScript.when`, and `repeat.while`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Condition {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visible: Option<Selector>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_visible: Option<Selector>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    /// The JavaScript of a `true:` condition, without a `${...}` around it.
    #[serde(default, rename = "true", skip_serializing_if = "Option::is_none")]
    pub script: Option<String>,
}

/// Subflow body referenced by `runFlow` or `retry`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "camelCase")]
pub enum RunFlowTarget {
    File(String),
    Commands(Vec<FlowStep>),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunFlowStep {
    pub target: RunFlowTarget,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<Condition>,
    #[serde(default)]
    pub optional: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepeatStep {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub times: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub while_cond: Option<Condition>,
    pub commands: Vec<FlowStep>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RetryStep {
    pub max_retries: u32,
    pub target: RunFlowTarget,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Every supported `maestro/v1` flow step.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "command", content = "params", rename_all = "camelCase")]
pub enum FlowStep {
    // Lifecycle
    LaunchApp(LaunchAppStep),
    StopApp(AppTargetStep),
    KillApp(AppTargetStep),
    ClearState(AppTargetStep),
    ClearKeychain,
    OpenLink(OpenLinkStep),
    AddMedia(AddMediaStep),
    // UI actions
    TapOn(TapStep),
    LongPressOn(TapStep),
    DoubleTapOn(TapStep),
    InputText(InputTextStep),
    EraseText(EraseTextStep),
    PressKey(PressKeyStep),
    HideKeyboard,
    Scroll,
    ScrollUntilVisible(ScrollUntilVisibleStep),
    Swipe(SwipeStep),
    WaitForAnimationToEnd(WaitForAnimationToEndStep),
    TakeScreenshot(TakeScreenshotStep),
    Back,
    // Assertions / waits
    AssertVisible(AssertVisibleStep),
    AssertNotVisible(AssertNotVisibleStep),
    ExtendedWaitUntil(ExtendedWaitUntilStep),
    AssertTrue(AssertTrueStep),
    AssertScreenshot(AssertScreenshotStep),
    // Scripts
    EvalScript(EvalScriptStep),
    RunScript(RunScriptStep),
    // Clipboard and generated input
    CopyTextFrom(CopyTextFromStep),
    SetClipboard(SetClipboardStep),
    PasteText(StepOptions),
    InputRandom(InputRandomStep),
    // Device
    SetLocation(SetLocationStep),
    SetOrientation(SetOrientationStep),
    OpenBrowser(OpenBrowserStep),
    Travel(TravelStep),
    AirplaneMode(AirplaneModeStep),
    // Control flow
    RunFlow(RunFlowStep),
    Repeat(RepeatStep),
    Retry(RetryStep),
}

impl FlowStep {
    /// Canonical `maestro/v1` command name for telemetry and classification.
    pub const fn command_name(&self) -> &'static str {
        match self {
            Self::LaunchApp(_) => "launchApp",
            Self::StopApp(_) => "stopApp",
            Self::KillApp(_) => "killApp",
            Self::ClearState(_) => "clearState",
            Self::ClearKeychain => "clearKeychain",
            Self::OpenLink(_) => "openLink",
            Self::AddMedia(_) => "addMedia",
            Self::TapOn(_) => "tapOn",
            Self::LongPressOn(_) => "longPressOn",
            Self::DoubleTapOn(_) => "doubleTapOn",
            Self::InputText(_) => "inputText",
            Self::EraseText(_) => "eraseText",
            Self::PressKey(_) => "pressKey",
            Self::HideKeyboard => "hideKeyboard",
            Self::Scroll => "scroll",
            Self::ScrollUntilVisible(_) => "scrollUntilVisible",
            Self::Swipe(_) => "swipe",
            Self::WaitForAnimationToEnd(_) => "waitForAnimationToEnd",
            Self::TakeScreenshot(_) => "takeScreenshot",
            Self::Back => "back",
            Self::AssertVisible(_) => "assertVisible",
            Self::AssertNotVisible(_) => "assertNotVisible",
            Self::ExtendedWaitUntil(_) => "extendedWaitUntil",
            Self::AssertTrue(_) => "assertTrue",
            Self::AssertScreenshot(_) => "assertScreenshot",
            Self::EvalScript(_) => "evalScript",
            Self::RunScript(_) => "runScript",
            Self::CopyTextFrom(_) => "copyTextFrom",
            Self::SetClipboard(_) => "setClipboard",
            Self::PasteText(_) => "pasteText",
            Self::InputRandom(s) => match s.input {
                RandomInput::Text { .. } => "inputRandomText",
                RandomInput::Number { .. } => "inputRandomNumber",
                RandomInput::Email => "inputRandomEmail",
                RandomInput::PersonName => "inputRandomPersonName",
                RandomInput::CityName => "inputRandomCityName",
            },
            Self::SetLocation(_) => "setLocation",
            Self::SetOrientation(_) => "setOrientation",
            Self::OpenBrowser(_) => "openBrowser",
            Self::Travel(_) => "travel",
            Self::AirplaneMode(s) => match s.enabled {
                Some(_) => "setAirplaneMode",
                None => "toggleAirplaneMode",
            },
            Self::RunFlow(_) => "runFlow",
            Self::Repeat(_) => "repeat",
            Self::Retry(_) => "retry",
        }
    }

    /// Whether ordinary failures of this step are ignored. Other commands with `optional`, such as
    /// `tapOn`, handle it themselves.
    pub(crate) fn is_optional(&self) -> bool {
        match self {
            Self::ScrollUntilVisible(s) => s.optional || s.element.optional,
            Self::ExtendedWaitUntil(s) => s.optional,
            Self::AssertTrue(s) => s.options.optional,
            Self::AssertScreenshot(s) => s.options.optional,
            Self::EvalScript(s) => s.options.optional,
            Self::RunScript(s) => s.options.optional,
            Self::CopyTextFrom(s) => s.selector.optional,
            Self::SetClipboard(s) => s.options.optional,
            Self::PasteText(options) => options.optional,
            Self::InputRandom(s) => s.options.optional,
            Self::SetLocation(s) => s.options.optional,
            Self::SetOrientation(s) => s.options.optional,
            Self::OpenBrowser(s) => s.options.optional,
            Self::Travel(s) => s.options.optional,
            Self::AirplaneMode(s) => s.options.optional,
            _ => false,
        }
    }

    /// The selectors that the step itself looks for, without those of the steps inside it.
    pub(crate) fn selectors(&self) -> Vec<&Selector> {
        fn of_condition(condition: &Option<Condition>) -> Vec<&Selector> {
            condition
                .iter()
                .flat_map(|condition| condition.visible.iter().chain(&condition.not_visible))
                .collect()
        }
        match self {
            Self::TapOn(s) | Self::LongPressOn(s) | Self::DoubleTapOn(s) => vec![&s.selector],
            Self::ScrollUntilVisible(s) => vec![&s.element],
            Self::Swipe(s) => s.from.iter().collect(),
            Self::AssertVisible(s) => vec![&s.selector],
            Self::AssertNotVisible(s) => vec![&s.selector],
            Self::ExtendedWaitUntil(s) => s.visible.iter().chain(&s.not_visible).collect(),
            Self::CopyTextFrom(s) => vec![&s.selector],
            Self::RunFlow(s) => of_condition(&s.when),
            Self::RunScript(s) => of_condition(&s.when),
            Self::Repeat(s) => of_condition(&s.while_cond),
            _ => Vec::new(),
        }
    }

    /// Concise human-readable description used in failure diagnostics and reports.
    pub fn display_label(&self) -> String {
        match self {
            Self::LaunchApp(s) => match &s.app_id {
                Some(id) => format!("Launch app \"{id}\""),
                None => "Launch app".to_string(),
            },
            Self::StopApp(s) => match &s.app_id {
                Some(id) => format!("Stop app \"{id}\""),
                None => "Stop app".to_string(),
            },
            Self::KillApp(s) => match &s.app_id {
                Some(id) => format!("Kill app \"{id}\""),
                None => "Kill app".to_string(),
            },
            Self::ClearState(s) => match &s.app_id {
                Some(id) => format!("Clear state \"{id}\""),
                None => "Clear state".to_string(),
            },
            Self::ClearKeychain => "Clear keychain".to_string(),
            Self::OpenLink(s) => format!("Open link \"{}\"", s.link),
            Self::AddMedia(s) => format!("Add media ({} file(s))", s.files.len()),
            Self::TapOn(s) => s
                .label
                .clone()
                .unwrap_or_else(|| format!("Tap on {}", s.selector.describe())),
            Self::LongPressOn(s) => s
                .label
                .clone()
                .unwrap_or_else(|| format!("Long press on {}", s.selector.describe())),
            Self::DoubleTapOn(s) => s
                .label
                .clone()
                .unwrap_or_else(|| format!("Double tap on {}", s.selector.describe())),
            Self::InputText(_) => "Input text".to_string(),
            Self::EraseText(s) => format!("Erase {} character(s)", s.characters_to_erase),
            Self::PressKey(s) => format!("Press key \"{}\"", s.key),
            Self::HideKeyboard => "Hide keyboard".to_string(),
            Self::Scroll => "Scroll".to_string(),
            Self::ScrollUntilVisible(s) => s
                .label
                .clone()
                .unwrap_or_else(|| format!("Scroll until visible {}", s.element.describe())),
            Self::Swipe(s) => s.label.clone().unwrap_or_else(|| "Swipe".to_string()),
            Self::WaitForAnimationToEnd(_) => "Wait for animation to end".to_string(),
            // An expression may itself end in `.png`, so only a literal path gets its file name here.
            Self::TakeScreenshot(s) if s.path.contains("${") => {
                format!("Take screenshot \"{}\"", s.path)
            }
            Self::TakeScreenshot(s) => {
                format!("Take screenshot \"{}\"", screenshot_file_path(&s.path))
            }
            Self::Back => "Back".to_string(),
            Self::AssertVisible(s) => s
                .label
                .clone()
                .unwrap_or_else(|| format!("Assert that {} is visible", s.selector.describe())),
            Self::AssertNotVisible(s) => s
                .label
                .clone()
                .unwrap_or_else(|| format!("Assert that {} is not visible", s.selector.describe())),
            Self::ExtendedWaitUntil(s) => s.label.clone().unwrap_or_else(|| {
                if let Some(ref v) = s.visible {
                    format!("Extended wait until {} is visible", v.describe())
                } else if let Some(ref nv) = s.not_visible {
                    format!("Extended wait until {} is not visible", nv.describe())
                } else {
                    "Extended wait until".to_string()
                }
            }),
            Self::AssertTrue(s) => s
                .options
                .label_or(|| format!("Assert that {} is true", shorten(&s.condition))),
            Self::AssertScreenshot(s) => s
                .options
                .label_or(|| format!("Assert that the screen matches \"{}\"", s.path)),
            Self::EvalScript(s) => s.options.label_or(|| "Run inline script".to_string()),
            Self::RunScript(s) => s.options.label_or(|| format!("Run script \"{}\"", s.file)),
            Self::CopyTextFrom(s) => s
                .label
                .clone()
                .unwrap_or_else(|| format!("Copy text from {}", s.selector.describe())),
            Self::SetClipboard(s) => s.options.label_or(|| "Set clipboard".to_string()),
            Self::PasteText(options) => options.label_or(|| "Paste text".to_string()),
            Self::InputRandom(s) => s.options.label_or(|| {
                match s.input {
                    RandomInput::Text { .. } => "Input random text",
                    RandomInput::Number { .. } => "Input random number",
                    RandomInput::Email => "Input random email address",
                    RandomInput::PersonName => "Input random person name",
                    RandomInput::CityName => "Input random city name",
                }
                .to_string()
            }),
            Self::SetLocation(s) => s
                .options
                .label_or(|| format!("Set location to {}, {}", s.latitude, s.longitude)),
            Self::SetOrientation(s) => s
                .options
                .label_or(|| format!("Set orientation to {}", s.orientation)),
            Self::OpenBrowser(s) => s
                .options
                .label_or(|| format!("Open \"{}\" in the browser", s.url)),
            Self::Travel(s) => s
                .options
                .label_or(|| format!("Travel along {} point(s)", s.points.len())),
            Self::AirplaneMode(s) => s.options.label_or(|| {
                match s.enabled {
                    Some(true) => "Turn airplane mode on",
                    Some(false) => "Turn airplane mode off",
                    None => "Toggle airplane mode",
                }
                .to_string()
            }),
            Self::RunFlow(s) => s.label.clone().unwrap_or_else(|| match &s.target {
                RunFlowTarget::File(path) => format!("Run flow \"{path}\""),
                RunFlowTarget::Commands(_) => "Run inline flow".to_string(),
            }),
            Self::Repeat(s) => s.label.clone().unwrap_or_else(|| "Repeat".to_string()),
            Self::Retry(s) => s.label.clone().unwrap_or_else(|| match &s.target {
                RunFlowTarget::File(path) => format!("Retry flow \"{path}\""),
                RunFlowTarget::Commands(_) => "Retry inline commands".to_string(),
            }),
        }
    }
}

impl StepOptions {
    fn label_or(&self, default: impl FnOnce() -> String) -> String {
        self.label.clone().unwrap_or_else(default)
    }
}

/// The first line of a script, for labels.
fn shorten(script: &str) -> String {
    const MAX_CHARS: usize = 120;
    let line = script.trim().lines().next().unwrap_or_default();
    let mut short: String = line.chars().take(MAX_CHARS).collect();
    if short.len() < script.trim().len() {
        short.push('…');
    }
    short
}

/// Parses a `maestro/v1` YAML flow document stream (1-doc commands or 2-doc header + commands).
pub fn parse_flow(yaml: &str) -> Result<ParsedFlow, FlowParseError> {
    parse_documents(yaml, true)
}

/// Parses the hooks of a workspace `config.yaml` like those of a flow header. `data` and `matrix` mean
/// nothing there, so they can hold anything.
pub(crate) fn parse_workspace_hooks(config: &str) -> Result<ParsedFlow, FlowParseError> {
    // With an empty command list, the config is a flow whose header has the hooks.
    parse_documents(&format!("{config}\n---\n[]\n"), false)
}

fn parse_documents(yaml: &str, has_rows: bool) -> Result<ParsedFlow, FlowParseError> {
    let docs = parse_yaml_documents_located(yaml)?;
    let mut flow = match docs.as_slice() {
        [] => Ok(ParsedFlow::default()),
        [doc] => match &doc.value {
            YamlValue::Null => Ok(ParsedFlow::default()),
            YamlValue::Seq(items) => Ok(ParsedFlow {
                steps: parse_steps(items, 0)?,
                ..ParsedFlow::default()
            }),
            _ => Err(FlowParseError::InvalidStructure(
                "single-document flow must be a sequence of commands".to_string(),
            )),
        },
        [header_doc, commands_doc] => {
            let header = match &header_doc.value {
                YamlValue::Null => FlowHeader::default(),
                YamlValue::Map(entries) => parse_header(entries, has_rows)?,
                _ => {
                    return Err(FlowParseError::InvalidStructure(
                        "flow header document must be a YAML mapping".to_string(),
                    ));
                }
            };
            let steps = match &commands_doc.value {
                YamlValue::Null => Vec::new(),
                YamlValue::Seq(items) => parse_steps(items, 0)?,
                _ => {
                    return Err(FlowParseError::InvalidStructure(
                        "flow commands document must be a YAML sequence or null".to_string(),
                    ));
                }
            };
            Ok(ParsedFlow {
                header,
                steps,
                ..ParsedFlow::default()
            })
        }
        many => Err(FlowParseError::TooManyDocuments(many.len())),
    }?;

    let header = match docs.as_slice() {
        [header, _] => Some(header.cursor()),
        _ => None,
    };
    let hook = |key: &str| header.and_then(|h| h.get(key));
    flow.lines = FlowLines {
        on_flow_start: locate_steps(&flow.header.on_flow_start, hook("onFlowStart")),
        on_flow_failure: locate_steps(&flow.header.on_flow_failure, hook("onFlowFailure")),
        on_flow_complete: locate_steps(&flow.header.on_flow_complete, hook("onFlowComplete")),
        steps: locate_steps(&flow.steps, docs.last().map(|doc| doc.cursor())),
    };
    Ok(flow)
}

/// Builds the line table for `steps`, which were parsed one-to-one from the sequence at `seq`.
fn locate_steps(steps: &[FlowStep], seq: Option<YamlCursor<'_>>) -> Vec<StepLines> {
    steps
        .iter()
        .enumerate()
        .map(|(i, step)| StepLines {
            line: seq.and_then(|s| s.item_line(i)),
            children: inline_commands(step).map_or_else(Vec::new, |commands| {
                let block = seq
                    .and_then(|s| s.item(i))
                    .and_then(|s| s.get(step.command_name()))
                    .and_then(|s| s.get("commands"));
                locate_steps(commands, block)
            }),
        })
        .collect()
}

fn inline_commands(step: &FlowStep) -> Option<&[FlowStep]> {
    match step {
        FlowStep::RunFlow(RunFlowStep {
            target: RunFlowTarget::Commands(commands),
            ..
        })
        | FlowStep::Retry(RetryStep {
            target: RunFlowTarget::Commands(commands),
            ..
        })
        | FlowStep::Repeat(RepeatStep { commands, .. }) => Some(commands),
        _ => None,
    }
}

fn parse_header(
    entries: &[(String, YamlValue)],
    has_rows: bool,
) -> Result<FlowHeader, FlowParseError> {
    let mut header = FlowHeader::default();
    if has_rows {
        header.data = FlowData::from_header(entries)
            .map_err(|err| FlowParseError::InvalidStructure(err.to_string()))?;
    }
    for (key, value) in entries {
        match key.as_str() {
            "appId" => {
                header.app_id = optional_non_empty_string(value, "header.appId")?;
            }
            "url" => {
                header.url = optional_non_empty_string(value, "header.url")?;
            }
            "name" => {
                header.name = optional_non_empty_string(value, "header.name")?;
            }
            "tags" => {
                header.tags = parse_string_list(value, "header.tags")?;
            }
            "env" => {
                header.env = parse_env_map(value, "header.env")?;
            }
            "onFlowStart" => {
                header.on_flow_start = parse_hook_steps(value, "onFlowStart")?;
            }
            "onFlowFailure" => {
                header.on_flow_failure = parse_hook_steps(value, "onFlowFailure")?;
            }
            "onFlowComplete" => {
                header.on_flow_complete = parse_hook_steps(value, "onFlowComplete")?;
            }
            _ => {
                // Ignore benign metadata fields while strictly checking commands/hooks.
            }
        }
    }
    Ok(header)
}

fn parse_hook_steps(value: &YamlValue, hook_name: &str) -> Result<Vec<FlowStep>, FlowParseError> {
    match value {
        YamlValue::Null => Ok(Vec::new()),
        YamlValue::Seq(items) => parse_steps(items, 1),
        _ => Err(FlowParseError::InvalidStructure(format!(
            "`{hook_name}` must be a sequence of commands"
        ))),
    }
}

fn parse_steps(items: &[YamlValue], depth: usize) -> Result<Vec<FlowStep>, FlowParseError> {
    if depth > MAX_PARSE_DEPTH {
        return Err(FlowParseError::InvalidStructure(format!(
            "command nesting exceeds maximum depth of {MAX_PARSE_DEPTH}"
        )));
    }
    let mut steps = Vec::with_capacity(items.len());
    for item in items {
        steps.push(parse_step(item, depth)?);
    }
    Ok(steps)
}

fn check_explicit_unsupported(command: &str) -> Result<(), FlowParseError> {
    for &(name, reason) in EXPLICIT_UNSUPPORTED_COMMANDS {
        if command == name {
            return Err(FlowParseError::UnsupportedCommand {
                command: command.to_string(),
                reason: reason.to_string(),
            });
        }
    }
    Ok(())
}

fn parse_step(value: &YamlValue, depth: usize) -> Result<FlowStep, FlowParseError> {
    match value {
        YamlValue::String(cmd) => {
            check_explicit_unsupported(cmd)?;
            match cmd.as_str() {
                "launchApp" => Ok(FlowStep::LaunchApp(LaunchAppStep::default())),
                "stopApp" => Ok(FlowStep::StopApp(AppTargetStep::default())),
                "killApp" => Ok(FlowStep::KillApp(AppTargetStep::default())),
                "clearState" => Ok(FlowStep::ClearState(AppTargetStep::default())),
                "clearKeychain" => Ok(FlowStep::ClearKeychain),
                "eraseText" => Ok(FlowStep::EraseText(EraseTextStep {
                    characters_to_erase: DEFAULT_ERASE_TEXT_CHARS,
                })),
                "hideKeyboard" => Ok(FlowStep::HideKeyboard),
                "scroll" => Ok(FlowStep::Scroll),
                "waitForAnimationToEnd" => Ok(FlowStep::WaitForAnimationToEnd(
                    WaitForAnimationToEndStep::default(),
                )),
                "back" => Ok(FlowStep::Back),
                "pasteText"
                | "inputRandomText"
                | "inputRandomNumber"
                | "inputRandomEmail"
                | "inputRandomPersonName"
                | "inputRandomCityName"
                | "toggleAirplaneMode" => parse_extended_command(cmd, &YamlValue::Null),
                other => Err(FlowParseError::UnsupportedCommand {
                    command: other.to_string(),
                    reason: format!("unknown or bare command `{other}` is not supported"),
                }),
            }
        }
        YamlValue::Map(entries) => {
            if entries.len() != 1 {
                return Err(FlowParseError::InvalidStructure(format!(
                    "each flow step mapping must contain exactly 1 command key, found {}",
                    entries.len()
                )));
            }
            let (command, payload) = &entries[0];
            check_explicit_unsupported(command)?;
            match command.as_str() {
                "launchApp" => Ok(FlowStep::LaunchApp(parse_launch_app(payload)?)),
                "stopApp" => Ok(FlowStep::StopApp(parse_app_target(payload, "stopApp")?)),
                "killApp" => Ok(FlowStep::KillApp(parse_app_target(payload, "killApp")?)),
                "clearState" => Ok(FlowStep::ClearState(parse_app_target(
                    payload,
                    "clearState",
                )?)),
                "clearKeychain" => {
                    ensure_null_or_empty_map(payload, "clearKeychain")?;
                    Ok(FlowStep::ClearKeychain)
                }
                "openLink" => Ok(FlowStep::OpenLink(parse_open_link(payload)?)),
                "addMedia" => Ok(FlowStep::AddMedia(parse_add_media(payload)?)),
                "tapOn" => Ok(FlowStep::TapOn(parse_tap_step(payload, "tapOn", false)?)),
                "longPressOn" => Ok(FlowStep::LongPressOn(parse_tap_step(
                    payload,
                    "longPressOn",
                    true,
                )?)),
                "doubleTapOn" => Ok(FlowStep::DoubleTapOn(parse_tap_step(
                    payload,
                    "doubleTapOn",
                    false,
                )?)),
                "inputText" => Ok(FlowStep::InputText(parse_input_text(payload)?)),
                "eraseText" => Ok(FlowStep::EraseText(parse_erase_text(payload)?)),
                "pressKey" => Ok(FlowStep::PressKey(parse_press_key(payload)?)),
                "hideKeyboard" => {
                    ensure_null_or_empty_map(payload, "hideKeyboard")?;
                    Ok(FlowStep::HideKeyboard)
                }
                "scroll" => {
                    ensure_null_or_empty_map(payload, "scroll")?;
                    Ok(FlowStep::Scroll)
                }
                "scrollUntilVisible" => Ok(FlowStep::ScrollUntilVisible(
                    parse_scroll_until_visible(payload)?,
                )),
                "swipe" => Ok(FlowStep::Swipe(parse_swipe(payload)?)),
                "waitForAnimationToEnd" => Ok(FlowStep::WaitForAnimationToEnd(
                    parse_wait_animation(payload)?,
                )),
                "takeScreenshot" => Ok(FlowStep::TakeScreenshot(parse_take_screenshot(payload)?)),
                "back" => {
                    ensure_null_or_empty_map(payload, "back")?;
                    Ok(FlowStep::Back)
                }
                "assertVisible" => Ok(FlowStep::AssertVisible(parse_assert_visible(payload)?)),
                "assertNotVisible" => Ok(FlowStep::AssertNotVisible(parse_assert_not_visible(
                    payload,
                )?)),
                "extendedWaitUntil" => {
                    Ok(FlowStep::ExtendedWaitUntil(parse_extended_wait(payload)?))
                }
                "assertTrue"
                | "assertScreenshot"
                | "evalScript"
                | "runScript"
                | "copyTextFrom"
                | "setClipboard"
                | "pasteText"
                | "inputRandomText"
                | "inputRandomNumber"
                | "inputRandomEmail"
                | "inputRandomPersonName"
                | "inputRandomCityName"
                | "setLocation"
                | "setOrientation"
                | "openBrowser"
                | "travel"
                | "setAirplaneMode"
                | "toggleAirplaneMode" => parse_extended_command(command, payload),
                "runFlow" => Ok(FlowStep::RunFlow(parse_run_flow(payload, depth + 1)?)),
                "repeat" => Ok(FlowStep::Repeat(parse_repeat(payload, depth + 1)?)),
                "retry" => Ok(FlowStep::Retry(parse_retry(payload, depth + 1)?)),
                other => Err(FlowParseError::UnsupportedCommand {
                    command: other.to_string(),
                    reason: format!("unknown Maestro command `{other}`"),
                }),
            }
        }
        _ => Err(FlowParseError::InvalidStructure(
            "each flow step must be a command string or single-key mapping".to_string(),
        )),
    }
}

fn ensure_null_or_empty_map(value: &YamlValue, command: &str) -> Result<(), FlowParseError> {
    match value {
        YamlValue::Null => Ok(()),
        YamlValue::Map(entries) if entries.is_empty() => Ok(()),
        YamlValue::Map(entries) => {
            // Allow benign `label` key on zero-arg commands.
            if entries.iter().all(|(k, _)| k == "label") {
                Ok(())
            } else {
                Err(FlowParseError::InvalidStep {
                    command: command.to_string(),
                    detail: "unexpected parameters on parameterless command".to_string(),
                })
            }
        }
        _ => Err(FlowParseError::InvalidStep {
            command: command.to_string(),
            detail: "expected null or empty mapping".to_string(),
        }),
    }
}

pub(crate) fn yaml_scalar_to_string(
    value: &YamlValue,
    context: &str,
) -> Result<String, FlowParseError> {
    match value {
        YamlValue::String(s) => Ok(s.clone()),
        YamlValue::Bool(b) => Ok(b.to_string()),
        YamlValue::Number(n) => {
            if !n.is_finite() {
                return Err(FlowParseError::InvalidStep {
                    command: context.to_string(),
                    detail: "non-finite number cannot be converted to scalar text".to_string(),
                });
            }
            Ok(js_number_to_string(*n))
        }
        _ => Err(FlowParseError::InvalidStep {
            command: context.to_string(),
            detail: "expected string or scalar value".to_string(),
        }),
    }
}

pub(crate) fn optional_non_empty_string(
    value: &YamlValue,
    context: &str,
) -> Result<Option<String>, FlowParseError> {
    match value {
        YamlValue::Null => Ok(None),
        _ => {
            let s = yaml_scalar_to_string(value, context)?;
            if s.trim().is_empty() {
                Ok(None)
            } else {
                Ok(Some(s))
            }
        }
    }
}

pub(crate) fn yaml_to_bool(
    value: &YamlValue,
    command: &str,
    field: &str,
) -> Result<bool, FlowParseError> {
    match value {
        YamlValue::Bool(b) => Ok(*b),
        _ => Err(FlowParseError::InvalidStep {
            command: command.to_string(),
            detail: format!("field `{field}` must be a boolean"),
        }),
    }
}

fn yaml_to_u64(value: &YamlValue, command: &str, field: &str) -> Result<u64, FlowParseError> {
    match value {
        YamlValue::Number(n) if n.is_finite() && *n >= 0.0 && n.fract() == 0.0 => {
            if *n > (u64::MAX as f64) {
                return Err(FlowParseError::InvalidStep {
                    command: command.to_string(),
                    detail: format!("field `{field}` exceeds integer range"),
                });
            }
            Ok(*n as u64)
        }
        YamlValue::String(s) => s
            .trim()
            .parse::<u64>()
            .map_err(|_| FlowParseError::InvalidStep {
                command: command.to_string(),
                detail: format!("field `{field}` must be a non-negative integer"),
            }),
        _ => Err(FlowParseError::InvalidStep {
            command: command.to_string(),
            detail: format!("field `{field}` must be a non-negative integer"),
        }),
    }
}

fn yaml_to_u32(value: &YamlValue, command: &str, field: &str) -> Result<u32, FlowParseError> {
    let v = yaml_to_u64(value, command, field)?;
    u32::try_from(v).map_err(|_| FlowParseError::InvalidStep {
        command: command.to_string(),
        detail: format!("field `{field}` exceeds 32-bit integer range"),
    })
}

fn yaml_to_usize(value: &YamlValue, command: &str, field: &str) -> Result<usize, FlowParseError> {
    let v = yaml_to_u64(value, command, field)?;
    usize::try_from(v).map_err(|_| FlowParseError::InvalidStep {
        command: command.to_string(),
        detail: format!("field `{field}` exceeds usize range"),
    })
}

fn yaml_to_launch_arg(
    value: &YamlValue,
    command: &str,
) -> Result<LaunchArgumentValue, FlowParseError> {
    match value {
        YamlValue::String(s) => Ok(LaunchArgumentValue::String(s.clone())),
        YamlValue::Bool(b) => Ok(LaunchArgumentValue::Bool(*b)),
        YamlValue::Number(n) if n.is_finite() => {
            let num = if n.fract() == 0.0 && *n >= (i64::MIN as f64) && *n <= (i64::MAX as f64) {
                serde_json::Number::from(*n as i64)
            } else {
                serde_json::Number::from_f64(*n).ok_or_else(|| FlowParseError::InvalidStep {
                    command: command.to_string(),
                    detail: "launch argument number must be finite".to_string(),
                })?
            };
            Ok(LaunchArgumentValue::Number(num))
        }
        _ => Err(FlowParseError::InvalidStep {
            command: command.to_string(),
            detail: "launch argument values must be strings, finite numbers, or booleans"
                .to_string(),
        }),
    }
}

pub(crate) fn parse_string_list(
    value: &YamlValue,
    context: &str,
) -> Result<Vec<String>, FlowParseError> {
    let Some(items) = value.as_seq() else {
        return Err(FlowParseError::InvalidStructure(format!(
            "`{context}` must be a sequence"
        )));
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(yaml_scalar_to_string(item, context)?);
    }
    Ok(out)
}

pub(crate) fn parse_env_map(
    value: &YamlValue,
    context: &str,
) -> Result<BTreeMap<String, String>, FlowParseError> {
    let Some(entries) = value.as_map() else {
        return Err(FlowParseError::InvalidStructure(format!(
            "`{context}` must be a YAML mapping"
        )));
    };
    let mut out = BTreeMap::new();
    for (k, v) in entries {
        if matches!(v, YamlValue::Null) {
            out.insert(k.clone(), String::new());
        } else {
            out.insert(k.clone(), yaml_scalar_to_string(v, context)?);
        }
    }
    Ok(out)
}

fn parse_launch_app(value: &YamlValue) -> Result<LaunchAppStep, FlowParseError> {
    match value {
        YamlValue::Null => Ok(LaunchAppStep::default()),
        YamlValue::String(app_id) => Ok(LaunchAppStep {
            app_id: Some(app_id.clone()),
            ..LaunchAppStep::default()
        }),
        YamlValue::Map(entries) => {
            let mut step = LaunchAppStep::default();
            for (k, v) in entries {
                match k.as_str() {
                    "appId" => step.app_id = optional_non_empty_string(v, "launchApp.appId")?,
                    "clearState" => step.clear_state = yaml_to_bool(v, "launchApp", "clearState")?,
                    "clearKeychain" => {
                        step.clear_keychain = yaml_to_bool(v, "launchApp", "clearKeychain")?;
                    }
                    "stopApp" => step.stop_app = yaml_to_bool(v, "launchApp", "stopApp")?,
                    "permissions" => {
                        step.permissions = Some(parse_env_map(v, "launchApp.permissions")?);
                    }
                    "arguments" => {
                        let Some(arg_entries) = v.as_map() else {
                            return Err(FlowParseError::InvalidStep {
                                command: "launchApp".to_string(),
                                detail: "`arguments` must be a YAML mapping".to_string(),
                            });
                        };
                        for (ak, av) in arg_entries {
                            step.arguments
                                .insert(ak.clone(), yaml_to_launch_arg(av, "launchApp")?);
                        }
                    }
                    "label" => {}
                    other => {
                        return Err(FlowParseError::InvalidStep {
                            command: "launchApp".to_string(),
                            detail: format!("unknown field `{other}`"),
                        });
                    }
                }
            }
            Ok(step)
        }
        _ => Err(FlowParseError::InvalidStep {
            command: "launchApp".to_string(),
            detail: "expected null, appId string, or mapping".to_string(),
        }),
    }
}

fn parse_app_target(value: &YamlValue, command: &str) -> Result<AppTargetStep, FlowParseError> {
    match value {
        YamlValue::Null => Ok(AppTargetStep::default()),
        YamlValue::String(app_id) => Ok(AppTargetStep {
            app_id: Some(app_id.clone()),
        }),
        YamlValue::Map(entries) => {
            let mut step = AppTargetStep::default();
            for (k, v) in entries {
                match k.as_str() {
                    "appId" => step.app_id = optional_non_empty_string(v, command)?,
                    "label" => {}
                    other => {
                        return Err(FlowParseError::InvalidStep {
                            command: command.to_string(),
                            detail: format!("unknown field `{other}`"),
                        });
                    }
                }
            }
            Ok(step)
        }
        _ => Err(FlowParseError::InvalidStep {
            command: command.to_string(),
            detail: "expected null, appId string, or mapping".to_string(),
        }),
    }
}

fn parse_open_link(value: &YamlValue) -> Result<OpenLinkStep, FlowParseError> {
    match value {
        YamlValue::String(link) => {
            if link.trim().is_empty() {
                return Err(FlowParseError::InvalidStep {
                    command: "openLink".to_string(),
                    detail: "link URL must not be empty".to_string(),
                });
            }
            Ok(OpenLinkStep {
                link: link.clone(),
                auto_verify: None,
                browser: None,
            })
        }
        YamlValue::Map(entries) => {
            let mut link: Option<String> = None;
            let mut auto_verify: Option<bool> = None;
            let mut browser: Option<bool> = None;
            for (k, v) in entries {
                match k.as_str() {
                    "link" => link = optional_non_empty_string(v, "openLink.link")?,
                    "autoVerify" => {
                        auto_verify = Some(yaml_to_bool(v, "openLink", "autoVerify")?);
                    }
                    "browser" => browser = Some(yaml_to_bool(v, "openLink", "browser")?),
                    "label" => {}
                    other => {
                        return Err(FlowParseError::InvalidStep {
                            command: "openLink".to_string(),
                            detail: format!("unknown field `{other}`"),
                        });
                    }
                }
            }
            let Some(link) = link else {
                return Err(FlowParseError::InvalidStep {
                    command: "openLink".to_string(),
                    detail: "missing required `link` URL".to_string(),
                });
            };
            Ok(OpenLinkStep {
                link,
                auto_verify,
                browser,
            })
        }
        _ => Err(FlowParseError::InvalidStep {
            command: "openLink".to_string(),
            detail: "expected URL string or mapping".to_string(),
        }),
    }
}

fn parse_add_media(value: &YamlValue) -> Result<AddMediaStep, FlowParseError> {
    let seq = match value {
        YamlValue::Seq(items) => items.as_slice(),
        YamlValue::Map(_) => value
            .get("files")
            .and_then(YamlValue::as_seq)
            .ok_or_else(|| FlowParseError::InvalidStep {
                command: "addMedia".to_string(),
                detail: "expected a `files` sequence".to_string(),
            })?,
        _ => {
            return Err(FlowParseError::InvalidStep {
                command: "addMedia".to_string(),
                detail: "expected a sequence of file paths or mapping with `files`".to_string(),
            });
        }
    };
    if seq.is_empty() {
        return Err(FlowParseError::InvalidStep {
            command: "addMedia".to_string(),
            detail: "media file list must not be empty".to_string(),
        });
    }
    let mut files = Vec::with_capacity(seq.len());
    for item in seq {
        let raw = yaml_scalar_to_string(item, "addMedia")?;
        let trimmed = trim_es_whitespace(&raw);
        if trimmed.is_empty() {
            return Err(FlowParseError::InvalidStep {
                command: "addMedia".to_string(),
                detail: "media path must not be empty".to_string(),
            });
        }
        files.push(trimmed.to_string());
    }
    Ok(AddMediaStep { files })
}

struct ParsedSelector {
    selector: Selector,
    timeout_ms: Option<u64>,
    duration_ms: Option<u64>,
    label: Option<String>,
}

fn parse_selector(
    value: &YamlValue,
    command: &str,
    allow_point: bool,
    depth: usize,
) -> Result<ParsedSelector, FlowParseError> {
    if depth > MAX_PARSE_DEPTH {
        return Err(FlowParseError::InvalidStep {
            command: command.to_string(),
            detail: "selector nesting exceeds maximum depth".to_string(),
        });
    }
    match value {
        YamlValue::String(_) | YamlValue::Number(_) | YamlValue::Bool(_) => {
            let text = yaml_scalar_to_string(value, command)?;
            Ok(ParsedSelector {
                selector: Selector::by_text(text),
                timeout_ms: None,
                duration_ms: None,
                label: None,
            })
        }
        YamlValue::Map(entries) => {
            let mut sel = Selector::default();
            let mut timeout_ms: Option<u64> = None;
            let mut duration_ms: Option<u64> = None;
            let mut label: Option<String> = None;

            for (k, v) in entries {
                match k.as_str() {
                    "id" => sel.id = Some(yaml_scalar_to_string(v, command)?),
                    "text" => sel.text = Some(yaml_scalar_to_string(v, command)?),
                    "css" => {
                        let css = yaml_scalar_to_string(v, command)?;
                        if css.trim().is_empty() {
                            return Err(FlowParseError::InvalidStep {
                                command: command.to_string(),
                                detail: "`css` must not be empty".to_string(),
                            });
                        }
                        sel.css = Some(css);
                    }
                    "traits" => {
                        let traits = yaml_scalar_to_string(v, command)?;
                        // Variables only have a value once the flow runs.
                        if !traits.contains("${") {
                            Trait::parse_list(&traits).map_err(SelectorError::InvalidTraits)?;
                        }
                        sel.traits = Some(traits);
                    }
                    "width" => sel.width = Some(yaml_to_u32(v, command, "width")?),
                    "height" => sel.height = Some(yaml_to_u32(v, command, "height")?),
                    "tolerance" => sel.tolerance = Some(yaml_to_u32(v, command, "tolerance")?),
                    "index" => sel.index = Some(yaml_to_usize(v, command, "index")?),
                    "enabled" => sel.enabled = Some(yaml_to_bool(v, command, "enabled")?),
                    "checked" => sel.checked = Some(yaml_to_bool(v, command, "checked")?),
                    "focused" => sel.focused = Some(yaml_to_bool(v, command, "focused")?),
                    "selected" => sel.selected = Some(yaml_to_bool(v, command, "selected")?),
                    "point" => {
                        if !allow_point {
                            return Err(FlowParseError::InvalidStep {
                                command: command.to_string(),
                                detail: "`point` is not supported on this command".to_string(),
                            });
                        }
                        let raw = yaml_scalar_to_string(v, command)?;
                        sel.point = Some(PointSpec::parse(&raw)?);
                    }
                    "below" => {
                        let nested = parse_selector(v, command, false, depth + 1)?.selector;
                        sel.below = Some(Box::new(nested));
                    }
                    "above" => {
                        let nested = parse_selector(v, command, false, depth + 1)?.selector;
                        sel.above = Some(Box::new(nested));
                    }
                    "leftOf" => {
                        let nested = parse_selector(v, command, false, depth + 1)?.selector;
                        sel.left_of = Some(Box::new(nested));
                    }
                    "rightOf" => {
                        let nested = parse_selector(v, command, false, depth + 1)?.selector;
                        sel.right_of = Some(Box::new(nested));
                    }
                    "childOf" => {
                        let nested = parse_selector(v, command, false, depth + 1)?.selector;
                        sel.child_of = Some(Box::new(nested));
                    }
                    "containsChild" => {
                        let nested = parse_selector(v, command, false, depth + 1)?.selector;
                        sel.contains_child = Some(Box::new(nested));
                    }
                    "containsDescendants" => {
                        let Some(items) = v.as_seq() else {
                            return Err(FlowParseError::InvalidStep {
                                command: command.to_string(),
                                detail: "`containsDescendants` must be a sequence of selectors"
                                    .to_string(),
                            });
                        };
                        for item in items {
                            let nested = parse_selector(item, command, false, depth + 1)?.selector;
                            sel.contains_descendants.push(nested);
                        }
                    }
                    "optional" => sel.optional = yaml_to_bool(v, command, "optional")?,
                    "waitToSettleTimeoutMs" => {
                        sel.wait_to_settle_timeout_ms =
                            Some(yaml_to_u64(v, command, "waitToSettleTimeoutMs")?);
                    }
                    "retryTapIfNoChange" => {
                        sel.retry_tap_if_no_change =
                            Some(yaml_to_bool(v, command, "retryTapIfNoChange")?);
                    }
                    "repeat" => sel.repeat = Some(yaml_to_u32(v, command, "repeat")?),
                    "delay" => sel.delay_ms = Some(yaml_to_u64(v, command, "delay")?),
                    "timeout" => timeout_ms = Some(yaml_to_u64(v, command, "timeout")?),
                    "duration" => duration_ms = Some(yaml_to_u64(v, command, "duration")?),
                    "label" => label = optional_non_empty_string(v, command)?,
                    other => {
                        return Err(FlowParseError::InvalidStep {
                            command: command.to_string(),
                            detail: format!("unknown selector field `{other}`"),
                        });
                    }
                }
            }
            if !sel.has_element_criteria() && sel.point.is_none() {
                return Err(FlowParseError::Selector(SelectorError::EmptySelector));
            }
            Ok(ParsedSelector {
                selector: sel,
                timeout_ms,
                duration_ms,
                label,
            })
        }
        _ => Err(FlowParseError::InvalidStep {
            command: command.to_string(),
            detail: "expected selector string or mapping".to_string(),
        }),
    }
}

fn parse_tap_step(
    value: &YamlValue,
    command: &str,
    allow_duration: bool,
) -> Result<TapStep, FlowParseError> {
    let ParsedSelector {
        selector,
        duration_ms,
        label,
        ..
    } = parse_selector(value, command, true, 0)?;
    if !allow_duration && duration_ms.is_some() {
        return Err(FlowParseError::InvalidStep {
            command: command.to_string(),
            detail: "`duration` is only supported on `longPressOn`".to_string(),
        });
    }
    Ok(TapStep {
        selector,
        duration_ms,
        label,
    })
}

fn parse_input_text(value: &YamlValue) -> Result<InputTextStep, FlowParseError> {
    match value {
        YamlValue::Map(entries) => {
            let mut text: Option<String> = None;
            for (k, v) in entries {
                match k.as_str() {
                    "text" => text = Some(yaml_scalar_to_string(v, "inputText")?),
                    "label" => {}
                    other => {
                        return Err(FlowParseError::InvalidStep {
                            command: "inputText".to_string(),
                            detail: format!("unknown field `{other}`"),
                        });
                    }
                }
            }
            let Some(text) = text else {
                return Err(FlowParseError::InvalidStep {
                    command: "inputText".to_string(),
                    detail: "missing required `text` field".to_string(),
                });
            };
            Ok(InputTextStep { text })
        }
        other => Ok(InputTextStep {
            text: yaml_scalar_to_string(other, "inputText")?,
        }),
    }
}

fn parse_erase_text(value: &YamlValue) -> Result<EraseTextStep, FlowParseError> {
    match value {
        YamlValue::Null => Ok(EraseTextStep {
            characters_to_erase: DEFAULT_ERASE_TEXT_CHARS,
        }),
        YamlValue::Number(_) | YamlValue::String(_) => Ok(EraseTextStep {
            characters_to_erase: yaml_to_u32(value, "eraseText", "charactersToErase")?,
        }),
        YamlValue::Map(entries) => {
            let mut count = DEFAULT_ERASE_TEXT_CHARS;
            for (k, v) in entries {
                match k.as_str() {
                    "charactersToErase" => {
                        count = yaml_to_u32(v, "eraseText", "charactersToErase")?;
                    }
                    "label" => {}
                    other => {
                        return Err(FlowParseError::InvalidStep {
                            command: "eraseText".to_string(),
                            detail: format!("unknown field `{other}`"),
                        });
                    }
                }
            }
            Ok(EraseTextStep {
                characters_to_erase: count,
            })
        }
        _ => Err(FlowParseError::InvalidStep {
            command: "eraseText".to_string(),
            detail: "expected integer, null, or mapping".to_string(),
        }),
    }
}

/// Splits a chord such as `cmd+shift+z` into its modifiers and its key. Anything else is a key as it
/// is, for example `Volume Up` or `+`.
pub(crate) fn split_key_chord(raw: &str) -> (Vec<String>, String) {
    const MODIFIERS: &[&str] = &[
        "cmd", "command", "meta", "super", "ctrl", "control", "alt", "option", "shift",
    ];
    let whole = || (Vec::new(), raw.to_string());
    // The key itself can be a plus, as in `cmd++`.
    let Some(split) = raw
        .char_indices()
        .filter(|(at, c)| *c == '+' && !raw[at + 1..].trim().is_empty())
        .map(|(at, _)| at)
        .rfind(|at| !raw[..*at].trim_end().ends_with('+'))
    else {
        return whole();
    };
    let modifiers: Vec<String> = raw[..split]
        .split('+')
        .map(|name| name.trim().to_string())
        .collect();
    let known = |name: &String| MODIFIERS.contains(&name.to_ascii_lowercase().as_str());
    if modifiers.iter().all(known) {
        (modifiers, raw[split + 1..].trim().to_string())
    } else {
        whole()
    }
}

fn parse_press_key(value: &YamlValue) -> Result<PressKeyStep, FlowParseError> {
    match value {
        YamlValue::String(key) => {
            if key.trim().is_empty() {
                return Err(FlowParseError::InvalidStep {
                    command: "pressKey".to_string(),
                    detail: "key name must not be empty".to_string(),
                });
            }
            let (modifiers, key) = split_key_chord(key);
            Ok(PressKeyStep {
                key,
                modifiers,
                count: 1,
            })
        }
        YamlValue::Map(entries) => {
            let mut key: Option<String> = None;
            let mut modifiers: Vec<String> = Vec::new();
            let mut count: u32 = 1;
            for (k, v) in entries {
                match k.as_str() {
                    "key" => key = optional_non_empty_string(v, "pressKey.key")?,
                    "modifiers" => modifiers = parse_string_list(v, "pressKey.modifiers")?,
                    "count" => count = yaml_to_u32(v, "pressKey", "count")?.max(1),
                    "label" => {}
                    other => {
                        return Err(FlowParseError::InvalidStep {
                            command: "pressKey".to_string(),
                            detail: format!("unknown field `{other}`"),
                        });
                    }
                }
            }
            let Some(key) = key else {
                return Err(FlowParseError::InvalidStep {
                    command: "pressKey".to_string(),
                    detail: "missing required `key` field".to_string(),
                });
            };
            let (mut chord, key) = split_key_chord(&key);
            chord.append(&mut modifiers);
            Ok(PressKeyStep {
                key,
                modifiers: chord,
                count,
            })
        }
        _ => Err(FlowParseError::InvalidStep {
            command: "pressKey".to_string(),
            detail: "expected key string or mapping".to_string(),
        }),
    }
}

fn parse_scroll_until_visible(value: &YamlValue) -> Result<ScrollUntilVisibleStep, FlowParseError> {
    let Some(entries) = value.as_map() else {
        return Err(FlowParseError::InvalidStep {
            command: "scrollUntilVisible".to_string(),
            detail: "expected a YAML mapping".to_string(),
        });
    };
    let mut element: Option<Selector> = None;
    let mut direction = ScrollDirection::Down;
    let mut timeout_ms = DEFAULT_SCROLL_TIMEOUT_MS;
    let mut speed = DEFAULT_SCROLL_SPEED;
    let mut visibility_percentage = DEFAULT_VISIBILITY_PERCENTAGE;
    let mut center_element = false;
    let mut label = None;
    let mut optional = false;

    for (k, v) in entries {
        match k.as_str() {
            "element" => {
                element = Some(parse_selector(v, "scrollUntilVisible", false, 0)?.selector);
            }
            "direction" => {
                let raw = yaml_scalar_to_string(v, "scrollUntilVisible")?;
                direction = ScrollDirection::parse(&raw, "scrollUntilVisible")?;
            }
            "timeout" => timeout_ms = yaml_to_u64(v, "scrollUntilVisible", "timeout")?,
            "speed" => {
                let raw = yaml_to_u64(v, "scrollUntilVisible", "speed")?;
                speed = raw.clamp(1, 100) as u8;
            }
            "visibilityPercentage" => {
                let raw = yaml_to_u64(v, "scrollUntilVisible", "visibilityPercentage")?;
                visibility_percentage = raw.clamp(1, 100) as u8;
            }
            "centerElement" => {
                center_element = yaml_to_bool(v, "scrollUntilVisible", "centerElement")?;
            }
            "label" => label = optional_non_empty_string(v, "scrollUntilVisible")?,
            "optional" => optional = yaml_to_bool(v, "scrollUntilVisible", "optional")?,
            other => {
                return Err(FlowParseError::InvalidStep {
                    command: "scrollUntilVisible".to_string(),
                    detail: format!("unknown field `{other}`"),
                });
            }
        }
    }

    let Some(element) = element else {
        return Err(FlowParseError::InvalidStep {
            command: "scrollUntilVisible".to_string(),
            detail: "missing required `element` selector".to_string(),
        });
    };

    Ok(ScrollUntilVisibleStep {
        element,
        direction,
        timeout_ms,
        speed,
        visibility_percentage,
        center_element,
        optional,
        label,
    })
}

fn parse_swipe(value: &YamlValue) -> Result<SwipeStep, FlowParseError> {
    let Some(entries) = value.as_map() else {
        return Err(FlowParseError::InvalidStep {
            command: "swipe".to_string(),
            detail: "expected a YAML mapping".to_string(),
        });
    };
    let mut direction = None;
    let mut start = None;
    let mut end = None;
    let mut from = None;
    let mut duration_ms = DEFAULT_SWIPE_DURATION_MS;
    let mut label = None;

    for (k, v) in entries {
        match k.as_str() {
            "direction" => {
                let raw = yaml_scalar_to_string(v, "swipe")?;
                direction = Some(ScrollDirection::parse(&raw, "swipe")?);
            }
            "start" => {
                let raw = yaml_scalar_to_string(v, "swipe")?;
                start = Some(PointSpec::parse(&raw)?);
            }
            "end" => {
                let raw = yaml_scalar_to_string(v, "swipe")?;
                end = Some(PointSpec::parse(&raw)?);
            }
            "from" => {
                from = Some(parse_selector(v, "swipe", false, 0)?.selector);
            }
            "duration" => duration_ms = yaml_to_u64(v, "swipe", "duration")?,
            "label" => label = optional_non_empty_string(v, "swipe")?,
            other => {
                return Err(FlowParseError::InvalidStep {
                    command: "swipe".to_string(),
                    detail: format!("unknown field `{other}`"),
                });
            }
        }
    }

    let has_dir = direction.is_some();
    let has_coords = start.is_some() && end.is_some();
    if !has_dir && !has_coords {
        return Err(FlowParseError::InvalidStep {
            command: "swipe".to_string(),
            detail: "requires either `direction` or both `start` and `end`".to_string(),
        });
    }
    if start.is_some() != end.is_some() {
        return Err(FlowParseError::InvalidStep {
            command: "swipe".to_string(),
            detail: "`start` and `end` must both be supplied together".to_string(),
        });
    }

    Ok(SwipeStep {
        direction,
        start,
        end,
        from,
        duration_ms,
        label,
    })
}

fn parse_wait_animation(value: &YamlValue) -> Result<WaitForAnimationToEndStep, FlowParseError> {
    match value {
        YamlValue::Null => Ok(WaitForAnimationToEndStep::default()),
        YamlValue::Map(entries) => {
            let mut timeout_ms = None;
            for (k, v) in entries {
                match k.as_str() {
                    "timeout" => {
                        timeout_ms = Some(yaml_to_u64(v, "waitForAnimationToEnd", "timeout")?);
                    }
                    "label" => {}
                    other => {
                        return Err(FlowParseError::InvalidStep {
                            command: "waitForAnimationToEnd".to_string(),
                            detail: format!("unknown field `{other}`"),
                        });
                    }
                }
            }
            Ok(WaitForAnimationToEndStep { timeout_ms })
        }
        _ => Err(FlowParseError::InvalidStep {
            command: "waitForAnimationToEnd".to_string(),
            detail: "expected null or mapping".to_string(),
        }),
    }
}

fn parse_take_screenshot(value: &YamlValue) -> Result<TakeScreenshotStep, FlowParseError> {
    let path = match value {
        YamlValue::String(s) => s.clone(),
        YamlValue::Map(entries) => {
            let mut found = None;
            for (k, v) in entries {
                match k.as_str() {
                    "path" => found = optional_non_empty_string(v, "takeScreenshot.path")?,
                    "label" => {}
                    other => {
                        return Err(FlowParseError::InvalidStep {
                            command: "takeScreenshot".to_string(),
                            detail: format!("unknown field `{other}`"),
                        });
                    }
                }
            }
            found.ok_or_else(|| FlowParseError::InvalidStep {
                command: "takeScreenshot".to_string(),
                detail: "missing required `path` field".to_string(),
            })?
        }
        _ => {
            return Err(FlowParseError::InvalidStep {
                command: "takeScreenshot".to_string(),
                detail: "expected path string or mapping".to_string(),
            });
        }
    };
    if path.trim().is_empty() {
        return Err(FlowParseError::InvalidStep {
            command: "takeScreenshot".to_string(),
            detail: "screenshot path must not be empty".to_string(),
        });
    }
    Ok(TakeScreenshotStep { path })
}

fn parse_assert_visible(value: &YamlValue) -> Result<AssertVisibleStep, FlowParseError> {
    let ParsedSelector {
        selector,
        timeout_ms,
        label,
        ..
    } = parse_selector(value, "assertVisible", false, 0)?;
    Ok(AssertVisibleStep {
        selector,
        timeout_ms,
        label,
    })
}

fn parse_assert_not_visible(value: &YamlValue) -> Result<AssertNotVisibleStep, FlowParseError> {
    let ParsedSelector {
        selector,
        timeout_ms,
        label,
        ..
    } = parse_selector(value, "assertNotVisible", false, 0)?;
    Ok(AssertNotVisibleStep {
        selector,
        timeout_ms,
        label,
    })
}

fn parse_extended_wait(value: &YamlValue) -> Result<ExtendedWaitUntilStep, FlowParseError> {
    let Some(entries) = value.as_map() else {
        return Err(FlowParseError::InvalidStep {
            command: "extendedWaitUntil".to_string(),
            detail: "expected a YAML mapping".to_string(),
        });
    };
    let mut visible = None;
    let mut not_visible = None;
    let mut timeout_ms = DEFAULT_EXTENDED_WAIT_TIMEOUT_MS;
    let mut label = None;
    let mut optional = false;

    for (k, v) in entries {
        match k.as_str() {
            "visible" => {
                visible = Some(parse_selector(v, "extendedWaitUntil", false, 0)?.selector);
            }
            "notVisible" => {
                not_visible = Some(parse_selector(v, "extendedWaitUntil", false, 0)?.selector);
            }
            "timeout" => timeout_ms = yaml_to_u64(v, "extendedWaitUntil", "timeout")?,
            "label" => label = optional_non_empty_string(v, "extendedWaitUntil")?,
            "optional" => optional = yaml_to_bool(v, "extendedWaitUntil", "optional")?,
            other => {
                return Err(FlowParseError::InvalidStep {
                    command: "extendedWaitUntil".to_string(),
                    detail: format!("unknown field `{other}`"),
                });
            }
        }
    }

    match (&visible, &not_visible) {
        (Some(_), None) | (None, Some(_)) => Ok(ExtendedWaitUntilStep {
            visible,
            not_visible,
            timeout_ms,
            optional,
            label,
        }),
        (None, None) => Err(FlowParseError::InvalidStep {
            command: "extendedWaitUntil".to_string(),
            detail: "requires either `visible` or `notVisible`".to_string(),
        }),
        (Some(_), Some(_)) => Err(FlowParseError::InvalidStep {
            command: "extendedWaitUntil".to_string(),
            detail: "cannot specify both `visible` and `notVisible`".to_string(),
        }),
    }
}

fn parse_condition(value: &YamlValue, context: &str) -> Result<Condition, FlowParseError> {
    let Some(entries) = value.as_map() else {
        return Err(FlowParseError::InvalidStep {
            command: context.to_string(),
            detail: "condition must be a YAML mapping".to_string(),
        });
    };
    let mut cond = Condition::default();
    for (k, v) in entries {
        match k.as_str() {
            "true" => {
                let script = yaml_scalar_to_string(v, context)?;
                cond.script = Some(strip_wrapper(&script).to_string());
            }
            "visible" => {
                cond.visible = Some(parse_selector(v, context, false, 0)?.selector);
            }
            "notVisible" => {
                cond.not_visible = Some(parse_selector(v, context, false, 0)?.selector);
            }
            "platform" => {
                let raw = yaml_scalar_to_string(v, context)?;
                if raw.trim().is_empty() {
                    return Err(FlowParseError::InvalidStep {
                        command: context.to_string(),
                        detail: "`platform` condition must not be empty".to_string(),
                    });
                }
                cond.platform = Some(raw.trim().to_ascii_lowercase());
            }
            other => {
                return Err(FlowParseError::InvalidStep {
                    command: context.to_string(),
                    detail: format!("unknown condition key `{other}`"),
                });
            }
        }
    }
    if cond == Condition::default() {
        return Err(FlowParseError::InvalidStep {
            command: context.to_string(),
            detail: "condition must specify at least one of `visible`, `notVisible`, `platform`, or `true`"
                .to_string(),
        });
    }
    Ok(cond)
}

/// The fields of a command, which can also be written as only its main value.
struct CommandFields<'a> {
    command: &'a str,
    fields: Vec<(&'a str, &'a YamlValue)>,
    options: StepOptions,
}

impl<'a> CommandFields<'a> {
    /// `main` is the field that a plain value stands for.
    fn new(
        command: &'a str,
        payload: &'a YamlValue,
        main: Option<&'a str>,
    ) -> Result<Self, FlowParseError> {
        let mut parsed = Self {
            command,
            fields: Vec::new(),
            options: StepOptions::default(),
        };
        match (payload, main) {
            (YamlValue::Null, _) => {}
            (YamlValue::Map(entries), _) => {
                for (key, value) in entries {
                    match key.as_str() {
                        "label" => {
                            parsed.options.label = optional_non_empty_string(value, command)?
                        }
                        "optional" => {
                            parsed.options.optional = yaml_to_bool(value, command, "optional")?;
                        }
                        other => parsed.fields.push((other, value)),
                    }
                }
            }
            (YamlValue::Seq(_), _) | (_, None) => {
                return Err(parsed.error("expected a mapping".to_string()));
            }
            (_, Some(main)) => parsed.fields.push((main, payload)),
        }
        Ok(parsed)
    }

    fn error(&self, detail: String) -> FlowParseError {
        FlowParseError::InvalidStep {
            command: self.command.to_string(),
            detail,
        }
    }

    fn take(&mut self, name: &str) -> Option<&'a YamlValue> {
        let index = self.fields.iter().position(|(key, _)| *key == name)?;
        Some(self.fields.swap_remove(index).1)
    }

    /// A field that must be there and not be blank.
    fn take_text(&mut self, name: &str) -> Result<String, FlowParseError> {
        let text = match self.take(name) {
            Some(value) => optional_non_empty_string(value, self.command)?,
            None => None,
        };
        text.ok_or_else(|| self.error(format!("missing required `{name}`")))
    }

    /// The common options, once all other fields are taken.
    fn finish(self) -> Result<StepOptions, FlowParseError> {
        match self.fields.first() {
            Some((unknown, _)) => Err(self.error(format!("unknown field `{unknown}`"))),
            None => Ok(self.options),
        }
    }
}

/// Parses the script, clipboard, random input, and device commands.
fn parse_extended_command(command: &str, payload: &YamlValue) -> Result<FlowStep, FlowParseError> {
    if command == "copyTextFrom" {
        let parsed = parse_selector(payload, command, false, 0)?;
        return Ok(FlowStep::CopyTextFrom(CopyTextFromStep {
            selector: parsed.selector,
            label: parsed.label,
        }));
    }
    let main = match command {
        "assertTrue" => Some("condition"),
        "assertScreenshot" => Some("path"),
        "evalScript" => Some("script"),
        "runScript" => Some("file"),
        "setClipboard" => Some("text"),
        "setOrientation" => Some("orientation"),
        "openBrowser" => Some("url"),
        "setAirplaneMode" => Some("value"),
        _ => None,
    };
    let mut fields = CommandFields::new(command, payload, main)?;
    Ok(match command {
        "assertTrue" => FlowStep::AssertTrue(AssertTrueStep {
            condition: strip_wrapper(&fields.take_text("condition")?).to_string(),
            options: fields.finish()?,
        }),
        "assertScreenshot" => {
            let Some(path) = fields.take("path") else {
                return Err(fields.error("missing required `path`".to_string()));
            };
            let path = parse_reference_file_path(path, command)?;
            let mut take_number = |name| {
                fields
                    .take(name)
                    .map(|value| yaml_scalar_to_string(value, command))
                    .transpose()
            };
            let threshold = match (
                take_number("thresholdPercentage")?,
                take_number("maxDiffPercent")?,
            ) {
                (Some(_), Some(_)) => {
                    return Err(fields.error(
                        "use either `thresholdPercentage` or `maxDiffPercent`, not both"
                            .to_string(),
                    ));
                }
                (Some(text), None) => Some(ScreenshotThreshold::Match(text)),
                (None, Some(text)) => Some(ScreenshotThreshold::MaxDiff(text)),
                (None, None) => None,
            };
            if let Some(threshold) = threshold.as_ref().filter(|t| !t.text().contains("${")) {
                threshold
                    .max_diff_percent(threshold.text())
                    .map_err(|err| fields.error(err))?;
            }
            FlowStep::AssertScreenshot(AssertScreenshotStep {
                path: screenshot_file_path(&path).into_owned(),
                threshold,
                options: fields.finish()?,
            })
        }
        "evalScript" => FlowStep::EvalScript(EvalScriptStep {
            script: strip_wrapper(&fields.take_text("script")?).to_string(),
            options: fields.finish()?,
        }),
        "runScript" => {
            let Some(file) = fields.take("file") else {
                return Err(fields.error("missing required `file`".to_string()));
            };
            FlowStep::RunScript(RunScriptStep {
                file: parse_reference_file_path(file, command)?,
                env: match fields.take("env") {
                    Some(env) => parse_env_map(env, "runScript.env")?,
                    None => BTreeMap::new(),
                },
                when: match fields.take("when") {
                    Some(when) => Some(parse_condition(when, "when")?),
                    None => None,
                },
                options: fields.finish()?,
            })
        }
        "setClipboard" => {
            // An empty text is fine: it clears the clipboard.
            let Some(text) = fields.take("text") else {
                return Err(fields.error("missing required `text`".to_string()));
            };
            FlowStep::SetClipboard(SetClipboardStep {
                text: yaml_scalar_to_string(text, command)?,
                options: fields.finish()?,
            })
        }
        "pasteText" => FlowStep::PasteText(fields.finish()?),
        "inputRandomText" | "inputRandomNumber" => {
            let length = match fields.take("length") {
                Some(length) => yaml_to_u32(length, command, "length")?,
                None => DEFAULT_RANDOM_LENGTH,
            };
            if length > MAX_RANDOM_LENGTH {
                return Err(fields.error(format!("`length` must be at most {MAX_RANDOM_LENGTH}")));
            }
            // Like Maestro, 0 means the default.
            let length = if length == 0 {
                DEFAULT_RANDOM_LENGTH
            } else {
                length
            };
            FlowStep::InputRandom(InputRandomStep {
                input: if command == "inputRandomText" {
                    RandomInput::Text { length }
                } else {
                    RandomInput::Number { length }
                },
                options: fields.finish()?,
            })
        }
        "inputRandomEmail" | "inputRandomPersonName" | "inputRandomCityName" => {
            FlowStep::InputRandom(InputRandomStep {
                input: match command {
                    "inputRandomEmail" => RandomInput::Email,
                    "inputRandomPersonName" => RandomInput::PersonName,
                    _ => RandomInput::CityName,
                },
                options: fields.finish()?,
            })
        }
        "setLocation" => {
            let latitude = fields.take_text("latitude")?;
            let longitude = fields.take_text("longitude")?;
            if !latitude.contains("${") && !longitude.contains("${") {
                GeoPoint::parse(&latitude, &longitude).map_err(|err| fields.error(err))?;
            }
            FlowStep::SetLocation(SetLocationStep {
                latitude,
                longitude,
                options: fields.finish()?,
            })
        }
        "setOrientation" => {
            let orientation = fields.take_text("orientation")?;
            if !orientation.contains("${") {
                DeviceOrientation::parse(&orientation).map_err(|err| fields.error(err))?;
            }
            FlowStep::SetOrientation(SetOrientationStep {
                orientation,
                options: fields.finish()?,
            })
        }
        "openBrowser" => FlowStep::OpenBrowser(OpenBrowserStep {
            url: fields.take_text("url")?,
            options: fields.finish()?,
        }),
        "travel" => {
            let points = match fields.take("points") {
                Some(points) => parse_string_list(points, "travel.points")?,
                None => Vec::new(),
            };
            if points.is_empty() {
                return Err(fields.error("`points` must have at least one point".to_string()));
            }
            for point in points.iter().filter(|point| !point.contains("${")) {
                GeoPoint::parse_pair(point).map_err(|err| fields.error(err))?;
            }
            let speed_kmh = match fields.take("speed") {
                None => DEFAULT_TRAVEL_SPEED_KMH,
                Some(YamlValue::Number(speed)) => *speed,
                Some(value) => yaml_scalar_to_string(value, command)?
                    .trim()
                    .parse()
                    .unwrap_or(f64::NAN),
            };
            if !(speed_kmh.is_finite() && speed_kmh > 0.0) {
                return Err(fields.error("`speed` must be a number above 0".to_string()));
            }
            FlowStep::Travel(TravelStep {
                points,
                speed_kmh,
                options: fields.finish()?,
            })
        }
        "setAirplaneMode" => {
            let value = fields.take_text("value")?;
            FlowStep::AirplaneMode(AirplaneModeStep {
                enabled: match value.trim().to_ascii_lowercase().as_str() {
                    "enabled" => Some(true),
                    "disabled" => Some(false),
                    _ => return Err(fields.error("expected `enabled` or `disabled`".to_string())),
                },
                options: fields.finish()?,
            })
        }
        "toggleAirplaneMode" => FlowStep::AirplaneMode(AirplaneModeStep {
            enabled: None,
            options: fields.finish()?,
        }),
        other => {
            return Err(FlowParseError::UnsupportedCommand {
                command: other.to_string(),
                reason: format!("unknown Maestro command `{other}`"),
            });
        }
    })
}

fn parse_reference_file_path(value: &YamlValue, command: &str) -> Result<String, FlowParseError> {
    let YamlValue::String(raw) = value else {
        return Err(FlowParseError::InvalidStep {
            command: command.to_string(),
            detail: "file path must be a string".to_string(),
        });
    };
    let trimmed = trim_es_whitespace(raw);
    if trimmed.is_empty() {
        return Err(FlowParseError::InvalidStep {
            command: command.to_string(),
            detail: "file path must not be empty".to_string(),
        });
    }
    Ok(trimmed.to_string())
}

fn parse_run_flow(value: &YamlValue, depth: usize) -> Result<RunFlowStep, FlowParseError> {
    match value {
        YamlValue::String(_) => {
            let trimmed = parse_reference_file_path(value, "runFlow")?;
            Ok(RunFlowStep {
                target: RunFlowTarget::File(trimmed),
                env: BTreeMap::new(),
                when: None,
                optional: false,
                label: None,
            })
        }
        YamlValue::Map(entries) => {
            let mut file: Option<String> = None;
            let mut commands: Option<Vec<FlowStep>> = None;
            let mut env = BTreeMap::new();
            let mut when = None;
            let mut optional = false;
            let mut label = None;

            for (k, v) in entries {
                match k.as_str() {
                    "file" => file = Some(parse_reference_file_path(v, "runFlow.file")?),
                    "commands" => {
                        let Some(items) = v.as_seq() else {
                            return Err(FlowParseError::InvalidStep {
                                command: "runFlow".to_string(),
                                detail: "`commands` must be a sequence".to_string(),
                            });
                        };
                        commands = Some(parse_steps(items, depth)?);
                    }
                    "env" => env = parse_env_map(v, "runFlow.env")?,
                    "when" => when = Some(parse_condition(v, "when")?),
                    "optional" => optional = yaml_to_bool(v, "runFlow", "optional")?,
                    "label" => label = optional_non_empty_string(v, "runFlow")?,
                    other => {
                        return Err(FlowParseError::InvalidStep {
                            command: "runFlow".to_string(),
                            detail: format!("unknown field `{other}`"),
                        });
                    }
                }
            }

            let target = match (file, commands) {
                (Some(f), None) => RunFlowTarget::File(f),
                (None, Some(cmds)) => RunFlowTarget::Commands(cmds),
                (Some(_), Some(_)) => {
                    return Err(FlowParseError::InvalidStep {
                        command: "runFlow".to_string(),
                        detail: "cannot specify both `file` and inline `commands`".to_string(),
                    });
                }
                (None, None) => {
                    return Err(FlowParseError::InvalidStep {
                        command: "runFlow".to_string(),
                        detail: "requires either `file` or inline `commands`".to_string(),
                    });
                }
            };

            Ok(RunFlowStep {
                target,
                env,
                when,
                optional,
                label,
            })
        }
        _ => Err(FlowParseError::InvalidStep {
            command: "runFlow".to_string(),
            detail: "expected file path string or mapping".to_string(),
        }),
    }
}

fn parse_repeat(value: &YamlValue, depth: usize) -> Result<RepeatStep, FlowParseError> {
    let Some(entries) = value.as_map() else {
        return Err(FlowParseError::InvalidStep {
            command: "repeat".to_string(),
            detail: "expected a YAML mapping".to_string(),
        });
    };
    let mut times = None;
    let mut while_cond = None;
    let mut commands = None;
    let mut label = None;

    for (k, v) in entries {
        match k.as_str() {
            "times" => times = Some(yaml_to_u32(v, "repeat", "times")?),
            "while" => while_cond = Some(parse_condition(v, "while")?),
            "commands" => {
                let Some(items) = v.as_seq() else {
                    return Err(FlowParseError::InvalidStep {
                        command: "repeat".to_string(),
                        detail: "`commands` must be a sequence".to_string(),
                    });
                };
                commands = Some(parse_steps(items, depth)?);
            }
            "label" => label = optional_non_empty_string(v, "repeat")?,
            other => {
                return Err(FlowParseError::InvalidStep {
                    command: "repeat".to_string(),
                    detail: format!("unknown field `{other}`"),
                });
            }
        }
    }

    if times.is_none() && while_cond.is_none() {
        return Err(FlowParseError::InvalidStep {
            command: "repeat".to_string(),
            detail: "requires `times` and/or `while`".to_string(),
        });
    }
    let Some(commands) = commands else {
        return Err(FlowParseError::InvalidStep {
            command: "repeat".to_string(),
            detail: "missing required `commands` sequence".to_string(),
        });
    };

    Ok(RepeatStep {
        times,
        while_cond,
        commands,
        label,
    })
}

fn parse_retry(value: &YamlValue, depth: usize) -> Result<RetryStep, FlowParseError> {
    let Some(entries) = value.as_map() else {
        return Err(FlowParseError::InvalidStep {
            command: "retry".to_string(),
            detail: "expected a YAML mapping".to_string(),
        });
    };
    let mut max_retries: u32 = 1;
    let mut file: Option<String> = None;
    let mut commands: Option<Vec<FlowStep>> = None;
    let mut env = BTreeMap::new();
    let mut label = None;

    for (k, v) in entries {
        match k.as_str() {
            "maxRetries" => max_retries = yaml_to_u32(v, "retry", "maxRetries")?,
            "file" => file = Some(parse_reference_file_path(v, "retry.file")?),
            "commands" => {
                let Some(items) = v.as_seq() else {
                    return Err(FlowParseError::InvalidStep {
                        command: "retry".to_string(),
                        detail: "`commands` must be a sequence".to_string(),
                    });
                };
                commands = Some(parse_steps(items, depth)?);
            }
            "env" => env = parse_env_map(v, "retry.env")?,
            "label" => label = optional_non_empty_string(v, "retry")?,
            other => {
                return Err(FlowParseError::InvalidStep {
                    command: "retry".to_string(),
                    detail: format!("unknown field `{other}`"),
                });
            }
        }
    }

    let target = match (file, commands) {
        (Some(f), None) => RunFlowTarget::File(f),
        (None, Some(cmds)) => RunFlowTarget::Commands(cmds),
        (Some(_), Some(_)) => {
            return Err(FlowParseError::InvalidStep {
                command: "retry".to_string(),
                detail: "cannot specify both `file` and inline `commands`".to_string(),
            });
        }
        (None, None) => {
            return Err(FlowParseError::InvalidStep {
                command: "retry".to_string(),
                detail: "requires either `file` or inline `commands`".to_string(),
            });
        }
    };

    Ok(RetryStep {
        max_retries,
        target,
        env,
        label,
    })
}

/// Statically validates that a parsed `maestro/v1` flow never targets an `appId` other than
/// `expected_app_id`.
///
/// Inspects `header.app_id`, `header.on_flow_start`, `header.on_flow_failure`,
/// `header.on_flow_complete`, and every [`FlowStep`] (recursively descending into inline `runFlow.commands`, `repeat.commands`, and
/// `retry.commands`) for `launchApp`, `stopApp`, `killApp`, and `clearState` targets. Resolves
/// static `${VAR}` interpolations against `env` plus scoped header/block `env` frames, failing
/// closed on any unresolvable `${...}` dynamic app ID or mismatch with `expected_app_id`.
pub fn validate_flow_app_id_confinement(
    flow: &ParsedFlow,
    expected_app_id: &str,
    env: &BTreeMap<String, String>,
) -> Result<(), String> {
    check_flow_app_id_confinement(flow, expected_app_id, &mut EnvStack::new(env.clone()))
}

fn check_flow_app_id_confinement(
    flow: &ParsedFlow,
    expected_app_id: &str,
    env_stack: &mut EnvStack,
) -> Result<(), String> {
    let mut header_frame = BTreeMap::new();
    for (k, v) in &flow.header.env {
        let interp = env_stack
            .interpolate(v)
            .map_err(|err| format!("header env `{k}` interpolation failed: {err}"))?;
        header_frame.insert(k.clone(), interp);
    }
    let pushed_header = !header_frame.is_empty();
    if pushed_header {
        env_stack.push(header_frame);
    }

    let result = (|| -> Result<(), String> {
        if let Some(ref raw_app_id) = flow.header.app_id {
            check_confined_app_id(raw_app_id, expected_app_id, env_stack, "header appId")?;
        }
        if let Some(ref raw_url) = flow.header.url {
            check_confined_app_id(raw_url, expected_app_id, env_stack, "header url")?;
        }
        check_steps_app_id_confinement(
            &flow.header.on_flow_start,
            expected_app_id,
            env_stack,
            0,
            "onFlowStart",
        )?;
        check_steps_app_id_confinement(&flow.steps, expected_app_id, env_stack, 0, "flow step")?;
        check_steps_app_id_confinement(
            &flow.header.on_flow_failure,
            expected_app_id,
            env_stack,
            0,
            "onFlowFailure",
        )?;
        check_steps_app_id_confinement(
            &flow.header.on_flow_complete,
            expected_app_id,
            env_stack,
            0,
            "onFlowComplete",
        )?;
        Ok(())
    })();

    if pushed_header {
        env_stack.pop();
    }
    result
}

/// The app that a flow header means by `raw`, its `appId` or `url`, when the header's own `flow_env` and
/// the `base_env` of the run define every variable in it. `None` for anything that is only known at runtime.
#[must_use]
pub fn static_app_id(
    raw: &str,
    base_env: &BTreeMap<String, String>,
    flow_env: &BTreeMap<String, String>,
) -> Option<String> {
    let mut env = EnvStack::new(base_env.clone());
    let frame = flow_env
        .iter()
        .map(|(name, value)| Some((name.clone(), env.interpolate(value).ok()?)))
        .collect::<Option<_>>()?;
    env.push(frame);
    resolve_static_app_id(raw, &env, "appId").ok()
}

fn resolve_static_app_id(raw: &str, env: &EnvStack, location: &str) -> Result<String, String> {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;

    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'$' && bytes[i + 1] == b'{' {
            let name_start = i + 2;
            let Some(rel_close) = raw[name_start..].find('}') else {
                return Err(format!(
                    "{location} contains unclosed variable expression `{raw}`"
                ));
            };
            let var_name = &raw[name_start..name_start + rel_close];
            let valid_ident = !var_name.is_empty() && {
                let mut vb = var_name.bytes();
                let first = vb.next().expect("non-empty");
                (first.is_ascii_alphabetic() || first == b'_')
                    && vb.all(|b| b.is_ascii_alphanumeric() || b == b'_')
            };
            if !valid_ident {
                return Err(format!(
                    "{location} uses dynamic or invalid appId expression `{raw}`"
                ));
            }
            let Some(val) = env.get(var_name) else {
                return Err(format!(
                    "{location} uses unresolvable dynamic appId `{raw}` (variable `{var_name}` is not defined)"
                ));
            };
            if val.contains("${") {
                return Err(format!(
                    "{location} resolved `{var_name}` to dynamic appId `{val}`"
                ));
            }
            out.push_str(val);
            if out.len() > crate::executor::MAX_INTERPOLATED_BYTES {
                return Err(format!("{location} appId exceeds maximum length"));
            }
            i = name_start + rel_close + 1;
            continue;
        }
        let ch = raw[i..].chars().next().expect("valid UTF-8");
        out.push(ch);
        i += ch.len_utf8();
    }

    if out.trim().is_empty() {
        return Err(format!("{location} resolved to an empty appId"));
    }
    Ok(out)
}

fn check_confined_app_id(
    raw: &str,
    expected_app_id: &str,
    env: &EnvStack,
    location: &str,
) -> Result<(), String> {
    let resolved = resolve_static_app_id(raw, env, location)?;
    if resolved != expected_app_id {
        return Err(format!(
            "{location} targets appId `{resolved}`, which does not match configured appId `{expected_app_id}`"
        ));
    }
    Ok(())
}

fn check_steps_app_id_confinement(
    steps: &[FlowStep],
    expected_app_id: &str,
    env: &mut EnvStack,
    depth: usize,
    scope: &str,
) -> Result<(), String> {
    if depth > MAX_PARSE_DEPTH {
        return Err(format!(
            "{scope} exceeds maximum nesting depth of {MAX_PARSE_DEPTH}"
        ));
    }
    for step in steps {
        match step {
            FlowStep::LaunchApp(s) => {
                if let Some(ref app_id) = s.app_id {
                    check_confined_app_id(
                        app_id,
                        expected_app_id,
                        env,
                        &format!("{scope} launchApp"),
                    )?;
                }
            }
            FlowStep::StopApp(s) => {
                if let Some(ref app_id) = s.app_id {
                    check_confined_app_id(
                        app_id,
                        expected_app_id,
                        env,
                        &format!("{scope} stopApp"),
                    )?;
                }
            }
            FlowStep::KillApp(s) => {
                if let Some(ref app_id) = s.app_id {
                    check_confined_app_id(
                        app_id,
                        expected_app_id,
                        env,
                        &format!("{scope} killApp"),
                    )?;
                }
            }
            FlowStep::ClearState(s) => {
                if let Some(ref app_id) = s.app_id {
                    check_confined_app_id(
                        app_id,
                        expected_app_id,
                        env,
                        &format!("{scope} clearState"),
                    )?;
                }
            }
            FlowStep::RunFlow(s) => {
                if let RunFlowTarget::Commands(ref cmds) = s.target {
                    let mut child_frame = BTreeMap::new();
                    for (k, v) in &s.env {
                        let interp = env.interpolate(v).map_err(|err| {
                            format!("runFlow env `{k}` interpolation failed: {err}")
                        })?;
                        child_frame.insert(k.clone(), interp);
                    }
                    let pushed = !child_frame.is_empty();
                    if pushed {
                        env.push(child_frame);
                    }
                    let res = check_steps_app_id_confinement(
                        cmds,
                        expected_app_id,
                        env,
                        depth + 1,
                        "runFlow",
                    );
                    if pushed {
                        env.pop();
                    }
                    res?;
                }
            }
            FlowStep::Repeat(s) => {
                check_steps_app_id_confinement(
                    &s.commands,
                    expected_app_id,
                    env,
                    depth + 1,
                    "repeat",
                )?;
            }
            FlowStep::Retry(s) => {
                if let RunFlowTarget::Commands(ref cmds) = s.target {
                    let mut child_frame = BTreeMap::new();
                    for (k, v) in &s.env {
                        let interp = env.interpolate(v).map_err(|err| {
                            format!("retry env `{k}` interpolation failed: {err}")
                        })?;
                        child_frame.insert(k.clone(), interp);
                    }
                    let pushed = !child_frame.is_empty();
                    if pushed {
                        env.push(child_frame);
                    }
                    let res = check_steps_app_id_confinement(
                        cmds,
                        expected_app_id,
                        env,
                        depth + 1,
                        "retry",
                    );
                    if pushed {
                        env.pop();
                    }
                    res?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Maximum recursive `(flow_path, effective_env)` visits during closure `appId` preflight.
pub const MAX_PREFLIGHT_VISITS: usize = 4_096;

/// Statically validates `appId` / `url` confinement across every flow and subflow in a collected
/// [`FlowClosure`].
///
/// Walks `runFlow`/`retry` file calls starting from `closure.main` so statically-passed subflow
/// `env` frames propagate accurately, memoizing `(flow_path, effective_env)` states and capping
/// total visits at [`MAX_PREFLIGHT_VISITS`] so diamond DAGs stay linear and adversarial dynamic
/// fan-outs fail closed. Also checks every remaining `Flow` file in `closure.files`.
pub fn validate_closure_app_id_confinement(
    closure: &FlowClosure,
    expected_app_id: &str,
    base_env: &BTreeMap<String, String>,
) -> Result<(), String> {
    validate_closure_app_id_confinement_with_overrides(
        closure,
        expected_app_id,
        base_env,
        &BTreeMap::new(),
    )
}

/// [`validate_closure_app_id_confinement`] for a run whose `env_overrides` win over every flow `env`.
pub fn validate_closure_app_id_confinement_with_overrides(
    closure: &FlowClosure,
    expected_app_id: &str,
    base_env: &BTreeMap<String, String>,
    env_overrides: &BTreeMap<String, String>,
) -> Result<(), String> {
    validate_parsed_closure(closure, None, expected_app_id, base_env, env_overrides)
}

/// [`validate_closure_app_id_confinement_with_overrides`] for the hooks of a workspace `config.yaml`.
pub fn validate_workspace_hooks_app_id_confinement(
    hooks: &WorkspaceHooks,
    expected_app_id: &str,
    base_env: &BTreeMap<String, String>,
    env_overrides: &BTreeMap<String, String>,
) -> Result<(), String> {
    validate_parsed_closure(
        &hooks.closure,
        Some(&hooks.flow),
        expected_app_id,
        base_env,
        env_overrides,
    )
}

/// `parsed_main` stands in for a main file that is not itself a flow.
fn validate_parsed_closure(
    closure: &FlowClosure,
    parsed_main: Option<&ParsedFlow>,
    expected_app_id: &str,
    base_env: &BTreeMap<String, String>,
    env_overrides: &BTreeMap<String, String>,
) -> Result<(), String> {
    let mut parsed_by_path: BTreeMap<&str, ParsedFlow> = BTreeMap::new();
    for file in &closure.files {
        if file.kind != FlowReferenceKind::Flow {
            continue;
        }
        if file.path == closure.main
            && let Some(parsed) = parsed_main
        {
            parsed_by_path.insert(file.path.as_str(), parsed.clone());
            continue;
        }
        let text = std::str::from_utf8(&file.bytes)
            .map_err(|err| format!("flow `{}` is not valid UTF-8: {err}", file.source))?;
        let parsed = parse_flow(text)
            .map_err(|err| format!("flow `{}` failed to parse: {err}", file.source))?;
        parsed_by_path.insert(file.path.as_str(), parsed);
    }

    let mut validated: HashSet<String> = HashSet::new();
    let mut visited_states: HashSet<(String, EnvSnapshot)> = HashSet::new();
    let mut visits: usize = 0;
    let mut call_stack: Vec<String> = Vec::new();
    // Clones share it.
    let base = EnvStack::with_overrides(base_env.clone(), env_overrides.clone());

    if parsed_by_path.contains_key(closure.main.as_str()) {
        validate_flow_tree(
            closure.main.as_str(),
            &parsed_by_path,
            expected_app_id,
            &mut base.clone(),
            &mut validated,
            &mut visited_states,
            &mut visits,
            &mut call_stack,
        )?;
    }

    // Belt-and-suspenders: ensure every YAML flow file in the closure was validated.
    for (path, parsed) in &parsed_by_path {
        if !validated.contains(*path) {
            check_flow_app_id_confinement(parsed, expected_app_id, &mut base.clone())
                .map_err(|err| format!("flow `{path}` violates appId confinement: {err}"))?;
        }
    }
    Ok(())
}

/// Every variable that an `env` block of `closure` sets, as `(name, value)`: as written, and as it is at
/// runtime, for each scope the block runs in. `base_env` and `env_overrides` are those of the run.
#[must_use]
pub fn closure_env(
    closure: &FlowClosure,
    base_env: &BTreeMap<String, String>,
    env_overrides: &BTreeMap<String, String>,
) -> BTreeSet<(String, String)> {
    parsed_closure_env(closure, None, base_env, [env_overrides])
}

/// [`closure_env`] for a flow that runs once with each of `env_overrides`.
#[must_use]
pub fn closure_env_for_each<'a>(
    closure: &FlowClosure,
    base_env: &BTreeMap<String, String>,
    env_overrides: impl IntoIterator<Item = &'a BTreeMap<String, String>>,
) -> BTreeSet<(String, String)> {
    parsed_closure_env(closure, None, base_env, env_overrides)
}

/// [`closure_env`] for the hooks of a workspace `config.yaml`, which run with each of `env_overrides`.
#[must_use]
pub fn workspace_hooks_env<'a>(
    hooks: &WorkspaceHooks,
    base_env: &BTreeMap<String, String>,
    env_overrides: impl IntoIterator<Item = &'a BTreeMap<String, String>>,
) -> BTreeSet<(String, String)> {
    parsed_closure_env(&hooks.closure, Some(&hooks.flow), base_env, env_overrides)
}

/// `parsed_main` stands in for a main file that is not itself a flow.
fn parsed_closure_env<'a>(
    closure: &FlowClosure,
    parsed_main: Option<&ParsedFlow>,
    base_env: &BTreeMap<String, String>,
    env_overrides: impl IntoIterator<Item = &'a BTreeMap<String, String>>,
) -> BTreeSet<(String, String)> {
    let mut walk = EnvWalk::default();
    for file in &closure.files {
        if file.kind != FlowReferenceKind::Flow {
            continue;
        }
        let Ok(text) = std::str::from_utf8(&file.bytes) else {
            continue;
        };
        if let Ok(docs) = parse_yaml_documents(text) {
            docs.iter()
                .for_each(|doc| written_env(doc, &mut walk.found));
        }
        // A flow that does not parse never runs, so it has no runtime values.
        let parsed = match parsed_main {
            Some(parsed) if file.path == closure.main => Some(parsed.clone()),
            _ => parse_flow(text).ok(),
        };
        if let Some(parsed) = parsed {
            let data = parsed.header.data.iter().flat_map(FlowData::pairs);
            walk.found
                .extend(data.map(|(name, value)| (name.to_string(), value.to_string())));
            walk.flows.insert(file.path.clone(), Rc::new(parsed));
        }
    }
    let paths: Vec<String> = walk.flows.keys().cloned().collect();
    for overrides in env_overrides {
        walk.reached.clear();
        walk.visited.clear();
        // Clones share it.
        let base = EnvStack::with_overrides(base_env.clone(), overrides.clone());
        walk.flow(&closure.main, &mut base.clone());
        // Like the confinement check, also look at a flow file that no step seems to reach.
        for path in &paths {
            if !walk.reached.contains(path) {
                walk.flow(path, &mut base.clone());
            }
        }
    }
    walk.found
}

/// Adds the values of all `env` blocks in `value` as they are written.
fn written_env(value: &YamlValue, found: &mut BTreeSet<(String, String)>) {
    match value {
        YamlValue::Seq(items) => items.iter().for_each(|item| written_env(item, found)),
        YamlValue::Map(entries) => {
            for (key, value) in entries {
                if key == "env"
                    && let YamlValue::Map(vars) = value
                {
                    found.extend(vars.iter().filter_map(|(name, value)| {
                        Some((name.clone(), yaml_scalar_to_string(value, "env").ok()?))
                    }));
                }
                written_env(value, found);
            }
        }
        _ => {}
    }
}

/// Follows the flows of a closure with the scopes of [`crate::executor::FlowExecutor`]: the values of an
/// `env` block are resolved in the scope around it, and only then become visible, all at once.
#[derive(Default)]
struct EnvWalk {
    flows: BTreeMap<String, Rc<ParsedFlow>>,
    found: BTreeSet<(String, String)>,
    reached: HashSet<String>,
    visited: HashSet<(String, EnvSnapshot)>,
    call_stack: Vec<String>,
}

impl EnvWalk {
    fn flow(&mut self, path: &str, scope: &mut EnvStack) {
        // The confinement check has the same limits, and refuses to run a closure that exceeds them.
        if self.call_stack.iter().any(|caller| caller == path)
            || self.visited.len() >= MAX_PREFLIGHT_VISITS
            || !self.visited.insert((path.to_string(), scope.snapshot()))
        {
            return;
        }
        let Some(flow) = self.flows.get(path).map(Rc::clone) else {
            return;
        };
        self.reached.insert(path.to_string());
        self.call_stack.push(path.to_string());
        let dir = Path::new(path).parent().unwrap_or(Path::new(""));
        self.in_child_scope(&flow.header.env, scope, |walk, scope| {
            for steps in [
                &flow.header.on_flow_start,
                &flow.steps,
                &flow.header.on_flow_failure,
                &flow.header.on_flow_complete,
            ] {
                walk.steps(dir, steps, scope);
            }
        });
        self.call_stack.pop();
    }

    fn steps(&mut self, dir: &Path, steps: &[FlowStep], scope: &mut EnvStack) {
        for step in steps {
            let (env, target) = match step {
                FlowStep::RunFlow(step) => (&step.env, &step.target),
                FlowStep::Retry(step) => (&step.env, &step.target),
                FlowStep::Repeat(step) => {
                    self.steps(dir, &step.commands, scope);
                    continue;
                }
                FlowStep::RunScript(step) => {
                    self.in_child_scope(&step.env, scope, |_, _| {});
                    continue;
                }
                _ => continue,
            };
            self.in_child_scope(env, scope, |walk, scope| match target {
                RunFlowTarget::File(file) => {
                    walk.flow(&resolve_closure_rel_path(dir, file), scope);
                }
                RunFlowTarget::Commands(commands) => walk.steps(dir, commands, scope),
            });
        }
    }

    fn in_child_scope(
        &mut self,
        env: &BTreeMap<String, String>,
        scope: &mut EnvStack,
        run: impl FnOnce(&mut Self, &mut EnvStack),
    ) {
        let frame: BTreeMap<String, String> = env
            .iter()
            .filter_map(|(name, value)| Some((name.clone(), scope.interpolate(value).ok()?)))
            .collect();
        self.found.extend(frame.clone());
        scope.push(frame);
        run(self, scope);
        scope.pop();
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_flow_tree(
    rel_path: &str,
    parsed_by_path: &BTreeMap<&str, ParsedFlow>,
    expected_app_id: &str,
    stack: &mut EnvStack,
    validated: &mut HashSet<String>,
    visited_states: &mut HashSet<(String, EnvSnapshot)>,
    visits: &mut usize,
    call_stack: &mut Vec<String>,
) -> Result<(), String> {
    if call_stack.iter().any(|p| p == rel_path) {
        return Ok(());
    }
    let state_key = (rel_path.to_string(), stack.snapshot());
    if !visited_states.insert(state_key) {
        return Ok(());
    }
    *visits = visits.saturating_add(1);
    if *visits > MAX_PREFLIGHT_VISITS {
        return Err(format!(
            "flow preflight confinement exceeded maximum visit budget ({MAX_PREFLIGHT_VISITS}); simplify subflow fan-out"
        ));
    }
    let Some(parsed) = parsed_by_path.get(rel_path) else {
        return Ok(());
    };
    check_flow_app_id_confinement(parsed, expected_app_id, stack)
        .map_err(|err| format!("flow `{rel_path}` violates appId confinement: {err}"))?;
    validated.insert(rel_path.to_string());

    let mut header_frame = BTreeMap::new();
    for (k, v) in &parsed.header.env {
        let interp = stack
            .interpolate(v)
            .map_err(|err| format!("flow `{rel_path}` header env `{k}`: {err}"))?;
        header_frame.insert(k.clone(), interp);
    }
    stack.push(header_frame);

    call_stack.push(rel_path.to_string());
    let dir = Path::new(rel_path)
        .parent()
        .unwrap_or_else(|| Path::new(""));
    for steps in [
        &parsed.header.on_flow_start,
        &parsed.steps,
        &parsed.header.on_flow_failure,
        &parsed.header.on_flow_complete,
    ] {
        validate_referenced_subflows(
            dir,
            steps,
            parsed_by_path,
            expected_app_id,
            stack,
            validated,
            visited_states,
            visits,
            call_stack,
        )?;
    }
    call_stack.pop();
    stack.pop();
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_referenced_subflows(
    current_dir: &Path,
    steps: &[FlowStep],
    parsed_by_path: &BTreeMap<&str, ParsedFlow>,
    expected_app_id: &str,
    stack: &mut EnvStack,
    validated: &mut HashSet<String>,
    visited_states: &mut HashSet<(String, EnvSnapshot)>,
    visits: &mut usize,
    call_stack: &mut Vec<String>,
) -> Result<(), String> {
    for step in steps {
        match step {
            FlowStep::RunFlow(rf) => {
                let mut child_frame = BTreeMap::new();
                for (k, v) in &rf.env {
                    let interp = stack
                        .interpolate(v)
                        .map_err(|err| format!("runFlow env `{k}`: {err}"))?;
                    child_frame.insert(k.clone(), interp);
                }
                let pushed = !child_frame.is_empty();
                if pushed {
                    stack.push(child_frame);
                }
                let res = match &rf.target {
                    RunFlowTarget::File(sub) => {
                        let resolved = resolve_closure_rel_path(current_dir, sub);
                        validate_flow_tree(
                            &resolved,
                            parsed_by_path,
                            expected_app_id,
                            stack,
                            validated,
                            visited_states,
                            visits,
                            call_stack,
                        )
                    }
                    RunFlowTarget::Commands(cmds) => validate_referenced_subflows(
                        current_dir,
                        cmds,
                        parsed_by_path,
                        expected_app_id,
                        stack,
                        validated,
                        visited_states,
                        visits,
                        call_stack,
                    ),
                };
                if pushed {
                    stack.pop();
                }
                res?;
            }
            FlowStep::Retry(rt) => {
                let mut child_frame = BTreeMap::new();
                for (k, v) in &rt.env {
                    let interp = stack
                        .interpolate(v)
                        .map_err(|err| format!("retry env `{k}`: {err}"))?;
                    child_frame.insert(k.clone(), interp);
                }
                let pushed = !child_frame.is_empty();
                if pushed {
                    stack.push(child_frame);
                }
                let res = match &rt.target {
                    RunFlowTarget::File(sub) => {
                        let resolved = resolve_closure_rel_path(current_dir, sub);
                        validate_flow_tree(
                            &resolved,
                            parsed_by_path,
                            expected_app_id,
                            stack,
                            validated,
                            visited_states,
                            visits,
                            call_stack,
                        )
                    }
                    RunFlowTarget::Commands(cmds) => validate_referenced_subflows(
                        current_dir,
                        cmds,
                        parsed_by_path,
                        expected_app_id,
                        stack,
                        validated,
                        visited_states,
                        visits,
                        call_stack,
                    ),
                };
                if pushed {
                    stack.pop();
                }
                res?;
            }
            FlowStep::Repeat(rep) => {
                validate_referenced_subflows(
                    current_dir,
                    &rep.commands,
                    parsed_by_path,
                    expected_app_id,
                    stack,
                    validated,
                    visited_states,
                    visits,
                    call_stack,
                )?;
            }
            _ => {}
        }
    }
    Ok(())
}

pub(crate) fn resolve_closure_rel_path(current_dir: &Path, target: &str) -> String {
    let joined = if current_dir.as_os_str().is_empty() {
        PathBuf::from(target)
    } else {
        current_dir.join(target)
    };
    let mut out = PathBuf::new();
    for component in joined.components() {
        match component {
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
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
    out.to_string_lossy().replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use super::{
        EnvStack, EnvWalk, FlowStep, HashSet, MAX_PREFLIGHT_VISITS, Rc, parse_flow,
        validate_flow_app_id_confinement, validate_flow_tree,
    };
    use std::collections::BTreeMap;

    fn env(vars: &[(&str, &str)]) -> BTreeMap<String, String> {
        vars.iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect()
    }

    #[test]
    fn env_snapshots_compare_what_is_visible_and_share_the_frames() {
        let mut stack =
            EnvStack::with_overrides(env(&[("A", "1"), ("B", "2")]), env(&[("O", "9")]));
        let base = stack.snapshot();
        // The same values from another frame, or behind an override.
        for frame in [&[][..], &[("A", "1")], &[("O", "ignored")]] {
            stack.push(env(frame));
            assert_eq!(stack.snapshot(), base, "{frame:?}");
            stack.pop();
        }
        for frame in [
            &[("A", "2")][..],
            &[("A", "")],
            &[("C", "")],
            &[("AB", "1")],
        ] {
            stack.push(env(frame));
            assert_ne!(stack.snapshot(), base, "{frame:?}");
            stack.pop();
        }
        assert_eq!(stack.snapshot(), base);
        // An inner frame that restores the value of the base.
        stack.push(env(&[("A", "2")]));
        stack.push(env(&[("A", "1")]));
        assert_eq!(stack.snapshot(), base);
    }

    /// The large values are inherited from the run and from the main flow, and each call adds a small
    /// one, and a large one that an override shadows.
    #[test]
    fn preflight_visits_share_inherited_env_and_skip_repeated_ones() {
        const CALLS: usize = 200;
        let big = "x".repeat(60_000);
        let mut main = format!("appId: a.b\nenv:\n  HEADER: {big}\n---\n");
        for call in 0..CALLS {
            // Every call twice, the second time with a value that is inherited anyway.
            main += &format!("- runFlow: {{ file: sub.yaml, env: {{ N: '{call}' }} }}\n");
            main += &format!(
                "- runFlow: {{ file: sub.yaml, env: {{ N: '{call}', SAME: '1', FIXED: '${{HEADER}}{call}' }} }}\n"
            );
        }
        let flows = [
            ("main.yaml", main.as_str()),
            ("sub.yaml", "appId: a.b\n---\n- launchApp\n"),
        ]
        .map(|(path, text)| (path, parse_flow(text).unwrap()));
        let base = EnvStack::with_overrides(
            env(&[("BASE", &big), ("SAME", "1")]),
            env(&[("FIXED", "yes")]),
        );

        let mut walk = EnvWalk::default();
        for (path, flow) in &flows {
            walk.flows
                .insert((*path).to_string(), Rc::new(flow.clone()));
        }
        walk.flow("main.yaml", &mut base.clone());

        let mut visited = HashSet::new();
        let mut visits = 0;
        validate_flow_tree(
            "main.yaml",
            &BTreeMap::from(flows),
            "a.b",
            &mut base.clone(),
            &mut HashSet::new(),
            &mut visited,
            &mut visits,
            &mut Vec::new(),
        )
        .unwrap();
        assert_eq!(visits, CALLS + 1);

        for visited in [&walk.visited, &visited] {
            assert_eq!(visited.len(), CALLS + 1);
            // Only one copy of each large value, whatever the number of visits.
            for (name, users) in [("BASE", CALLS + 1), ("HEADER", CALLS)] {
                let copies: Vec<*const u8> = visited
                    .iter()
                    .filter_map(|(_, env)| Some(env.get(name)?.as_ptr()))
                    .collect();
                assert_eq!(copies.len(), users, "{name}");
                assert_eq!(copies.iter().collect::<HashSet<_>>().len(), 1, "{name}");
            }
            let kept: BTreeMap<*const u8, usize> = visited
                .iter()
                .flat_map(|(_, env)| env.kept())
                .map(|value| (value.as_ptr(), value.len()))
                .collect();
            assert!(kept.values().sum::<usize>() < 3 * big.len());
        }
        const { assert!(CALLS < MAX_PREFLIGHT_VISITS) };
    }

    #[test]
    fn parse_launch_app_distinguishes_omitted_empty_and_explicit_permissions() {
        let yaml = r#"appId: dev.deja.example
---
- launchApp
- launchApp:
    appId: dev.deja.example
    permissions: {}
- launchApp:
    appId: dev.deja.example
    permissions:
      all: deny
      location: allow
"#;
        let parsed = parse_flow(yaml).expect("parse flow yaml");
        assert_eq!(parsed.steps.len(), 3);

        match &parsed.steps[0] {
            FlowStep::LaunchApp(step) => assert_eq!(step.permissions, None),
            other => panic!("expected LaunchApp, got {other:?}"),
        }
        match &parsed.steps[1] {
            FlowStep::LaunchApp(step) => assert_eq!(step.permissions, Some(BTreeMap::new())),
            other => panic!("expected LaunchApp, got {other:?}"),
        }
        match &parsed.steps[2] {
            FlowStep::LaunchApp(step) => {
                let mut expected = BTreeMap::new();
                expected.insert("all".to_string(), "deny".to_string());
                expected.insert("location".to_string(), "allow".to_string());
                assert_eq!(step.permissions, Some(expected));
            }
            other => panic!("expected LaunchApp, got {other:?}"),
        }
    }

    #[test]
    fn app_id_confinement_accepts_matching_static_and_interpolated_targets() {
        let yaml = r#"appId: ${TARGET_APP}
env:
  LOCAL_APP: ${TARGET_APP}
onFlowStart:
  - clearState: ${LOCAL_APP}
onFlowComplete:
  - stopApp: dev.deja.shop
---
- launchApp:
    appId: ${TARGET_APP}
- runFlow:
    env:
      NESTED_APP: dev.deja.shop
    commands:
      - repeat:
          times: 1
          commands:
            - retry:
                maxRetries: 1
                commands:
                  - killApp: ${NESTED_APP}
"#;
        let parsed = parse_flow(yaml).expect("parse flow");
        let mut env = BTreeMap::new();
        env.insert("TARGET_APP".to_string(), "dev.deja.shop".to_string());
        validate_flow_app_id_confinement(&parsed, "dev.deja.shop", &env)
            .expect("matching targets should pass");
    }

    #[test]
    fn app_id_confinement_rejects_mismatches_in_header_hooks_and_nested_steps() {
        let empty = BTreeMap::new();

        let bad_header = parse_flow("appId: com.evil.app\n---\n- launchApp\n").unwrap();
        assert!(validate_flow_app_id_confinement(&bad_header, "dev.deja.shop", &empty).is_err());

        let bad_hook = parse_flow(
            "appId: dev.deja.shop\nonFlowStart:\n  - clearState: com.apple.Preferences\n---\n- launchApp\n",
        )
        .unwrap();
        assert!(validate_flow_app_id_confinement(&bad_hook, "dev.deja.shop", &empty).is_err());

        let bad_complete = parse_flow(
            "appId: dev.deja.shop\nonFlowComplete:\n  - stopApp: com.other.app\n---\n- launchApp\n",
        )
        .unwrap();
        assert!(validate_flow_app_id_confinement(&bad_complete, "dev.deja.shop", &empty).is_err());

        let bad_nested = parse_flow(
            "appId: dev.deja.shop\n---\n- repeat:\n    times: 1\n    commands:\n      - runFlow:\n          commands:\n            - retry:\n                maxRetries: 1\n                commands:\n                  - killApp: com.other.app\n",
        )
        .unwrap();
        assert!(validate_flow_app_id_confinement(&bad_nested, "dev.deja.shop", &empty).is_err());

        let unresolved =
            parse_flow("appId: dev.deja.shop\n---\n- launchApp: ${UNKNOWN_APP}\n").unwrap();
        let err = validate_flow_app_id_confinement(&unresolved, "dev.deja.shop", &empty)
            .expect_err("unresolved dynamic appId must fail");
        assert!(err.contains("unresolvable dynamic appId"));
    }

    #[test]
    fn app_id_confinement_validates_header_url_targets() {
        let empty = BTreeMap::new();

        // A native flow or file-backed subflow with `url:` (and no `appId:`) must fail closed.
        let url_only = parse_flow("url: https://evil.example\n---\n- assertVisible: Hi\n").unwrap();
        let err = validate_flow_app_id_confinement(&url_only, "dev.deja.shop", &empty)
            .expect_err("url header must be rejected on native bundle appId");
        assert!(err.contains("header url"));

        // Dynamic unresolved `url:` must fail closed.
        let dyn_url = parse_flow("url: ${TARGET_URL}\n---\n- assertVisible: Hi\n").unwrap();
        assert!(
            validate_flow_app_id_confinement(&dyn_url, "http://127.0.0.1:3000", &empty).is_err()
        );

        // Confined web flow whose `url:` matches `expected_app_id` passes; mismatched URL fails.
        let ok_web = parse_flow("url: http://127.0.0.1:3000\n---\n- assertVisible: Hi\n").unwrap();
        validate_flow_app_id_confinement(&ok_web, "http://127.0.0.1:3000", &empty)
            .expect("matching web url header should pass");
        assert!(
            validate_flow_app_id_confinement(&ok_web, "http://127.0.0.1:4000", &empty).is_err()
        );
    }
    #[test]
    fn css_size_and_traits_are_selector_keys() {
        use crate::selector::Selector;
        let selector = |body: &str| {
            let flow = parse_flow(&format!("appId: a.b\n---\n- tapOn:\n{body}"))?;
            match &flow.steps[0] {
                FlowStep::TapOn(step) => Ok(step.selector.clone()),
                step => panic!("unexpected {step:?}"),
            }
        };
        assert_eq!(
            selector(
                "    text: Save\n    css: form > .primary\n    traits: button, enabled\n    width: 100\n    height: 44\n    tolerance: 2\n    index: 1\n"
            )
            .unwrap(),
            Selector {
                text: Some("Save".to_string()),
                css: Some("form > .primary".to_string()),
                traits: Some("button, enabled".to_string()),
                width: Some(100),
                height: Some(44),
                tolerance: Some(2),
                index: Some(1),
                ..Selector::default()
            }
        );
        for alone in ["css: '#save'", "traits: ${KIND}", "width: 10", "height: 10"] {
            assert!(selector(&format!("    {alone}\n")).is_ok(), "{alone}");
        }
        for wrong in [
            "css: ''",
            "css: [a]",
            "traits: buton",
            "traits: ','",
            "width: wide",
            "height: -1",
            "tolerance: 3",
        ] {
            let parsed: Result<Selector, super::FlowParseError> =
                selector(&format!("    {wrong}\n"));
            assert!(parsed.is_err(), "{wrong}");
        }
    }

    #[test]
    fn a_key_chord_is_split_into_modifiers_and_key() {
        let press = |yaml: &str| {
            let flow = parse_flow(&format!("appId: a.b\n---\n- pressKey: {yaml}\n")).unwrap();
            match &flow.steps[0] {
                FlowStep::PressKey(step) => (step.modifiers.join(" "), step.key.clone()),
                step => panic!("unexpected {step:?}"),
            }
        };
        for (yaml, modifiers, key) in [
            ("cmd+a", "cmd", "a"),
            ("Shift + Tab", "Shift", "Tab"),
            ("ctrl+shift+z", "ctrl shift", "z"),
            ("cmd++", "cmd", "+"),
            ("'+'", "", "+"),
            ("Volume Up", "", "Volume Up"),
            ("a+b", "", "a+b"),
            ("{key: cmd+a, modifiers: [Shift]}", "cmd Shift", "a"),
            ("{key: a, modifiers: [Meta]}", "Meta", "a"),
        ] {
            assert_eq!(
                press(yaml),
                (modifiers.to_string(), key.to_string()),
                "{yaml}"
            );
        }
    }
}
