//! Platform-neutral `maestro/v1` YAML interpreter, `PlatformDriver` abstraction,
//! selector matching, structured failure classification, adaptive polling/settle primitives,
//! driver capability contracts, latency telemetry, and JUnit XML writer.

mod audit;
pub mod backoff;
pub mod capabilities;
pub mod checkpoint;
pub mod classifier;
pub mod data;
pub mod driver;
pub mod executor;
pub mod js;
pub mod junit;
pub mod observe;
pub mod parser;
pub mod platform_support;
mod random;
pub mod selector;
mod staging;
mod template;
pub mod timing;
pub mod trace;
mod traits;
pub mod tree_busy;
mod visual_diff;
pub mod workspace_config;

/// Canonical crate identifier used by workspace smoke checks.
pub const CRATE_NAME: &str = "deja-flow";

/// Direct upstream workspace crates linked by `deja-flow`.
pub const UPSTREAM_CRATES: &[&str] = &[deja_core::CRATE_NAME];

pub use backoff::{
    HashableNode, PollSchedule, SettleOutcome, SettleTracker, hash_hierarchy_nodes,
    is_volatile_system_chrome,
};
pub use capabilities::{
    DriverCapabilities, DriverCapability, ObservationSource, UnsupportedCapability, VisibleContext,
};
pub use checkpoint::{
    CheckpointEntry, CheckpointEntryStatus, CheckpointLimits, CheckpointReport, CheckpointSettings,
    CheckpointStatus, PruneReport, PruneScope, list_checkpoints, prune_checkpoints,
};
pub use classifier::{
    ClassificationInput, FailedStepContext, FailedStepReport, FailureClassifier, StepFailureKind,
    StepSource, count_assertions_in_closure, count_assertions_in_flow_yaml,
};
pub use data::{
    DEFAULT_MAX_ROWS, DataError, DataRow, FlowData, MAX_ROWS, RowSelector, name_rows, run_overrides,
};
pub use deja_core::screenshot_file_path;
pub use driver::{
    ActAction, ActOutcome, ActPayload, ColorScheme, DeviceOrientation, DriverCrashSignal,
    DriverError, DriverFuture, GeoPoint, KeyPress, LaunchOptions, OpenLinkOptions, PlatformDriver,
    SwipeParams, UiHierarchy, UiNode, UiPoint, UiRect, UiSize, WaitSelectorOutcome,
    WaitSelectorRequest,
};
pub use executor::{
    DEFAULT_ACTION_FAIL_FAST_MIN_WAIT, DEFAULT_ACTION_FAIL_FAST_SETTLE_POLLS,
    DEFAULT_HOLD_SCROLL_MS, EnvStack, FlowExecutionConfig, FlowExecutionError,
    FlowExecutionOutcome, FlowExecutor, MAX_FLOW_DEPTH, MAX_INTERPOLATED_BYTES,
    MAX_REPEAT_ITERATIONS, MAX_RETRIES, VisualMismatch,
};
pub use js::{
    DEFAULT_SCRIPT_TIMEOUT, MAX_HTTP_REQUEST_BODY_BYTES, NoScriptHttp, RuntimeSecrets,
    ScriptFormField, ScriptFormValue, ScriptHttpClient, ScriptHttpRequest, ScriptHttpResponse,
};
pub use junit::{
    BatchJunitAttemptSummary, BatchJunitCase, BatchJunitCaseStatus, SynthesizedAttemptsJunitInput,
    SynthesizedJunitInput, atomic_write_junit, decode_xml, escape_cdata, escape_xml,
    merge_junit_suites, prepare_junit, redact_junit, redact_junit_with_redactors, reports_failure,
    strip_illegal_xml_chars, synthesized_attempts_junit, synthesized_batch_junit,
    synthesized_junit, write_errored_junit, write_redacted_junit,
};
pub use observe::{
    GraphObservations, ObservationContext, ObservedScreen, RedactText, ScreenTexts,
    StepObservation, StepObservationLog, element_text, find_element, find_text, graph_observations,
    live_controls, observe_screen, redacted_line, static_texts,
};
pub use parser::{
    AddMediaStep, AirplaneModeStep, AppTargetStep, AssertNotVisibleStep, AssertScreenshotStep,
    AssertTrueStep, AssertVisibleStep, Condition, CopyTextFromStep, EraseTextStep, EvalScriptStep,
    ExtendedWaitUntilStep, FlowHeader, FlowLines, FlowParseError, FlowStep, InputRandomStep,
    InputTextStep, LaunchAppStep, MAX_PREFLIGHT_VISITS, OpenBrowserStep, OpenLinkStep, ParsedFlow,
    PressKeyStep, RandomInput, RepeatStep, RetryStep, RunFlowStep, RunFlowTarget, RunScriptStep,
    ScrollDirection, ScrollUntilVisibleStep, SetClipboardStep, SetLocationStep, SetOrientationStep,
    StepLines, StepOptions, SwipeStep, TakeScreenshotStep, TapStep, TravelStep,
    WaitForAnimationToEndStep, closure_env, closure_env_for_each, parse_flow, static_app_id,
    validate_closure_app_id_confinement, validate_closure_app_id_confinement_with_overrides,
    validate_flow_app_id_confinement, validate_workspace_hooks_app_id_confinement,
    workspace_hooks_env,
};
pub use platform_support::{UnsupportedStep, find_unsupported_step};
pub use selector::{
    CompiledSelector, MAX_SELECTOR_DEPTH, MAX_SELECTOR_PATTERN_BYTES, PointCoord, PointSpec,
    REGEX_DFA_SIZE_LIMIT, REGEX_SIZE_LIMIT, Selector, SelectorError, build_visible_context,
    build_visible_context_for_target, literal_pattern, recheck_last_capture, wait_local,
};
pub use timing::{LatencyStats, RunTimingBreakdown, StepTiming};
/// Every [`PlatformDriver`] call takes one, so dependents need no `tokio-util` of their own.
pub use tokio_util::sync::CancellationToken;
pub use trace::{
    CAPTURE_TIMEOUT, MAX_TRACE_NODES_PER_STEP, StepTrace, StepTraceSink, capture,
    summarize_hierarchy,
};
pub use tree_busy::{
    TreeAccess, TreeBusyBreaker, TreeBusyConfig, TreeBusyKind, TreeBusyOpen, TreeProbe,
};
pub use visual_diff::{Comparison, DEFAULT_PIXEL_TOLERANCE, PixelDiff, PixelSize, Pixels};
pub use workspace_config::{
    ExecutionOrder, FlowFrontmatter, Suite, SuiteFlow, SuiteOptions, TagFilter, WorkspaceConfig,
    WorkspaceConfigError, WorkspaceHooks, matching_flow_files,
};

#[cfg(test)]
mod tests {
    use super::{CRATE_NAME, UPSTREAM_CRATES};

    #[test]
    fn crate_identity_matches() {
        assert_eq!(CRATE_NAME, "deja-flow");
        assert_eq!(UPSTREAM_CRATES, &["deja-core"]);
    }
}
