//! The warm driver session and single attempts on it.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use deja_core::{
    ArtifactKind, BuildFingerprintCache, CoreError, ExecutionResult, FailureCategory, FlowClosure,
    FlowReferenceKind, RunArtifact, WalkFailure,
};
use deja_explore::observe_run;
use deja_flow::{
    ClassificationInput, DriverCapability, DriverError, FailedStepReport, FailureClassifier,
    FlowExecutionConfig, FlowExecutionOutcome, FlowExecutor, FlowStep, GraphObservations,
    ParsedFlow, PlatformDriver, RunFlowTarget, RunTimingBreakdown, StepObservationLog,
    VisibleContext, count_assertions_in_closure, parse_flow,
};
use deja_store::now_iso8601;
use tokio_util::sync::CancellationToken;

use super::agent;
use crate::backend::{McpDriverContext, McpDriverFactory, McpServerConfig};
use crate::fs_safe::{create_confined_private_dir, workspace_relative_display};
use crate::redaction::RedactionContext;

/// Bounded driver shutdown grace period (5 seconds).
pub(crate) const DRIVER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

static MCP_ATTEMPT_SEQ: AtomicU64 = AtomicU64::new(1);

/// Warm device/driver and build-fingerprint state serialized behind `exec_mutex`.
pub struct WarmSessionState {
    pub fingerprint_cache: BuildFingerprintCache,
    pub driver: Option<Box<dyn PlatformDriver>>,
    pub installed_build_fingerprint: Option<String>,
    pub installed_runtime: Option<String>,
}

impl Default for WarmSessionState {
    fn default() -> Self {
        Self::new()
    }
}

impl WarmSessionState {
    #[must_use]
    pub fn new() -> Self {
        Self {
            fingerprint_cache: BuildFingerprintCache::new(),
            driver: None,
            installed_build_fingerprint: None,
            installed_runtime: None,
        }
    }

    /// Tear down any warm driver with a bounded timeout and clear installed-build tracking.
    pub async fn teardown_driver(&mut self) {
        self.installed_build_fingerprint = None;
        self.installed_runtime = None;
        if let Some(driver) = self.driver.take() {
            let _ = tokio::time::timeout(DRIVER_SHUTDOWN_TIMEOUT, driver.shutdown()).await;
        }
    }

    /// Release any held daemon-backed driver lease (`driver.shutdown()` -> `LeaseRelease`) so
    /// other clients and the daemon idle TTL are not blocked between tool calls.
    ///
    /// Also forgets the installed build and runtime: once the lease is released, another client
    /// (for example `deja run` from a different worktree with the same app ID) can lease the same
    /// warm simulator and install a different build. The next tool call must reinstall rather than
    /// trust a fingerprint it no longer owns, or it would verify one build and record another.
    pub async fn release_daemon_lease_if_any(&mut self) {
        if self.driver.as_ref().is_some_and(|d| d.is_daemon_backed())
            && let Some(driver) = self.driver.take()
        {
            self.installed_build_fingerprint = None;
            self.installed_runtime = None;
            let _ = tokio::time::timeout(DRIVER_SHUTDOWN_TIMEOUT, driver.shutdown()).await;
        }
    }

    /// Compute or reuse a stat-verified streaming SHA-256 build fingerprint (`DEJA-53`).
    pub fn fingerprint_build(
        &mut self,
        workspace_root: &Path,
        build_path: &Path,
        platform: &str,
    ) -> Result<String, CoreError> {
        let lmeta = fs::symlink_metadata(build_path).map_err(|err| {
            CoreError::Fingerprint(format!(
                "cannot inspect buildPath {}: {err}",
                build_path.display()
            ))
        })?;
        if lmeta.file_type().is_symlink() {
            return Err(CoreError::Fingerprint(format!(
                "buildPath must not be a symbolic link: {}",
                build_path.display()
            )));
        }
        if lmeta.file_type().is_dir() {
            let label = match platform {
                "ios" => "iOS",
                "web" => "Web",
                other => other,
            };
            self.fingerprint_cache
                .fingerprint_tree(workspace_root, build_path, label)
        } else if lmeta.file_type().is_file() {
            self.fingerprint_cache
                .fingerprint_file(workspace_root, build_path)
        } else {
            Err(CoreError::Fingerprint(format!(
                "buildPath must be a regular file or directory: {}",
                build_path.display()
            )))
        }
    }
}

pub(super) fn mcp_screenshots_dir(config: &McpServerConfig) -> PathBuf {
    match config.store_id.as_deref() {
        Some(id) => config
            .canonical_workspace_root
            .join(".deja")
            .join("reports")
            .join("stores")
            .join(id)
            .join("mcp-screenshots"),
        None => config
            .canonical_workspace_root
            .join(".deja")
            .join("reports")
            .join("mcp-screenshots"),
    }
}

/// Allocate a unique per-attempt screenshot artifact directory strictly inside
/// `<workspace>/.deja/reports/[stores/<id>/]mcp-screenshots/` so replays, retries, and separate
/// batches never collide while duplicate writes inside the same attempt remain fail-closed.
pub(super) fn allocate_mcp_attempt_screenshots_dir(config: &McpServerConfig) -> PathBuf {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let seq = MCP_ATTEMPT_SEQ.fetch_add(1, Ordering::Relaxed);
    mcp_screenshots_dir(config).join(format!("attempt-{ms}-{}-{seq}", std::process::id()))
}

fn steps_contain_take_screenshot(steps: &[FlowStep]) -> bool {
    for step in steps {
        match step {
            FlowStep::TakeScreenshot(_) => return true,
            FlowStep::RunFlow(rf) => {
                if let RunFlowTarget::Commands(cmds) = &rf.target
                    && steps_contain_take_screenshot(cmds)
                {
                    return true;
                }
            }
            FlowStep::Retry(rt) => {
                if let RunFlowTarget::Commands(cmds) = &rt.target
                    && steps_contain_take_screenshot(cmds)
                {
                    return true;
                }
            }
            FlowStep::Repeat(rep) if steps_contain_take_screenshot(&rep.commands) => {
                return true;
            }
            _ => {}
        }
    }
    false
}

pub(super) fn parsed_flow_has_take_screenshot(parsed: &ParsedFlow) -> bool {
    steps_contain_take_screenshot(&parsed.header.on_flow_start)
        || steps_contain_take_screenshot(&parsed.steps)
        || steps_contain_take_screenshot(&parsed.header.on_flow_failure)
        || steps_contain_take_screenshot(&parsed.header.on_flow_complete)
}

pub(super) fn closure_has_take_screenshot(closure: &FlowClosure) -> bool {
    for file in &closure.files {
        if file.kind != FlowReferenceKind::Flow {
            continue;
        }
        if let Ok(text) = std::str::from_utf8(&file.bytes)
            && let Ok(parsed) = parse_flow(text)
            && parsed_flow_has_take_screenshot(&parsed)
        {
            return true;
        }
    }
    false
}

pub(super) enum WarmAcquireError {
    Cancelled,
    Driver(String),
}

pub(super) async fn ensure_warm_driver_and_install(
    state: &mut WarmSessionState,
    factory: &dyn McpDriverFactory,
    driver_ctx: &McpDriverContext,
    runtime: &Option<String>,
    current_fingerprint: Option<&str>,
    cancel: &CancellationToken,
) -> Result<u64, WarmAcquireError> {
    if cancel.is_cancelled() {
        state.teardown_driver().await;
        return Err(WarmAcquireError::Cancelled);
    }

    let t0 = Instant::now();

    // If the runtime changed since the warm driver was created (or since a daemon lease was
    // released), clear cached install tracking and tear down any held driver before re-creating.
    if state.installed_runtime != *runtime {
        state.teardown_driver().await;
    }

    let mut effective_ctx = driver_ctx.clone();
    if effective_ctx.resolved_runtime.is_none() {
        effective_ctx.resolved_runtime = runtime.clone();
    }

    // Reuse warm driver when available; if its session dropped, recreate cleanly.
    if let Some(ref driver) = state.driver {
        match driver.ensure_session(cancel).await {
            Ok(()) => {}
            Err(DriverError::Cancelled) => {
                state.teardown_driver().await;
                return Err(WarmAcquireError::Cancelled);
            }
            Err(_) => {
                state.teardown_driver().await;
            }
        }
    }

    if state.driver.is_none() {
        let created = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                state.teardown_driver().await;
                return Err(WarmAcquireError::Cancelled);
            }
            res = factory.create_driver(&effective_ctx) => res,
        };
        let driver = match created {
            Ok(d) => d,
            Err(DriverError::Cancelled) => {
                state.teardown_driver().await;
                return Err(WarmAcquireError::Cancelled);
            }
            Err(err) => {
                state.teardown_driver().await;
                return Err(WarmAcquireError::Driver(err.to_string()));
            }
        };
        if let Err(err) = driver.ensure_session(cancel).await {
            let _ = tokio::time::timeout(DRIVER_SHUTDOWN_TIMEOUT, driver.shutdown()).await;
            state.installed_build_fingerprint = None;
            state.installed_runtime = None;
            if matches!(err, DriverError::Cancelled) || cancel.is_cancelled() {
                return Err(WarmAcquireError::Cancelled);
            }
            return Err(WarmAcquireError::Driver(err.to_string()));
        }
        state.driver = Some(driver);
        state.installed_runtime = runtime.clone();
    }

    if let Some(fp) = current_fingerprint {
        let already_installed = state.installed_build_fingerprint.as_deref() == Some(fp)
            && state.installed_runtime == *runtime;
        if !already_installed {
            match factory.install_app(driver_ctx, cancel).await {
                Ok(()) => {
                    state.installed_build_fingerprint = Some(fp.to_string());
                    state.installed_runtime = runtime.clone();
                }
                Err(DriverError::Cancelled) => {
                    state.teardown_driver().await;
                    return Err(WarmAcquireError::Cancelled);
                }
                Err(err) => {
                    state.teardown_driver().await;
                    if cancel.is_cancelled() {
                        return Err(WarmAcquireError::Cancelled);
                    }
                    return Err(WarmAcquireError::Driver(err.to_string()));
                }
            }
        }
    }

    if cancel.is_cancelled() {
        state.teardown_driver().await;
        return Err(WarmAcquireError::Cancelled);
    }

    Ok(t0.elapsed().as_millis() as u64)
}

pub(super) struct ExecutedAttempt {
    pub(super) started_at: String,
    pub(super) ended_at: String,
    pub(super) duration_ms: u64,
    pub(super) passed: bool,
    pub(super) assertions_executed: u64,
    pub(super) failure: Option<WalkFailure>,
    pub(super) visible_context: Option<VisibleContext>,
    pub(super) failed_step: Option<FailedStepReport>,
    pub(super) timing: RunTimingBreakdown,
    pub(super) errors: Vec<String>,
    pub(super) artifacts: Vec<RunArtifact>,
    /// Screens and actions seen, redacted, without a build fingerprint.
    pub(super) graph: GraphObservations,
}

/// How the flow of a remembered walk or of a workspace file runs.
pub(super) fn closure_execution_config(
    config: &McpServerConfig,
    closure: &FlowClosure,
    timeout_ms: u64,
    screenshots_dir: PathBuf,
    redaction: &RedactionContext,
) -> FlowExecutionConfig {
    let mut exec_cfg = FlowExecutionConfig::new(config.canonical_workspace_root.clone())
        .with_closure_snapshot(closure);
    exec_cfg.app_id_override = Some(config.app_id.clone());
    exec_cfg.env = config.env.clone();
    exec_cfg.flow_timeout = Some(Duration::from_millis(timeout_ms));
    apply_action_fail_fast_min_wait(&mut exec_cfg, config.action_fail_fast_min_wait_ms);
    exec_cfg.redactor = redaction.redactor.clone();
    exec_cfg.provider_redactor = redaction.provider.clone();
    exec_cfg.screenshot_dir = Some(screenshots_dir);
    exec_cfg.screenshot_confine_to_dir = true;
    exec_cfg.screenshot_no_clobber = true;
    exec_cfg.script_http = Arc::clone(&config.script_http);
    exec_cfg.allow_system_clipboard = false;
    exec_cfg
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn execute_single_closure_attempt(
    driver: &dyn PlatformDriver,
    config: &McpServerConfig,
    closure: &FlowClosure,
    timeout_ms: u64,
    report_rel: &str,
    attempt: u32,
    cancel: &CancellationToken,
) -> ExecutedAttempt {
    // What the attempt saves and returns shows the screen, where a flow variable can have been typed.
    let redaction = &agent::flow_redaction(config);
    let started_at = now_iso8601();
    let started_epoch_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let t0 = Instant::now();

    let attempt_screenshots_dir = allocate_mcp_attempt_screenshots_dir(config);
    if closure_has_take_screenshot(closure)
        && let Err(err) =
            create_confined_private_dir(&config.canonical_workspace_root, &attempt_screenshots_dir)
    {
        let ended_at = now_iso8601();
        let duration_ms = t0.elapsed().as_millis() as u64;
        let msg = redaction.redact_str(&format!(
            "failed to create confined screenshot directory: {err}"
        ));
        return ExecutedAttempt {
            started_at,
            ended_at,
            duration_ms,
            passed: false,
            assertions_executed: 0,
            failure: Some(WalkFailure {
                category: FailureCategory::Runner,
                advisory: true,
                repair_eligible: false,
                failing_step: Some("takeScreenshot".to_string()),
                raw_artifact_path: None,
                crash: None,
            }),
            visible_context: None,
            failed_step: None,
            timing: RunTimingBreakdown::default(),
            errors: vec![msg],
            artifacts: Vec::new(),
            graph: GraphObservations::default(),
        };
    }

    let mut exec_cfg = closure_execution_config(
        config,
        closure,
        timeout_ms,
        attempt_screenshots_dir,
        redaction,
    );
    let runtime_secrets = exec_cfg.runtime_secrets.clone();
    let step_observations = StepObservationLog::default();
    exec_cfg.step_observations = Some(step_observations.clone());

    let main_source = closure
        .files
        .iter()
        .find(|f| f.path == closure.main)
        .map(|f| f.source.as_str())
        .unwrap_or(closure.main.as_str());
    let main_path = config.canonical_workspace_root.join(main_source);

    let executor = FlowExecutor::new(exec_cfg);
    let mut outcome: FlowExecutionOutcome = executor.execute_file(driver, &main_path, cancel).await;
    let redaction = &redaction.with_runtime_secrets(&runtime_secrets);
    let graph = observe_run(
        &step_observations,
        &config.platform,
        &redaction.redactor,
        &redaction.provider,
        &config.env,
    );

    if !outcome.passed
        && !outcome.crash_probe_completed
        && !outcome.failure_hooks_ran
        && !cancel.is_cancelled()
        && driver
            .capabilities()
            .supports(DriverCapability::AppCrashReports)
        && outcome.failure.as_ref().is_some_and(|f| {
            matches!(
                f.category,
                FailureCategory::Selector | FailureCategory::Navigation | FailureCategory::Unknown
            ) && f.crash.is_none()
        })
        && let Ok(Some(crash_sig)) = driver
            .check_app_crash(&config.app_id, started_epoch_ms, cancel)
            .await
    {
        outcome.failure = FailureClassifier::classify(&ClassificationInput {
            passed: false,
            timed_out: false,
            failed_step: outcome.failed_step.as_ref(),
            crash_signal: Some(&crash_sig),
            raw_artifact_path: None,
        });
    }

    let ended_at = now_iso8601();
    let duration_ms = t0.elapsed().as_millis() as u64;

    let visible_context = outcome
        .failed_step
        .as_ref()
        .and_then(|s| s.visible_context.as_ref())
        .map(|vc| redaction.redact_visible_context(vc));

    let mut errors = Vec::new();
    if let Some(ref step) = outcome.failed_step
        && !step.message.is_empty()
    {
        errors.push(redaction.redact_str(&step.message));
    }
    for hook_err in &outcome.hook_errors {
        errors.push(redaction.redact_str(hook_err));
    }

    let mut artifacts = Vec::new();
    for shot in &outcome.screenshots {
        artifacts.push(RunArtifact {
            kind: ArtifactKind::Output,
            path: workspace_relative_display(&config.canonical_workspace_root, shot),
            sha256: None,
            unavailable: false,
            attempt: None,
        });
    }
    if !outcome.passed && !cancel.is_cancelled() {
        artifacts.extend(agent::save_failure_evidence(
            config,
            redaction,
            report_rel,
            attempt,
            &outcome,
            duration_ms,
        ));
    }

    ExecutedAttempt {
        started_at,
        ended_at,
        duration_ms,
        passed: outcome.passed,
        assertions_executed: outcome.assertions_executed,
        failure: outcome.failure,
        visible_context,
        failed_step: outcome.failed_step.as_ref().map(|fs| fs.to_report()),
        timing: outcome.timing,
        errors,
        artifacts,
        graph,
    }
}

pub(super) fn to_execution_result(
    attempt: &ExecutedAttempt,
    closure: Option<&FlowClosure>,
) -> ExecutionResult {
    let assertions = closure
        .and_then(|c| count_assertions_in_closure(c).ok())
        .or(Some(attempt.assertions_executed));
    ExecutionResult {
        passed: attempt.passed,
        started_at: attempt.started_at.clone(),
        ended_at: attempt.ended_at.clone(),
        duration_ms: attempt.duration_ms,
        exit_code: Some(if attempt.passed { 0 } else { 1 }),
        assertions,
        failure: attempt.failure.clone(),
        artifacts: attempt.artifacts.clone(),
    }
}

/// Applies the CLI-validated `DEJA_ACTION_FAIL_FAST_MIN_WAIT_MS` override (DEJA-88) so MCP flow
/// runs wait for late action targets exactly like `deja run`.
pub(super) fn apply_action_fail_fast_min_wait(
    exec_cfg: &mut FlowExecutionConfig,
    override_ms: Option<u64>,
) {
    if let Some(ms) = override_ms {
        exec_cfg.action_fail_fast_min_wait = Duration::from_millis(ms.min(30_000));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn action_fail_fast_min_wait_override_applies_to_flow_config() {
        let mut cfg = FlowExecutionConfig::new(std::path::PathBuf::from("."));
        let default = cfg.action_fail_fast_min_wait;
        apply_action_fail_fast_min_wait(&mut cfg, None);
        assert_eq!(cfg.action_fail_fast_min_wait, default);
        apply_action_fail_fast_min_wait(&mut cfg, Some(5_000));
        assert_eq!(cfg.action_fail_fast_min_wait, Duration::from_millis(5_000));
        apply_action_fail_fast_min_wait(&mut cfg, Some(0));
        assert_eq!(cfg.action_fail_fast_min_wait, Duration::ZERO);
    }
}
