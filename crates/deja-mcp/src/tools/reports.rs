//! Redacted run reports, on disk and as tool answers.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use deja_core::{
    ArtifactKind, CacheMissReason, CacheStatus, EngineReport, EngineSource, ExecutionResult,
    FailureCategory, NewBuildReplayReport, RunArtifact, RunAttempt, RunCommand, RunOutcome,
    RunResult, WALK_RESULT_SCHEMA_VERSION, WalkFailure, WalkIdentity,
};
use deja_flow::{FailedStepReport, RunTimingBreakdown, VisibleContext};
use serde::Serialize;
use serde_json::{Value, json};

use super::ToolContext;
use crate::fs_safe::write_atomic_confined;
use crate::redaction::RedactionContext;

/// Maximum characters preserved per error/diagnostic tail entry in `deja_exec_batch`.
pub(super) const MAX_OUTPUT_TAIL_CHARS: usize = 4_000;

/// Maximum number of error/diagnostic tail entries returned in `deja_exec_batch`.
pub(super) const MAX_OUTPUT_TAIL_ITEMS: usize = 20;

static MCP_REPORT_SEQ: AtomicU64 = AtomicU64::new(1);

pub(super) fn allocate_report_rel_path(command: RunCommand, store_id: Option<&str>) -> String {
    let cmd = match command {
        RunCommand::Run => "run",
        RunCommand::Remember => "remember",
        RunCommand::Explore => "explore",
    };
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let seq = MCP_REPORT_SEQ.fetch_add(1, Ordering::Relaxed);
    match store_id {
        Some(id) => format!(
            ".deja/reports/stores/{id}/{cmd}-{ms}-{}-{seq}.json",
            std::process::id()
        ),
        None => format!(".deja/reports/{cmd}-{ms}-{}-{seq}.json", std::process::id()),
    }
}

fn write_immutable_report_only(
    canonical_workspace: &Path,
    immutable_rel_path: &str,
    redacted_json: &Value,
) -> std::io::Result<()> {
    let mut text = serde_json::to_string_pretty(redacted_json)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err.to_string()))?;
    text.push('\n');
    let immutable_abs = canonical_workspace.join(immutable_rel_path);
    write_atomic_confined(canonical_workspace, &immutable_abs, text.as_bytes())
}

fn write_latest_report_pointer(
    canonical_workspace: &Path,
    store_id: Option<&str>,
    redacted_json: &Value,
) -> std::io::Result<()> {
    let mut text = serde_json::to_string_pretty(redacted_json)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err.to_string()))?;
    text.push('\n');
    let latest_rel = match store_id {
        Some(id) => format!(".deja/reports/stores/{id}/latest.json"),
        None => ".deja/reports/latest.json".to_string(),
    };
    let latest_abs = canonical_workspace.join(latest_rel);
    write_atomic_confined(canonical_workspace, &latest_abs, text.as_bytes())
}

fn write_internal_reports(
    canonical_workspace: &Path,
    store_id: Option<&str>,
    immutable_rel_path: &str,
    redacted_json: &Value,
) -> std::io::Result<()> {
    write_immutable_report_only(canonical_workspace, immutable_rel_path, redacted_json)?;
    write_latest_report_pointer(canonical_workspace, store_id, redacted_json)?;
    Ok(())
}

pub(super) const fn failure_category_wire(cat: FailureCategory) -> &'static str {
    match cat {
        FailureCategory::Selector => "selector",
        FailureCategory::Navigation => "navigation",
        FailureCategory::ProductAssertion => "product_assertion",
        FailureCategory::Runner => "runner",
        FailureCategory::Timeout => "timeout",
        FailureCategory::Unknown => "unknown",
        FailureCategory::AppCrash => "app_crash",
    }
}

pub(super) fn failure_run_outcome(failure: Option<&WalkFailure>) -> RunOutcome {
    match failure.map(|f| f.category) {
        Some(FailureCategory::ProductAssertion) => RunOutcome::ProductRegression,
        _ => RunOutcome::Failed,
    }
}

fn native_engine_report() -> EngineReport {
    EngineReport {
        version: Some(env!("CARGO_PKG_VERSION").to_string()),
        source: EngineSource::Pinned,
        override_via: None,
        in_range: true,
    }
}

pub(super) fn truncate_chars(text: &str, max_chars: usize) -> String {
    let count = text.chars().count();
    if count <= max_chars {
        return text.to_string();
    }
    let prefix: String = text.chars().take(max_chars).collect();
    format!("{prefix}…[truncated]")
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct McpRunPayload {
    #[serde(flatten)]
    result: RunResult,
    #[serde(skip_serializing_if = "Option::is_none")]
    runtime: Option<String>,
    timing: RunTimingBreakdown,
    /// Failing step of the same attempt that supplies `failure`; absent when the run passed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    failed_step: Option<FailedStepReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    visible_elements: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    visible_elements_truncated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    report_path: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    warnings: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    remembered: Option<bool>,
}

/// Redact the flow path of a [`FailedStepReport`]; its other fields never hold user text.
pub(super) fn redact_failed_step(
    redaction: &RedactionContext,
    step: &FailedStepReport,
) -> FailedStepReport {
    FailedStepReport {
        flow_file: step.flow_file.as_deref().map(|f| redaction.redact_str(f)),
        ..step.clone()
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_core_run_result(
    ctx: &ToolContext,
    command: RunCommand,
    identity: &WalkIdentity,
    cache_status: CacheStatus,
    cache_miss_reason: Option<CacheMissReason>,
    outcome: RunOutcome,
    passed: bool,
    started_at: String,
    ended_at: String,
    yaml_path: Option<String>,
    yaml_sha256: Option<String>,
    assertions: Option<u64>,
    failure: Option<WalkFailure>,
    execution: Option<ExecutionResult>,
    attempts: Option<Vec<RunAttempt>>,
    errors: Vec<String>,
    timing: &RunTimingBreakdown,
    replayed_on_new_build: Option<NewBuildReplayReport>,
) -> RunResult {
    let safe_goal_key = ctx.redaction.redact_goal_key(&identity.goal);
    let artifacts = yaml_path
        .as_ref()
        .map(|p| {
            vec![RunArtifact {
                kind: ArtifactKind::Yaml,
                path: p.clone(),
                sha256: yaml_sha256.clone(),
                unavailable: false,
                attempt: None,
            }]
        })
        .unwrap_or_default();

    RunResult {
        schema_version: WALK_RESULT_SCHEMA_VERSION,
        command,
        identity: identity.clone(),
        goal_key: safe_goal_key,
        cache_status,
        cache_miss_reason,
        semantic: None,
        outcome,
        passed,
        started_at,
        ended_at,
        duration_ms: timing.total_ms,
        model_calls: Some(0),
        model_call_basis: "native-rust-direct".to_string(),
        assertions,
        repair_count: 0,
        yaml_path,
        yaml_sha256,
        failure,
        artifacts,
        diffs: Vec::new(),
        errors,
        execution,
        exploration: None,
        repair: None,
        replayed_on_new_build,
        engine: Some(native_engine_report()),
        attempts,
        checkpoint: None,
    }
}

fn serialize_redacted_run_report(
    ctx: &ToolContext,
    core_report: &RunResult,
    runtime: Option<&str>,
    visible_context: Option<&VisibleContext>,
    failed_step: Option<&FailedStepReport>,
    timing: &RunTimingBreakdown,
) -> Result<Value, String> {
    let mut report_val = serde_json::to_value(core_report).map_err(|err| {
        ctx.redaction
            .redact_str(&format!("failed to serialize run report artifact: {err}"))
    })?;
    if let Some(obj) = report_val.as_object_mut() {
        if let Some(rt) = runtime {
            obj.insert("runtime".to_string(), Value::String(rt.to_string()));
        }
        if let Ok(timing_val) = serde_json::to_value(timing) {
            obj.insert("timing".to_string(), timing_val);
        }
        if let Some(vc) = visible_context
            && let Ok(vc_val) = serde_json::to_value(vc)
        {
            obj.insert("visibleContext".to_string(), vc_val);
        }
        if let Some(step) = failed_step
            && let Ok(step_val) = serde_json::to_value(redact_failed_step(&ctx.redaction, step))
        {
            obj.insert("failedStep".to_string(), step_val);
        }
    }
    Ok(ctx.redaction.redact_json(&report_val))
}

pub(super) fn write_immutable_run_report(
    ctx: &ToolContext,
    core_report: &RunResult,
    runtime: Option<&str>,
    visible_context: Option<&VisibleContext>,
    failed_step: Option<&FailedStepReport>,
    timing: &RunTimingBreakdown,
    immutable_report_rel: &str,
) -> (Option<String>, Option<String>) {
    let redacted_report = match serialize_redacted_run_report(
        ctx,
        core_report,
        runtime,
        visible_context,
        failed_step,
        timing,
    ) {
        Ok(val) => val,
        Err(warn) => return (None, Some(warn)),
    };
    match write_immutable_report_only(
        &ctx.config.canonical_workspace_root,
        immutable_report_rel,
        &redacted_report,
    ) {
        Ok(()) => (Some(immutable_report_rel.to_string()), None),
        Err(err) => (
            None,
            Some(
                ctx.redaction
                    .redact_str(&format!("failed to write run report artifact: {err}")),
            ),
        ),
    }
}

pub(super) fn publish_final_run_report(
    ctx: &ToolContext,
    core_report: &RunResult,
    runtime: Option<&str>,
    visible_context: Option<&VisibleContext>,
    failed_step: Option<&FailedStepReport>,
    timing: &RunTimingBreakdown,
    immutable_report_rel: &str,
) -> Option<String> {
    let redacted_report = match serialize_redacted_run_report(
        ctx,
        core_report,
        runtime,
        visible_context,
        failed_step,
        timing,
    ) {
        Ok(val) => val,
        Err(warn) => return Some(warn),
    };
    if let Err(err) = write_internal_reports(
        &ctx.config.canonical_workspace_root,
        ctx.config.store_id.as_deref(),
        immutable_report_rel,
        &redacted_report,
    ) {
        return Some(ctx.redaction.redact_str(&format!(
            "failed to publish latest run report artifact: {err}"
        )));
    }
    None
}

fn write_run_report(
    ctx: &ToolContext,
    core_report: &RunResult,
    runtime: Option<&str>,
    visible_context: Option<&VisibleContext>,
    failed_step: Option<&FailedStepReport>,
    timing: &RunTimingBreakdown,
    immutable_report_rel: &str,
) -> (Option<String>, Option<String>) {
    let redacted_report = match serialize_redacted_run_report(
        ctx,
        core_report,
        runtime,
        visible_context,
        failed_step,
        timing,
    ) {
        Ok(val) => val,
        Err(warn) => return (None, Some(warn)),
    };
    match write_internal_reports(
        &ctx.config.canonical_workspace_root,
        ctx.config.store_id.as_deref(),
        immutable_report_rel,
        &redacted_report,
    ) {
        Ok(()) => (Some(immutable_report_rel.to_string()), None),
        Err(err) => (
            None,
            Some(
                ctx.redaction
                    .redact_str(&format!("failed to write run report artifact: {err}")),
            ),
        ),
    }
}

pub(super) fn assemble_run_tool_payload(
    core_result: RunResult,
    runtime: Option<String>,
    visible_context: Option<VisibleContext>,
    failed_step: Option<FailedStepReport>,
    warnings: Vec<String>,
    timing: RunTimingBreakdown,
    written_report_path: Option<String>,
) -> Value {
    let (visible_elements, visible_elements_truncated) = match visible_context {
        Some(ref vc) => (Some(vc.items().to_vec()), Some(vc.is_truncated())),
        None => (None, None),
    };
    let remembered = if core_result.command == RunCommand::Remember {
        Some(core_result.outcome == RunOutcome::Remembered && core_result.passed)
    } else {
        None
    };

    let payload = McpRunPayload {
        result: core_result,
        runtime,
        timing,
        failed_step,
        visible_elements,
        visible_elements_truncated,
        report_path: written_report_path,
        warnings,
        remembered,
    };
    serde_json::to_value(&payload).unwrap_or_else(|_| json!({}))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_run_tool_payload(
    ctx: &ToolContext,
    command: RunCommand,
    identity: &WalkIdentity,
    cache_status: CacheStatus,
    cache_miss_reason: Option<CacheMissReason>,
    outcome: RunOutcome,
    passed: bool,
    started_at: String,
    ended_at: String,
    runtime: Option<String>,
    yaml_path: Option<String>,
    yaml_sha256: Option<String>,
    assertions: Option<u64>,
    failure: Option<WalkFailure>,
    visible_context: Option<VisibleContext>,
    failed_step: Option<FailedStepReport>,
    execution: Option<ExecutionResult>,
    attempts: Option<Vec<RunAttempt>>,
    errors: Vec<String>,
    timing: RunTimingBreakdown,
    immutable_report_rel: &str,
    replayed_on_new_build: Option<NewBuildReplayReport>,
) -> Value {
    let core_result = build_core_run_result(
        ctx,
        command,
        identity,
        cache_status,
        cache_miss_reason,
        outcome,
        passed,
        started_at,
        ended_at,
        yaml_path,
        yaml_sha256,
        assertions,
        failure,
        execution,
        attempts,
        errors,
        &timing,
        replayed_on_new_build,
    );

    let (written_report_path, report_write_warning) = write_run_report(
        ctx,
        &core_result,
        runtime.as_deref(),
        visible_context.as_ref(),
        failed_step.as_ref(),
        &timing,
        immutable_report_rel,
    );

    assemble_run_tool_payload(
        core_result,
        runtime,
        visible_context,
        failed_step,
        report_write_warning.into_iter().collect(),
        timing,
        written_report_path,
    )
}
