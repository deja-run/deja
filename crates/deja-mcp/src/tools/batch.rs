//! `deja_exec_batch`, also called `deja_run_steps`.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};

use deja_flow::{
    DriverError, FlowExecutionConfig, FlowExecutor, ParsedFlow, RunTimingBreakdown, parse_flow,
    validate_flow_app_id_confinement,
};
use serde_json::{Map, Value, json};
use tokio_util::sync::CancellationToken;

use super::args::{optional_bool, optional_u64_in_range, parse_arguments_object};
use super::policy::validate_mcp_flow_policy;
use super::reports::{
    MAX_OUTPUT_TAIL_CHARS, MAX_OUTPUT_TAIL_ITEMS, redact_failed_step, truncate_chars,
};
use super::session::{
    WarmAcquireError, allocate_mcp_attempt_screenshots_dir, apply_action_fail_fast_min_wait,
    ensure_warm_driver_and_install, mcp_screenshots_dir, parsed_flow_has_take_screenshot,
};
use super::{
    MAX_BATCH_STEPS, MAX_BATCH_TIMEOUT_MS, MAX_BATCH_YAML_BYTES, MIN_BATCH_STEPS, ToolContext,
    ToolDispatchResult, tool_error, tool_response,
};
use crate::fs_safe::{create_confined_private_dir, workspace_relative_display};

pub(super) async fn handle_deja_exec_batch(
    ctx: &ToolContext,
    raw_args: Value,
    cancel: &CancellationToken,
) -> ToolDispatchResult {
    let map = match parse_arguments_object(&raw_args, &["steps", "timeoutMs", "observeFinal"]) {
        Ok(m) => m,
        Err(msg) => {
            return ToolDispatchResult::Response(tool_error(&ctx.redaction, "INVALID_INPUT", &msg));
        }
    };

    let observe_final = match optional_bool(map, "observeFinal", true) {
        Ok(v) => v,
        Err(msg) => {
            return ToolDispatchResult::Response(tool_error(&ctx.redaction, "INVALID_INPUT", &msg));
        }
    };
    let timeout_ms = match optional_u64_in_range(map, "timeoutMs", 1, MAX_BATCH_TIMEOUT_MS) {
        Ok(v) => v.unwrap_or(ctx.config.timeout_ms.min(MAX_BATCH_TIMEOUT_MS)),
        Err(msg) => {
            return ToolDispatchResult::Response(tool_error(&ctx.redaction, "INVALID_INPUT", &msg));
        }
    };

    let Some(steps_val) = map.get("steps") else {
        return ToolDispatchResult::Response(tool_error(
            &ctx.redaction,
            "INVALID_INPUT",
            "missing required field `steps`",
        ));
    };

    let yaml_source = match steps_val {
        Value::String(s) => {
            if s.trim().is_empty() {
                return ToolDispatchResult::Response(tool_error(
                    &ctx.redaction,
                    "INVALID_INPUT",
                    "`steps` YAML string must not be empty",
                ));
            }
            if s.len() > MAX_BATCH_YAML_BYTES {
                return ToolDispatchResult::Response(tool_error(
                    &ctx.redaction,
                    "INVALID_INPUT",
                    &format!(
                        "`steps` exceeds maximum serialized size of {MAX_BATCH_YAML_BYTES} bytes"
                    ),
                ));
            }
            s.clone()
        }
        Value::Array(items) => {
            if items.len() < MIN_BATCH_STEPS || items.len() > MAX_BATCH_STEPS {
                return ToolDispatchResult::Response(tool_error(
                    &ctx.redaction,
                    "INVALID_INPUT",
                    &format!(
                        "`steps` array must contain between {MIN_BATCH_STEPS} and {MAX_BATCH_STEPS} steps"
                    ),
                ));
            }
            for (idx, item) in items.iter().enumerate() {
                if !matches!(item, Value::String(_) | Value::Object(_)) {
                    return ToolDispatchResult::Response(tool_error(
                        &ctx.redaction,
                        "INVALID_INPUT",
                        &format!("`steps[{idx}]` must be a step string or command object"),
                    ));
                }
            }
            let serialized = match serde_json::to_string(steps_val) {
                Ok(s) => s,
                Err(err) => {
                    return ToolDispatchResult::Response(tool_error(
                        &ctx.redaction,
                        "INVALID_INPUT",
                        &format!("failed to serialize `steps`: {err}"),
                    ));
                }
            };
            if serialized.len() > MAX_BATCH_YAML_BYTES {
                return ToolDispatchResult::Response(tool_error(
                    &ctx.redaction,
                    "INVALID_INPUT",
                    &format!(
                        "`steps` exceeds maximum serialized size of {MAX_BATCH_YAML_BYTES} bytes"
                    ),
                ));
            }
            serialized
        }
        _ => {
            return ToolDispatchResult::Response(tool_error(
                &ctx.redaction,
                "INVALID_INPUT",
                "`steps` must be a YAML string or an array of step objects/strings",
            ));
        }
    };

    let parsed = match parse_flow(&yaml_source) {
        Ok(p) => p,
        Err(err) => {
            return ToolDispatchResult::Response(tool_error(
                &ctx.redaction,
                "INVALID_INPUT",
                &format!("invalid `steps` batch: {err}"),
            ));
        }
    };

    // Enforce step count bounds POST-PARSE to defeat YAML anchor/alias amplification.
    if parsed.steps.len() < MIN_BATCH_STEPS || parsed.steps.len() > MAX_BATCH_STEPS {
        return ToolDispatchResult::Response(tool_error(
            &ctx.redaction,
            "INVALID_INPUT",
            &format!(
                "`steps` must expand to between {MIN_BATCH_STEPS} and {MAX_BATCH_STEPS} top-level steps (got {})",
                parsed.steps.len()
            ),
        ));
    }

    let screenshots_dir = mcp_screenshots_dir(&ctx.config);
    let mut total_ast_steps = 0usize;
    if let Err((code, msg)) = validate_batch_steps_confinement(
        &parsed,
        &ctx.config.platform,
        &ctx.config.app_id,
        &screenshots_dir,
        &ctx.config.canonical_workspace_root,
        &ctx.config.env,
        &mut total_ast_steps,
    ) {
        return ToolDispatchResult::Response(tool_error(&ctx.redaction, code, &msg));
    }

    if let Err((code, msg)) = ctx.config.driver_context_for_batch(timeout_ms, None) {
        return ToolDispatchResult::Response(tool_error(&ctx.redaction, code, &msg));
    }

    let mut session = tokio::select! {
        biased;
        _ = cancel.cancelled() => return ToolDispatchResult::Cancelled,
        guard = ctx.exec_mutex.lock() => guard,
    };
    if cancel.is_cancelled() {
        session.teardown_driver().await;
        return ToolDispatchResult::Cancelled;
    }
    // Every `return` below exits only this block, so the lease is always released before
    // `exec_mutex` is dropped.
    let res: ToolDispatchResult = async {
        let build_path = ctx
            .config
            .build_path
            .as_ref()
            .expect("validated build_path");

        let t0 = Instant::now();
        let fp_t0 = Instant::now();
        let current_fp = match session.fingerprint_build(
            &ctx.config.canonical_workspace_root,
            build_path,
            &ctx.config.platform,
        ) {
            Ok(fp) => fp,
            Err(err) => {
                return ToolDispatchResult::Response(tool_error(
                    &ctx.redaction,
                    "FINGERPRINT_ERROR",
                    &format!("failed to fingerprint build: {err}"),
                ));
            }
        };
        let build_fingerprint_ms = fp_t0.elapsed().as_millis() as u64;

        let driver_ctx = match ctx
            .config
            .driver_context_for_batch(timeout_ms, Some(current_fp.clone()))
        {
            Ok(c) => c,
            Err((code, msg)) => {
                return ToolDispatchResult::Response(tool_error(&ctx.redaction, code, &msg));
            }
        };

        let runtime = match ctx.factory.resolve_runtime(&driver_ctx, cancel).await {
            Ok(rt) => rt,
            Err(DriverError::Cancelled) => {
                session.teardown_driver().await;
                return ToolDispatchResult::Cancelled;
            }
            Err(err) => {
                if cancel.is_cancelled() {
                    session.teardown_driver().await;
                    return ToolDispatchResult::Cancelled;
                }
                return ToolDispatchResult::Response(tool_error(
                    &ctx.redaction,
                    "DRIVER_ERROR",
                    &err.to_string(),
                ));
            }
        };

        let driver_attach_ms = match ensure_warm_driver_and_install(
            &mut session,
            ctx.factory.as_ref(),
            &driver_ctx,
            &runtime,
            Some(current_fp.as_str()),
            cancel,
        )
        .await
        {
            Ok(ms) => ms,
            Err(WarmAcquireError::Cancelled) => return ToolDispatchResult::Cancelled,
            Err(WarmAcquireError::Driver(msg)) => {
                return ToolDispatchResult::Response(tool_error(
                    &ctx.redaction,
                    "DRIVER_ATTACH_FAILED",
                    &msg,
                ));
            }
        };

        let attempt_screenshots_dir = allocate_mcp_attempt_screenshots_dir(&ctx.config);
        if parsed_flow_has_take_screenshot(&parsed)
            && let Err(err) = create_confined_private_dir(
                &ctx.config.canonical_workspace_root,
                &attempt_screenshots_dir,
            )
        {
            return ToolDispatchResult::Response(tool_error(
                &ctx.redaction,
                "PATH_CONFINEMENT",
                &format!("failed to create confined screenshot directory: {err}"),
            ));
        }

        let mut exec_cfg = FlowExecutionConfig::new(ctx.config.canonical_workspace_root.clone());
        exec_cfg.app_id_override = Some(ctx.config.app_id.clone());
        exec_cfg.env = ctx.config.env.clone();
        exec_cfg.flow_timeout = Some(Duration::from_millis(timeout_ms));
        apply_action_fail_fast_min_wait(&mut exec_cfg, ctx.config.action_fail_fast_min_wait_ms);
        exec_cfg.redactor = ctx.redaction.redactor.clone();
        exec_cfg.provider_redactor = ctx.redaction.provider.clone();
        exec_cfg.screenshot_dir = Some(attempt_screenshots_dir);
        exec_cfg.screenshot_confine_to_dir = true;
        exec_cfg.screenshot_no_clobber = true;
        exec_cfg.capture_final_visible_context = observe_final;
        exec_cfg.allow_system_clipboard = false;
        let runtime_secrets = exec_cfg.runtime_secrets.clone();

        let exec_t0 = Instant::now();
        let outcome = {
            let driver = session.driver.as_deref().expect("warm driver present");
            FlowExecutor::new(exec_cfg)
                .execute_yaml(driver, &yaml_source, cancel)
                .await
        };
        if cancel.is_cancelled() {
            session.teardown_driver().await;
            return ToolDispatchResult::Cancelled;
        }

        let redaction = ctx.redaction.with_runtime_secrets(&runtime_secrets);
        let flow_exec_ms = exec_t0.elapsed().as_millis() as u64;
        let total_ms = t0.elapsed().as_millis() as u64;
        let timing = RunTimingBreakdown {
            build_fingerprint_ms,
            driver_attach_ms,
            warmup_ms: outcome.timing.warmup_ms,
            flow_exec_ms,
            store_ms: 0,
            total_ms,
            steps: outcome.timing.steps.clone(),
        };

        let visible_context = if outcome.passed {
            outcome
                .final_visible_context
                .as_ref()
                .map(|vc| redaction.redact_visible_context(vc))
        } else {
            outcome
                .failed_step
                .as_ref()
                .and_then(|s| s.visible_context.as_ref())
                .map(|vc| redaction.redact_visible_context(vc))
        };

        let mut errors: Vec<String> = Vec::new();
        if let Some(ref step) = outcome.failed_step
            && !step.message.is_empty()
        {
            errors.push(truncate_chars(
                &redaction.redact_str(&step.message),
                MAX_OUTPUT_TAIL_CHARS,
            ));
        }
        for hook_err in outcome.hook_errors.iter().take(MAX_OUTPUT_TAIL_ITEMS) {
            if errors.len() >= MAX_OUTPUT_TAIL_ITEMS {
                break;
            }
            errors.push(truncate_chars(
                &redaction.redact_str(hook_err),
                MAX_OUTPUT_TAIL_CHARS,
            ));
        }

        let screenshots: Vec<String> = outcome
            .screenshots
            .iter()
            .map(|p| workspace_relative_display(&ctx.config.canonical_workspace_root, p))
            .collect();

        let mut out = Map::new();
        out.insert("passed".to_string(), Value::Bool(outcome.passed));
        out.insert(
            "stepsExecuted".to_string(),
            json!(outcome.timing.steps.len()),
        );
        out.insert(
            "assertionsExecuted".to_string(),
            json!(outcome.assertions_executed),
        );
        out.insert("durationMs".to_string(), json!(total_ms));
        out.insert("steps".to_string(), json!(outcome.timing.steps));
        out.insert("timing".to_string(), json!(timing));
        if let Some(rt) = runtime {
            out.insert("runtime".to_string(), Value::String(rt));
        }
        if let Some(vc) = visible_context {
            out.insert("visibleElements".to_string(), json!(vc.items()));
            out.insert(
                "visibleElementsTruncated".to_string(),
                Value::Bool(vc.is_truncated()),
            );
        }
        if let Some(failure) = outcome.failure {
            out.insert("failure".to_string(), json!(failure));
        }
        if let Some(ref step) = outcome.failed_step {
            let mut step = redact_failed_step(&redaction, &step.to_report());
            if steps_val.is_array() {
                // Array steps are re-serialized onto one line, so a line number means nothing.
                step.flow_line = None;
            }
            out.insert("failedStep".to_string(), json!(step));
        }
        if !errors.is_empty() {
            out.insert("errors".to_string(), json!(errors));
        }
        if !outcome.script_logs.is_empty() {
            let logs: Vec<String> = outcome
                .script_logs
                .iter()
                .take(MAX_OUTPUT_TAIL_ITEMS)
                .map(|line| truncate_chars(&redaction.redact_str(line), MAX_OUTPUT_TAIL_CHARS))
                .collect();
            out.insert("scriptLogs".to_string(), json!(logs));
        }
        if !screenshots.is_empty() {
            out.insert("screenshots".to_string(), json!(screenshots));
        }

        ToolDispatchResult::Response(tool_response(
            &redaction,
            Value::Object(out),
            !outcome.passed,
        ))
    }
    .await;
    // Release the daemon lease while this request still holds `exec_mutex` (DEJA-78), so
    // a queued request that is cancelled before taking the lock never waits on cleanup.
    session.release_daemon_lease_if_any().await;
    res
}

fn validate_batch_steps_confinement(
    parsed: &ParsedFlow,
    platform: &str,
    expected_app_id: &str,
    screenshots_dir: &Path,
    canonical_workspace: &Path,
    base_env: &BTreeMap<String, String>,
    total_ast_steps: &mut usize,
) -> Result<(), (&'static str, String)> {
    validate_flow_app_id_confinement(parsed, expected_app_id, base_env)
        .map_err(|msg| ("APP_ID_CONFINEMENT", msg))?;

    validate_mcp_flow_policy(
        parsed,
        platform,
        expected_app_id,
        screenshots_dir,
        canonical_workspace,
        base_env,
        &BTreeMap::new(),
        false,
        Some(total_ast_steps),
    )
}
