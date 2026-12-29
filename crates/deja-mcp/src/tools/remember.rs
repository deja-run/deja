//! `deja_remember`.

use std::fs;
use std::time::Instant;

use deja_core::{
    AssertionDigests, CacheMissReason, CacheStatus, CoreError, FlowClosure, ManifestWalk,
    RunAttempt, RunCommand, RunOutcome, WalkOrigin, assertions_sha256, check_manifest_flow_path,
    check_owner_rules, closure_assertions, collect_flow_closure, manifest_walk_key, normalize_goal,
};
use deja_explore::record_run_graph;
use deja_flow::{
    DriverError, RunTimingBreakdown, count_assertions_in_closure, parse_flow,
    validate_closure_app_id_confinement,
};
use deja_store::{
    PersistVerifiedCandidateOptions, RecordValidationInput, SaveManifestWalkOptions,
    SqliteWalkStore, StoreError, now_iso8601,
};
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use super::args::{optional_u64_in_range, parse_arguments_object, require_non_empty_string};
use super::policy::{
    check_closure_forbidden_values, validate_closure_mcp_policy, verify_unchanged_closure,
};
use super::reports::{
    allocate_report_rel_path, assemble_run_tool_payload, build_core_run_result,
    build_run_tool_payload, failure_run_outcome, publish_final_run_report,
    write_immutable_run_report,
};
use super::session::{
    ExecutedAttempt, WarmAcquireError, ensure_warm_driver_and_install,
    execute_single_closure_attempt, mcp_screenshots_dir, to_execution_result,
};
use super::{
    MAX_MCP_RETRIES, ToolContext, ToolDispatchResult, build_consumer_flows, make_walk_identity,
    store_options, tool_error, tool_response,
};
use crate::fs_safe::{validate_remember_flow_path, verify_closure_files_nofollow};

pub(super) async fn handle_deja_remember(
    ctx: &ToolContext,
    raw_args: Value,
    cancel: &CancellationToken,
) -> ToolDispatchResult {
    let map = match parse_arguments_object(&raw_args, &["goal", "flow", "retries"]) {
        Ok(m) => m,
        Err(msg) => {
            return ToolDispatchResult::Response(tool_error(&ctx.redaction, "INVALID_INPUT", &msg));
        }
    };

    let raw_goal = match require_non_empty_string(map, "goal") {
        Ok(g) => g,
        Err(msg) => {
            return ToolDispatchResult::Response(tool_error(&ctx.redaction, "INVALID_INPUT", &msg));
        }
    };
    let goal = match normalize_goal(&raw_goal) {
        Ok(g) => g,
        Err(err) => {
            return ToolDispatchResult::Response(tool_error(
                &ctx.redaction,
                "INVALID_INPUT",
                &err.to_string(),
            ));
        }
    };
    let raw_flow = match require_non_empty_string(map, "flow") {
        Ok(f) => f,
        Err(msg) => {
            return ToolDispatchResult::Response(tool_error(&ctx.redaction, "INVALID_INPUT", &msg));
        }
    };
    let retries = match optional_u64_in_range(map, "retries", 0, u64::from(MAX_MCP_RETRIES)) {
        Ok(v) => v.unwrap_or(0) as usize,
        Err(msg) => {
            return ToolDispatchResult::Response(tool_error(&ctx.redaction, "INVALID_INPUT", &msg));
        }
    };

    let (candidate_abs, candidate_rel) =
        match validate_remember_flow_path(&ctx.config.canonical_workspace_root, &raw_flow) {
            Ok(pair) => pair,
            Err((code, msg)) => {
                return ToolDispatchResult::Response(tool_error(&ctx.redaction, code, &msg));
            }
        };

    let timeout_ms = ctx.config.verification_timeout_ms;
    if let Err((code, msg)) = ctx.config.driver_context_requiring_build(timeout_ms, None) {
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

    let cmd_started_at = now_iso8601();
    let cmd_t0 = Instant::now();
    let immutable_report_rel =
        allocate_report_rel_path(RunCommand::Remember, ctx.config.store_id.as_deref());

    let consumer = match build_consumer_flows(&ctx.config) {
        Ok(c) => c,
        Err(msg) => {
            return ToolDispatchResult::Response(tool_error(
                &ctx.redaction,
                "INVALID_MANIFEST",
                &msg,
            ));
        }
    };

    if consumer.is_some()
        && let Err(err) = check_manifest_flow_path(&candidate_rel, "flow")
    {
        return ToolDispatchResult::Response(tool_error(
            &ctx.redaction,
            "CLOSURE_ERROR",
            &err.to_string(),
        ));
    }

    let canonical_candidate = match fs::canonicalize(&candidate_abs) {
        Ok(p) => p,
        Err(err) => {
            return ToolDispatchResult::Response(tool_error(
                &ctx.redaction,
                "CANDIDATE_NOT_FOUND",
                &format!("candidate flow `{raw_flow}` cannot be resolved: {err}"),
            ));
        }
    };

    let closure =
        match collect_flow_closure(&ctx.config.canonical_workspace_root, &canonical_candidate) {
            Ok(c) => c,
            Err(err) => {
                return ToolDispatchResult::Response(tool_error(
                    &ctx.redaction,
                    "CLOSURE_ERROR",
                    &err.to_string(),
                ));
            }
        };

    if let Err(msg) = verify_closure_files_nofollow(&ctx.config.canonical_workspace_root, &closure)
    {
        return ToolDispatchResult::Response(tool_error(&ctx.redaction, "PATH_CONFINEMENT", &msg));
    }

    if let Err((code, msg)) = validate_remember_entry_header(&closure, &ctx.config.platform) {
        return ToolDispatchResult::Response(tool_error(&ctx.redaction, code, &msg));
    }

    if let Err(msg) =
        validate_closure_app_id_confinement(&closure, &ctx.config.app_id, &ctx.config.env)
    {
        return ToolDispatchResult::Response(tool_error(
            &ctx.redaction,
            "APP_ID_CONFINEMENT",
            &msg,
        ));
    }

    if let Err((code, msg)) = validate_closure_mcp_policy(
        &closure,
        &ctx.config.platform,
        &ctx.config.app_id,
        &mcp_screenshots_dir(&ctx.config),
        &ctx.config.canonical_workspace_root,
        &ctx.config.env,
    ) {
        return ToolDispatchResult::Response(tool_error(&ctx.redaction, code, &msg));
    }

    if let Err(msg) = check_closure_forbidden_values(&closure, &ctx.config.forbidden_values) {
        return ToolDispatchResult::Response(tool_error(&ctx.redaction, "FORBIDDEN_SECRET", &msg));
    }

    let main_sha256 = closure
        .files
        .iter()
        .find(|f| f.path == closure.main)
        .map(|f| f.sha256.clone())
        .unwrap_or_default();
    let expected_closure_sha256 = closure.sha256.clone();
    let expected_assertions_sha256 = match assertions_sha256(&closure) {
        Ok(h) => h,
        Err(err) => {
            return ToolDispatchResult::Response(tool_error(
                &ctx.redaction,
                "CLOSURE_ERROR",
                &err.to_string(),
            ));
        }
    };
    let assertions_list = match closure_assertions(&closure) {
        Ok(a) => a,
        Err(err) => {
            return ToolDispatchResult::Response(tool_error(
                &ctx.redaction,
                "CLOSURE_ERROR",
                &err.to_string(),
            ));
        }
    };
    let assertion_count = count_assertions_in_closure(&closure).ok();

    let store = match SqliteWalkStore::open_writable(store_options(&ctx.config)) {
        Ok(s) => s,
        Err(err) => {
            return ToolDispatchResult::Response(tool_error(
                &ctx.redaction,
                err.code(),
                &err.to_string(),
            ));
        }
    };

    let build_path = ctx
        .config
        .build_path
        .as_ref()
        .expect("validated build_path");

    let fp_t0 = Instant::now();
    let build_fp = match session.fingerprint_build(
        &ctx.config.canonical_workspace_root,
        build_path,
        &ctx.config.platform,
    ) {
        Ok(fp) => fp,
        Err(err) => {
            store.close();
            return ToolDispatchResult::Response(tool_error(
                &ctx.redaction,
                "FINGERPRINT_ERROR",
                &format!("failed to fingerprint build: {err}"),
            ));
        }
    };
    let build_fingerprint_ms = fp_t0.elapsed().as_millis() as u64;
    let identity = make_walk_identity(&ctx.config, &goal, build_fp.clone());

    // Pre-run manifest owner rules and assertion-change guard (`acceptAssertionChange` is never
    // exposed over MCP).
    if let Some(ref cf) = consumer {
        let manifest = match cf.load() {
            Ok(m) => m,
            Err(err) => {
                store.close();
                return ToolDispatchResult::Response(tool_error(
                    &ctx.redaction,
                    err.code(),
                    &err.to_string(),
                ));
            }
        };
        let adapter = ctx.config.adapter.clone().unwrap_or_default();
        let probe = ManifestWalk {
            goal: goal.text.clone(),
            app_id: ctx.config.app_id.clone(),
            platform: ctx.config.platform.clone(),
            adapter,
            browser: ctx.config.browser.clone(),
            flow: candidate_rel.clone(),
            closure_sha256: expected_closure_sha256.clone(),
            assertions_sha256: expected_assertions_sha256.clone(),
            owner_rules: None,
            profile: None,
        };
        let target_key = match manifest_walk_key(&probe) {
            Ok(k) => k,
            Err(err) => {
                store.close();
                return ToolDispatchResult::Response(tool_error(
                    &ctx.redaction,
                    "INVALID_MANIFEST",
                    &err.to_string(),
                ));
            }
        };
        let existing = manifest
            .walks
            .iter()
            .find(|e| manifest_walk_key(e).ok().as_deref() == Some(target_key.as_str()));

        if let Err(err) = check_owner_rules(
            existing.and_then(|e| e.owner_rules.as_ref()),
            &assertions_list,
            Some(&closure),
        ) {
            store.close();
            return ToolDispatchResult::Response(tool_error(
                &ctx.redaction,
                "OWNER_RULE",
                &err.to_string(),
            ));
        }

        if let Some(ex) = existing
            && !AssertionDigests::of(&closure)
                .is_ok_and(|digests| digests.accepts(&ex.assertions_sha256))
        {
            store.close();
            let total_ms = cmd_t0.elapsed().as_millis() as u64;
            let timing = RunTimingBreakdown {
                build_fingerprint_ms,
                total_ms,
                ..RunTimingBreakdown::default()
            };
            let payload = build_run_tool_payload(
                ctx,
                RunCommand::Remember,
                &identity,
                CacheStatus::NotChecked,
                Some(CacheMissReason::FlowChanged),
                RunOutcome::AssertionsChanged,
                false,
                cmd_started_at,
                now_iso8601(),
                None,
                Some(candidate_rel),
                Some(main_sha256),
                assertion_count,
                None,
                None,
                None,
                None,
                None,
                vec![format!(
                    "the flow's assertions changed (manifest {}, now {}); review and run `deja remember --accept-assertion-change` from the CLI",
                    ex.assertions_sha256, expected_assertions_sha256
                )],
                timing,
                &immutable_report_rel,
                None,
            );
            return ToolDispatchResult::Response(tool_response(&ctx.redaction, payload, true));
        }
    }

    let driver_ctx = match ctx
        .config
        .driver_context_requiring_build(timeout_ms, Some(build_fp.clone()))
    {
        Ok(c) => c,
        Err((code, msg)) => {
            store.close();
            return ToolDispatchResult::Response(tool_error(&ctx.redaction, code, &msg));
        }
    };

    let runtime = match ctx.factory.resolve_runtime(&driver_ctx, cancel).await {
        Ok(rt) => rt,
        Err(DriverError::Cancelled) => {
            session.teardown_driver().await;
            store.close();
            return ToolDispatchResult::Cancelled;
        }
        Err(err) => {
            store.close();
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
        Some(build_fp.as_str()),
        cancel,
    )
    .await
    {
        Ok(ms) => ms,
        Err(WarmAcquireError::Cancelled) => {
            store.close();
            return ToolDispatchResult::Cancelled;
        }
        Err(WarmAcquireError::Driver(msg)) => {
            store.close();
            return ToolDispatchResult::Response(tool_error(
                &ctx.redaction,
                "DRIVER_ATTACH_FAILED",
                &msg,
            ));
        }
    };

    let exec_t0 = Instant::now();
    let mut attempts_raw: Vec<ExecutedAttempt> = Vec::new();
    let mut mid_retry_drift: Option<String> = None;

    for attempt_idx in 0..=retries {
        if cancel.is_cancelled() {
            session.teardown_driver().await;
            store.close();
            return ToolDispatchResult::Cancelled;
        }
        if attempt_idx > 0
            && let Err(drift) = verify_unchanged_closure(
                &ctx.config.canonical_workspace_root,
                &canonical_candidate,
                &expected_closure_sha256,
                &expected_assertions_sha256,
            )
        {
            mid_retry_drift = Some(drift);
            break;
        }

        let attempt = {
            let driver = session.driver.as_deref().expect("warm driver present");
            execute_single_closure_attempt(
                driver,
                &ctx.config,
                &closure,
                timeout_ms,
                &immutable_report_rel,
                attempts_raw.len() as u32 + 1,
                cancel,
            )
            .await
        };
        if cancel.is_cancelled() {
            session.teardown_driver().await;
            store.close();
            return ToolDispatchResult::Cancelled;
        }
        let passed = attempt.passed;
        attempts_raw.push(attempt);
        if passed {
            break;
        }
    }

    if cancel.is_cancelled() {
        session.teardown_driver().await;
        store.close();
        return ToolDispatchResult::Cancelled;
    }

    let flow_exec_ms = exec_t0.elapsed().as_millis() as u64;
    record_run_graph(
        &store,
        &identity.build_fingerprint,
        attempts_raw.iter().map(|attempt| &attempt.graph),
    );
    let last_attempt = attempts_raw.last().expect("at least one attempt");

    let mut timing = RunTimingBreakdown {
        build_fingerprint_ms,
        driver_attach_ms,
        warmup_ms: last_attempt.timing.warmup_ms,
        flow_exec_ms,
        store_ms: 0,
        total_ms: cmd_t0.elapsed().as_millis() as u64,
        steps: last_attempt.timing.steps.clone(),
    };

    if let Some(drift_msg) = mid_retry_drift {
        store.close();
        let payload = build_run_tool_payload(
            ctx,
            RunCommand::Remember,
            &identity,
            CacheStatus::NotChecked,
            Some(CacheMissReason::FlowChanged),
            RunOutcome::FlowChanged,
            false,
            cmd_started_at,
            now_iso8601(),
            runtime,
            Some(candidate_rel),
            Some(main_sha256),
            assertion_count,
            None,
            None,
            None,
            None,
            None,
            vec![ctx.redaction.redact_str(&drift_msg)],
            timing,
            &immutable_report_rel,
            None,
        );
        return ToolDispatchResult::Response(tool_response(&ctx.redaction, payload, true));
    }

    // Never persist failing candidates.
    if !last_attempt.passed {
        store.close();
        let outcome = failure_run_outcome(last_attempt.failure.as_ref());
        let attempts_report = if attempts_raw.len() >= 2 {
            Some(
                attempts_raw
                    .iter()
                    .enumerate()
                    .map(|(i, a)| RunAttempt {
                        attempt: (i + 1) as u8,
                        passed: a.passed,
                        started_at: a.started_at.clone(),
                        ended_at: a.ended_at.clone(),
                        duration_ms: a.duration_ms,
                        failure: a.failure.clone(),
                        artifacts: a.artifacts.clone(),
                        checkpoint: None,
                    })
                    .collect(),
            )
        } else {
            None
        };
        let payload = build_run_tool_payload(
            ctx,
            RunCommand::Remember,
            &identity,
            CacheStatus::NotChecked,
            None,
            outcome,
            false,
            cmd_started_at,
            now_iso8601(),
            runtime,
            Some(candidate_rel),
            Some(main_sha256),
            assertion_count,
            last_attempt.failure.clone(),
            last_attempt.visible_context.clone(),
            last_attempt.failed_step.clone(),
            Some(to_execution_result(last_attempt, Some(&closure))),
            attempts_report,
            last_attempt.errors.clone(),
            timing,
            &immutable_report_rel,
            None,
        );
        return ToolDispatchResult::Response(tool_response(&ctx.redaction, payload, true));
    }

    // Re-verify post-run closure hash unchanged AND not cancelled before persisting!
    if cancel.is_cancelled() {
        session.teardown_driver().await;
        store.close();
        return ToolDispatchResult::Cancelled;
    }
    if let Err(drift_msg) = verify_unchanged_closure(
        &ctx.config.canonical_workspace_root,
        &canonical_candidate,
        &expected_closure_sha256,
        &expected_assertions_sha256,
    ) {
        store.close();
        let payload = build_run_tool_payload(
            ctx,
            RunCommand::Remember,
            &identity,
            CacheStatus::NotChecked,
            Some(CacheMissReason::FlowChanged),
            RunOutcome::FlowChanged,
            false,
            cmd_started_at,
            now_iso8601(),
            runtime,
            Some(candidate_rel),
            Some(main_sha256),
            assertion_count,
            None,
            None,
            None,
            Some(to_execution_result(last_attempt, Some(&closure))),
            None,
            vec![ctx.redaction.redact_str(&drift_msg)],
            timing,
            &immutable_report_rel,
            None,
        );
        return ToolDispatchResult::Response(tool_response(&ctx.redaction, payload, true));
    }

    // Write the immutable report file FIRST (without updating `latest.json` yet) so SQLite
    // records `report_path` ONLY when that immutable report file already exists on disk. If
    // persistence fails, the freshly-written immutable file is deleted and `latest.json` is never
    // touched so neither SQLite nor `latest.json` ever references an unpersisted report.
    let pre_core_result = build_core_run_result(
        ctx,
        RunCommand::Remember,
        &identity,
        CacheStatus::NotChecked,
        None,
        RunOutcome::Remembered,
        true,
        cmd_started_at.clone(),
        now_iso8601(),
        Some(candidate_rel.clone()),
        Some(main_sha256.clone()),
        assertion_count,
        None,
        Some(to_execution_result(last_attempt, Some(&closure))),
        None,
        Vec::new(),
        &timing,
        None,
    );
    let (written_immutable_path, mut report_write_warning) = write_immutable_run_report(
        ctx,
        &pre_core_result,
        runtime.as_deref(),
        None,
        None,
        &timing,
        &immutable_report_rel,
    );

    let phase_timings_json = serde_json::to_string(&timing).ok();
    let mut validation = RecordValidationInput::new(true, last_attempt.ended_at.clone())
        .with_origin(WalkOrigin::Remember)
        .with_duration_ms(cmd_t0.elapsed().as_millis() as u64);
    if let Some(ref rep_path) = written_immutable_path {
        validation = validation.with_report_path(rep_path.clone());
    }
    if let Some(ref rt) = runtime {
        validation = validation.with_runtime(rt.clone());
    }
    if let Some(ref pt_json) = phase_timings_json {
        validation = validation.with_phase_timings_json(pt_json.clone());
    }

    let store_t0 = Instant::now();
    let persist_res: Result<(String, String), StoreError> = (|| {
        if let Some(ref cf) = consumer {
            let (stored, _) = cf.save_verified_manifest_walk(
                &store,
                &SaveManifestWalkOptions {
                    identity: identity.clone(),
                    flow_path: candidate_rel.clone(),
                    expected_closure_sha256: expected_closure_sha256.clone(),
                    expected_assertions_sha256: Some(expected_assertions_sha256.clone()),
                    validation,
                    accept_assertion_change: false,
                },
            )?;
            Ok((stored.flow_path, stored.flow_sha256))
        } else {
            let stored = store.persist_verified_candidate(
                &identity,
                &PersistVerifiedCandidateOptions {
                    candidate_path: canonical_candidate.clone(),
                    validation,
                    expected_flow_sha256: Some(main_sha256.clone()),
                    expected_closure_sha256: Some(expected_closure_sha256.clone()),
                    exploration: None,
                    repair_history: None,
                },
            )?;
            Ok((stored.flow_path, stored.flow_sha256))
        }
    })();
    let store_ms = store_t0.elapsed().as_millis() as u64;
    store.close();

    timing.store_ms = store_ms;
    timing.total_ms = cmd_t0.elapsed().as_millis() as u64;

    let (stored_flow_path, stored_flow_sha256) = match persist_res {
        Ok(pair) => pair,
        Err(err) => {
            if let Some(ref rel) = written_immutable_path {
                let _ = fs::remove_file(ctx.config.canonical_workspace_root.join(rel));
            }
            let drift_outcome = match &err {
                StoreError::ManifestChanged(_)
                | StoreError::Core(
                    CoreError::FlowChanged { .. }
                    | CoreError::ExpectedFlowChecksumMismatch { .. }
                    | CoreError::ExpectedClosureMismatch { .. },
                ) => Some(RunOutcome::FlowChanged),
                StoreError::Core(CoreError::AssertionHashChanged { .. }) => {
                    Some(RunOutcome::AssertionsChanged)
                }
                _ => None,
            };
            if let Some(outcome) = drift_outcome {
                let payload = build_run_tool_payload(
                    ctx,
                    RunCommand::Remember,
                    &identity,
                    CacheStatus::NotChecked,
                    Some(CacheMissReason::FlowChanged),
                    outcome,
                    false,
                    cmd_started_at,
                    now_iso8601(),
                    runtime,
                    Some(candidate_rel),
                    Some(main_sha256),
                    assertion_count,
                    None,
                    None,
                    None,
                    Some(to_execution_result(last_attempt, Some(&closure))),
                    None,
                    vec![ctx.redaction.redact_str(&err.to_string())],
                    timing,
                    &immutable_report_rel,
                    None,
                );
                return ToolDispatchResult::Response(tool_response(&ctx.redaction, payload, true));
            }
            return ToolDispatchResult::Response(tool_error(
                &ctx.redaction,
                err.code(),
                &err.to_string(),
            ));
        }
    };

    let core_result = build_core_run_result(
        ctx,
        RunCommand::Remember,
        &identity,
        CacheStatus::NotChecked,
        None,
        RunOutcome::Remembered,
        true,
        cmd_started_at,
        now_iso8601(),
        Some(stored_flow_path),
        Some(stored_flow_sha256),
        assertion_count,
        None,
        Some(to_execution_result(last_attempt, Some(&closure))),
        None,
        Vec::new(),
        &timing,
        None,
    );

    if written_immutable_path.is_some()
        && let Some(warn) = publish_final_run_report(
            ctx,
            &core_result,
            runtime.as_deref(),
            None,
            None,
            &timing,
            &immutable_report_rel,
        )
    {
        report_write_warning = Some(warn);
    }

    let payload = assemble_run_tool_payload(
        core_result,
        runtime,
        None,
        None,
        report_write_warning.into_iter().collect(),
        timing,
        written_immutable_path,
    );

    ToolDispatchResult::Response(tool_response(&ctx.redaction, payload, false))
    }
    .await;
    // Release the daemon lease while this request still holds `exec_mutex` (DEJA-78), so
    // a queued request that is cancelled before taking the lock never waits on cleanup.
    session.release_daemon_lease_if_any().await;
    res
}

fn validate_remember_entry_header(
    closure: &FlowClosure,
    platform: &str,
) -> Result<(), (&'static str, String)> {
    let Some(main_file) = closure.files.iter().find(|f| f.path == closure.main) else {
        return Err((
            "CLOSURE_ERROR",
            format!(
                "entry flow `{}` missing from collected closure",
                closure.main
            ),
        ));
    };
    let text = std::str::from_utf8(&main_file.bytes).map_err(|err| {
        (
            "CLOSURE_ERROR",
            format!(
                "entry flow `{}` is not valid UTF-8: {err}",
                main_file.source
            ),
        )
    })?;
    let parsed = parse_flow(text).map_err(|err| {
        (
            "CLOSURE_ERROR",
            format!("entry flow `{}` failed to parse: {err}", main_file.source),
        )
    })?;
    if platform == "web" {
        if parsed.header.url.is_none() && parsed.header.app_id.is_none() {
            return Err((
                "APP_ID_CONFINEMENT",
                format!(
                    "entry flow `{}` must explicitly declare `url:` or `appId:` in its header before remembering",
                    main_file.source
                ),
            ));
        }
    } else if parsed.header.app_id.is_none() {
        return Err((
            "APP_ID_CONFINEMENT",
            format!(
                "entry flow `{}` must explicitly declare `appId:` in its header before remembering",
                main_file.source
            ),
        ));
    }
    Ok(())
}
