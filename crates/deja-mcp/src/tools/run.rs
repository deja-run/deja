//! `deja_run`.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use deja_core::{
    CacheMissReason, CacheStatus, CoreError, FlowClosure, LookupResult, NewBuildReplayReport,
    RunAttempt, RunCommand, RunOutcome, StaleBuildPolicy, StoredWalk, WalkIdentity, WalkOrigin,
    assertions_sha256, check_owner_rules, closure_assertions, collect_flow_closure,
    failure_signature, normalize_goal,
};
use deja_explore::record_run_graph;
use deja_flow::{
    DriverError, RunTimingBreakdown, count_assertions_in_closure,
    validate_closure_app_id_confinement,
};
use deja_store::{
    ConsumerFlows, ConsumerRunPlan, ConsumerRunRequest, InspectedConsumerEntry,
    PostRunValidationOptions, RecordValidationInput, SaveManifestWalkOptions, SqliteWalkStore,
    StoreError, UpsertWalkInput, now_iso8601,
};
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use super::agent;
use super::args::{
    optional_bool, optional_u64_in_range, parse_arguments_object, require_non_empty_string,
};
use super::policy::{
    check_closure_forbidden_values, validate_closure_mcp_policy, verify_unchanged_closure,
};
use super::reports::{
    allocate_report_rel_path, assemble_run_tool_payload, build_core_run_result,
    build_run_tool_payload, failure_category_wire, failure_run_outcome, publish_final_run_report,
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
use crate::backend::McpServerConfig;
use crate::fs_safe::{verify_closure_files_nofollow, workspace_relative_display};

pub(super) enum RunPlan {
    Refuse {
        cache_status: CacheStatus,
        miss_reason: CacheMissReason,
        outcome: RunOutcome,
        detail: String,
        yaml_path: Option<String>,
    },
    Execute(Box<ExecutionPlan>),
}

pub(super) enum ExecMode {
    ManifestVerify {
        flow_rel: String,
    },
    ManifestHit,
    ManifestReplayInPlace {
        miss_reason: CacheMissReason,
    },
    ClassicHit,
    /// `deja_verify` of the latest remembered flow, whatever this build was validated with before.
    ClassicVerify {
        walk: Box<StoredWalk>,
    },
    ClassicStaleBuildReplay {
        stored_flow_path: String,
        stored_flow_sha256: String,
        stored_subflow_files: Option<Vec<deja_core::StoredFlowFile>>,
    },
}

pub(super) struct ExecutionPlan {
    pub(super) flow_abs_path: PathBuf,
    pub(super) display_flow_path: String,
    pub(super) closure: FlowClosure,
    pub(super) cache_status: CacheStatus,
    pub(super) miss_reason: Option<CacheMissReason>,
    pub(super) validation_origin: Option<WalkOrigin>,
    pub(super) closure_matches_manifest: bool,
    pub(super) new_build_replay: Option<NewBuildReplayReport>,
    pub(super) mode: ExecMode,
}

pub(super) async fn handle_deja_run(
    ctx: &ToolContext,
    raw_args: Value,
    cancel: &CancellationToken,
    mut verification: Option<&mut agent::VerifiedRun>,
) -> ToolDispatchResult {
    let map = match parse_arguments_object(&raw_args, &["goal", "verify", "rerunFailed", "retries"])
    {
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
    let verify = match optional_bool(map, "verify", false) {
        Ok(v) => v,
        Err(msg) => {
            return ToolDispatchResult::Response(tool_error(&ctx.redaction, "INVALID_INPUT", &msg));
        }
    };
    let rerun_failed = match optional_bool(map, "rerunFailed", false) {
        Ok(v) => v,
        Err(msg) => {
            return ToolDispatchResult::Response(tool_error(&ctx.redaction, "INVALID_INPUT", &msg));
        }
    };
    let retries_opt = match optional_u64_in_range(map, "retries", 0, u64::from(MAX_MCP_RETRIES)) {
        Ok(v) => v.map(|n| n as u8),
        Err(msg) => {
            return ToolDispatchResult::Response(tool_error(&ctx.redaction, "INVALID_INPUT", &msg));
        }
    };

    if verify && ctx.config.manifest_path.is_none() {
        return ToolDispatchResult::Response(tool_error(
            &ctx.redaction,
            "INVALID_INPUT",
            "`verify` requires `manifest` to be configured in deja.config.json",
        ));
    }

    let timeout_ms = if verify || verification.is_some() {
        ctx.config.verification_timeout_ms
    } else {
        ctx.config.timeout_ms
    };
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
            allocate_report_rel_path(RunCommand::Run, ctx.config.store_id.as_deref());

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

        if cancel.is_cancelled() {
            session.teardown_driver().await;
            store.close();
            return ToolDispatchResult::Cancelled;
        }

        let planned = if let Some(ref mut run) = verification {
            run.build_fingerprint.clone_from(&build_fp);
            run.runtime.clone_from(&runtime);
            agent::plan_verification(
                &ctx.config,
                consumer.as_ref(),
                &store,
                &identity,
                runtime.as_deref(),
            )
        } else {
            plan_run_execution(
                &ctx.config,
                consumer.as_ref(),
                &store,
                &identity,
                runtime.as_deref(),
                verify,
            )
        };
        let plan = match planned {
            Ok(p) => p,
            Err(err) => {
                store.close();
                return ToolDispatchResult::Response(tool_error(
                    &ctx.redaction,
                    err.code(),
                    &err.to_string(),
                ));
            }
        };

        let exec_plan = match plan {
            RunPlan::Refuse {
                cache_status,
                miss_reason,
                outcome,
                detail,
                yaml_path,
            } => {
                store.close();
                let total_ms = cmd_t0.elapsed().as_millis() as u64;
                let timing = RunTimingBreakdown {
                    build_fingerprint_ms,
                    total_ms,
                    ..RunTimingBreakdown::default()
                };
                let payload = build_run_tool_payload(
                    ctx,
                    RunCommand::Run,
                    &identity,
                    cache_status,
                    Some(miss_reason),
                    outcome,
                    false,
                    cmd_started_at,
                    now_iso8601(),
                    runtime,
                    yaml_path,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    vec![ctx.redaction.redact_str(&detail)],
                    timing,
                    &immutable_report_rel,
                    None,
                );
                return ToolDispatchResult::Response(tool_response(&ctx.redaction, payload, false));
            }
            RunPlan::Execute(ep) => *ep,
        };

        let closure = exec_plan.closure;
        if let Err(msg) =
            verify_closure_files_nofollow(&ctx.config.canonical_workspace_root, &closure)
        {
            store.close();
            return ToolDispatchResult::Response(tool_error(
                &ctx.redaction,
                "PATH_CONFINEMENT",
                &msg,
            ));
        }
        if let Err(msg) =
            validate_closure_app_id_confinement(&closure, &ctx.config.app_id, &ctx.config.env)
        {
            store.close();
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
            store.close();
            return ToolDispatchResult::Response(tool_error(&ctx.redaction, code, &msg));
        }
        if consumer.is_some()
            && let Err(msg) = check_closure_forbidden_values(&closure, &ctx.config.forbidden_values)
        {
            store.close();
            return ToolDispatchResult::Response(tool_error(
                &ctx.redaction,
                "FORBIDDEN_SECRET",
                &msg,
            ));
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
                store.close();
                return ToolDispatchResult::Response(tool_error(
                    &ctx.redaction,
                    "CLOSURE_ERROR",
                    &err.to_string(),
                ));
            }
        };
        if let Some(ref mut run) = verification {
            run.hashes = Some((
                expected_closure_sha256.clone(),
                expected_assertions_sha256.clone(),
            ));
        }
        let assertion_count = count_assertions_in_closure(&closure).ok();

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

        let max_extra_retries = retries_opt
            .map(usize::from)
            .or(if rerun_failed { Some(1) } else { None })
            .unwrap_or_else(|| usize::from(ctx.config.retries).min(usize::from(MAX_MCP_RETRIES)));

        let exec_t0 = Instant::now();
        let mut attempts_raw: Vec<ExecutedAttempt> = Vec::new();
        let mut mid_retry_drift: Option<String> = None;

        let first_attempt = {
            let driver = session.driver.as_deref().expect("warm driver present");
            execute_single_closure_attempt(
                driver,
                &ctx.config,
                &closure,
                timeout_ms,
                &immutable_report_rel,
                1,
                cancel,
            )
            .await
        };
        if cancel.is_cancelled() {
            session.teardown_driver().await;
            store.close();
            return ToolDispatchResult::Cancelled;
        }
        let first_passed = first_attempt.passed;
        attempts_raw.push(first_attempt);

        if !first_passed && max_extra_retries > 0 && !cancel.is_cancelled() {
            let first_sig = failure_signature(attempts_raw[0].failure.as_ref());
            for retry in 0..max_extra_retries {
                if cancel.is_cancelled() {
                    break;
                }
                if let Err(drift_msg) = verify_unchanged_closure(
                    &ctx.config.canonical_workspace_root,
                    &exec_plan.flow_abs_path,
                    &expected_closure_sha256,
                    &expected_assertions_sha256,
                ) {
                    mid_retry_drift = Some(drift_msg);
                    break;
                }
                let retry_attempt = {
                    let driver = session.driver.as_deref().expect("warm driver present");
                    execute_single_closure_attempt(
                        driver,
                        &ctx.config,
                        &closure,
                        timeout_ms,
                        &immutable_report_rel,
                        retry as u32 + 2,
                        cancel,
                    )
                    .await
                };
                if cancel.is_cancelled() {
                    break;
                }
                let retry_passed = retry_attempt.passed;
                let retry_sig = failure_signature(retry_attempt.failure.as_ref());
                attempts_raw.push(retry_attempt);
                if retry_passed || retry_sig != first_sig {
                    break;
                }
            }
        }

        if cancel.is_cancelled() {
            session.teardown_driver().await;
            store.close();
            return ToolDispatchResult::Cancelled;
        }
        if let Some(ref mut run) = verification {
            run.attempts = attempts_raw.len() as u32;
        }

        let flow_exec_ms = exec_t0.elapsed().as_millis() as u64;
        record_run_graph(
            &store,
            &identity.build_fingerprint,
            attempts_raw.iter().map(|attempt| &attempt.graph),
        );

        if let Some(drift_msg) = mid_retry_drift {
            store.close();
            let total_ms = cmd_t0.elapsed().as_millis() as u64;
            let timing = RunTimingBreakdown {
                build_fingerprint_ms,
                driver_attach_ms,
                flow_exec_ms,
                total_ms,
                steps: attempts_raw[0].timing.steps.clone(),
                ..RunTimingBreakdown::default()
            };
            let payload = build_run_tool_payload(
                ctx,
                RunCommand::Run,
                &identity,
                exec_plan.cache_status,
                Some(CacheMissReason::FlowChanged),
                RunOutcome::FlowChanged,
                false,
                cmd_started_at,
                now_iso8601(),
                runtime,
                Some(exec_plan.display_flow_path),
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
            return ToolDispatchResult::Response(tool_response(&ctx.redaction, payload, false));
        }

        let first = &attempts_raw[0];
        let (final_outcome, final_passed, is_flaky) = if first.passed {
            (RunOutcome::Passed, true, false)
        } else if attempts_raw.len() >= 2 {
            let first_sig = failure_signature(first.failure.as_ref());
            let differed = attempts_raw
                .iter()
                .skip(1)
                .any(|a| a.passed || failure_signature(a.failure.as_ref()) != first_sig);
            if differed {
                (RunOutcome::Flaky, false, true)
            } else {
                (failure_run_outcome(first.failure.as_ref()), false, false)
            }
        } else {
            (failure_run_outcome(first.failure.as_ref()), false, false)
        };

        let mut timing = RunTimingBreakdown {
            build_fingerprint_ms,
            driver_attach_ms,
            warmup_ms: first.timing.warmup_ms,
            flow_exec_ms,
            store_ms: 0,
            total_ms: cmd_t0.elapsed().as_millis() as u64,
            steps: first.timing.steps.clone(),
        };
        let phase_timings_json = serde_json::to_string(&timing).ok();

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
                    .collect::<Vec<_>>(),
            )
        } else {
            None
        };

        let visible_context = if final_passed {
            None
        } else {
            first.visible_context.clone()
        };
        let failed_step = if final_passed {
            None
        } else {
            first.failed_step.clone()
        };

        // Write the immutable report file FIRST (without updating `latest.json` yet) so SQLite
        // records `report_path` ONLY when that immutable report file already exists on disk, while
        // `latest.json` is published ONLY after persistence succeeds.
        let pre_core_result = build_core_run_result(
            ctx,
            RunCommand::Run,
            &identity,
            exec_plan.cache_status,
            exec_plan.miss_reason,
            final_outcome,
            final_passed,
            cmd_started_at.clone(),
            now_iso8601(),
            Some(exec_plan.display_flow_path.clone()),
            Some(main_sha256.clone()),
            assertion_count,
            if final_passed {
                None
            } else {
                first.failure.clone()
            },
            Some(to_execution_result(first, Some(&closure))),
            attempts_report.clone(),
            first.errors.clone(),
            &timing,
            exec_plan.new_build_replay.clone(),
        );
        let (written_immutable_path, mut report_write_warning) = write_immutable_run_report(
            ctx,
            &pre_core_result,
            runtime.as_deref(),
            visible_context.as_ref(),
            failed_step.as_ref(),
            &timing,
            &immutable_report_rel,
        );

        let store_t0 = Instant::now();
        let validation_at = first.ended_at.clone();
        let mut validation_input = RecordValidationInput::new(final_passed, validation_at)
            .with_flaky(is_flaky)
            .with_duration_ms(cmd_t0.elapsed().as_millis() as u64);
        if let Some(ref rep_path) = written_immutable_path {
            validation_input = validation_input.with_report_path(rep_path.clone());
        }
        if let Some(ref rt) = runtime {
            validation_input = validation_input.with_runtime(rt.clone());
        }
        if let Some(origin) = exec_plan.validation_origin {
            validation_input = validation_input.with_origin(origin);
        }
        if !final_passed && let Some(ref fail) = first.failure {
            validation_input =
                validation_input.with_failure_category(failure_category_wire(fail.category));
        }
        if let Some(ref pt_json) = phase_timings_json {
            validation_input = validation_input.with_phase_timings_json(pt_json.clone());
        }

        let mut recorded_for_new_build = false;
        let persist_res: Result<(), StoreError> = (|| match &exec_plan.mode {
            ExecMode::ManifestVerify { flow_rel } => {
                if final_passed {
                    let cf = consumer.as_ref().expect("manifest mode");
                    let _ = cf.save_verified_manifest_walk(
                        &store,
                        &SaveManifestWalkOptions {
                            identity: identity.clone(),
                            flow_path: flow_rel.clone(),
                            expected_closure_sha256: expected_closure_sha256.clone(),
                            expected_assertions_sha256: Some(expected_assertions_sha256.clone()),
                            validation: validation_input,
                            accept_assertion_change: false,
                        },
                    )?;
                } else if exec_plan.closure_matches_manifest {
                    let cf = consumer.as_ref().expect("manifest mode");
                    let _ = cf.record_post_run_validation(
                        &store,
                        &PostRunValidationOptions {
                            identity: identity.clone(),
                            expected_closure_sha256: expected_closure_sha256.clone(),
                            expected_assertions_sha256: expected_assertions_sha256.clone(),
                            validation: validation_input,
                        },
                    )?;
                }
                Ok(())
            }
            ExecMode::ManifestHit => {
                let cf = consumer.as_ref().expect("manifest mode");
                let _ = cf.record_post_run_validation(
                    &store,
                    &PostRunValidationOptions {
                        identity: identity.clone(),
                        expected_closure_sha256: expected_closure_sha256.clone(),
                        expected_assertions_sha256: expected_assertions_sha256.clone(),
                        validation: validation_input,
                    },
                )?;
                Ok(())
            }
            ExecMode::ManifestReplayInPlace { miss_reason } => {
                let cf = consumer.as_ref().expect("manifest mode");
                if final_passed || *miss_reason == CacheMissReason::FailedValidation || is_flaky {
                    let _ = cf.record_post_run_validation(
                        &store,
                        &PostRunValidationOptions {
                            identity: identity.clone(),
                            expected_closure_sha256: expected_closure_sha256.clone(),
                            expected_assertions_sha256: expected_assertions_sha256.clone(),
                            validation: validation_input,
                        },
                    )?;
                    recorded_for_new_build = final_passed;
                }
                Ok(())
            }
            ExecMode::ClassicHit => {
                let _ = store.record_validation(&identity, &validation_input)?;
                Ok(())
            }
            ExecMode::ClassicVerify { walk } => {
                if final_passed {
                    verify_unchanged_closure(
                        &ctx.config.canonical_workspace_root,
                        &exec_plan.flow_abs_path,
                        &expected_closure_sha256,
                        &expected_assertions_sha256,
                    )
                    .map_err(StoreError::ManifestChanged)?;
                }
                let input = UpsertWalkInput::revalidation(walk, &identity, validation_input);
                let _ = store.upsert_walk(&input)?;
                Ok(())
            }
            ExecMode::ClassicStaleBuildReplay {
                stored_flow_path,
                stored_flow_sha256,
                stored_subflow_files,
            } => {
                if final_passed {
                    verify_unchanged_closure(
                        &ctx.config.canonical_workspace_root,
                        &exec_plan.flow_abs_path,
                        &expected_closure_sha256,
                        &expected_assertions_sha256,
                    )
                    .map_err(StoreError::ManifestChanged)?;
                    let _ = store.upsert_walk(&UpsertWalkInput {
                        identity: identity.clone(),
                        flow_path: stored_flow_path.clone(),
                        flow_sha256: stored_flow_sha256.clone(),
                        subflow_files: stored_subflow_files.clone(),
                        legacy_closure: false,
                        closure_sha256: None,
                        validation: validation_input,
                        exploration: None,
                        repair_history: None,
                    })?;
                    recorded_for_new_build = true;
                }
                Ok(())
            }
        })();
        let store_ms = store_t0.elapsed().as_millis() as u64;
        store.close();

        timing.store_ms = store_ms;
        timing.total_ms = cmd_t0.elapsed().as_millis() as u64;

        if let Err(err) = persist_res {
            if let Some(ref rel) = written_immutable_path {
                let _ = fs::remove_file(ctx.config.canonical_workspace_root.join(rel));
            }
            let (outcome, miss) = match &err {
                StoreError::ManifestChanged(_)
                | StoreError::Core(CoreError::FlowChanged { .. }) => {
                    (RunOutcome::FlowChanged, Some(CacheMissReason::FlowChanged))
                }
                StoreError::Core(CoreError::AssertionHashChanged { .. }) => (
                    RunOutcome::AssertionsChanged,
                    Some(CacheMissReason::FlowChanged),
                ),
                _ => {
                    return ToolDispatchResult::Response(tool_error(
                        &ctx.redaction,
                        err.code(),
                        &err.to_string(),
                    ));
                }
            };
            let payload = build_run_tool_payload(
                ctx,
                RunCommand::Run,
                &identity,
                exec_plan.cache_status,
                miss,
                outcome,
                false,
                cmd_started_at,
                now_iso8601(),
                runtime,
                Some(exec_plan.display_flow_path),
                Some(main_sha256),
                assertion_count,
                None,
                None,
                None,
                None,
                None,
                vec![ctx.redaction.redact_str(&err.to_string())],
                timing,
                &immutable_report_rel,
                None,
            );
            return ToolDispatchResult::Response(tool_response(&ctx.redaction, payload, false));
        }

        let new_build_replay = exec_plan.new_build_replay.map(|mut nb| {
            nb.recorded_for_new_build = recorded_for_new_build;
            nb
        });

        let core_result = build_core_run_result(
            ctx,
            RunCommand::Run,
            &identity,
            exec_plan.cache_status,
            exec_plan.miss_reason,
            final_outcome,
            final_passed,
            cmd_started_at,
            now_iso8601(),
            Some(exec_plan.display_flow_path),
            Some(main_sha256),
            assertion_count,
            if final_passed {
                None
            } else {
                first.failure.clone()
            },
            Some(to_execution_result(first, Some(&closure))),
            attempts_report,
            first.errors.clone(),
            &timing,
            new_build_replay,
        );

        if written_immutable_path.is_some()
            && let Some(warn) = publish_final_run_report(
                ctx,
                &core_result,
                runtime.as_deref(),
                visible_context.as_ref(),
                failed_step.as_ref(),
                &timing,
                &immutable_report_rel,
            )
        {
            report_write_warning = Some(warn);
        }

        let payload = assemble_run_tool_payload(
            core_result,
            runtime,
            visible_context,
            failed_step,
            report_write_warning.into_iter().collect(),
            timing,
            written_immutable_path,
        );

        // Valid schema-1 `RunResult` payloads (including failed or flaky replays) return `isError: false`;
        // `isError: true` is reserved strictly for tool-level errors preventing a replay result.
        ToolDispatchResult::Response(tool_response(&ctx.redaction, payload, false))
    }
    .await;
    // Release the daemon lease while this request still holds `exec_mutex` (DEJA-78), so
    // a queued request that is cancelled before taking the lock never waits on cleanup.
    session.release_daemon_lease_if_any().await;
    res
}

pub(super) fn plan_run_execution(
    config: &McpServerConfig,
    consumer: Option<&ConsumerFlows>,
    store: &SqliteWalkStore,
    identity: &WalkIdentity,
    runtime: Option<&str>,
    verify: bool,
) -> Result<RunPlan, StoreError> {
    if let Some(cf) = consumer {
        if verify {
            let entry = match cf.resolve_manifest_entry(store, identity)? {
                Ok(e) => e,
                Err(reason) => {
                    let outcome = match reason {
                        CacheMissReason::NeedsMigration => RunOutcome::NeedsMigration,
                        _ => RunOutcome::Failed,
                    };
                    return Ok(RunPlan::Refuse {
                        cache_status: CacheStatus::Miss,
                        miss_reason: reason,
                        outcome,
                        detail: format!(
                            "manifest has no matching entry for {:?} ({}); use `deja_remember` to add a new entry",
                            identity.goal,
                            reason.as_str()
                        ),
                        yaml_path: None,
                    });
                }
            };
            let (canonical_flow, closure, current_assertions) = match cf.inspect_entry(&entry)? {
                InspectedConsumerEntry::Missing { file } => {
                    return Ok(RunPlan::Refuse {
                        cache_status: CacheStatus::Miss,
                        miss_reason: CacheMissReason::MissingFlow,
                        outcome: RunOutcome::FlowChanged,
                        detail: format!("consumer flow file is missing: {file}"),
                        yaml_path: Some(entry.flow),
                    });
                }
                InspectedConsumerEntry::Ok {
                    canonical_flow,
                    closure,
                    assertions_sha256,
                    ..
                } => (canonical_flow, closure, assertions_sha256),
            };
            let assertions = closure_assertions(&closure)?;
            check_owner_rules(entry.owner_rules.as_ref(), &assertions, Some(&closure))?;
            if current_assertions != entry.assertions_sha256 {
                return Ok(RunPlan::Refuse {
                    cache_status: CacheStatus::Miss,
                    miss_reason: CacheMissReason::FlowChanged,
                    outcome: RunOutcome::AssertionsChanged,
                    detail: format!(
                        "the flow's assertions changed (manifest {}, now {}); run `deja remember --flow {} --accept-assertion-change` after review",
                        entry.assertions_sha256, current_assertions, entry.flow
                    ),
                    yaml_path: Some(entry.flow),
                });
            }
            let matches_manifest = closure.sha256 == entry.closure_sha256;
            return Ok(RunPlan::Execute(Box::new(ExecutionPlan {
                flow_abs_path: canonical_flow,
                display_flow_path: entry.flow.clone(),
                closure,
                cache_status: CacheStatus::Miss,
                miss_reason: Some(if matches_manifest {
                    CacheMissReason::NotValidated
                } else {
                    CacheMissReason::FlowChanged
                }),
                validation_origin: Some(WalkOrigin::Verify),
                closure_matches_manifest: matches_manifest,
                new_build_replay: None,
                mode: ExecMode::ManifestVerify {
                    flow_rel: entry.flow,
                },
            })));
        }

        let decision = cf.plan_run(
            store,
            &ConsumerRunRequest {
                identity,
                runtime,
                stale_build: config.stale_build,
            },
        )?;
        match decision {
            ConsumerRunPlan::Hit {
                entry,
                flow_path,
                closure,
                ..
            } => Ok(RunPlan::Execute(Box::new(ExecutionPlan {
                flow_abs_path: flow_path,
                display_flow_path: entry.flow,
                closure,
                cache_status: CacheStatus::Hit,
                miss_reason: None,
                validation_origin: None,
                closure_matches_manifest: true,
                new_build_replay: None,
                mode: ExecMode::ManifestHit,
            }))),
            ConsumerRunPlan::ReplayInPlace {
                entry,
                flow_path,
                closure,
                reason,
                previous_successful,
                ..
            } => {
                let nb = previous_successful.map(|prev| NewBuildReplayReport {
                    policy: StaleBuildPolicy::ReplayLastVerified,
                    previous_build_fingerprint: prev.build_fingerprint,
                    previous_flow_sha256: prev.flow_sha256,
                    previous_validated_at: prev.validated_at,
                    recorded_for_new_build: false,
                });
                Ok(RunPlan::Execute(Box::new(ExecutionPlan {
                    flow_abs_path: flow_path,
                    display_flow_path: entry.flow,
                    closure,
                    cache_status: CacheStatus::Miss,
                    miss_reason: Some(reason),
                    validation_origin: Some(WalkOrigin::ReplayedOnNewBuild),
                    closure_matches_manifest: true,
                    new_build_replay: nb,
                    mode: ExecMode::ManifestReplayInPlace {
                        miss_reason: reason,
                    },
                })))
            }
            ConsumerRunPlan::Refuse {
                outcome,
                miss_reason,
                detail,
                ..
            } => Ok(RunPlan::Refuse {
                cache_status: CacheStatus::Miss,
                miss_reason,
                outcome,
                detail,
                yaml_path: None,
            }),
        }
    } else {
        match store.lookup_for_runtime(identity, runtime)? {
            LookupResult::Hit(hit) => {
                let flow_abs = PathBuf::from(&hit.flow_path);
                let display_flow = workspace_relative_display(
                    &config.canonical_workspace_root,
                    Path::new(&hit.flow_path),
                );
                let closure = match collect_and_verify_classic_closure(
                    &config.canonical_workspace_root,
                    &flow_abs,
                    &hit.walk,
                ) {
                    Ok(c) => c,
                    Err(refuse) => return Ok(refuse),
                };
                Ok(RunPlan::Execute(Box::new(ExecutionPlan {
                    flow_abs_path: flow_abs,
                    display_flow_path: display_flow,
                    closure,
                    cache_status: CacheStatus::Hit,
                    miss_reason: None,
                    validation_origin: None,
                    closure_matches_manifest: false,
                    new_build_replay: None,
                    mode: ExecMode::ClassicHit,
                })))
            }
            LookupResult::Miss(miss) => {
                if miss.reason == CacheMissReason::StaleBuild
                    && config.stale_build == Some(StaleBuildPolicy::ReplayLastVerified)
                {
                    let prev_lookup =
                        match store.lookup_previous_successful_for_runtime(identity, runtime)? {
                            LookupResult::Hit(h) => LookupResult::Hit(h),
                            LookupResult::Miss(_) => {
                                store.lookup_previous_successful_for_runtime(identity, None)?
                            }
                        };
                    if let LookupResult::Hit(prev_hit) = prev_lookup {
                        let flow_abs = PathBuf::from(&prev_hit.flow_path);
                        let closure = match collect_and_verify_classic_closure(
                            &config.canonical_workspace_root,
                            &flow_abs,
                            &prev_hit.walk,
                        ) {
                            Ok(c) => c,
                            Err(refuse) => return Ok(refuse),
                        };
                        let nb = NewBuildReplayReport {
                            policy: StaleBuildPolicy::ReplayLastVerified,
                            previous_build_fingerprint: prev_hit.walk.build_fingerprint.clone(),
                            previous_flow_sha256: prev_hit.walk.flow_sha256.clone(),
                            previous_validated_at: prev_hit.walk.last_validation.at.clone(),
                            recorded_for_new_build: false,
                        };
                        return Ok(RunPlan::Execute(Box::new(ExecutionPlan {
                            flow_abs_path: flow_abs,
                            display_flow_path: prev_hit.walk.flow_path.clone(),
                            closure,
                            cache_status: CacheStatus::Miss,
                            miss_reason: Some(CacheMissReason::StaleBuild),
                            validation_origin: Some(WalkOrigin::ReplayedOnNewBuild),
                            closure_matches_manifest: false,
                            new_build_replay: Some(nb),
                            mode: ExecMode::ClassicStaleBuildReplay {
                                stored_flow_path: prev_hit.walk.flow_path,
                                stored_flow_sha256: prev_hit.walk.flow_sha256,
                                stored_subflow_files: prev_hit.walk.subflow_files,
                            },
                        })));
                    }
                    return Ok(RunPlan::Refuse {
                        cache_status: CacheStatus::Miss,
                        miss_reason: CacheMissReason::StaleBuild,
                        outcome: RunOutcome::RepairRejected,
                        detail:
                            "build changed and no previously verified walk is available to replay"
                                .to_string(),
                        yaml_path: None,
                    });
                }

                let (outcome, detail) = match miss.reason {
                    CacheMissReason::NotFound => (
                        RunOutcome::ExplorationRejected,
                        format!(
                            "no remembered walk found for {:?}; record one first with `deja_remember`",
                            identity.goal
                        ),
                    ),
                    CacheMissReason::StaleBuild => (
                        RunOutcome::RepairRejected,
                        "build fingerprint changed; re-remember the walk or enable iOS `staleBuild: \"replay-last-verified\"`"
                            .to_string(),
                    ),
                    CacheMissReason::FlowChanged => (
                        RunOutcome::FlowChanged,
                        "the stored flow or one of its subflows changed on disk".to_string(),
                    ),
                    other => (
                        RunOutcome::Failed,
                        format!("walk cache lookup missed ({})", other.as_str()),
                    ),
                };
                Ok(RunPlan::Refuse {
                    cache_status: CacheStatus::Miss,
                    miss_reason: miss.reason,
                    outcome,
                    detail,
                    yaml_path: miss.flow_path,
                })
            }
        }
    }
}

fn collect_and_verify_classic_closure(
    workspace_root: &Path,
    flow_abs: &Path,
    walk: &StoredWalk,
) -> Result<FlowClosure, RunPlan> {
    let closure =
        collect_flow_closure(workspace_root, flow_abs).map_err(|err| RunPlan::Refuse {
            cache_status: CacheStatus::Miss,
            miss_reason: CacheMissReason::FlowChanged,
            outcome: RunOutcome::ClosureError,
            detail: err.to_string(),
            yaml_path: Some(walk.flow_path.clone()),
        })?;
    let main_sha = closure
        .files
        .iter()
        .find(|f| f.path == closure.main)
        .map(|f| f.sha256.as_str());
    if main_sha != Some(walk.flow_sha256.as_str()) {
        return Err(RunPlan::Refuse {
            cache_status: CacheStatus::Miss,
            miss_reason: CacheMissReason::FlowChanged,
            outcome: RunOutcome::FlowChanged,
            detail: "the stored flow changed on disk before execution".to_string(),
            yaml_path: Some(walk.flow_path.clone()),
        });
    }
    if let Some(ref expected_closure) = walk.closure_sha256
        && closure.sha256 != *expected_closure
    {
        return Err(RunPlan::Refuse {
            cache_status: CacheStatus::Miss,
            miss_reason: CacheMissReason::FlowChanged,
            outcome: RunOutcome::FlowChanged,
            detail: "the stored flow closure changed on disk before execution".to_string(),
            yaml_path: Some(walk.flow_path.clone()),
        });
    }
    if let Some(ref stored_subflows) = walk.subflow_files {
        if closure.files.len() != stored_subflows.len() + 1 {
            return Err(RunPlan::Refuse {
                cache_status: CacheStatus::Miss,
                miss_reason: CacheMissReason::FlowChanged,
                outcome: RunOutcome::FlowChanged,
                detail: "the stored flow's referenced files changed on disk before execution"
                    .to_string(),
                yaml_path: Some(walk.flow_path.clone()),
            });
        }
        for sf in stored_subflows {
            let matched = closure
                .files
                .iter()
                .any(|f| (f.source == sf.path || f.path == sf.path) && f.sha256 == sf.sha256);
            if !matched {
                return Err(RunPlan::Refuse {
                    cache_status: CacheStatus::Miss,
                    miss_reason: CacheMissReason::FlowChanged,
                    outcome: RunOutcome::FlowChanged,
                    detail: format!(
                        "the stored subflow `{}` changed on disk before execution",
                        sf.path
                    ),
                    yaml_path: Some(walk.flow_path.clone()),
                });
            }
        }
    }
    Ok(closure)
}
