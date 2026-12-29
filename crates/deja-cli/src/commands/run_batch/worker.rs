//! One device of a batch: takes goals off the shared queue and runs them.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError};
use std::time::Instant;

use deja_core::{
    ArtifactKind, CacheMissReason, CoreError, FlowClosure, RepairResult, RepairStatus, RunArtifact,
    RunAttempt, RunCommand, RunOutcome, WalkIdentity, assertions_sha256, failure_signature,
};
use deja_explore::{ElementChooser, FlowName, HealLimits, HealStatus, resolve_flow};
use deja_flow::{PlatformDriver, RunTimingBreakdown, count_assertions_in_closure};
use deja_store::{
    ConsumerFlows, PostRunValidationOptions, RecordValidationInput, RunEventStatus,
    SaveManifestWalkOptions, SqliteWalkStore, StoreError, UpsertWalkInput, now_iso8601,
};
use tokio::sync::{Mutex as AsyncMutex, MutexGuard, OnceCell, watch};
use tokio_util::sync::CancellationToken;

use super::records::{
    BatchGoalOutcomeRecord, failed_in_flow, make_cancelled_goal_record, make_error_goal_record,
    make_report_goal_record, persist_per_goal_internal_report, store_goal_record,
};
use super::{BatchGoal, SuiteBatch, SuiteHeal, Verification};
use crate::CliDeps;
use crate::commands::audit::{attach_audit, earlier_passed_ms, elapsed_ms_before};
use crate::commands::exec_common::{
    AttemptOutput, ExecutedAttempt, RunEvidence, allocate_report_rel_path, build_base_report,
    build_consumer_flows, check_closure_forbidden_values, execute_single_attempt,
    failure_run_outcome, make_walk_identity, record_run_event, retry_config, run_artifacts,
    run_checkpoint, save_run_trace, to_execution_result,
    validate_explicit_output_path_with_precomputed_manifest, validate_run_app_id_confinement,
};
use crate::commands::heal::{HealOnDriver, apply_report, heal_on_driver, repair_result};
use crate::commands::run::{ExecMode, RunPlan, plan_execution, verify_unchanged_closure};
use crate::config::LoadedConfig;
use crate::driver_factory::{DriverContext, DriverFactoryError, SharedStagedBuild};
use crate::exit_codes::{EXIT_FAILURE, EXIT_USAGE_OR_CONFIG, exit_code_for_store_error};
use crate::output::{RedactionContext, failure_category_wire};

pub(super) struct WorkerShard {
    pub(super) shard_idx: usize,
    pub(super) device: String,
    pub(super) store_id: Option<String>,
    pub(super) store: Arc<SqliteWalkStore>,
    pub(super) runtime: Option<String>,
    pub(super) base_driver_ctx: DriverContext,
    pub(super) goals_executed: Arc<AtomicUsize>,
}

pub(super) struct SharedQueueState {
    pub(super) queue: VecDeque<BatchGoal>,
    /// Shards currently performing lazy first-time driver attach for an unstarted goal that may be
    /// pushed back onto `queue` if attach fails.
    pub(super) attaching_shards: BTreeSet<usize>,
    /// Shards that failed lazy attach and exited permanently.
    pub(super) dead_shards: BTreeSet<usize>,
}

pub(super) struct WorkerSharedContext {
    pub(super) config: Arc<LoadedConfig>,
    pub(super) consumer: Option<Arc<ConsumerFlows>>,
    pub(super) redaction: Arc<RedactionContext>,
    pub(super) deps: CliDeps,
    pub(super) build_fingerprint: Arc<String>,
    pub(super) build_fingerprint_ms: u64,
    pub(super) args_verify: bool,
    pub(super) effective_junit: Option<PathBuf>,
    pub(super) explicit_report: Option<PathBuf>,
    pub(super) manifest_protected: Arc<BTreeSet<PathBuf>>,
    pub(super) extra_protected: Arc<Vec<PathBuf>>,
    pub(super) batch_screenshot_root: Arc<PathBuf>,
    /// Parent of the trace bundles, with `--trace`.
    pub(super) trace_root: Option<PathBuf>,
    pub(super) queue_state: Arc<AsyncMutex<SharedQueueState>>,
    pub(super) queue_version_tx: Arc<watch::Sender<u64>>,
    pub(super) shared_staged: Arc<OnceCell<Option<SharedStagedBuild>>>,
    pub(super) manifest_mutex: Arc<AsyncMutex<()>>,
    pub(super) results: Arc<AsyncMutex<Vec<Option<BatchGoalOutcomeRecord>>>>,
    pub(super) suite: Option<Arc<SuiteBatch>>,
    pub(super) verification: Option<Arc<Verification>>,
    /// Set by the first failure of a suite that must not continue after one.
    pub(super) stopped: Arc<AtomicBool>,
    pub(super) refused_junit: Arc<AtomicBool>,
    pub(super) refused_report: Arc<AtomicBool>,
    pub(super) last_attach_error: Arc<AsyncMutex<Option<(u8, String)>>>,
    pub(super) shard_attach_errors: Arc<AsyncMutex<BTreeMap<usize, (u8, String)>>>,
}

async fn clear_attaching_shard(ctx: &WorkerSharedContext, shard_idx: usize) {
    let mut state = ctx.queue_state.lock().await;
    if state.attaching_shards.remove(&shard_idx) {
        ctx.queue_version_tx.send_modify(|v| *v = v.wrapping_add(1));
    }
}

async fn fail_attach_and_requeue(
    ctx: &WorkerSharedContext,
    shard_idx: usize,
    bg: BatchGoal,
    code: u8,
    msg: String,
) {
    *ctx.last_attach_error.lock().await = Some((code, msg.clone()));
    ctx.shard_attach_errors
        .lock()
        .await
        .insert(shard_idx, (code, msg));
    let mut state = ctx.queue_state.lock().await;
    state.attaching_shards.remove(&shard_idx);
    state.dead_shards.insert(shard_idx);
    let insert_pos = state
        .queue
        .iter()
        .position(|other| bg.schedule_key() < other.schedule_key())
        .unwrap_or(state.queue.len());
    state.queue.insert(insert_pos, bg);
    ctx.queue_version_tx.send_modify(|v| *v = v.wrapping_add(1));
}

pub(super) async fn acquire_manifest_lock_cancellable<'a>(
    manifest_mutex: &'a AsyncMutex<()>,
    cancel: &CancellationToken,
) -> Option<MutexGuard<'a, ()>> {
    let guard = tokio::select! {
        biased;
        _ = cancel.cancelled() => return None,
        guard = manifest_mutex.lock() => guard,
    };
    if cancel.is_cancelled() {
        drop(guard);
        return None;
    }
    Some(guard)
}

/// Runs `apply` while holding the manifest lock, unless the run is cancelled first.
pub(super) async fn apply_with_manifest_lock<T>(
    manifest_mutex: &AsyncMutex<()>,
    cancel: &CancellationToken,
    apply: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    match acquire_manifest_lock_cancellable(manifest_mutex, cancel).await {
        Some(_guard) => apply(),
        None => Err("the run was cancelled".to_string()),
    }
}

pub(super) async fn run_shard_worker(shard: WorkerShard, ctx: WorkerSharedContext) {
    let mut persistent_driver: Option<Box<dyn PlatformDriver>> = None;
    let mut queue_version_rx = ctx.queue_version_tx.subscribe();

    loop {
        if ctx.deps.cancel.is_cancelled() {
            break;
        }

        let maybe_goal = loop {
            let mut state = ctx.queue_state.lock().await;
            let _ = queue_version_rx.borrow_and_update();
            if ctx.deps.cancel.is_cancelled()
                || ctx.stopped.load(Ordering::SeqCst)
                || state.dead_shards.contains(&shard.shard_idx)
            {
                break None;
            }
            // Strictly pick the FIRST (longest-LPT, or as `--order` says) eligible goal in the queue — never prioritizing
            // shorter constrained goals ahead of longer unconstrained goals.
            let pos = state
                .queue
                .iter()
                .position(|bg| bg.is_eligible_for(shard.shard_idx));
            if let Some(idx) = pos {
                let bg = state.queue.remove(idx).expect("queue index valid");
                if persistent_driver.is_none() {
                    state.attaching_shards.insert(shard.shard_idx);
                }
                break Some(bg);
            }
            if state.attaching_shards.is_empty() {
                break None;
            }
            // Another shard is performing lazy driver attach and may return its unstarted goal to
            // the queue if attach fails; wait until queue state changes or cancellation triggers.
            drop(state);
            tokio::select! {
                biased;
                _ = ctx.deps.cancel.cancelled() => break None,
                changed = queue_version_rx.changed() => {
                    if changed.is_err() {
                        break None;
                    }
                }
            }
        };
        let Some(bg) = maybe_goal else {
            break;
        };

        let goal_t0 = Instant::now();
        let goal_started_at = now_iso8601();
        let immutable_report_rel = allocate_report_rel_path(RunCommand::Run);
        let identity = make_walk_identity(&ctx.config, &bg.goal, (*ctx.build_fingerprint).clone());

        // What the flow runs with. Everything else about the run is in `ctx.config`.
        let case = ctx.suite.as_ref().map(|suite| &suite.flows[bg.index]);
        let run_config =
            case.map_or_else(|| Arc::clone(&ctx.config), |case| case.config(&ctx.config));
        let planned = match ctx.suite {
            Some(ref suite) => suite.flows[bg.index].plan(&ctx.config.workspace_root),
            None if ctx.verification.is_some() => Verification::plan(
                &ctx.config,
                ctx.consumer.as_deref(),
                &shard.store,
                &identity,
                shard.runtime.as_deref(),
            ),
            None => plan_execution(
                &ctx.config,
                ctx.consumer.as_deref(),
                &shard.store,
                &identity,
                shard.runtime.as_deref(),
                ctx.args_verify,
            ),
        };
        let plan = match planned {
            Ok(p) => p,
            Err(err) => {
                clear_attaching_shard(&ctx, shard.shard_idx).await;
                let code = exit_code_for_store_error(&err);
                let rec = make_error_goal_record(
                    &bg,
                    code,
                    &err.to_string(),
                    Some(shard.device.clone()),
                    shard.store_id.clone(),
                    shard.runtime.clone(),
                    err.code(),
                    &ctx.redaction,
                );
                store_goal_record(&ctx, bg.index, rec).await;
                shard.goals_executed.fetch_add(1, Ordering::SeqCst);
                continue;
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
                // Refused goals NEVER trigger build staging or driver attach.
                clear_attaching_shard(&ctx, shard.shard_idx).await;
                let total_ms = goal_t0.elapsed().as_millis() as u64;
                let mut report = build_base_report(
                    RunCommand::Run,
                    identity,
                    &bg.goal,
                    cache_status,
                    Some(miss_reason),
                    outcome,
                    false,
                    goal_started_at,
                    now_iso8601(),
                    total_ms,
                    shard.runtime.clone(),
                );
                report.core.yaml_path = yaml_path;
                report.core.errors.push(ctx.redaction.redact_str(&detail));
                report.timing = Some(RunTimingBreakdown {
                    build_fingerprint_ms: ctx.build_fingerprint_ms,
                    total_ms,
                    ..RunTimingBreakdown::default()
                });
                report.selection_reason = bg.selection_reason;
                persist_per_goal_internal_report(
                    &ctx.config.workspace_root,
                    shard.store_id.as_deref(),
                    &immutable_report_rel,
                    &report,
                    &ctx.redaction,
                );
                let rec = make_report_goal_record(
                    &bg,
                    report,
                    Some(immutable_report_rel),
                    &shard.device,
                    shard.store_id.as_deref(),
                    shard.runtime.as_deref(),
                    &ctx.redaction,
                );
                store_goal_record(&ctx, bg.index, rec).await;
                shard.goals_executed.fetch_add(1, Ordering::SeqCst);
                continue;
            }
            RunPlan::Execute(ep) => *ep,
        };

        let closure = exec_plan.closure;
        // The flow runs from these bytes, so nothing can change after this check.
        if let Err(msg) = ctx.config.check_approved(&closure) {
            clear_attaching_shard(&ctx, shard.shard_idx).await;
            let rec = make_error_goal_record(
                &bg,
                EXIT_USAGE_OR_CONFIG,
                &msg,
                Some(shard.device.clone()),
                shard.store_id.clone(),
                shard.runtime.clone(),
                "FlowChanged",
                &ctx.redaction,
            );
            store_goal_record(&ctx, bg.index, rec).await;
            shard.goals_executed.fetch_add(1, Ordering::SeqCst);
            continue;
        }
        let extra_prot_refs: Vec<&Path> =
            ctx.extra_protected.iter().map(PathBuf::as_path).collect();

        if let Some(ref jpath) = ctx.effective_junit
            && let Err(msg) = validate_explicit_output_path_with_precomputed_manifest(
                jpath,
                "--junit",
                &ctx.config,
                Some(&closure),
                &ctx.manifest_protected,
                &extra_prot_refs,
            )
        {
            clear_attaching_shard(&ctx, shard.shard_idx).await;
            ctx.refused_junit.store(true, Ordering::SeqCst);
            let rec = make_error_goal_record(
                &bg,
                EXIT_USAGE_OR_CONFIG,
                &msg,
                Some(shard.device.clone()),
                shard.store_id.clone(),
                shard.runtime.clone(),
                "JunitPathRefused",
                &ctx.redaction,
            );
            store_goal_record(&ctx, bg.index, rec).await;
            shard.goals_executed.fetch_add(1, Ordering::SeqCst);
            continue;
        }
        if let Some(ref rpath) = ctx.explicit_report
            && let Err(msg) = validate_explicit_output_path_with_precomputed_manifest(
                rpath,
                "--report",
                &ctx.config,
                Some(&closure),
                &ctx.manifest_protected,
                &extra_prot_refs,
            )
        {
            clear_attaching_shard(&ctx, shard.shard_idx).await;
            ctx.refused_report.store(true, Ordering::SeqCst);
            let rec = make_error_goal_record(
                &bg,
                EXIT_USAGE_OR_CONFIG,
                &msg,
                Some(shard.device.clone()),
                shard.store_id.clone(),
                shard.runtime.clone(),
                "ReportPathRefused",
                &ctx.redaction,
            );
            store_goal_record(&ctx, bg.index, rec).await;
            shard.goals_executed.fetch_add(1, Ordering::SeqCst);
            continue;
        }

        if let Err(msg) = validate_run_app_id_confinement(&closure, &run_config) {
            clear_attaching_shard(&ctx, shard.shard_idx).await;
            let rec = make_error_goal_record(
                &bg,
                EXIT_USAGE_OR_CONFIG,
                &msg,
                Some(shard.device.clone()),
                shard.store_id.clone(),
                shard.runtime.clone(),
                "AppIdConfinement",
                &ctx.redaction,
            );
            store_goal_record(&ctx, bg.index, rec).await;
            shard.goals_executed.fetch_add(1, Ordering::SeqCst);
            continue;
        }

        if ctx.consumer.is_some()
            && let Err(msg) = check_closure_forbidden_values(&closure, &ctx.config.forbidden_values)
        {
            clear_attaching_shard(&ctx, shard.shard_idx).await;
            let rec = make_error_goal_record(
                &bg,
                EXIT_USAGE_OR_CONFIG,
                &msg,
                Some(shard.device.clone()),
                shard.store_id.clone(),
                shard.runtime.clone(),
                "ForbiddenSecret",
                &ctx.redaction,
            );
            store_goal_record(&ctx, bg.index, rec).await;
            shard.goals_executed.fetch_add(1, Ordering::SeqCst);
            continue;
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
                clear_attaching_shard(&ctx, shard.shard_idx).await;
                let rec = make_error_goal_record(
                    &bg,
                    EXIT_USAGE_OR_CONFIG,
                    &err.to_string(),
                    Some(shard.device.clone()),
                    shard.store_id.clone(),
                    shard.runtime.clone(),
                    "ClosureError",
                    &ctx.redaction,
                );
                store_goal_record(&ctx, bg.index, rec).await;
                shard.goals_executed.fetch_add(1, Ordering::SeqCst);
                continue;
            }
        };
        let assertion_count = count_assertions_in_closure(&closure).ok();
        if let Some(ref verification) = ctx.verification {
            let hashes = (
                expected_closure_sha256.clone(),
                expected_assertions_sha256.clone(),
            );
            let mut all = verification
                .hashes
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            all.insert(bg.index, hashes);
        }

        // Lazily stage the shared `.app` ONCE and attach ONE persistent driver per shard.
        let mut driver_attach_ms = 0u64;
        if persistent_driver.is_none() {
            if ctx.deps.cancel.is_cancelled() {
                clear_attaching_shard(&ctx, shard.shard_idx).await;
                let rec = make_cancelled_goal_record(
                    &bg,
                    goal_t0.elapsed().as_millis() as u64,
                    &shard.device,
                    shard.store_id.as_deref(),
                    shard.runtime.as_deref(),
                    "cancelled before driver attach",
                    &ctx.redaction,
                );
                store_goal_record(&ctx, bg.index, rec).await;
                break;
            }

            let attach_t0 = Instant::now();
            let staged_opt = match ctx
                .shared_staged
                .get_or_try_init(|| async {
                    ctx.deps
                        .driver_factory
                        .prepare_batch_build(&shard.base_driver_ctx, &ctx.deps.cancel)
                        .await
                })
                .await
            {
                Ok(opt) => opt.clone(),
                Err(DriverFactoryError::Cancelled) => {
                    clear_attaching_shard(&ctx, shard.shard_idx).await;
                    let rec = make_cancelled_goal_record(
                        &bg,
                        goal_t0.elapsed().as_millis() as u64,
                        &shard.device,
                        shard.store_id.as_deref(),
                        shard.runtime.as_deref(),
                        "cancelled while staging build",
                        &ctx.redaction,
                    );
                    store_goal_record(&ctx, bg.index, rec).await;
                    break;
                }
                Err(err) => {
                    if ctx.deps.cancel.is_cancelled() {
                        clear_attaching_shard(&ctx, shard.shard_idx).await;
                        let rec = make_cancelled_goal_record(
                            &bg,
                            goal_t0.elapsed().as_millis() as u64,
                            &shard.device,
                            shard.store_id.as_deref(),
                            shard.runtime.as_deref(),
                            "cancelled while staging build",
                            &ctx.redaction,
                        );
                        store_goal_record(&ctx, bg.index, rec).await;
                        break;
                    }
                    fail_attach_and_requeue(
                        &ctx,
                        shard.shard_idx,
                        bg,
                        err.exit_code(),
                        err.to_string(),
                    )
                    .await;
                    break;
                }
            };

            let mut attach_ctx = shard.base_driver_ctx.clone();
            attach_ctx.staged_build = staged_opt;

            let driver = match ctx
                .deps
                .driver_factory
                .create(&attach_ctx, &ctx.deps.cancel)
                .await
            {
                Ok(d) => d,
                Err(DriverFactoryError::Cancelled) => {
                    clear_attaching_shard(&ctx, shard.shard_idx).await;
                    let rec = make_cancelled_goal_record(
                        &bg,
                        goal_t0.elapsed().as_millis() as u64,
                        &shard.device,
                        shard.store_id.as_deref(),
                        shard.runtime.as_deref(),
                        "cancelled while attaching driver",
                        &ctx.redaction,
                    );
                    store_goal_record(&ctx, bg.index, rec).await;
                    break;
                }
                Err(err) => {
                    if ctx.deps.cancel.is_cancelled() {
                        clear_attaching_shard(&ctx, shard.shard_idx).await;
                        let rec = make_cancelled_goal_record(
                            &bg,
                            goal_t0.elapsed().as_millis() as u64,
                            &shard.device,
                            shard.store_id.as_deref(),
                            shard.runtime.as_deref(),
                            "cancelled while attaching driver",
                            &ctx.redaction,
                        );
                        store_goal_record(&ctx, bg.index, rec).await;
                        break;
                    }
                    fail_attach_and_requeue(
                        &ctx,
                        shard.shard_idx,
                        bg,
                        err.exit_code(),
                        err.to_string(),
                    )
                    .await;
                    break;
                }
            };

            let attach_res: Result<(), (u8, String, bool)> = async {
                driver.ensure_session(&ctx.deps.cancel).await.map_err(|e| {
                    let is_cancel = matches!(e, deja_flow::DriverError::Cancelled)
                        || ctx.deps.cancel.is_cancelled();
                    (EXIT_FAILURE, e.to_string(), is_cancel)
                })?;
                ctx.deps
                    .driver_factory
                    .install_app(&attach_ctx, &ctx.deps.cancel)
                    .await
                    .map_err(|e| {
                        let is_cancel = matches!(e, DriverFactoryError::Cancelled)
                            || ctx.deps.cancel.is_cancelled();
                        (e.exit_code(), e.to_string(), is_cancel)
                    })?;
                Ok(())
            }
            .await;

            if let Err((code, msg, is_cancel)) = attach_res {
                let _ = driver.shutdown().await;
                if is_cancel || ctx.deps.cancel.is_cancelled() {
                    clear_attaching_shard(&ctx, shard.shard_idx).await;
                    let rec = make_cancelled_goal_record(
                        &bg,
                        goal_t0.elapsed().as_millis() as u64,
                        &shard.device,
                        shard.store_id.as_deref(),
                        shard.runtime.as_deref(),
                        "cancelled during driver attach",
                        &ctx.redaction,
                    );
                    store_goal_record(&ctx, bg.index, rec).await;
                } else {
                    fail_attach_and_requeue(&ctx, shard.shard_idx, bg, code, msg).await;
                }
                break;
            }

            driver_attach_ms = attach_t0.elapsed().as_millis() as u64;
            persistent_driver = Some(driver);
            clear_attaching_shard(&ctx, shard.shard_idx).await;
        }

        let driver_ref = persistent_driver
            .as_deref()
            .expect("persistent driver attached");

        let exec_t0 = Instant::now();
        let timeout_ms = if ctx.args_verify || ctx.verification.is_some() {
            ctx.config.verification_timeout_ms
        } else {
            ctx.config.timeout_ms
        };

        let mut attempts_raw: Vec<ExecutedAttempt> = Vec::new();
        let mut mid_retry_drift: Option<String> = None;

        let mut evidence = RunEvidence::new(
            &ctx.config.workspace_root,
            &immutable_report_rel,
            ctx.trace_root.as_deref(),
        );
        let first_shot_dir = ctx
            .batch_screenshot_root
            .join(format!("goal-{}-attempt-1", bg.index));
        let first_attempt = execute_single_attempt(
            driver_ref,
            &run_config,
            &closure,
            timeout_ms,
            AttemptOutput {
                attempt: 1,
                evidence: &evidence,
                screenshot_dir: Some(&first_shot_dir),
                capture_final_screenshot: false,
            },
            &ctx.redaction,
            &ctx.deps.cancel,
        )
        .await;

        // If cancelled mid-flight: skip retries, crash grace, and SQLite writes!
        if ctx.deps.cancel.is_cancelled() {
            let rec = make_cancelled_goal_record(
                &bg,
                goal_t0.elapsed().as_millis() as u64,
                &shard.device,
                shard.store_id.as_deref(),
                shard.runtime.as_deref(),
                "cancelled during execution",
                &ctx.redaction,
            );
            store_goal_record(&ctx, bg.index, rec).await;
            shard.goals_executed.fetch_add(1, Ordering::SeqCst);
            break;
        }

        let first_passed = first_attempt.passed;
        attempts_raw.push(first_attempt);

        let mut cancelled_in_retry = false;
        if !first_passed && bg.max_extra_retries > 0 && !ctx.deps.cancel.is_cancelled() {
            let first_sig = failure_signature(attempts_raw[0].failure.as_ref());
            for attempt in (2u32..).take(bg.max_extra_retries) {
                if ctx.deps.cancel.is_cancelled() {
                    cancelled_in_retry = true;
                    break;
                }
                match verify_unchanged_closure(
                    &ctx.config.workspace_root,
                    &exec_plan.flow_abs_path,
                    &expected_closure_sha256,
                    &expected_assertions_sha256,
                ) {
                    Ok(()) => {}
                    Err(drift_msg) => {
                        mid_retry_drift = Some(drift_msg);
                        break;
                    }
                }
                let retry_shot_dir = ctx
                    .batch_screenshot_root
                    .join(format!("goal-{}-attempt-{attempt}", bg.index));
                let retry_config = retry_config(&run_config, &attempts_raw);
                let retry_attempt = execute_single_attempt(
                    driver_ref,
                    &retry_config,
                    &closure,
                    timeout_ms,
                    AttemptOutput {
                        attempt,
                        evidence: &evidence,
                        screenshot_dir: Some(&retry_shot_dir),
                        capture_final_screenshot: false,
                    },
                    &ctx.redaction,
                    &ctx.deps.cancel,
                )
                .await;
                if ctx.deps.cancel.is_cancelled() {
                    cancelled_in_retry = true;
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

        if cancelled_in_retry || ctx.deps.cancel.is_cancelled() {
            let rec = make_cancelled_goal_record(
                &bg,
                goal_t0.elapsed().as_millis() as u64,
                &shard.device,
                shard.store_id.as_deref(),
                shard.runtime.as_deref(),
                "cancelled during retry execution",
                &ctx.redaction,
            );
            store_goal_record(&ctx, bg.index, rec).await;
            shard.goals_executed.fetch_add(1, Ordering::SeqCst);
            break;
        }

        let flow_exec_ms = exec_t0.elapsed().as_millis() as u64;

        // Mid-retry closure drift -> `flow-changed` (exit 6), zero SQLite writes.
        if let Some(drift_msg) = mid_retry_drift {
            evidence.settle(&mut attempts_raw, &ctx.deps.cancel);
            let total_ms = goal_t0.elapsed().as_millis() as u64;
            let mut report = build_base_report(
                RunCommand::Run,
                identity,
                &bg.goal,
                exec_plan.cache_status,
                Some(CacheMissReason::FlowChanged),
                RunOutcome::FlowChanged,
                false,
                goal_started_at,
                now_iso8601(),
                total_ms,
                shard.runtime.clone(),
            );
            report.core.yaml_path = Some(exec_plan.display_flow_path);
            report.core.yaml_sha256 = Some(main_sha256);
            report.core.assertions = assertion_count;
            report
                .core
                .errors
                .push(ctx.redaction.redact_str(&drift_msg));
            report.core.artifacts = run_artifacts(&attempts_raw);
            report.core.checkpoint = run_checkpoint(&attempts_raw);
            report.timing = Some(RunTimingBreakdown {
                build_fingerprint_ms: ctx.build_fingerprint_ms,
                driver_attach_ms,
                flow_exec_ms,
                total_ms,
                steps: attempts_raw[0].timing.steps.clone(),
                ..RunTimingBreakdown::default()
            });
            report.selection_reason = bg.selection_reason;
            save_run_trace(
                &evidence,
                &mut report,
                &ctx.config.workspace_root,
                &ctx.redaction,
                &ctx.deps,
            );
            persist_per_goal_internal_report(
                &ctx.config.workspace_root,
                shard.store_id.as_deref(),
                &immutable_report_rel,
                &report,
                &ctx.redaction,
            );
            let rec = make_report_goal_record(
                &bg,
                report,
                Some(immutable_report_rel),
                &shard.device,
                shard.store_id.as_deref(),
                shard.runtime.as_deref(),
                &ctx.redaction,
            );
            store_goal_record(&ctx, bg.index, rec).await;
            shard.goals_executed.fetch_add(1, Ordering::SeqCst);
            continue;
        }

        // Classify aggregate outcome across attempts.
        let first = &attempts_raw[0];
        let (mut final_outcome, mut final_passed, is_flaky) = if first.passed {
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

        let mut repair = None;
        if let Some(ref suite) = ctx.suite
            && let Some(ref heal) = suite.heal
            && !is_flaky
            && case.is_some_and(|case| case.row_env.is_empty())
            && first.failure.as_ref().is_some_and(|f| f.repair_eligible)
        {
            let result = heal_suite_flow(
                &ctx,
                heal,
                driver_ref,
                &exec_plan.flow_abs_path,
                &closure,
                &identity,
                shard.runtime.as_deref(),
                &shard.store,
            )
            .await;
            if ctx.deps.cancel.is_cancelled() {
                let rec = make_cancelled_goal_record(
                    &bg,
                    goal_t0.elapsed().as_millis() as u64,
                    &shard.device,
                    shard.store_id.as_deref(),
                    shard.runtime.as_deref(),
                    "cancelled while healing",
                    &ctx.redaction,
                );
                store_goal_record(&ctx, bg.index, rec).await;
                shard.goals_executed.fetch_add(1, Ordering::SeqCst);
                break;
            }
            if result.status == RepairStatus::Repaired {
                (final_outcome, final_passed) = (RunOutcome::Repaired, true);
            }
            repair = Some(result);
        }

        let mut timing = RunTimingBreakdown {
            build_fingerprint_ms: ctx.build_fingerprint_ms,
            driver_attach_ms,
            warmup_ms: first.timing.warmup_ms,
            flow_exec_ms,
            store_ms: 0,
            total_ms: goal_t0.elapsed().as_millis() as u64,
            steps: first.timing.steps.clone(),
        };
        let phase_timings_json = serde_json::to_string(&timing).ok();

        let validation_at = first.ended_at.clone();
        let mut validation_input = RecordValidationInput::new(final_passed, validation_at)
            .with_flaky(is_flaky)
            .with_report_path(immutable_report_rel.clone())
            .with_duration_ms(goal_t0.elapsed().as_millis() as u64);
        if let Some(ref rt) = shard.runtime {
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

        // Final check right before persisting to SQLite so cancelled runs never write aborted state.
        if ctx.deps.cancel.is_cancelled() {
            let rec = make_cancelled_goal_record(
                &bg,
                goal_t0.elapsed().as_millis() as u64,
                &shard.device,
                shard.store_id.as_deref(),
                shard.runtime.as_deref(),
                "cancelled before persistence",
                &ctx.redaction,
            );
            store_goal_record(&ctx, bg.index, rec).await;
            shard.goals_executed.fetch_add(1, Ordering::SeqCst);
            break;
        }

        let store_t0 = Instant::now();
        let mut manifest_written = false;
        let mut recorded_for_new_build = false;
        let persist_res: Result<(), StoreError> = match &exec_plan.mode {
            // Neither a pass nor a failure: `deja gate` and the manifest only know the default values.
            _ if run_config.is_ad_hoc() => Ok(()),
            ExecMode::ManifestVerify { flow_rel } => {
                if final_passed {
                    let Some(_manifest_guard) =
                        acquire_manifest_lock_cancellable(&ctx.manifest_mutex, &ctx.deps.cancel)
                            .await
                    else {
                        let rec = make_cancelled_goal_record(
                            &bg,
                            goal_t0.elapsed().as_millis() as u64,
                            &shard.device,
                            shard.store_id.as_deref(),
                            shard.runtime.as_deref(),
                            "cancelled while waiting for manifest lock",
                            &ctx.redaction,
                        );
                        store_goal_record(&ctx, bg.index, rec).await;
                        shard.goals_executed.fetch_add(1, Ordering::SeqCst);
                        break;
                    };
                    let cf = ctx.consumer.as_deref().expect("manifest mode");
                    cf.save_verified_manifest_walk(
                        &shard.store,
                        &SaveManifestWalkOptions {
                            identity: identity.clone(),
                            flow_path: flow_rel.clone(),
                            expected_closure_sha256: expected_closure_sha256.clone(),
                            expected_assertions_sha256: Some(expected_assertions_sha256.clone()),
                            validation: validation_input,
                            accept_assertion_change: false,
                        },
                    )
                    .map(|(_, changed)| {
                        manifest_written = changed;
                    })
                } else if exec_plan.closure_matches_manifest {
                    let cf = ctx.consumer.as_deref().expect("manifest mode");
                    cf.record_post_run_validation(
                        &shard.store,
                        &PostRunValidationOptions {
                            identity: identity.clone(),
                            expected_closure_sha256: expected_closure_sha256.clone(),
                            expected_assertions_sha256: expected_assertions_sha256.clone(),
                            validation: validation_input,
                        },
                    )
                    .map(|_| ())
                } else {
                    Ok(())
                }
            }
            ExecMode::ManifestHit => {
                let cf = ctx.consumer.as_deref().expect("manifest mode");
                cf.record_post_run_validation(
                    &shard.store,
                    &PostRunValidationOptions {
                        identity: identity.clone(),
                        expected_closure_sha256: expected_closure_sha256.clone(),
                        expected_assertions_sha256: expected_assertions_sha256.clone(),
                        validation: validation_input,
                    },
                )
                .map(|_| ())
            }
            ExecMode::ManifestReplayInPlace { .. } => {
                // Always persist pass, flaky, AND consistent failure outcomes against the verified
                // manifest closure in this shard's store (creating the shard's `walks` row if this
                // is the first time the goal ran on this shard) so multi-store `deja gate` never
                // ignores a failure on shard B because shard A had a prior passing validation.
                let cf = ctx.consumer.as_deref().expect("manifest mode");
                cf.record_post_run_validation(
                    &shard.store,
                    &PostRunValidationOptions {
                        identity: identity.clone(),
                        expected_closure_sha256: expected_closure_sha256.clone(),
                        expected_assertions_sha256: expected_assertions_sha256.clone(),
                        validation: validation_input,
                    },
                )
                .map(|_| {
                    recorded_for_new_build = final_passed;
                })
            }
            ExecMode::Suite => Ok(()),
            ExecMode::ClassicHit => shard
                .store
                .record_validation(&identity, &validation_input)
                .map(|_| ()),
            ExecMode::ClassicVerify { walk } => {
                let unchanged = if final_passed {
                    verify_unchanged_closure(
                        &ctx.config.workspace_root,
                        &exec_plan.flow_abs_path,
                        &expected_closure_sha256,
                        &expected_assertions_sha256,
                    )
                } else {
                    Ok(())
                };
                unchanged
                    .map_err(StoreError::ManifestChanged)
                    .and_then(|()| {
                        shard.store.upsert_walk(&UpsertWalkInput::revalidation(
                            walk,
                            &identity,
                            validation_input,
                        ))
                    })
                    .map(|_| ())
            }
            ExecMode::ClassicStaleBuildReplay {
                stored_flow_path,
                stored_flow_sha256,
                stored_subflow_files,
            } => {
                if final_passed {
                    match verify_unchanged_closure(
                        &ctx.config.workspace_root,
                        &exec_plan.flow_abs_path,
                        &expected_closure_sha256,
                        &expected_assertions_sha256,
                    ) {
                        Ok(()) => shard
                            .store
                            .upsert_walk(&UpsertWalkInput {
                                identity: identity.clone(),
                                flow_path: stored_flow_path.clone(),
                                flow_sha256: stored_flow_sha256.clone(),
                                subflow_files: stored_subflow_files.clone(),
                                legacy_closure: false,
                                closure_sha256: None,
                                validation: validation_input,
                                exploration: None,
                                repair_history: None,
                            })
                            .map(|_| {
                                recorded_for_new_build = true;
                            }),
                        Err(msg) => Err(StoreError::ManifestChanged(msg)),
                    }
                } else {
                    Ok(())
                }
            }
        };

        let (recorded_ms, earlier_ms) = elapsed_ms_before(goal_t0, || {
            earlier_passed_ms(ctx.config.audit.as_ref(), &shard.store, &identity)
        });
        if persist_res.is_ok() {
            record_run_event(
                &shard.store,
                &identity,
                // A healed flow still failed as it was written.
                if first_passed {
                    RunEventStatus::Passed
                } else if is_flaky {
                    RunEventStatus::Flaky
                } else {
                    RunEventStatus::Failed
                },
                &attempts_raw,
                shard.runtime.as_deref(),
                recorded_ms,
                &ctx.redaction,
                &ctx.deps,
            );
        }
        let store_ms = store_t0.elapsed().as_millis() as u64;
        timing.store_ms = store_ms;
        timing.total_ms = goal_t0.elapsed().as_millis() as u64;

        if let Err(err) = persist_res {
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
                    let code = exit_code_for_store_error(&err);
                    let rec = make_error_goal_record(
                        &bg,
                        code,
                        &err.to_string(),
                        Some(shard.device.clone()),
                        shard.store_id.clone(),
                        shard.runtime.clone(),
                        err.code(),
                        &ctx.redaction,
                    );
                    store_goal_record(&ctx, bg.index, rec).await;
                    shard.goals_executed.fetch_add(1, Ordering::SeqCst);
                    continue;
                }
            };
            evidence.settle(&mut attempts_raw, &ctx.deps.cancel);
            let mut report = build_base_report(
                RunCommand::Run,
                identity,
                &bg.goal,
                exec_plan.cache_status,
                miss,
                outcome,
                false,
                goal_started_at,
                now_iso8601(),
                timing.total_ms,
                shard.runtime.clone(),
            );
            report.core.yaml_path = Some(exec_plan.display_flow_path);
            report.core.yaml_sha256 = Some(main_sha256);
            report.core.assertions = assertion_count;
            report
                .core
                .errors
                .push(ctx.redaction.redact_str(&err.to_string()));
            report.core.artifacts = run_artifacts(&attempts_raw);
            report.core.checkpoint = run_checkpoint(&attempts_raw);
            report.timing = Some(timing);
            report.selection_reason = bg.selection_reason;
            save_run_trace(
                &evidence,
                &mut report,
                &ctx.config.workspace_root,
                &ctx.redaction,
                &ctx.deps,
            );
            persist_per_goal_internal_report(
                &ctx.config.workspace_root,
                shard.store_id.as_deref(),
                &immutable_report_rel,
                &report,
                &ctx.redaction,
            );
            let rec = make_report_goal_record(
                &bg,
                report,
                Some(immutable_report_rel),
                &shard.device,
                shard.store_id.as_deref(),
                shard.runtime.as_deref(),
                &ctx.redaction,
            );
            store_goal_record(&ctx, bg.index, rec).await;
            shard.goals_executed.fetch_add(1, Ordering::SeqCst);
            continue;
        }

        evidence.settle(&mut attempts_raw, &ctx.deps.cancel);
        let first = &attempts_raw[0];

        // Build full per-goal schema-1 `CliRunReport`.
        let mut report = build_base_report(
            RunCommand::Run,
            identity,
            &bg.goal,
            exec_plan.cache_status,
            exec_plan.miss_reason,
            final_outcome,
            final_passed,
            goal_started_at,
            now_iso8601(),
            timing.total_ms,
            shard.runtime.clone(),
        );
        report.core.yaml_path = Some(exec_plan.display_flow_path.clone());
        report.core.yaml_sha256 = Some(main_sha256.clone());
        report.core.assertions = assertion_count;
        report.core.failure = if final_passed {
            None
        } else {
            first.failure.clone()
        };
        report.core.execution = Some(to_execution_result(first, Some(&closure)));
        report.core.errors = first.errors.clone();
        report.core.checkpoint = run_checkpoint(&attempts_raw);
        if let Some(repair) = repair {
            report.core.repair_count = repair.repair_count;
            report.core.diffs = repair.diffs.clone();
            if final_passed {
                report.core.errors.clear();
            } else {
                report.core.errors.extend(repair.errors.iter().cloned());
            }
            report.core.repair = Some(repair);
        }
        report.core.artifacts.push(RunArtifact {
            kind: ArtifactKind::Yaml,
            path: exec_plan.display_flow_path,
            sha256: Some(main_sha256),
            unavailable: false,
            attempt: None,
        });
        if manifest_written && let Some(ref manifest_rel) = ctx.config.manifest {
            report.core.artifacts.push(RunArtifact {
                kind: ArtifactKind::Manifest,
                path: manifest_rel.clone(),
                sha256: None,
                unavailable: false,
                attempt: None,
            });
        }
        report.core.artifacts.extend(run_artifacts(&attempts_raw));

        if attempts_raw.len() >= 2 {
            report.core.attempts = Some(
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
                        checkpoint: a.checkpoint.clone(),
                    })
                    .collect(),
            );
        }

        if let Some(mut nb) = exec_plan.new_build_replay {
            nb.recorded_for_new_build = recorded_for_new_build;
            report.core.replayed_on_new_build = Some(nb);
        }

        report.timing = Some(timing);
        report.visible_context = if final_passed {
            None
        } else {
            first.visible_context.clone()
        };
        report.selection_reason = bg.selection_reason;
        report.failed_step = if final_passed {
            None
        } else {
            first.failed_step.clone()
        };
        attach_audit(
            &mut report,
            ctx.config.audit.as_ref(),
            first,
            // The time of a healed flow includes the heal, so it cannot be compared.
            earlier_ms.filter(|_| first_passed),
            recorded_ms,
        );

        save_run_trace(
            &evidence,
            &mut report,
            &ctx.config.workspace_root,
            &ctx.redaction,
            &ctx.deps,
        );
        persist_per_goal_internal_report(
            &ctx.config.workspace_root,
            shard.store_id.as_deref(),
            &immutable_report_rel,
            &report,
            &ctx.redaction,
        );

        let mut rec = make_report_goal_record(
            &bg,
            report,
            Some(immutable_report_rel),
            &shard.device,
            shard.store_id.as_deref(),
            shard.runtime.as_deref(),
            &ctx.redaction,
        );
        rec.failed_in_flow = attempts_raw
            .iter()
            .filter(|attempt| !attempt.passed)
            .all(failed_in_flow);
        store_goal_record(&ctx, bg.index, rec).await;
        shard.goals_executed.fetch_add(1, Ordering::SeqCst);
    }

    // Guaranteed teardown: ALWAYS clear attaching state, shut down persistent driver, and close shard store.
    clear_attaching_shard(&ctx, shard.shard_idx).await;
    if let Some(driver) = persistent_driver.take() {
        let _ = driver.shutdown().await;
    }
    shard.store.close();
}

/// Heals a failed flow of `deja test --heal`.
#[allow(clippy::too_many_arguments)]
async fn heal_suite_flow(
    ctx: &WorkerSharedContext,
    heal: &SuiteHeal,
    driver: &dyn PlatformDriver,
    flow: &Path,
    closure: &FlowClosure,
    identity: &WalkIdentity,
    runtime: Option<&str>,
    store: &SqliteWalkStore,
) -> RepairResult {
    let t0 = Instant::now();
    // The manifest can pin a flow of the suite too, and may then also restrict it.
    let consumer = build_consumer_flows(&ctx.config);
    let resolved = consumer.and_then(|consumer| {
        let name = FlowName::File(flow);
        let root = &ctx.config.workspace_root;
        resolve_flow(root, name, identity, Some(store), consumer.as_ref())
            .map(|resolved| (resolved, consumer))
            .map_err(|err| err.to_string())
    });
    let outcome = match resolved {
        Err(err) => Err(format!("not healed: {err}")),
        Ok((resolved, consumer)) => {
            let report = heal_on_driver(&HealOnDriver {
                driver,
                config: &ctx.config,
                redaction: &ctx.redaction,
                closure,
                owner: &resolved.owner,
                limits: HealLimits::default(),
                candidate_yaml: None,
                chooser: heal.chooser.as_ref().map(|c| c as &dyn ElementChooser),
                ocr: None,
                cancel: &ctx.deps.cancel,
            })
            .await;
            if report.status != HealStatus::Healed || ctx.deps.cancel.is_cancelled() {
                Err(format!(
                    "not healed ({}): {}",
                    report.status.as_str(),
                    report.detail
                ))
            } else if heal.apply {
                // One flow at a time, since flows can share files and all share the manifest.
                let applied =
                    apply_with_manifest_lock(&ctx.manifest_mutex, &ctx.deps.cancel, || {
                        apply_report(
                            &ctx.config,
                            &ctx.redaction,
                            &resolved,
                            &report,
                            identity,
                            runtime,
                            Some(store),
                            consumer.as_ref(),
                        )
                        .map_err(|(_, err)| err)
                    })
                    .await;
                applied
                    .map(|applied| (report, Some(applied)))
                    .map_err(|err| format!("the verified repair was not written: {err}"))
            } else {
                Ok((report, None))
            }
        }
    };
    let duration_ms = t0.elapsed().as_millis() as u64;
    repair_result(outcome, duration_ms, &ctx.redaction)
}
