//! Plans a batch, starts one worker per device, and merges what they report.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError};
use std::time::Instant;

use deja_core::{CoreError, Goal, WALK_RESULT_SCHEMA_VERSION, normalize_goal};
use deja_driver_android::validate_serial;
use deja_driver_ios::{IosDriverError, validate_udid};
use deja_flow::{BatchJunitCase, FlowFrontmatter};
use deja_store::{
    ConsumerFlows, GoalHistory, RunEventFilter, SqliteStoreOptions, SqliteWalkStore, StoreError,
    exact_goal_histories, now_iso8601, validate_store_id,
};
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex as AsyncMutex, OnceCell, watch};
use tokio_util::sync::CancellationToken;

use super::records::{
    BatchGoalOutcomeRecord, annotate_goal_record, compute_batch_exit_code, derive_batch_outcome,
    is_quarantined_failure, make_error_goal_record, make_skipped_goal_record, unstable_entries,
};
use super::worker::{SharedQueueState, WorkerShard, WorkerSharedContext, run_shard_worker};
use super::{BatchGoal, SuiteBatch, SuiteBatchFlow, Verification, order_rank};
use crate::CliDeps;
use crate::cli::{RunArgs, TestOrder};
use crate::commands::changed_from::{ChangedFromError, resolve_and_select_goals};
use crate::commands::exec_common::{
    GoalTargetFilter, INSTALLED_APP_FINGERPRINT, allocate_batch_id,
    allocate_batch_report_rel_path_for_id, build_consumer_flows, build_driver_context,
    checkpoint_settings_for, collect_config_manifest_protected_paths, emit_early_exec_error,
    make_walk_identity, note_ad_hoc_run, parse_env_args, parse_goals_file_for_target,
    parse_tag_filter, validate_explicit_output_path_with_precomputed_manifest,
    validate_no_implicit_report_collision, validate_non_overlapping_outputs,
    write_internal_batch_reports,
};
use crate::commands::manifest::has_unsafe_control_or_bidi_char;
use crate::commands::quarantine::quarantine_key;
use crate::commands::report::{note_omitted, write_batch_page};
use crate::commands::run::{RunPlan, plan_execution};
use crate::commands::store_files::distinct_open_stores;
use crate::commands::test_suite::resolve_remote_devices;
use crate::config::{CommandCapability, LoadConfigOptions, LoadedConfig, load_config};
use crate::driver_factory::{DriverContext, DriverFactoryError, SharedStagedBuild};
use crate::exit_codes::{
    EXIT_FAILURE, EXIT_OK, EXIT_USAGE_OR_CONFIG, exit_code_for_cancel_signal,
    exit_code_for_store_error,
};
use crate::fs_safe::{WrittenFile, write_atomic_tracked};
use crate::glob::compile_glob;
use crate::markdown_summary::render_markdown_summary;
use crate::output::{
    BatchCounts, BatchGoalResult, BatchSelectionSummary, BatchShardSummary, CliBatchRunReport,
    RedactionContext, SelectionReason, emit_summary, format_batch_status_summary_line,
    format_cli_summary_line, junit_artifact, prepare_safe_junit, print_human_batch_report,
    workspace_relative_display, write_batch_junit,
};
use crate::trace::resolve_trace_root;

#[derive(Debug, Clone)]
struct ShardSpec {
    device: String,
    store_id: Option<String>,
}

struct OpenedShard {
    orig_idx: usize,
    device: String,
    store_id: Option<String>,
    store_label: String,
    store: Arc<SqliteWalkStore>,
    runtime: Option<String>,
    base_driver_ctx: DriverContext,
    goals_executed: Arc<AtomicUsize>,
}

/// Convert a device identifier into a deterministic, valid per-device isolated `--store` ID.
///
/// Uses the raw device ID directly when it already satisfies [`validate_store_id`] (such as
/// canonical iOS simulator UDIDs or simple shard labels like `d1`), otherwise builds a safe
/// ASCII prefix plus `-{8-hex SHA-256 of device}` (`<= 128` bytes, guaranteed valid).
#[must_use]
pub fn device_to_store_id(device: &str) -> String {
    if validate_store_id(device).is_ok() {
        return device.to_string();
    }
    let digest = hex::encode(Sha256::digest(device.as_bytes()));
    let suffix = &digest[..8];
    let mut prefix = String::with_capacity(device.len());
    for ch in device.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            prefix.push(ch);
        } else if !prefix.ends_with('-') && !prefix.is_empty() {
            prefix.push('-');
        }
    }
    let trimmed_start = prefix.trim_start_matches(|c: char| !c.is_ascii_alphanumeric());
    let trimmed = trimmed_start.trim_end_matches('-');
    let base = if trimmed.is_empty() {
        "device"
    } else {
        trimmed
    };
    let max_base_len = 128 - 9; // reserve `-{8-hex}`
    let truncated: String = base.chars().take(max_base_len).collect();
    let candidate = format!("{truncated}-{suffix}");
    debug_assert!(validate_store_id(&candidate).is_ok());
    candidate
}

fn integer_median(values: &mut [u64]) -> Option<u64> {
    if values.is_empty() {
        return None;
    }
    values.sort_unstable();
    let n = values.len();
    if n % 2 == 1 {
        Some(values[n / 2])
    } else {
        Some(((u128::from(values[n / 2 - 1]) + u128::from(values[n / 2])) / 2) as u64)
    }
}

pub(super) fn close_all_stores(stores: &[Arc<SqliteWalkStore>]) {
    for store in stores {
        store.close();
    }
}

pub(super) async fn scan_duration_medians_cancellable(
    opened_stores: &[Arc<SqliteWalkStore>],
    cancel: &CancellationToken,
) -> Result<BTreeMap<String, u64>, Option<StoreError>> {
    if cancel.is_cancelled() {
        return Err(None);
    }
    let stores_for_scan: Vec<Arc<SqliteWalkStore>> = opened_stores.to_vec();
    let dur_cancel_flag = Arc::new(AtomicBool::new(false));
    let dur_worker_flag = Arc::clone(&dur_cancel_flag);
    let mut dur_handle = tokio::task::spawn_blocking(move || {
        let mut pooled: BTreeMap<String, Vec<u64>> = BTreeMap::new();
        for store in &stores_for_scan {
            if dur_worker_flag.load(Ordering::Relaxed) {
                return Err(StoreError::Cancelled);
            }
            let map = store.goal_duration_samples_ms_cancellable(&dur_worker_flag)?;
            for (goal_key, samples) in map {
                pooled.entry(goal_key).or_default().extend(samples);
            }
        }
        Ok(pooled)
    });
    let pooled = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            dur_cancel_flag.store(true, Ordering::SeqCst);
            let _ = dur_handle.await;
            return Err(None);
        }
        res = &mut dur_handle => match res {
            Ok(Ok(pooled)) => pooled,
            Ok(Err(StoreError::Cancelled)) => return Err(None),
            Ok(Err(err)) => {
                if cancel.is_cancelled() {
                    return Err(None);
                }
                return Err(Some(err));
            }
            Err(join_err) => {
                return Err(Some(StoreError::Io(std::io::Error::other(format!(
                    "duration history scan task failed: {join_err}"
                )))));
            }
        },
    };
    let mut medians = BTreeMap::new();
    for (goal_key, mut vals) in pooled {
        if let Some(med) = integer_median(&mut vals) {
            medians.insert(goal_key, med);
        }
    }
    Ok(medians)
}

/// What the runs in all of `stores` say about each goal of this target, by its exact text: a path of a flow, with
/// its row. `Err(None)` if cancelled.
async fn read_goal_histories(
    stores: &[Arc<SqliteWalkStore>],
    config: &Arc<LoadedConfig>,
    cancel: &CancellationToken,
) -> Result<BTreeMap<String, GoalHistory>, Option<StoreError>> {
    let (stores, config, cancelled) = (stores.to_vec(), Arc::clone(config), cancel.clone());
    let read = tokio::task::spawn_blocking(move || {
        let filter = RunEventFilter {
            app_id: &config.app_id,
            platform: &config.platform,
            adapter: config.adapter.as_deref(),
            browser: config.browser.as_deref(),
            ..RunEventFilter::default()
        };
        let mut events = Vec::new();
        let stores: Vec<&SqliteWalkStore> = stores.iter().map(Arc::as_ref).collect();
        for store in distinct_open_stores(&config.workspace_root, &stores)? {
            if cancelled.is_cancelled() {
                return Err(StoreError::Cancelled);
            }
            events.extend(store.list_run_events(&filter)?);
        }
        Ok(exact_goal_histories(events))
    });
    let result = read.await.unwrap_or_else(|err| {
        Err(StoreError::Io(std::io::Error::other(format!(
            "run history task failed: {err}"
        ))))
    });
    if cancel.is_cancelled() {
        return Err(None);
    }
    result.map_err(Some)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_batch_inner(
    args: &RunArgs,
    explicit_config: Option<&Path>,
    json_mode: bool,
    deps: &CliDeps,
    goals_abs: Option<PathBuf>,
    cli_junit: Option<PathBuf>,
    explicit_report: Option<PathBuf>,
    manifest_mutex: Arc<AsyncMutex<()>>,
    suite: Option<Arc<SuiteBatch>>,
    verification: Option<Arc<Verification>>,
) -> u8 {
    let command_name = match (&suite, &verification) {
        (Some(_), _) => "test",
        (None, Some(_)) => "verify",
        (None, None) => "run",
    };
    let early_redaction =
        RedactionContext::new(&deps.cwd, deps.home_dir.as_deref(), &[], &deps.env);
    let first_devices_override: Option<String> = args.devices.first().map(|d| d.trim().to_string());
    let device_override_for_config = if !args.devices.is_empty() {
        first_devices_override.as_deref()
    } else {
        args.device.as_deref()
    };

    let config = if let Some(ref suite) = suite {
        Arc::clone(&suite.config)
    } else {
        match load_config(&LoadConfigOptions {
            cwd: &deps.cwd,
            explicit_config,
            capability: CommandCapability::Execute,
            device_override: device_override_for_config,
            build_override: None,
            env: &deps.env,
        }) {
            Ok(mut cfg) => {
                for w in &cfg.warnings {
                    deps.output.writeln_stderr(w);
                }
                // `run` already refused values that do not parse.
                cfg.env_overrides = parse_env_args(&args.env).unwrap_or_default();
                cfg.audit = args.audit.settings();
                cfg.attach_net(deps.net.clone());
                note_ad_hoc_run(&cfg, deps);
                Arc::new(cfg)
            }
            Err(err) => {
                return emit_early_exec_error(
                    deps,
                    command_name,
                    "batch",
                    cli_junit.as_deref(),
                    json_mode,
                    args.summary,
                    &early_redaction,
                    "CONFIG_ERROR",
                    &err.to_string(),
                    EXIT_USAGE_OR_CONFIG,
                );
            }
        }
    };

    let redaction = if let Some(ref suite) = suite {
        Arc::clone(&suite.redaction)
    } else {
        Arc::new(RedactionContext::with_flow_env(
            &config.workspace_root,
            deps.home_dir.as_deref(),
            &config.forbidden_values,
            &deps.env,
            &config.env_overrides,
        ))
    };

    let mut extra_protected_owned: Vec<PathBuf> = goals_abs.iter().cloned().collect();
    if let Some(ref suite) = suite {
        extra_protected_owned.extend(suite.protected.iter().cloned());
    }
    let extra_protected_refs: Vec<&Path> =
        extra_protected_owned.iter().map(PathBuf::as_path).collect();

    let effective_junit: Option<PathBuf> = cli_junit.clone().or_else(|| config.junit.clone());
    if let Err(msg) =
        validate_non_overlapping_outputs(effective_junit.as_deref(), explicit_report.as_deref())
    {
        return emit_early_exec_error(
            deps,
            command_name,
            "batch",
            None,
            json_mode,
            args.summary,
            &redaction,
            "OUTPUT_PATH_COLLISION",
            &msg,
            EXIT_USAGE_OR_CONFIG,
        );
    }

    // Collect manifest-wide protected paths ONCE for the entire batch (preflight + every worker).
    let manifest_protected = Arc::new(collect_config_manifest_protected_paths(&config));

    if let Some(ref jpath) = effective_junit
        && let Err(msg) = validate_explicit_output_path_with_precomputed_manifest(
            jpath,
            "--junit",
            &config,
            None,
            &manifest_protected,
            &extra_protected_refs,
        )
    {
        return emit_early_exec_error(
            deps,
            command_name,
            "batch",
            None,
            json_mode,
            args.summary,
            &redaction,
            "JUNIT_ERROR",
            &msg,
            EXIT_USAGE_OR_CONFIG,
        );
    }
    if let Some(ref rpath) = explicit_report
        && let Err(msg) = validate_explicit_output_path_with_precomputed_manifest(
            rpath,
            "--report",
            &config,
            None,
            &manifest_protected,
            &extra_protected_refs,
        )
    {
        return emit_early_exec_error(
            deps,
            command_name,
            "batch",
            cli_junit.as_deref(),
            json_mode,
            args.summary,
            &redaction,
            "REPORT_PATH_REFUSED",
            &msg,
            EXIT_USAGE_OR_CONFIG,
        );
    }

    // Resolve shard device list and per-device isolated store IDs (pure validation, no disk I/O)
    // before checking implicit report collisions or preparing `config.junit`.
    let shard_specs = match resolve_shard_specs(args, &config) {
        Ok(specs) => specs,
        Err(msg) => {
            return emit_early_exec_error(
                deps,
                command_name,
                "batch",
                cli_junit.as_deref(),
                json_mode,
                args.summary,
                &redaction,
                "INVALID_DEVICES",
                &msg,
                EXIT_USAGE_OR_CONFIG,
            );
        }
    };

    let batch_id = allocate_batch_id();
    let immutable_batch_rel = allocate_batch_report_rel_path_for_id(&batch_id);
    let batch_screenshots_rel = format!(".deja/reports/batch-screenshots/{batch_id}");

    // Ensure Déjà's implicit batch/per-store latest reports and screenshot folder never overwrite
    // `--goals`, config, manifest, `--junit`, or `--report` BEFORE touching disk!
    let manifest_abs_opt = config
        .manifest
        .as_ref()
        .map(|m| config.workspace_root.join(m));
    let mut implicit_protected: Vec<(&str, &Path)> =
        vec![("--config", config.config_path.as_path())];
    if let Some(ref gpath) = goals_abs {
        implicit_protected.push(("--goals", gpath.as_path()));
    }
    if let Some(ref mpath) = manifest_abs_opt {
        implicit_protected.push(("manifest", mpath.as_path()));
    }
    if let Some(ref jpath) = effective_junit {
        implicit_protected.push(("--junit", jpath.as_path()));
    }
    if let Some(ref rpath) = explicit_report {
        implicit_protected.push(("--report", rpath.as_path()));
    }
    if let Some(dpath) = suite.as_ref().and_then(|suite| suite.data_file.as_deref()) {
        implicit_protected.push(("--data", dpath));
    }
    if let Some(mpath) = suite.as_ref().and_then(|suite| suite.markdown.as_deref()) {
        implicit_protected.push(("--markdown-summary", mpath));
    }
    let quarantine_file = suite.as_ref().and_then(|s| s.quarantine_file.as_deref());
    if let Some(qpath) = quarantine_file {
        implicit_protected.push(("--quarantine", qpath));
    }
    if let Some(hpath) = suite.as_ref().and_then(|suite| suite.html.as_deref()) {
        implicit_protected.push(("--html-report", hpath));
    }
    let shard_store_id_refs: Vec<Option<&str>> =
        shard_specs.iter().map(|s| s.store_id.as_deref()).collect();
    if let Err(msg) = validate_no_implicit_report_collision(
        &config.workspace_root,
        &shard_store_id_refs,
        &immutable_batch_rel,
        &batch_screenshots_rel,
        &implicit_protected,
    ) {
        return emit_early_exec_error(
            deps,
            command_name,
            "batch",
            None,
            json_mode,
            args.summary,
            &redaction,
            "IMPLICIT_REPORT_COLLISION",
            &msg,
            EXIT_USAGE_OR_CONFIG,
        );
    }

    if let Some(ref jpath) = effective_junit
        && cli_junit.is_none()
        && let Err(err) = prepare_safe_junit(jpath)
    {
        return emit_early_exec_error(
            deps,
            command_name,
            "batch",
            None,
            json_mode,
            args.summary,
            &redaction,
            "JUNIT_ERROR",
            &format!("cannot prepare JUnit path {}: {err}", jpath.display()),
            EXIT_USAGE_OR_CONFIG,
        );
    }
    if let Some(message) = config.net_failure() {
        return emit_early_exec_error(
            deps,
            command_name,
            "batch",
            effective_junit.as_deref(),
            json_mode,
            args.summary,
            &redaction,
            "NET_ERROR",
            message,
            EXIT_USAGE_OR_CONFIG,
        );
    }

    let trace_root =
        match resolve_trace_root(args.trace.as_ref(), &deps.cwd, &config.workspace_root) {
            Ok(root) => root,
            Err(msg) => {
                return emit_early_exec_error(
                    deps,
                    command_name,
                    "batch",
                    effective_junit.as_deref(),
                    json_mode,
                    args.summary,
                    &redaction,
                    "TRACE_PATH_REFUSED",
                    &msg,
                    EXIT_USAGE_OR_CONFIG,
                );
            }
        };

    if args.verify && config.manifest.is_none() {
        return emit_early_exec_error(
            deps,
            command_name,
            "batch",
            effective_junit.as_deref(),
            json_mode,
            args.summary,
            &redaction,
            "USAGE_ERROR",
            "`--verify` requires `manifest` to be configured in deja.config.json",
            EXIT_USAGE_OR_CONFIG,
        );
    }

    if args.all && config.manifest.is_none() {
        return emit_early_exec_error(
            deps,
            command_name,
            "batch",
            effective_junit.as_deref(),
            json_mode,
            args.summary,
            &redaction,
            "USAGE_ERROR",
            "`--all` requires `manifest` to be configured in deja.config.json",
            EXIT_USAGE_OR_CONFIG,
        );
    }

    // A suite runs the files on disk, so the manifest has no say in it.
    let consumer_flows = if suite.is_some() {
        Ok(None)
    } else {
        build_consumer_flows(&config)
    };
    let consumer: Option<Arc<ConsumerFlows>> = match consumer_flows {
        Ok(c) => c.map(Arc::new),
        Err(msg) => {
            return emit_early_exec_error(
                deps,
                command_name,
                "batch",
                effective_junit.as_deref(),
                json_mode,
                args.summary,
                &redaction,
                "INVALID_MANIFEST",
                &msg,
                EXIT_USAGE_OR_CONFIG,
            );
        }
    };

    // Load & validate batch goals (from `--goals <FILE>` or filtered manifest `--all`),
    // filtering manifest entries by `(appId, platform, adapter, browser)` in BOTH modes.
    let target_filter = GoalTargetFilter::from_config(&config);
    let raw_goals = if suite.is_some() {
        Vec::new()
    } else if let Some(ref gpath) = goals_abs {
        match parse_goals_file_for_target(gpath, Some(target_filter)) {
            Ok(list) => list,
            Err(msg) => {
                return emit_early_exec_error(
                    deps,
                    command_name,
                    "batch",
                    effective_junit.as_deref(),
                    json_mode,
                    args.summary,
                    &redaction,
                    "INVALID_GOALS",
                    &msg,
                    EXIT_USAGE_OR_CONFIG,
                );
            }
        }
    } else {
        let cf = consumer.as_deref().expect("--all requires manifest");
        let manifest = match cf.load() {
            Ok(m) => m,
            Err(err) => {
                let code = exit_code_for_store_error(&err);
                return emit_early_exec_error(
                    deps,
                    command_name,
                    "batch",
                    effective_junit.as_deref(),
                    json_mode,
                    args.summary,
                    &redaction,
                    err.code(),
                    &err.to_string(),
                    code,
                );
            }
        };
        let mut entries: Vec<_> = manifest
            .walks
            .into_iter()
            .filter(|entry| target_filter.matches_manifest_walk(entry))
            .collect();
        // `run` already refused tags that do not parse.
        let tags = parse_tag_filter(&args.include_tags, &args.exclude_tags).unwrap_or_default();
        if !tags.is_empty() && !entries.is_empty() {
            let selected = std::mem::take(&mut entries)
                .into_iter()
                .filter_map(|entry| {
                    let flow = config.workspace_root.join(&entry.flow);
                    match FlowFrontmatter::read(&config.workspace_root, &flow) {
                        Ok(header) => tags.matches(&header.tags).then_some(Ok(entry)),
                        Err(err) => Some(Err(err.to_string())),
                    }
                });
            let error = match selected.collect::<Result<Vec<_>, String>>() {
                Ok(selected) if selected.is_empty() => Some((
                    "NO_MATCHING_GOALS",
                    "no goal's flow matches `--include-tags` and `--exclude-tags`".to_string(),
                )),
                Ok(selected) => {
                    entries = selected;
                    None
                }
                Err(msg) => Some((
                    "INVALID_FLOW",
                    format!("cannot read the tags of a goal's flow: {msg}"),
                )),
            };
            if let Some((code, msg)) = error {
                return emit_early_exec_error(
                    deps,
                    command_name,
                    "batch",
                    effective_junit.as_deref(),
                    json_mode,
                    args.summary,
                    &redaction,
                    code,
                    &msg,
                    EXIT_USAGE_OR_CONFIG,
                );
            }
        }
        let matching: Vec<String> = entries.into_iter().map(|entry| entry.goal).collect();
        if matching.is_empty() {
            return emit_early_exec_error(
                deps,
                command_name,
                "batch",
                effective_junit.as_deref(),
                json_mode,
                args.summary,
                &redaction,
                "EMPTY_MANIFEST",
                "manifest contains no walks matching this configuration's appId, platform, adapter, and browser",
                EXIT_USAGE_OR_CONFIG,
            );
        }
        for g in &matching {
            if has_unsafe_control_or_bidi_char(g) {
                return emit_early_exec_error(
                    deps,
                    command_name,
                    "batch",
                    effective_junit.as_deref(),
                    json_mode,
                    args.summary,
                    &redaction,
                    "INVALID_GOAL",
                    &format!(
                        "manifest goal contains unsafe control, line-break, bidi, or zero-width characters: {g:?}"
                    ),
                    EXIT_USAGE_OR_CONFIG,
                );
            }
        }
        matching
    };

    // Normalize every goal and reject duplicate normalized `goal.key`s in batch mode.
    let mut normalized_goals: Vec<Goal> = Vec::with_capacity(raw_goals.len());
    let mut seen_goal_keys: HashSet<String> = HashSet::with_capacity(raw_goals.len());
    for raw in raw_goals {
        let goal = match normalize_goal(&raw) {
            Ok(g) => g,
            Err(err) => {
                return emit_early_exec_error(
                    deps,
                    command_name,
                    "batch",
                    effective_junit.as_deref(),
                    json_mode,
                    args.summary,
                    &redaction,
                    "INVALID_GOAL",
                    &err.to_string(),
                    EXIT_USAGE_OR_CONFIG,
                );
            }
        };
        if !seen_goal_keys.insert(goal.key.clone()) {
            return emit_early_exec_error(
                deps,
                command_name,
                "batch",
                effective_junit.as_deref(),
                json_mode,
                args.summary,
                &redaction,
                "DUPLICATE_GOAL",
                &format!(
                    "duplicate goal in batch: {:?} (normalizes to {:?})",
                    raw, goal.key
                ),
                EXIT_USAGE_OR_CONFIG,
            );
        }
        normalized_goals.push(goal);
    }
    if let Some(ref suite) = suite {
        normalized_goals = suite.flows.iter().map(SuiteBatchFlow::goal).collect();
    }

    let batch_started_at = now_iso8601();
    let batch_t0 = Instant::now();

    // Open all shard stores upfront (`open_writable`); close already-opened stores on any error.
    let mut opened_stores: Vec<Arc<SqliteWalkStore>> = Vec::with_capacity(shard_specs.len());
    for spec in &shard_specs {
        let mut opts = SqliteStoreOptions::new(&config.workspace_root);
        if let Some(ref sid) = spec.store_id {
            opts = opts.with_store_id(sid.clone());
        }
        match SqliteWalkStore::open_writable(opts) {
            Ok(s) => opened_stores.push(Arc::new(s)),
            Err(err) => {
                close_all_stores(&opened_stores);
                let code = exit_code_for_store_error(&err);
                return emit_early_exec_error(
                    deps,
                    command_name,
                    "batch",
                    effective_junit.as_deref(),
                    json_mode,
                    args.summary,
                    &redaction,
                    err.code(),
                    &err.to_string(),
                    code,
                );
            }
        }
    }

    // Compute `build_fingerprint` ONCE via `stores[0]` inside a cancellable `spawn_blocking` task
    // and broadcast read-only (`Arc<String>`).
    let fp_t0 = Instant::now();
    let mut cancelled_during_setup = deps.cancel.is_cancelled();
    let build_fingerprint = if cancelled_during_setup {
        Arc::new(String::new())
    } else if config.installed_app {
        Arc::new(INSTALLED_APP_FINGERPRINT.to_string())
    } else {
        let build_path = config
            .build_path
            .as_ref()
            .expect("a run without `installed_app` requires build_path");
        let fp_store = Arc::clone(&opened_stores[0]);
        let fp_ws = config.workspace_root.clone();
        let fp_build_path = build_path.clone();
        let fp_platform = config.platform.clone();
        let fp_cancel_flag = Arc::new(AtomicBool::new(false));
        let fp_worker_flag = Arc::clone(&fp_cancel_flag);
        let mut fp_handle = tokio::task::spawn_blocking(move || {
            fp_store.fingerprint_with_cache_cancellable(
                &fp_ws,
                &fp_build_path,
                &fp_platform,
                &fp_worker_flag,
            )
        });
        let fp_outcome: Result<String, Option<StoreError>> = tokio::select! {
            biased;
            _ = deps.cancel.cancelled() => {
                fp_cancel_flag.store(true, Ordering::SeqCst);
                let _ = fp_handle.await;
                Err(None)
            }
            res = &mut fp_handle => match res {
                Ok(Ok(r)) => Ok(r.digest),
                Ok(Err(StoreError::Core(CoreError::Cancelled))) => Err(None),
                Ok(Err(err)) => {
                    if deps.cancel.is_cancelled() {
                        Err(None)
                    } else {
                        Err(Some(err))
                    }
                }
                Err(join_err) => Err(Some(StoreError::Io(std::io::Error::other(format!(
                    "build fingerprinting task failed: {join_err}"
                ))))),
            },
        };
        match fp_outcome {
            Ok(digest) => Arc::new(digest),
            Err(None) => {
                cancelled_during_setup = true;
                Arc::new(String::new())
            }
            Err(Some(err)) => {
                close_all_stores(&opened_stores);
                let code = exit_code_for_store_error(&err);
                return emit_early_exec_error(
                    deps,
                    command_name,
                    "batch",
                    effective_junit.as_deref(),
                    json_mode,
                    args.summary,
                    &redaction,
                    err.code(),
                    &format!("failed to fingerprint build: {err}"),
                    code,
                );
            }
        }
    };
    let build_fingerprint_ms = fp_t0.elapsed().as_millis() as u64;

    // Affected-flow closure selection (`--changed-from <git-ref>`, `DEJA-80`).
    // Runs BEFORE duration scanning, runtime lookup, build staging, and driver attach so a
    // zero-selected batch closes shard stores immediately and performs zero device/driver work.
    // A value that is no valid glob can only be a goal name. Say so when it names no goal here, so a
    // mistyped glob does not silently drop a flow that must always run.
    for raw in &args.always_include {
        if let Err(err) = compile_glob(raw)
            && !normalize_goal(raw).is_ok_and(|g| normalized_goals.iter().any(|n| n.key == g.key))
        {
            deps.output.writeln_stderr(&redaction.redact_str(&format!(
                "deja warning: `--always-include` {raw:?} matches no goal in this batch and is not a valid glob: {err}"
            )));
        }
    }
    let mut selection_summary: Option<BatchSelectionSummary> = None;
    let selected_goals_with_reasons: Vec<(Goal, Option<SelectionReason>)> =
        if !cancelled_during_setup && let Some(ref base_ref) = args.changed_from {
            match resolve_and_select_goals(
                base_ref,
                &args.always_include,
                &args.fallback_all_on,
                &config,
                consumer.as_deref(),
                &opened_stores,
                &build_fingerprint,
                &normalized_goals,
                &deps.env,
                &deps.cancel,
            )
            .await
            {
                Ok(outcome) => {
                    selection_summary = Some(outcome.summary);
                    outcome
                        .selected
                        .into_iter()
                        .map(|(g, reason)| (g, Some(reason)))
                        .collect()
                }
                Err(ChangedFromError::Cancelled) => {
                    cancelled_during_setup = true;
                    normalized_goals.into_iter().map(|g| (g, None)).collect()
                }
            }
        } else {
            normalized_goals.into_iter().map(|g| (g, None)).collect()
        };

    let zero_selected = !cancelled_during_setup
        && selection_summary.is_some()
        && selected_goals_with_reasons.is_empty();
    if zero_selected {
        close_all_stores(&opened_stores);
    }

    // Verification replays always run cold so a checkpoint never stands in for a fresh pass, and so do
    // the runs of `deja verify`, whatever the environment asks for: a receipt is about whole flows.
    let config = match checkpoint_settings_for(&config, deps, args.checkpoints, &build_fingerprint)
        .filter(|_| !args.verify && verification.is_none())
    {
        Some(settings) => {
            let mut with_checkpoints = (*config).clone();
            with_checkpoints.checkpoints = Some(settings);
            Arc::new(with_checkpoints)
        }
        None => config,
    };

    // Pool all integrity-verified historical `duration_ms` samples across EVERY shard store inside
    // a cancellable `spawn_blocking` task so LPT uses the exact pooled median while remaining
    // promptly interruptible on cancellation.
    // A suite keeps the order its author gave it, unless `--order` asks for another one. That is applied
    // here, after `--shard`, so that CI jobs with different histories still split the suite the same way.
    let mut aggregated_medians: BTreeMap<String, u64> = BTreeMap::new();
    let mut histories: BTreeMap<String, GoalHistory> = BTreeMap::new();
    if !cancelled_during_setup && !zero_selected {
        let read = match suite {
            Some(ref suite) if suite.needs_history() => {
                read_goal_histories(&opened_stores, &config, &deps.cancel)
                    .await
                    .map(|found| histories = found)
            }
            Some(_) => Ok(()),
            None => scan_duration_medians_cancellable(&opened_stores, &deps.cancel)
                .await
                .map(|medians| aggregated_medians = medians),
        };
        match read {
            Ok(()) => {}
            Err(None) => {
                cancelled_during_setup = true;
            }
            Err(Some(err)) => {
                close_all_stores(&opened_stores);
                let code = exit_code_for_store_error(&err);
                return emit_early_exec_error(
                    deps,
                    command_name,
                    "batch",
                    effective_junit.as_deref(),
                    json_mode,
                    args.summary,
                    &redaction,
                    err.code(),
                    &err.to_string(),
                    code,
                );
            }
        }
    }

    let retries = args
        .retries
        .map(usize::from)
        .or(if args.rerun_failed { Some(1) } else { None })
        .unwrap_or_else(|| usize::from(config.retries));
    let smart_retry = suite.as_ref().is_some_and(|suite| suite.smart_retry);
    let order = suite.as_ref().map_or(TestOrder::Default, |s| s.order);

    // Build ordered input goals + LPT work queue: see `BatchGoal::schedule_key`.
    let mut input_goals: Vec<BatchGoal> = selected_goals_with_reasons
        .into_iter()
        .enumerate()
        .map(|(index, (goal, selection_reason))| {
            let historical_median_ms = aggregated_medians.get(&goal.key).copied();
            let history = histories.get(&goal.text);
            let never_passed =
                smart_retry && history.is_none_or(|runs| runs.passed + runs.flaky == 0);
            BatchGoal {
                order_rank: order_rank(order, history),
                max_extra_retries: match (smart_retry, never_passed) {
                    (false, _) => retries,
                    (true, false) => retries.max(1),
                    (true, true) => 0,
                },
                never_passed,
                quarantined: suite
                    .as_ref()
                    .is_some_and(|suite| suite.flows[index].quarantined),
                earlier_passes: history.map_or(0, |runs| runs.consecutive_passes),
                index,
                goal,
                historical_median_ms,
                selection_reason,
                eligible_shards: None,
            }
        })
        .collect();

    let mut lpt_sorted = input_goals.clone();
    lpt_sorted.sort_by_key(BatchGoal::schedule_key);
    let scheduled_order: Vec<String> = lpt_sorted.iter().map(|g| g.goal.text.clone()).collect();

    // Resolve runtime ONCE per shard via `driver_factory.resolve_runtime`.
    // In multi-device mode, if one shard fails runtime lookup, record the error against that shard,
    // close its store, exclude it from eligible shards, and continue running on healthy shards.
    let mut opened_shards: Vec<OpenedShard> = Vec::with_capacity(shard_specs.len());
    let mut shard_runtime_errors: BTreeMap<usize, (u8, String)> = BTreeMap::new();
    if !cancelled_during_setup && !input_goals.is_empty() {
        for (orig_idx, (spec, store)) in shard_specs.iter().zip(opened_stores.iter()).enumerate() {
            let mut base_ctx = build_driver_context(
                &config,
                deps,
                config.timeout_ms,
                Some((*build_fingerprint).clone()),
            );
            base_ctx.device = spec.device.clone();

            match deps
                .driver_factory
                .resolve_runtime(&base_ctx, &deps.cancel)
                .await
            {
                Ok(runtime) => {
                    base_ctx.resolved_runtime = runtime.clone();
                    opened_shards.push(OpenedShard {
                        orig_idx,
                        device: spec.device.clone(),
                        store_id: spec.store_id.clone(),
                        store_label: store.store_label(),
                        store: Arc::clone(store),
                        runtime,
                        base_driver_ctx: base_ctx,
                        goals_executed: Arc::new(AtomicUsize::new(0)),
                    });
                }
                Err(DriverFactoryError::Cancelled) => {
                    cancelled_during_setup = true;
                    break;
                }
                Err(err) => {
                    if deps.cancel.is_cancelled() {
                        cancelled_during_setup = true;
                        break;
                    }
                    store.close();
                    let code = err.exit_code();
                    let msg = redaction.redact_str(&err.to_string());
                    deps.output.writeln_stderr(&format!(
                        "deja warning: skipping shard {} (runtime lookup failed): {msg}",
                        redaction.redact_str(&spec.device)
                    ));
                    shard_runtime_errors.insert(orig_idx, (code, msg));
                }
            }
        }
    }

    // In multi-device sharding, probe read-only replay eligibility per `(goal, shard)` ONLY across
    // healthy resolved shards (NEVER treating an unresolved/failed shard as eligible) BEFORE
    // spawning workers so each goal runs only on shards whose store/runtime can execute it.
    if !cancelled_during_setup && opened_shards.len() > 1 && suite.is_none() {
        for bg in &mut lpt_sorted {
            if deps.cancel.is_cancelled() {
                cancelled_during_setup = true;
                break;
            }
            let identity = make_walk_identity(&config, &bg.goal, (*build_fingerprint).clone());
            let mut eligible = BTreeSet::new();
            for (shard_idx, shard) in opened_shards.iter().enumerate() {
                if let Ok(RunPlan::Execute(_)) = plan_execution(
                    &config,
                    consumer.as_deref(),
                    &shard.store,
                    &identity,
                    shard.runtime.as_deref(),
                    args.verify,
                ) {
                    eligible.insert(shard_idx);
                }
            }
            if !eligible.is_empty() && eligible.len() < opened_shards.len() {
                bg.eligible_shards = Some(eligible.clone());
                input_goals[bg.index].eligible_shards = Some(eligible);
            }
        }
    }

    let total_goals = input_goals.len();
    let results: Arc<AsyncMutex<Vec<Option<BatchGoalOutcomeRecord>>>> =
        Arc::new(AsyncMutex::new(vec![None; total_goals]));
    let stopped = Arc::new(AtomicBool::new(false));
    let refused_junit = Arc::new(AtomicBool::new(false));
    let refused_report = Arc::new(AtomicBool::new(false));
    let last_attach_error: Arc<AsyncMutex<Option<(u8, String)>>> = Arc::new(AsyncMutex::new(None));
    let shard_attach_errors: Arc<AsyncMutex<BTreeMap<usize, (u8, String)>>> =
        Arc::new(AsyncMutex::new(BTreeMap::new()));

    if cancelled_during_setup || zero_selected || opened_shards.is_empty() {
        close_all_stores(&opened_stores);
    } else {
        let queue_state = Arc::new(AsyncMutex::new(SharedQueueState {
            queue: VecDeque::from(lpt_sorted),
            attaching_shards: BTreeSet::new(),
            dead_shards: BTreeSet::new(),
        }));
        let (queue_version_tx, _queue_version_rx) = watch::channel(0u64);
        let queue_version_tx = Arc::new(queue_version_tx);
        let shared_staged: Arc<OnceCell<Option<SharedStagedBuild>>> = Arc::new(OnceCell::new());
        let extra_protected_arc = Arc::new(extra_protected_owned);
        let batch_screenshot_root = Arc::new(config.workspace_root.join(&batch_screenshots_rel));

        let mut handles = Vec::with_capacity(opened_shards.len());
        for (shard_idx, shard) in opened_shards.iter().enumerate() {
            let worker_ctx = WorkerSharedContext {
                config: Arc::clone(&config),
                consumer: consumer.clone(),
                redaction: Arc::clone(&redaction),
                deps: deps.clone(),
                build_fingerprint: Arc::clone(&build_fingerprint),
                build_fingerprint_ms,
                args_verify: args.verify,
                effective_junit: effective_junit.clone(),
                explicit_report: explicit_report.clone(),
                manifest_protected: Arc::clone(&manifest_protected),
                extra_protected: Arc::clone(&extra_protected_arc),
                batch_screenshot_root: Arc::clone(&batch_screenshot_root),
                trace_root: trace_root.clone(),
                queue_state: Arc::clone(&queue_state),
                queue_version_tx: Arc::clone(&queue_version_tx),
                shared_staged: Arc::clone(&shared_staged),
                manifest_mutex: Arc::clone(&manifest_mutex),
                results: Arc::clone(&results),
                suite: suite.clone(),
                verification: verification.clone(),
                stopped: Arc::clone(&stopped),
                refused_junit: Arc::clone(&refused_junit),
                refused_report: Arc::clone(&refused_report),
                last_attach_error: Arc::clone(&last_attach_error),
                shard_attach_errors: Arc::clone(&shard_attach_errors),
            };
            let worker_shard = WorkerShard {
                shard_idx,
                device: shard.device.clone(),
                store_id: shard.store_id.clone(),
                store: Arc::clone(&shard.store),
                runtime: shard.runtime.clone(),
                base_driver_ctx: shard.base_driver_ctx.clone(),
                goals_executed: Arc::clone(&shard.goals_executed),
            };
            handles.push(tokio::spawn(run_shard_worker(worker_shard, worker_ctx)));
        }

        // Await ALL worker handles — NEVER abort them so driver.shutdown() & store.close() always run!
        for handle in handles {
            let _ = handle.await;
        }

        // Defensively close all stores and explicitly drop `shared_staged` BEFORE returning so
        // temporary `.app` staging directories are cleaned up immediately.
        close_all_stores(&opened_stores);
        drop(shared_staged);
    }

    let cancelled = deps.cancel.is_cancelled() || cancelled_during_setup;
    let cancel_signal = deps.cancel_signal.load(Ordering::SeqCst);
    let attach_fallback = last_attach_error.lock().await.clone();
    let per_shard_attach = shard_attach_errors.lock().await.clone();
    let first_runtime_err = shard_runtime_errors.values().next().cloned();

    // Assemble deterministic `0..N` input-order results, marking any unstarted goals as skipped
    // (on cancellation) or errored (if eligible shard(s) failed runtime lookup or driver attach).
    let mut locked_results = results.lock().await;
    let mut final_records: Vec<BatchGoalOutcomeRecord> = Vec::with_capacity(total_goals);
    let unstable = suite
        .as_ref()
        .map(|suite| {
            unstable_entries(
                &suite.quarantine_runs,
                &suite.flows,
                &input_goals,
                &locked_results,
            )
        })
        .unwrap_or_default();
    for bg in &input_goals {
        if let Some(mut rec) = locked_results[bg.index].take() {
            let is_unstable = suite.as_ref().is_some_and(|suite| {
                unstable.contains(&quarantine_key(&suite.flows[bg.index].flow_name))
            });
            annotate_goal_record(&mut rec, bg, is_unstable);
            final_records.push(rec);
        } else if cancelled {
            final_records.push(make_skipped_goal_record(
                bg,
                "cancelled before execution",
                &redaction,
            ));
        } else if stopped.load(Ordering::SeqCst) {
            final_records.push(make_skipped_goal_record(
                bg,
                "not run because an earlier flow failed",
                &redaction,
            ));
        } else {
            let eligible_err = bg.eligible_shards.as_ref().and_then(|allowed| {
                allowed
                    .iter()
                    .find_map(|idx| per_shard_attach.get(idx).cloned())
            });
            let (code, msg) = eligible_err
                .or_else(|| attach_fallback.clone())
                .or_else(|| first_runtime_err.clone())
                .unwrap_or_else(|| {
                    (
                        EXIT_FAILURE,
                        "no available shard worker to execute remaining goal".to_string(),
                    )
                });
            final_records.push(make_error_goal_record(
                bg,
                code,
                &msg,
                None,
                None,
                None,
                "DriverError",
                &redaction,
            ));
        }
    }
    drop(locked_results);

    // Build shard summaries in original `--devices` order, recording any runtime-lookup or attach
    // error directly on the corresponding shard entry.
    let opened_by_orig: BTreeMap<usize, (usize, &OpenedShard)> = opened_shards
        .iter()
        .enumerate()
        .map(|(worker_idx, s)| (s.orig_idx, (worker_idx, s)))
        .collect();
    let shard_summaries: Vec<BatchShardSummary> = shard_specs
        .iter()
        .zip(opened_stores.iter())
        .enumerate()
        .map(|(orig_idx, (spec, store))| {
            if let Some(&(worker_idx, s)) = opened_by_orig.get(&orig_idx) {
                let attach_err = per_shard_attach
                    .get(&worker_idx)
                    .map(|(_, msg)| redaction.redact_str(msg));
                BatchShardSummary {
                    device: s.device.clone(),
                    store: s.store_id.clone(),
                    store_label: s.store_label.clone(),
                    runtime: s.runtime.clone(),
                    goals_executed: s.goals_executed.load(Ordering::SeqCst),
                    error: attach_err,
                }
            } else {
                let rt_err = shard_runtime_errors
                    .get(&orig_idx)
                    .map(|(_, msg)| msg.clone());
                BatchShardSummary {
                    device: spec.device.clone(),
                    store: spec.store_id.clone(),
                    store_label: store.store_label(),
                    runtime: None,
                    goals_executed: 0,
                    error: rt_err,
                }
            }
        })
        .collect();

    let mut counts = BatchCounts {
        total: final_records.len(),
        skipped_by_selection: selection_summary.as_ref().map(|s| s.skipped_count),
        ..BatchCounts::default()
    };
    let mut goal_exit_codes: Vec<u8> = Vec::with_capacity(final_records.len());
    let mut junit_cases: Vec<BatchJunitCase> = Vec::with_capacity(final_records.len());
    let mut goal_results: Vec<BatchGoalResult> = Vec::with_capacity(final_records.len());

    for rec in final_records {
        if is_quarantined_failure(&rec) {
            *counts.quarantined.get_or_insert(0) += 1;
            goal_exit_codes.push(EXIT_OK);
        } else {
            goal_exit_codes.push(rec.result.exit_code);
        }
        match rec.result.outcome.as_str() {
            "repaired" => {
                counts.passed += 1;
                *counts.healed.get_or_insert(0) += 1;
            }
            "passed" | "remembered" | "cold-recorded" => counts.passed += 1,
            "flaky" => counts.flaky += 1,
            "flow-changed" | "not-validated" | "needs-migration" | "assertions-changed" => {
                counts.drifted += 1
            }
            "cancelled" => counts.cancelled += 1,
            "skipped" => counts.skipped += 1,
            "error" => counts.errored += 1,
            _ => counts.failed += 1,
        }
        junit_cases.push(rec.junit_case);
        goal_results.push(rec.result);
    }

    let final_exit = compute_batch_exit_code(
        cancelled,
        cancel_signal,
        refused_junit.load(Ordering::SeqCst) || refused_report.load(Ordering::SeqCst),
        &goal_exit_codes,
    );
    let final_outcome = derive_batch_outcome(cancelled, final_exit, &goal_results);
    let total_ms = batch_t0.elapsed().as_millis() as u64;

    let mut batch_report = CliBatchRunReport {
        schema_version: WALK_RESULT_SCHEMA_VERSION,
        kind: "deja-batch-run".to_string(),
        command: command_name.to_string(),
        mode: if suite.is_some() { "suite" } else { "batch" }.to_string(),
        outcome: final_outcome,
        passed: final_exit == EXIT_OK && !cancelled,
        cancelled,
        exit_code: final_exit,
        started_at: batch_started_at,
        ended_at: now_iso8601(),
        duration_ms: total_ms,
        build_fingerprint: (*build_fingerprint).clone(),
        build_fingerprint_ms,
        app_id: config.app_id.clone(),
        platform: config.platform.clone(),
        adapter: config.adapter.clone(),
        browser: config.browser.clone(),
        devices: shard_specs.iter().map(|s| s.device.clone()).collect(),
        shards: shard_summaries,
        scheduled_order,
        selection: selection_summary,
        counts,
        goals: goal_results,
        suite: suite.as_ref().map(|suite| suite.report.clone()),
        artifacts: Vec::new(),
        errors: Vec::new(),
    };

    let fail_artifact = |report: &mut CliBatchRunReport, msg: String| {
        deps.output.writeln_stderr(&format!("deja error: {msg}"));
        report.errors.push(msg);
        report.exit_code =
            compute_batch_exit_code(cancelled, cancel_signal, true, &goal_exit_codes);
        report.outcome = derive_batch_outcome(cancelled, report.exit_code, &report.goals);
        report.passed = report.exit_code == EXIT_OK && !cancelled;
    };

    // The files that the user asked for.
    let mut requested = Vec::new();
    requested.extend(effective_junit.as_deref().map(BatchOutput::Junit));
    if let Some(ref suite) = suite {
        suite.markdown_handled.store(true, Ordering::SeqCst);
        suite.html_handled.store(true, Ordering::SeqCst);
        requested.extend(suite.markdown.as_deref().map(BatchOutput::Markdown));
    }
    requested.extend(explicit_report.as_deref().map(BatchOutput::Report));
    if let Some(ref suite) = suite {
        requested.extend(suite.html.as_deref().map(BatchOutput::Html));
    }
    let mut page = None;
    let write = |batch_report: &mut CliBatchRunReport, output: &BatchOutput<'_>| match *output {
        BatchOutput::Junit(path) if refused_junit.load(Ordering::SeqCst) => Err(format!(
            "refusing to write --junit over a protected flow closure path: {}",
            path.display()
        )),
        BatchOutput::Junit(path) => {
            batch_report.artifacts.clear();
            write_batch_junit(
                path,
                "Test Suite",
                &batch_report.outcome,
                &junit_cases,
                total_ms,
                &redaction,
            )
            .map(|(sha256, identity)| {
                let root = &config.workspace_root;
                let artifact = junit_artifact(root, path, sha256, &redaction);
                batch_report.artifacts.push(artifact);
                identity
            })
            .map_err(|err| format!("failed to write JUnit report: {err}"))
        }
        BatchOutput::Markdown(path) => {
            let text = render_markdown_summary(batch_report, &redaction);
            write_atomic_tracked(path, text.as_bytes(), None).map_err(|err| {
                let path = path.display();
                format!("failed to write --markdown-summary {path}: {err}")
            })
        }
        BatchOutput::Report(path) if refused_report.load(Ordering::SeqCst) => Err(format!(
            "refusing to write --report over a protected flow closure path: {}",
            path.display()
        )),
        BatchOutput::Report(path) => redaction
            .redact_batch_report(batch_report)
            .and_then(|json| serde_json::to_string_pretty(&json))
            .map_err(std::io::Error::from)
            .and_then(|text| write_atomic_tracked(path, format!("{text}\n").as_bytes(), None))
            .map_err(|err| {
                let path = path.display();
                format!("failed to write explicit --report {path}: {err}")
            }),
        BatchOutput::Html(path) => {
            let root = &config.workspace_root;
            page = None;
            let (rendered, identity) = write_batch_page(path, root, batch_report, &redaction)
                .map_err(|err| {
                    let path = path.display();
                    format!("failed to write --html-report {path}: {err}")
                })?;
            page = Some((rendered, path.to_path_buf()));
            Ok(identity)
        }
    };
    publish_outputs(&mut batch_report, requested, write, |report, msg| {
        fail_artifact(report, redaction.redact_str(&msg));
    });
    if let Some((page, path)) = page {
        note_omitted(&page, deps);
        let shown = workspace_relative_display(&config.workspace_root, &path);
        let note = format!("deja note: HTML report: {shown}");
        deps.output.writeln_stderr(&redaction.redact_str(&note));
    }

    let redacted_json = match redaction.redact_batch_report(&batch_report) {
        Ok(val) => val,
        Err(err) => {
            deps.output.writeln_stderr(&format!(
                "deja error: failed to serialize batch run report: {err}"
            ));
            return if cancelled {
                exit_code_for_cancel_signal(cancel_signal)
            } else {
                EXIT_USAGE_OR_CONFIG
            };
        }
    };

    if let Err(err) =
        write_internal_batch_reports(&config.workspace_root, &immutable_batch_rel, &redacted_json)
    {
        deps.output.writeln_stderr(&redaction.redact_str(&format!(
            "deja warning: failed to write batch report artifact: {err}"
        )));
    }

    if let Some(ref verification) = verification {
        // `deja verify` prints its own result.
        *verification
            .report
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(batch_report.clone());
    } else if json_mode {
        deps.output.writeln_stdout(
            &serde_json::to_string_pretty(&redacted_json).expect("redacted batch JSON serializes"),
        );
    } else {
        print_human_batch_report(&deps.output, &batch_report, &redaction);
    }

    if args.summary {
        for entry in &batch_report.goals {
            let line = if let Some(ref rep) = entry.report {
                format_cli_summary_line(rep, &redaction)
            } else {
                // Keep `deja-summary v=1` strictly compatible with the v1 summary grammar
                // (`outcome=error`, `failure=error`) while preserving `"cancelled"`/`"skipped"`
                // in `CliBatchRunReport` JSON and merged JUnit XML.
                format_batch_status_summary_line(
                    &entry.goal,
                    "error",
                    "error",
                    &batch_report.build_fingerprint,
                    &redaction,
                )
            };
            emit_summary(&deps.output, json_mode, &line);
        }
    }

    batch_report.exit_code
}

/// A file that the user asked for.
enum BatchOutput<'a> {
    Junit(&'a Path),
    Markdown(&'a Path),
    Report(&'a Path),
    Html(&'a Path),
}

impl<'a> BatchOutput<'a> {
    fn path(&self) -> &'a Path {
        match self {
            Self::Junit(path) | Self::Markdown(path) | Self::Report(path) | Self::Html(path) => {
                path
            }
        }
    }
}

/// Writes `outputs`, which show the result that `state` holds. If one cannot be written, `fail` notes that in `state`,
/// and those before it are written again, so that all of them agree on the result. One that cannot be written again
/// is removed, since it still has the result from before.
fn publish_outputs<'a, S>(
    state: &mut S,
    mut outputs: Vec<BatchOutput<'a>>,
    mut write: impl FnMut(&mut S, &BatchOutput<'a>) -> Result<WrittenFile, String>,
    fail: impl Fn(&mut S, String),
) {
    let mut published: BTreeMap<&Path, WrittenFile> = BTreeMap::new();
    let mut next = 0;
    while let Some(output) = outputs.get(next) {
        let path = output.path();
        match write(state, output) {
            Ok(identity) => {
                published.insert(path, identity);
                next += 1;
            }
            Err(msg) => {
                fail(state, msg);
                if let Some(identity) = published.remove(path)
                    && let Err(err) = withdraw_output(path, &identity)
                {
                    let path = path.display();
                    fail(
                        state,
                        format!("failed to remove the outdated {path}: {err}"),
                    );
                }
                outputs.remove(next);
                next = 0;
            }
        }
    }
}

/// Removes the file that this run wrote as `published`. If it is gone, or another one is there by now, for example
/// from a run at the same time, nothing happens.
fn withdraw_output(path: &Path, published: &WrittenFile) -> std::io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() && WrittenFile::from_metadata(&meta) == *published => {
            std::fs::remove_file(path)
        }
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn resolve_shard_specs(args: &RunArgs, config: &LoadedConfig) -> Result<Vec<ShardSpec>, String> {
    if args.devices.is_empty() {
        let device = config
            .device
            .clone()
            .ok_or_else(|| "a target device is required".to_string())?;
        return Ok(vec![ShardSpec {
            device,
            store_id: args.store.clone(),
        }]);
    }

    // The device of a remote runner is only a name, so it has no format to check.
    let remote_devices = match &config.remote {
        Some(_) => Some(resolve_remote_devices(&args.devices, None)?),
        None => None,
    };
    let is_remote = remote_devices.is_some();
    let mut specs = Vec::with_capacity(args.devices.len());
    let mut seen_devices: HashSet<String> = HashSet::new();
    let mut seen_store_ids: HashSet<String> = HashSet::new();

    for raw in remote_devices.as_ref().unwrap_or(&args.devices) {
        let trimmed = raw.trim();
        let canonical_device = if is_remote {
            trimmed.to_string()
        } else if config.platform == "ios" {
            validate_udid(trimmed).map_err(|err| match err {
                IosDriverError::PhysicalDevice(message) => message,
                err => format!("iOS `--devices` entry must be an explicit simulator UDID (got {trimmed:?}): {err}"),
            })?
        } else if config.platform == "android" {
            validate_serial(trimmed).map_err(|err| {
                format!(
                    "Android `--devices` entry must be a valid ADB serial (got {trimmed:?}): {err}"
                )
            })?
        } else {
            trimmed.to_string()
        };

        if !seen_devices.insert(canonical_device.clone()) {
            continue;
        }

        let store_id = device_to_store_id(&canonical_device);
        validate_store_id(&store_id).map_err(|err| {
            format!("derived store ID for device {canonical_device:?} is invalid: {err}")
        })?;
        if !seen_store_ids.insert(store_id.clone()) {
            return Err(format!(
                "devices map to colliding store ID {store_id:?}; pass distinct device identifiers"
            ));
        }

        specs.push(ShardSpec {
            device: canonical_device,
            store_id: Some(store_id),
        });
    }

    if specs.is_empty() {
        return Err("`--devices` produced no valid device identifiers".to_string());
    }
    Ok(specs)
}

#[cfg(test)]
mod output_tests {
    use super::*;

    /// A disk that is full from the third write on, after the first one that failed.
    #[test]
    fn an_output_that_cannot_be_written_again_is_removed() {
        let dir = std::env::temp_dir().join(format!("deja-outputs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let [junit, markdown, report, html] =
            ["junit.xml", "summary.md", "report.json", "report.html"].map(|name| dir.join(name));
        let publish = |fails: &[usize]| {
            let mut state = Vec::new();
            let mut writes = 0;
            let outputs = vec![
                BatchOutput::Junit(&junit),
                BatchOutput::Markdown(&markdown),
                BatchOutput::Report(&report),
                BatchOutput::Html(&html),
            ];
            let write = |state: &mut Vec<String>, output: &BatchOutput<'_>| {
                writes += 1;
                if fails.contains(&writes) {
                    return Err(format!("write {writes}"));
                }
                let text = if state.is_empty() { "passed" } else { "error" };
                write_atomic_tracked(output.path(), text.as_bytes(), None)
                    .map_err(|err| err.to_string())
            };
            publish_outputs(&mut state, outputs, write, |state, msg| state.push(msg));
            let shown = [&junit, &markdown, &report, &html]
                .map(|path| std::fs::read_to_string(path).unwrap_or_default());
            for path in [&junit, &markdown, &report, &html] {
                let _ = std::fs::remove_file(path);
            }
            (shown, state.len())
        };

        assert_eq!(publish(&[]).0, ["passed"; 4]);
        // The report cannot be written, and then the JUnit file and the summary not again.
        let (shown, errors) = publish(&[3, 4, 5]);
        assert_eq!(
            (shown, errors),
            (["", "", "", "error"].map(String::from), 3)
        );
        // The page fails, and the summary cannot be written again.
        let (shown, errors) = publish(&[4, 6]);
        assert_eq!(
            (shown, errors),
            (["error", "", "error", ""].map(String::from), 2)
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Another run writes the same path before this one takes its file back.
    #[test]
    fn an_output_of_another_run_is_not_removed() {
        let dir = std::env::temp_dir().join(format!("deja-replaced-{}", std::process::id()));
        let path = dir.join("junit.xml");
        let write = || write_atomic_tracked(&path, b"passed", None).unwrap();

        let ours = write();
        // Even one with the same content.
        let theirs = write();
        withdraw_output(&path, &ours).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"passed");
        withdraw_output(&path, &theirs).unwrap();
        assert!(!path.exists());
        withdraw_output(&path, &theirs).unwrap();

        // The same while the outputs are published.
        let page = dir.join("report.html");
        let outputs = vec![BatchOutput::Junit(&path), BatchOutput::Html(&page)];
        let mut writes = 0;
        let mut errors: Vec<String> = Vec::new();
        publish_outputs(
            &mut errors,
            outputs,
            |_, output| {
                writes += 1;
                if writes == 1 {
                    return Ok(write_atomic_tracked(output.path(), b"ours", None).unwrap());
                }
                write_atomic_tracked(&path, b"theirs", None).unwrap();
                Err("disk full".to_string())
            },
            |errors, msg| errors.push(msg),
        );
        assert_eq!(errors, ["disk full"; 2]);
        assert_eq!(std::fs::read(&path).unwrap(), b"theirs");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
