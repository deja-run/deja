//! `deja gate` — strictly read-only multi-store, runtime-aware release gate with tamper-checked
//! `O_EXCL` JSON + `.txt` evidence output (`DEJA-49`, `DEJA-55`, `DEJA-42`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use deja_core::{
    DEFAULT_FLOW_SCHEMA_VERSION, GateFlakyFailure, GateIdentity, GateOutcome, RunOutcome,
    fingerprint_file, fingerprint_tree, parse_walk_manifest, single_line,
};
use deja_driver_web::WebViewport;
use deja_flow::FlowFrontmatter;
use deja_store::{
    ConsumerFlows, ConsumerFlowsOptions, RunEventFilter, RunEventStatus, SqliteStoreOptions,
    SqliteWalkStore, StoreError, StoreGateGoalResult, StoreGateOptions, StoredRunEvent,
    evaluate_gate, now_iso8601, parse_rfc3339_utc, sort_run_events, store_gate_passed,
    validate_store_id,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::CliDeps;
use crate::cli::GateArgs;
use crate::commands::audit::{BASELINE_DAYS, SECS_PER_DAY};
use crate::commands::budgets::{BudgetPolicy, BudgetResult, BudgetStatus, passed_ms};
use crate::commands::exec_common::{GoalTargetFilter, parse_goals_file_for_target};
use crate::commands::manifest::has_unsafe_control_or_bidi_char;
use crate::commands::store_files::distinct_open_stores;
use crate::config::{
    CommandCapability, DEFAULT_CONFIG_PATH, LoadConfigOptions, LoadedConfig, load_config,
};
use crate::exit_codes::{EXIT_GATE_CLOSED, EXIT_GATE_ERROR, EXIT_OK, EXIT_USAGE_OR_CONFIG};
use crate::fs_safe::{
    GateEvidenceError, lexical_normalize, precheck_gate_evidence_paths,
    read_to_string_nofollow_bounded, remove_verified_gate_evidence, sibling_evidence_txt_path,
    write_atomic_pair_nofollow_excl,
};
use crate::output::{CliRunReport, RedactionContext, workspace_relative_display};

const MAX_REPORT_SCAN_BYTES: u64 = 4 * 1024 * 1024;
const MAX_GATE_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GateEvidenceGoal {
    goal: String,
    goal_key: String,
    outcome: GateOutcome,
    validated_at: Option<String>,
    flow_sha256: Option<String>,
    closure_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    report_path: Option<String>,
    #[serde(default)]
    source_stores: Vec<String>,
    /// The time budget of this goal, if one was asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    performance: Option<BudgetResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GateEvidenceIdentity {
    app_id: String,
    platform: String,
    flow_schema_version: String,
    build_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    adapter: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    browser: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GateEvidenceDocument {
    schema_version: u32,
    kind: String,
    verdict: String,
    evaluated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    runtime: Option<String>,
    stores: Vec<String>,
    identity: GateEvidenceIdentity,
    goals: Vec<GateEvidenceGoal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

pub fn run(args: &GateArgs, explicit_config: Option<&Path>, json_mode: bool, deps: &CliDeps) -> u8 {
    if let Some(ref label) = args.label
        && (label.trim().is_empty() || has_unsafe_control_or_bidi_char(label))
    {
        invalidate_prior_gate_evidence_early(args, explicit_config, deps);
        emit_gate_error(
            deps,
            json_mode,
            "INVALID_LABEL",
            "`--label` must be non-empty and must not contain control, line-break, bidi, or zero-width characters",
        );
        return EXIT_USAGE_OR_CONFIG;
    }
    if let Some(ref rt) = args.runtime
        && (rt.trim().is_empty() || has_unsafe_control_or_bidi_char(rt))
    {
        invalidate_prior_gate_evidence_early(args, explicit_config, deps);
        emit_gate_error(
            deps,
            json_mode,
            "INVALID_RUNTIME",
            "`--runtime` must be non-empty and must not contain control or bidi characters",
        );
        return EXIT_USAGE_OR_CONFIG;
    }

    let mut store_ids: Vec<String> = Vec::new();
    let mut seen_stores = BTreeSet::new();
    for id in &args.stores {
        if let Err(err) = validate_store_id(id) {
            invalidate_prior_gate_evidence_early(args, explicit_config, deps);
            emit_gate_error(deps, json_mode, "INVALID_STORE_ID", &err.to_string());
            return EXIT_USAGE_OR_CONFIG;
        }
        if seen_stores.insert(id.clone()) {
            store_ids.push(id.clone());
        }
    }

    let config = match load_config(&LoadConfigOptions {
        cwd: &deps.cwd,
        explicit_config,
        capability: CommandCapability::Gate,
        device_override: None,
        build_override: args.build.as_deref(),
        env: &deps.env,
    }) {
        Ok(cfg) => cfg,
        Err(err) => {
            invalidate_prior_gate_evidence_early(args, explicit_config, deps);
            let redaction =
                RedactionContext::new(&deps.cwd, deps.home_dir.as_deref(), &[], &deps.env);
            emit_gate_error(
                deps,
                json_mode,
                "CONFIG_ERROR",
                &redaction.redact_str(&err.to_string()),
            );
            return EXIT_USAGE_OR_CONFIG;
        }
    };

    let mut budgets = BudgetPolicy::default();
    if args.enforce_budgets || args.budget_ms.is_some() || args.max_regression_pct.is_some() {
        budgets.clone_from(&config.budgets);
        budgets.general.max_duration_ms = args.budget_ms;
        budgets.general.regression_pct = args.max_regression_pct.or(budgets.general.regression_pct);
        if budgets.is_empty() {
            invalidate_prior_gate_evidence_early(args, explicit_config, deps);
            emit_gate_error(
                deps,
                json_mode,
                "NO_BUDGETS",
                "`--enforce-budgets` needs `budgets` or `defaultMaxRegressionPct` in deja.config.json",
            );
            return EXIT_USAGE_OR_CONFIG;
        }
    }

    for w in &config.warnings {
        deps.output.writeln_stderr(w);
    }

    let redaction = RedactionContext::new(
        &config.workspace_root,
        deps.home_dir.as_deref(),
        &config.forbidden_values,
        &deps.env,
    );

    // Resolve raw goals path and evidence paths FIRST, then precheck & unlink verified previous
    // evidence BEFORE reading/validating the goals file so an invalid or missing goals file
    // never leaves a stale passing evidence file behind!
    let goals_abs = if args.goals.is_absolute() {
        lexical_normalize(&args.goals)
    } else {
        lexical_normalize(&deps.cwd.join(&args.goals))
    };

    let evidence_json_path = match &args.evidence {
        Some(p) if p.is_absolute() => lexical_normalize(p),
        Some(p) => lexical_normalize(&deps.cwd.join(p)),
        None => config.workspace_root.join(".deja/gate/evidence.json"),
    };
    let evidence_txt_path = sibling_evidence_txt_path(&evidence_json_path);

    let mut forbidden_paths = vec![goals_abs.clone(), config.config_path.clone()];
    if let Some(ref manifest_rel) = config.manifest {
        forbidden_paths.push(config.workspace_root.join(manifest_rel));
    }

    let precheck = match precheck_gate_evidence_paths(
        &config.workspace_root,
        &evidence_json_path,
        &evidence_txt_path,
        &forbidden_paths,
        render_gate_table_from_json,
    ) {
        Ok(p) => p,
        Err(GateEvidenceError::Refused(msg)) => {
            emit_gate_error(
                deps,
                json_mode,
                "EVIDENCE_PATH_REFUSED",
                &redaction.redact_str(&msg),
            );
            return EXIT_USAGE_OR_CONFIG;
        }
        Err(GateEvidenceError::Io(msg)) => {
            emit_gate_error(
                deps,
                json_mode,
                "EVIDENCE_IO_ERROR",
                &redaction.redact_str(&msg),
            );
            return EXIT_GATE_ERROR;
        }
    };

    // Delete any previously verified evidence BEFORE validating goals or evaluating so stale
    // passes never survive invalid-goals or runtime errors.
    if let Err(err) = remove_verified_gate_evidence(&precheck) {
        let code = match err {
            GateEvidenceError::Refused(_) => EXIT_USAGE_OR_CONFIG,
            GateEvidenceError::Io(_) => EXIT_GATE_ERROR,
        };
        emit_gate_error(
            deps,
            json_mode,
            "EVIDENCE_DELETE_FAILED",
            &redaction.redact_str(&err.to_string()),
        );
        return code;
    }

    // Now load & strictly validate the goals file (filtering multi-platform manifests by target).
    let goals =
        match parse_goals_file_for_target(&goals_abs, Some(GoalTargetFilter::from_config(&config)))
        {
            Ok(g) => g,
            Err(msg) => {
                emit_gate_error(
                    deps,
                    json_mode,
                    "INVALID_GOALS",
                    &redaction.redact_str(&msg),
                );
                return EXIT_USAGE_OR_CONFIG;
            }
        };

    let request = GateRequest {
        goals: &goals,
        store_ids: &store_ids,
        label: args.label.as_deref(),
        runtime: args.runtime.as_deref(),
        budgets: &budgets,
    };
    let (doc, exit_code) = evaluate(&config, &request, &redaction);
    let unchecked = doc
        .goals
        .iter()
        .filter(|goal| goal.outcome == GateOutcome::Passed)
        .filter_map(|goal| goal.performance.as_ref())
        .filter(|result| {
            matches!(
                result.status,
                BudgetStatus::NoBaseline | BudgetStatus::NoPassedRun
            )
        })
        .count();
    if unchecked > 0 {
        deps.output.writeln_stderr(&format!(
            "deja warning: {unchecked} goal(s) have too few recorded runs to check every budget; that does not close the gate"
        ));
    }
    finalize_and_write_evidence(
        deps,
        json_mode,
        &redaction,
        &precheck.json_path,
        &precheck.txt_path,
        doc,
        exit_code,
    )
}

/// What a gate has to answer.
struct GateRequest<'a> {
    goals: &'a [String],
    /// Empty for the default store.
    store_ids: &'a [String],
    label: Option<&'a str>,
    runtime: Option<&'a str>,
    /// Empty to check no time budgets, which also leaves them out of the evidence.
    budgets: &'a BudgetPolicy,
}

/// The goals that `deja_gate` asks for.
pub(crate) enum GateGoals {
    Named(Vec<String>),
    /// Of the configured manifest: all, or those whose flow has one of these tags.
    Manifest {
        tags: Vec<String>,
    },
}

/// The answer of `deja gate` as JSON, not redacted yet, with its exit code. Neither writes nor deletes
/// an evidence file.
pub(crate) fn evaluate_without_evidence(
    goals: GateGoals,
    store_ids: &[String],
    runtime: Option<&str>,
    explicit_config: Option<&Path>,
    deps: &CliDeps,
) -> Result<(Value, u8), (&'static str, String)> {
    let config = load_config(&LoadConfigOptions {
        cwd: &deps.cwd,
        explicit_config,
        capability: CommandCapability::Gate,
        device_override: None,
        build_override: None,
        env: &deps.env,
    })
    .map_err(|err| ("CONFIG_ERROR", err.to_string()))?;
    let redaction = RedactionContext::new(
        &config.workspace_root,
        deps.home_dir.as_deref(),
        &config.forbidden_values,
        &deps.env,
    );
    let goals = match goals {
        GateGoals::Named(goals) => goals,
        GateGoals::Manifest { tags } => manifest_goals(&config, &tags)?,
    };
    let request = GateRequest {
        goals: &goals,
        store_ids,
        label: None,
        runtime,
        budgets: &BudgetPolicy::default(),
    };
    let (document, exit_code) = evaluate(&config, &request, &redaction);
    let value = serde_json::to_value(document).expect("gate evidence serializes");
    Ok((value, exit_code))
}

/// The goals of the configured manifest for this app. Every tag has to select at least one, so that a
/// mistyped tag does not open the gate.
fn manifest_goals(
    config: &LoadedConfig,
    tags: &[String],
) -> Result<Vec<String>, (&'static str, String)> {
    let Some(manifest) = &config.manifest else {
        return Err((
            "MANIFEST_REQUIRED",
            "deja.config.json names no `manifest`, so `goals` is required".to_string(),
        ));
    };
    let path = config.workspace_root.join(manifest);
    let target = GoalTargetFilter::from_config(config);
    if tags.is_empty() {
        return parse_goals_file_for_target(&path, Some(target))
            .map_err(|message| ("INVALID_GOALS", message));
    }
    let invalid = |message: String| ("INVALID_GOALS", message);
    let text = read_to_string_nofollow_bounded(&path, MAX_GATE_MANIFEST_BYTES)
        .map_err(|err| invalid(format!("cannot read manifest: {err}")))?;
    let manifest = parse_walk_manifest(&text).map_err(|err| invalid(err.to_string()))?;
    let mut goals = Vec::new();
    let mut unused: BTreeSet<&str> = tags.iter().map(String::as_str).collect();
    for walk in manifest.walks {
        if !target.matches_manifest_walk(&walk) {
            continue;
        }
        let flow = config.workspace_root.join(&walk.flow);
        let header = FlowFrontmatter::read(&config.workspace_root, &flow).map_err(|err| {
            (
                "INVALID_FLOW",
                format!("cannot read the tags of a goal's flow: {err}"),
            )
        })?;
        if header.tags.iter().any(|tag| tags.contains(tag)) {
            unused.retain(|tag| !header.tags.iter().any(|known| known == tag));
            goals.push(walk.goal);
        }
    }
    if !unused.is_empty() {
        let unused: Vec<_> = unused.into_iter().collect();
        return Err((
            "NO_MATCHING_GOALS",
            format!("no goal's flow has the tag {}", unused.join(", ")),
        ));
    }
    Ok(goals)
}

/// Reads the stores, the build and the reports, and decides. Read-only.
fn evaluate(
    config: &LoadedConfig,
    request: &GateRequest<'_>,
    redaction: &RedactionContext,
) -> (GateEvidenceDocument, u8) {
    let evaluated_at = now_iso8601();
    let &GateRequest {
        goals,
        store_ids,
        label,
        runtime,
        budgets,
    } = request;
    let build_path = config
        .build_path
        .as_ref()
        .expect("Gate capability requires build_path");

    // Open all read-only SQLite stores (zero writer locks, zero files created).
    let mut stores: Vec<SqliteWalkStore> = Vec::new();
    let mut open_error: Option<String> = None;
    if store_ids.is_empty() {
        match SqliteWalkStore::open_readonly(SqliteStoreOptions::new(&config.workspace_root)) {
            Ok(s) => stores.push(s),
            Err(err) => open_error = Some(err.to_string()),
        }
    } else {
        for id in store_ids {
            match SqliteWalkStore::open_readonly(
                SqliteStoreOptions::new(&config.workspace_root).with_store_id(id.clone()),
            ) {
                Ok(s) => stores.push(s),
                Err(err) => {
                    open_error = Some(format!("store {id}: {err}"));
                    break;
                }
            }
        }
    }

    let store_labels: Vec<String> = if !stores.is_empty() {
        stores.iter().map(SqliteWalkStore::store_label).collect()
    } else if !store_ids.is_empty() {
        store_ids.to_vec()
    } else {
        vec![deja_store::SQLITE_MEMORY_PATH.to_string()]
    };

    let document = |verdict: &str,
                    build_fingerprint: Option<String>,
                    goals: Vec<GateEvidenceGoal>,
                    error: Option<String>,
                    exit_code: u8| {
        let document = GateEvidenceDocument {
            schema_version: 1,
            kind: "deja-gate-evidence".to_string(),
            verdict: verdict.to_string(),
            evaluated_at: evaluated_at.clone(),
            label: label.map(str::to_string),
            runtime: runtime.map(str::to_string),
            stores: store_labels.clone(),
            identity: GateEvidenceIdentity {
                app_id: config.app_id.clone(),
                platform: config.platform.clone(),
                flow_schema_version: DEFAULT_FLOW_SCHEMA_VERSION.to_string(),
                build_fingerprint,
                adapter: config.adapter.clone(),
                browser: config.browser.clone(),
            },
            goals,
            error,
        };
        (document, exit_code)
    };

    // Fingerprint the build (read-only).
    let fingerprint_res: Result<String, String> = if open_error.is_none() {
        fingerprint_build_readonly(
            &config.workspace_root,
            build_path,
            &config.platform,
            stores.first(),
        )
    } else {
        Err(open_error.clone().unwrap_or_default())
    };

    let (verdict, exit_code, build_fingerprint, goal_entries, top_error) =
        match (&open_error, fingerprint_res) {
            (Some(err), _) => (
                "error".to_string(),
                EXIT_GATE_ERROR,
                None,
                Vec::new(),
                Some(err.clone()),
            ),
            (None, Err(err)) => (
                "error".to_string(),
                EXIT_GATE_ERROR,
                None,
                Vec::new(),
                Some(format!("failed to fingerprint build: {err}")),
            ),
            (None, Ok(fp)) => {
                let scanned = scan_reports_for_build(&config.workspace_root, &fp);
                let consumer = match &config.manifest {
                    Some(manifest_rel) => {
                        let mut opts =
                            ConsumerFlowsOptions::new(&config.workspace_root, manifest_rel)
                                .with_forbidden_values(config.forbidden_values.clone());
                        if let Some(ref fdir) = config.flows_dir {
                            opts = opts.with_flows_dir(fdir);
                        }
                        match ConsumerFlows::new(opts) {
                            Ok(c) => Some(c),
                            Err(err) => {
                                return document(
                                    "error",
                                    Some(fp),
                                    Vec::new(),
                                    Some(err.to_string()),
                                    EXIT_GATE_ERROR,
                                );
                            }
                        }
                    }
                    None => None,
                };

                let gate_identity = GateIdentity {
                    app_id: config.app_id.clone(),
                    platform: config.platform.clone(),
                    flow_schema_version: DEFAULT_FLOW_SCHEMA_VERSION.to_string(),
                    build_fingerprint: fp.clone(),
                    adapter: config.adapter.clone(),
                    browser: config.browser.clone(),
                };
                let store_refs: Vec<&SqliteWalkStore> = stores.iter().collect();
                let web_runtime_suffix = if config.platform == "web" {
                    let viewport =
                        WebViewport::parse(config.screen_size.as_ref()).unwrap_or_default();
                    Some(viewport.runtime_suffix(config.headless.unwrap_or(true)))
                } else {
                    None
                };
                let gate_opts = StoreGateOptions {
                    runtime,
                    runtime_suffix: web_runtime_suffix.as_deref(),
                    flaky_failures: &scanned.flaky_failures,
                    consumer: consumer.as_ref(),
                };

                match evaluate_gate(&store_refs, goals, &gate_identity, &gate_opts) {
                    Ok(results) => {
                        let performance = match check_budgets(
                            &config.workspace_root,
                            &store_refs,
                            &results,
                            &gate_identity,
                            &gate_opts,
                            budgets,
                        ) {
                            Ok(performance) => performance,
                            Err(err) => {
                                return document(
                                    "error",
                                    Some(fp),
                                    Vec::new(),
                                    Some(err.to_string()),
                                    EXIT_GATE_ERROR,
                                );
                            }
                        };
                        let too_slow = performance
                            .iter()
                            .flatten()
                            .any(|result| result.status == BudgetStatus::Exceeded);
                        let has_invalid = results.iter().any(|r| r.outcome == GateOutcome::Invalid);
                        let passed = store_gate_passed(&results);
                        let (verdict, code) = if has_invalid {
                            ("error".to_string(), EXIT_GATE_ERROR)
                        } else if passed && !too_slow {
                            ("passed".to_string(), EXIT_OK)
                        } else {
                            ("closed".to_string(), EXIT_GATE_CLOSED)
                        };
                        let entries = results
                            .into_iter()
                            .zip(performance)
                            .map(|(r, performance)| GateEvidenceGoal {
                                performance,
                                ..to_evidence_goal(r, &fp, &scanned.report_paths, redaction)
                            })
                            .collect();
                        (verdict, code, Some(fp), entries, None)
                    }
                    Err(err) => (
                        "error".to_string(),
                        EXIT_GATE_ERROR,
                        Some(fp),
                        Vec::new(),
                        Some(err.to_string()),
                    ),
                }
            }
        };

    document(
        &verdict,
        build_fingerprint,
        goal_entries,
        top_error,
        exit_code,
    )
}

fn finalize_and_write_evidence(
    deps: &CliDeps,
    json_mode: bool,
    redaction: &RedactionContext,
    json_path: &Path,
    txt_path: &Path,
    doc: GateEvidenceDocument,
    exit_code: u8,
) -> u8 {
    let raw_val = serde_json::to_value(&doc).expect("gate evidence serializes");
    let redacted_val = redaction.redact_json(&raw_val);
    let mut json_text =
        serde_json::to_string_pretty(&redacted_val).expect("redacted evidence JSON serializes");
    json_text.push('\n');

    let table_text = match render_gate_table_from_json(&redacted_val) {
        Ok(t) => t,
        Err(err) => {
            emit_gate_error(
                deps,
                json_mode,
                "EVIDENCE_RENDER_ERROR",
                &redaction.redact_str(&err),
            );
            return EXIT_GATE_ERROR;
        }
    };

    // Stage BOTH `.txt` and `.json` temporaries first, publish `.txt` BEFORE `.json`, and clean up
    // on any failure so a passing `.json` is NEVER published without its matching `.txt` table.
    if let Err(err) = write_atomic_pair_nofollow_excl(
        txt_path,
        table_text.as_bytes(),
        json_path,
        json_text.as_bytes(),
    ) {
        emit_gate_error(
            deps,
            json_mode,
            "EVIDENCE_WRITE_FAILED",
            &redaction.redact_str(&format!("failed to write gate evidence: {err}")),
        );
        return EXIT_GATE_ERROR;
    }

    if json_mode {
        deps.output.write_stdout(&json_text);
    } else {
        deps.output.write_stdout(&table_text);
    }
    exit_code
}

fn to_evidence_goal(
    r: StoreGateGoalResult,
    build_fingerprint: &str,
    report_paths: &BTreeMap<(String, String, String), String>,
    redaction: &RedactionContext,
) -> GateEvidenceGoal {
    // Prefer the exact `report_path` persisted on the selected SQLite validation row so
    // concurrent stores finishing at identical timestamps never misattribute reports.
    let report_path = r.report_path.or_else(|| {
        r.validated_at.as_ref().and_then(|at| {
            report_paths
                .get(&(
                    r.goal_key.clone(),
                    build_fingerprint.to_string(),
                    at.clone(),
                ))
                .cloned()
        })
    });
    // Derive exported `goalKey` by redacting `r.goal` BEFORE lowercasing/normalizing so
    // mixed-case secrets never leak in lowercased form through `goalKey`.
    let safe_goal_key = redaction.redact_goal_key(&r.goal);
    GateEvidenceGoal {
        goal: r.goal,
        goal_key: safe_goal_key,
        outcome: r.outcome,
        validated_at: r.validated_at,
        flow_sha256: r.flow_sha256,
        closure_sha256: r.closure_sha256,
        detail: r.detail,
        report_path,
        source_stores: r.source_stores,
        performance: None,
    }
}

/// The time budget of every goal in `results`, or `None` for a goal without one. The latest passed run
/// on this build is compared with the passed runs of any build in the [`BASELINE_DAYS`] before it.
fn check_budgets(
    workspace_root: &Path,
    stores: &[&SqliteWalkStore],
    results: &[StoreGateGoalResult],
    identity: &GateIdentity,
    options: &StoreGateOptions<'_>,
    budgets: &BudgetPolicy,
) -> Result<Vec<Option<BudgetResult>>, StoreError> {
    if budgets.is_empty() {
        return Ok(results.iter().map(|_| None).collect());
    }
    let filter = RunEventFilter {
        app_id: &identity.app_id,
        platform: &identity.platform,
        adapter: identity.adapter.as_deref(),
        browser: identity.browser.as_deref(),
        ..RunEventFilter::default()
    };
    let mut events = Vec::new();
    for store in distinct_open_stores(workspace_root, stores)? {
        events.extend(store.list_run_events(&filter)?);
    }
    // The same runtimes that count for the outcome.
    events.retain(|run| {
        let ran_on = run.event.runtime.as_deref().unwrap_or("");
        options.runtime.is_none_or(|wanted| ran_on == wanted)
            && options
                .runtime_suffix
                .is_none_or(|suffix| ran_on.ends_with(suffix))
    });
    sort_run_events(&mut events);
    let secs =
        |run: &StoredRunEvent| parse_rfc3339_utc(&run.event.created_at).map_or(0, |(secs, _)| secs);
    let check = |result: &StoreGateGoalResult| {
        let limits = budgets.for_goal(&result.goal_key);
        if limits.is_empty() {
            return None;
        }
        let runs: Vec<&StoredRunEvent> = events
            .iter()
            .filter(|run| run.goal_key == result.goal_key)
            .collect();
        let latest = runs.iter().rposition(|run| {
            run.event.status == RunEventStatus::Passed
                && run.build_fingerprint == identity.build_fingerprint
        });
        let earlier = latest.map_or_else(Vec::new, |at| {
            let since = secs(runs[at]) - BASELINE_DAYS * SECS_PER_DAY;
            let recent = runs[..at].iter().filter(|run| secs(run) >= since);
            passed_ms(recent.copied())
        });
        let latest_ms = latest.map(|at| runs[at].event.duration_ms);
        Some(BudgetResult::new(latest_ms, &earlier, limits))
    };
    Ok(results.iter().map(check).collect())
}

fn fingerprint_build_readonly(
    workspace_root: &Path,
    build_path: &Path,
    platform: &str,
    first_store: Option<&SqliteWalkStore>,
) -> Result<String, String> {
    if let Some(store) = first_store {
        return store
            .fingerprint_with_cache(workspace_root, build_path, platform)
            .map(|r| r.digest)
            .map_err(|err| err.to_string());
    }
    let meta = fs::metadata(build_path).map_err(|err| err.to_string())?;
    if meta.is_dir() {
        fingerprint_tree(workspace_root, build_path, platform).map_err(|err| err.to_string())
    } else {
        fingerprint_file(workspace_root, build_path).map_err(|err| err.to_string())
    }
}

/// Deterministic table renderer built SOLELY from the serialized gate evidence JSON so that
/// subsequent runs can verify sibling `.txt` integrity byte-for-byte.
pub fn render_gate_table_from_json(val: &Value) -> Result<String, String> {
    let obj = val
        .as_object()
        .ok_or_else(|| "gate evidence must be a JSON object".to_string())?;
    let verdict = obj
        .get("verdict")
        .and_then(Value::as_str)
        .ok_or_else(|| "gate evidence missing verdict".to_string())?;
    let evaluated_at = obj
        .get("evaluatedAt")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let identity = obj
        .get("identity")
        .and_then(Value::as_object)
        .ok_or_else(|| "gate evidence missing identity".to_string())?;
    let app_id = identity
        .get("appId")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let platform = identity
        .get("platform")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let fp = identity
        .get("buildFingerprint")
        .and_then(Value::as_str)
        .unwrap_or("unknown");

    let mut out = String::new();
    out.push_str(&format!("Déjà release gate: {verdict}\n"));
    out.push_str(&format!("Evaluated at: {evaluated_at}\n"));
    out.push_str(&format!("App: {app_id} ({platform})\n"));
    out.push_str(&format!("Build fingerprint: {fp}\n"));
    if let Some(label) = obj.get("label").and_then(Value::as_str) {
        out.push_str(&format!("Label: {label}\n"));
    }
    if let Some(rt) = obj.get("runtime").and_then(Value::as_str) {
        out.push_str(&format!("Runtime: {rt}\n"));
    }
    if let Some(stores) = obj.get("stores").and_then(Value::as_array) {
        let names: Vec<&str> = stores.iter().filter_map(Value::as_str).collect();
        out.push_str(&format!("Stores: {}\n", names.join(", ")));
    }
    if let Some(err) = obj.get("error").and_then(Value::as_str) {
        out.push_str(&format!("Error: {err}\n"));
    }

    if let Some(goals) = obj.get("goals").and_then(Value::as_array)
        && !goals.is_empty()
    {
        out.push_str("\nGOAL\tOUTCOME\tVALIDATED_AT\tSTORES\tDETAIL\n");
        for g in goals {
            let goal = single_line(g.get("goal").and_then(Value::as_str).unwrap_or(""));
            let outcome = g
                .get("outcome")
                .and_then(Value::as_str)
                .unwrap_or("invalid");
            let validated_at = g.get("validatedAt").and_then(Value::as_str).unwrap_or("-");
            let stores = g
                .get("sourceStores")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "-".to_string());
            let detail = g.get("detail").and_then(Value::as_str).unwrap_or("-");
            out.push_str(&format!(
                "{goal}\t{outcome}\t{validated_at}\t{stores}\t{detail}\n"
            ));
        }
        render_budgets(goals, &mut out);
    }
    Ok(out)
}

/// Adds a second table if the evidence has time budgets. Without any, it must add nothing: the text of
/// older evidence is compared byte for byte.
fn render_budgets(goals: &[Value], out: &mut String) {
    let checked: Vec<(&Value, &Value)> = goals
        .iter()
        .filter_map(|goal| Some((goal, goal.get("performance")?)))
        .collect();
    if checked.is_empty() {
        return;
    }
    out.push_str(
        "\nGOAL\tBUDGET\tLATEST\tBASELINE_P95\tBASELINE_MEDIAN\tBASELINE_RUNS\tCHANGE\tLIMIT\n",
    );
    for (goal, result) in checked {
        let ms = |field: &str| result.get(field).and_then(Value::as_u64);
        let shown = |value: Option<u64>| value.map_or("-".to_string(), |ms| format!("{ms} ms"));
        // Two decimals look the same after a float went through JSON.
        let percent = |field: &str| {
            let value = result.get(field).and_then(Value::as_f64)?;
            let text = format!("{value:+.2}");
            let text = text.trim_end_matches('0').trim_end_matches('.');
            Some(format!("{text}%"))
        };
        let limits: Vec<String> = [
            ms("maxDurationMs").map(|max| format!("{max} ms")),
            percent("maxRegressionPct"),
        ]
        .into_iter()
        .flatten()
        .collect();
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            single_line(goal.get("goal").and_then(Value::as_str).unwrap_or("")),
            result.get("status").and_then(Value::as_str).unwrap_or("-"),
            shown(ms("latestDurationMs")),
            shown(ms("baselineP95Ms")),
            shown(ms("baselineMedianMs")),
            ms("baselineRuns").unwrap_or(0),
            percent("changePct").unwrap_or_else(|| "-".to_string()),
            limits.join(", "),
        ));
    }
}

#[derive(Default)]
struct ScannedReports {
    flaky_failures: Vec<GateFlakyFailure>,
    report_paths: BTreeMap<(String, String, String), String>,
}

fn scan_reports_for_build(workspace_root: &Path, build_fingerprint: &str) -> ScannedReports {
    let mut out = ScannedReports::default();
    let reports_dir = workspace_root.join(".deja/reports");
    let Ok(entries) = fs::read_dir(&reports_dir) else {
        return out;
    };
    let mut paths: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.extension().and_then(|s| s.to_str()) == Some("json")
                && p.file_name().and_then(|s| s.to_str()) != Some("latest.json")
        })
        .collect();
    paths.sort();

    for path in paths {
        let Ok(raw) = read_to_string_nofollow_bounded(&path, MAX_REPORT_SCAN_BYTES) else {
            continue;
        };
        let Ok(rep) = serde_json::from_str::<CliRunReport>(&raw) else {
            continue;
        };
        if rep.core.identity.build_fingerprint != build_fingerprint {
            continue;
        }
        let rel = workspace_relative_display(workspace_root, &path);
        if rep.core.outcome == RunOutcome::Flaky {
            let attempt1_at = rep
                .core
                .attempts
                .as_ref()
                .and_then(|a| a.first())
                .map(|a| a.ended_at.clone())
                .unwrap_or_else(|| rep.core.ended_at.clone());
            out.flaky_failures.push(GateFlakyFailure {
                goal_key: rep.core.goal_key.clone(),
                build_fingerprint: build_fingerprint.to_string(),
                at: attempt1_at.clone(),
            });
            out.report_paths.insert(
                (
                    rep.core.goal_key.clone(),
                    build_fingerprint.to_string(),
                    attempt1_at,
                ),
                rel,
            );
        } else {
            let at = rep
                .core
                .execution
                .as_ref()
                .map(|e| e.ended_at.clone())
                .unwrap_or_else(|| rep.core.ended_at.clone());
            out.report_paths.insert(
                (rep.core.goal_key.clone(), build_fingerprint.to_string(), at),
                rel,
            );
        }
    }
    out
}

/// Best-effort, fail-safe invalidation of previously verified `deja-gate-evidence` files
/// before early validation errors (`--label`, `--runtime`, `--store`, malformed config) exit.
///
/// Always runs the full [`precheck_gate_evidence_paths`] safety checks (symlink refusal,
/// `.deja/` outside `.deja/gate/` refusal, protected input path refusal, `"kind":
/// "deja-gate-evidence"` verification, and byte-exact `.txt` table match) so unrelated user
/// files are NEVER touched.
fn invalidate_prior_gate_evidence_early(
    args: &GateArgs,
    explicit_config: Option<&Path>,
    deps: &CliDeps,
) {
    let config_abs = match explicit_config {
        Some(p) if p.is_absolute() => lexical_normalize(p),
        Some(p) => lexical_normalize(&deps.cwd.join(p)),
        None => lexical_normalize(&deps.cwd.join(DEFAULT_CONFIG_PATH)),
    };
    let config_dir = config_abs
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| deps.cwd.clone());

    // Best-effort workspace root resolution: if config is readable JSON with a valid
    // `workspaceRoot`, honor it (for example when `--label` failed on a valid config pointing
    // to a sibling workspace); otherwise fall back to `config_dir` / `deps.cwd`.
    let mut forbidden_paths = vec![
        if args.goals.is_absolute() {
            lexical_normalize(&args.goals)
        } else {
            lexical_normalize(&deps.cwd.join(&args.goals))
        },
        config_abs.clone(),
    ];

    let mut candidate_ws = fs::canonicalize(&config_dir)
        .or_else(|_| fs::canonicalize(&deps.cwd))
        .unwrap_or_else(|_| lexical_normalize(&deps.cwd));
    if let Ok(raw_cfg) = read_to_string_nofollow_bounded(&config_abs, 1024 * 1024)
        && let Ok(val) = serde_json::from_str::<Value>(&raw_cfg)
        && let Some(obj) = val.as_object()
    {
        if let Some(ws_str) = obj.get("workspaceRoot").and_then(Value::as_str)
            && !ws_str.trim().is_empty()
        {
            let ws_joined = if Path::new(ws_str).is_absolute() {
                PathBuf::from(ws_str)
            } else {
                config_dir.join(ws_str)
            };
            if let Ok(canon_ws) = fs::canonicalize(&ws_joined)
                && canon_ws.is_dir()
            {
                candidate_ws = canon_ws;
            }
        }
        if let Some(manifest_str) = obj.get("manifest").and_then(Value::as_str)
            && !manifest_str.trim().is_empty()
        {
            forbidden_paths.push(lexical_normalize(&candidate_ws.join(manifest_str)));
        }
    }

    let evidence_json_path = match &args.evidence {
        Some(p) if p.is_absolute() => lexical_normalize(p),
        Some(p) => lexical_normalize(&deps.cwd.join(p)),
        None => candidate_ws.join(".deja/gate/evidence.json"),
    };
    let evidence_txt_path = sibling_evidence_txt_path(&evidence_json_path);

    if let Ok(precheck) = precheck_gate_evidence_paths(
        &candidate_ws,
        &evidence_json_path,
        &evidence_txt_path,
        &forbidden_paths,
        render_gate_table_from_json,
    ) {
        let _ = remove_verified_gate_evidence(&precheck);
    }
}

fn emit_gate_error(deps: &CliDeps, json_mode: bool, code: &str, message: &str) {
    if json_mode {
        let payload = json!({
            "error": { "code": code, "message": message }
        });
        deps.output
            .writeln_stdout(&serde_json::to_string_pretty(&payload).expect("error JSON"));
    } else {
        deps.output
            .writeln_stderr(&format!("deja gate error: {message}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn evidence() -> Value {
        json!({
            "schemaVersion": 1,
            "kind": "deja-gate-evidence",
            "verdict": "closed",
            "evaluatedAt": "2026-12-01T10:00:00.000Z",
            "label": "deadbeef",
            "runtime": "ios-27.2",
            "stores": ["sim-1", "sim-2"],
            "identity": {
                "appId": "dev.deja.app",
                "platform": "ios",
                "flowSchemaVersion": "maestro/v1",
                "buildFingerprint": "abc123",
            },
            "goals": [
                {
                    "goal": "checkout",
                    "goalKey": "checkout",
                    "outcome": "passed",
                    "validatedAt": "2026-12-01T09:00:00.000Z",
                    "flowSha256": "f1",
                    "closureSha256": null,
                    "sourceStores": ["sim-1", "sim-2"],
                },
                {
                    "goal": "login",
                    "goalKey": "login",
                    "outcome": "not-run",
                    "validatedAt": null,
                    "flowSha256": null,
                    "closureSha256": null,
                    "detail": "no validation on this build",
                    "sourceStores": [],
                },
            ],
        })
    }

    const TABLE: &str = "Déjà release gate: closed\n\
        Evaluated at: 2026-12-01T10:00:00.000Z\n\
        App: dev.deja.app (ios)\n\
        Build fingerprint: abc123\n\
        Label: deadbeef\n\
        Runtime: ios-27.2\n\
        Stores: sim-1, sim-2\n\
        \n\
        GOAL\tOUTCOME\tVALIDATED_AT\tSTORES\tDETAIL\n\
        checkout\tpassed\t2026-12-01T09:00:00.000Z\tsim-1,sim-2\t-\n\
        login\tnot-run\t-\t-\tno validation on this build\n";

    /// Older evidence is only replaced if its text is exactly what this version renders.
    #[test]
    fn evidence_without_budgets_keeps_its_exact_text_and_fields() {
        let old = evidence();
        assert_eq!(render_gate_table_from_json(&old).unwrap(), TABLE);
        let document: GateEvidenceDocument = serde_json::from_value(old.clone()).unwrap();
        assert_eq!(serde_json::to_value(document).unwrap(), old);
    }

    #[test]
    fn budgets_add_a_table_that_survives_json() {
        let mut document: GateEvidenceDocument = serde_json::from_value(evidence()).unwrap();
        let limits = crate::commands::budgets::Budgets {
            max_duration_ms: Some(5_000),
            regression_pct: Some(12.345_678_901_234_567),
        };
        let result = BudgetResult::new(Some(150), &[100, 90, 80], limits);
        document.goals[0].performance = Some(result);
        let value = serde_json::to_value(&document).unwrap();
        let text = render_gate_table_from_json(&value).unwrap();
        let expected = format!(
            "{TABLE}\nGOAL\tBUDGET\tLATEST\tBASELINE_P95\tBASELINE_MEDIAN\tBASELINE_RUNS\tCHANGE\tLIMIT\n\
             checkout\texceeded\t150 ms\t100 ms\t90 ms\t3\t+50%\t5000 ms, +12.35%\n"
        );
        assert_eq!(text, expected);
        let read: Value =
            serde_json::from_str(&serde_json::to_string_pretty(&value).unwrap()).unwrap();
        assert_eq!(render_gate_table_from_json(&read).unwrap(), text);
    }
}
