//! `deja_heal`, `deja_fix` and `deja_verify`, and the failure evidence that `deja_fix` reads.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::time::Instant;

use deja_core::{
    ArtifactKind, CacheMissReason, CacheStatus, FlowClosure, ManifestWalk, RECEIPT_OUTCOME_PASSED,
    ReceiptGoalEntry, ReceiptSubject, RunArtifact, RunOutcome, SourceDiff, VerificationReceipt,
    WalkIdentity, WalkManifest, WalkOrigin, check_owner_rules, closure_assertions,
    format_fix_markdown, format_receipt_markdown, is_receipt_text, normalize_goal, secret_floor,
};
use deja_explore::{
    ApplyContext, ApplyError, ElementChooser, FAILURES_DIR, FlowName, FlowOwner, HealLimits,
    HealReport, HealRequest, HealStatus, ModelChooser, apply_heal, check_added_forbidden_values,
    diagnose_failure, heal_flow, is_healed_closure, keep_fixed_words, load_failure, manifest_index,
    manifest_sha256, resolve_flow, stored_closure, stored_walk,
};
use deja_flow::{FlowExecutionOutcome, closure_env, validate_closure_app_id_confinement};
use deja_store::{ConsumerFlows, SqliteWalkStore, StoreError, now_iso8601};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use super::args::{
    optional_bool, optional_non_empty_string, optional_u64_in_range, parse_arguments_object,
};
use super::policy::{check_closure_forbidden_values, validate_closure_mcp_policy};
use super::reports::redact_failed_step;
use super::run::{ExecMode, ExecutionPlan, RunPlan, handle_deja_run, plan_run_execution};
use super::session::{
    WarmAcquireError, WarmSessionState, allocate_mcp_attempt_screenshots_dir,
    closure_execution_config, closure_has_take_screenshot, ensure_warm_driver_and_install,
    mcp_screenshots_dir,
};
use super::{
    ToolContext, ToolDispatchResult, build_consumer_flows, make_walk_identity, store_options,
    tool_error, tool_response, tool_response_as_is,
};
use crate::backend::McpServerConfig;
use crate::fs_safe::{
    create_confined_private_dir, parse_safe_relative_segments, read_bytes_nofollow_bounded,
    validate_remember_flow_path, verify_closure_files_nofollow, verify_no_symlink_components,
    write_private_confined,
};
use crate::redaction::RedactionContext;

const MAX_CANDIDATE_YAML_BYTES: usize = 256 * 1024;
const MAX_HEAL_CHANGED_STEPS: u64 = 50;
const MAX_VERIFY_GOALS: usize = 200;
const MAX_RECEIPT_BYTES: u64 = 16 * 1024 * 1024;
const RECEIPT_PATH: &str = ".deja/receipts/latest.json";

/// A tool that stopped: error code and message.
type Stopped = (&'static str, String);

fn invalid(message: impl Into<String>) -> Stopped {
    ("INVALID_INPUT", message.into())
}

pub(super) fn definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "deja_heal",
            "description": "Repair a flow that fails because an element or a navigation target was renamed or moved. Assertions never change, and the repair must pass a run from a clean state. Clears the app's data. Returns a diff; writes only with `apply`. Refuses failed assertions and crashes: fix the app for those.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "goal": {
                        "type": "string",
                        "description": "Goal of a remembered walk (mutually exclusive with `flow`)."
                    },
                    "flow": {
                        "type": "string",
                        "description": "Workspace-relative `.yaml` or `.yml` flow outside `.deja/` (mutually exclusive with `goal`)."
                    },
                    "candidateYaml": {
                        "type": "string",
                        "description": "Full new contents of the main flow file to check and verify, instead of searching for a repair (<= 256 KiB)."
                    },
                    "apply": {
                        "type": "boolean",
                        "description": "Write the verified repair and record it (default: false)."
                    },
                    "maxChangedSteps": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_HEAL_CHANGED_STEPS,
                        "description": "Most steps the repair may change (default: 6)."
                    }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "deja_fix",
            "description": "Explain a saved failure without a device or a model: its category, whether to change the flow or the app, a flow patch if one is safe, what to search the code for, and the next command.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "failure": {
                        "type": "string",
                        "description": "Workspace-relative failure directory or trace file inside `.deja/reports/failures/` (default: the latest failure)."
                    }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "deja_verify",
            "description": "Run required goals on the current build and return a verification receipt (JSON and Markdown), also saved to `.deja/receipts/latest.json`. `allPassed` is true only if every goal passed on its first run with the remembered flow.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "goals": {
                        "type": "array",
                        "items": { "type": "string" },
                        "minItems": 1,
                        "maxItems": MAX_VERIFY_GOALS,
                        "description": "Required goals (default: every goal of the configured manifest)."
                    }
                },
                "additionalProperties": false
            }
        }),
    ]
}

/// The server's redaction, which also hides the secret flow variables of the configuration. For what
/// quotes a flow or the screen, where such a value can have been typed.
pub(super) fn flow_redaction(config: &McpServerConfig) -> RedactionContext {
    flow_redaction_with(config, &BTreeSet::new())
}

/// [`flow_redaction`] that also hides the secret variables in `flow_env`, which a flow sets itself.
pub(super) fn flow_redaction_with(
    config: &McpServerConfig,
    flow_env: &BTreeSet<(String, String)>,
) -> RedactionContext {
    let mut hidden = config.forbidden_values.clone();
    let flow_env = flow_env.iter().map(|(name, value)| (name, value));
    hidden.extend(
        config
            .env
            .iter()
            .chain(flow_env)
            .filter_map(|(name, value)| {
                let is_secret =
                    secret_floor(name).is_some_and(|floor| value.chars().count() >= floor);
                // `${NAME}` only refers to a value.
                (is_secret && !value.starts_with("${")).then(|| value.clone())
            }),
    );
    RedactionContext::new(
        &config.canonical_workspace_root,
        config.home_dir.as_deref(),
        &hidden,
        &config.process_env,
    )
}

pub(super) fn respond(
    redaction: &RedactionContext,
    result: Result<Option<Value>, (impl AsRef<str>, String)>,
) -> ToolDispatchResult {
    match result {
        Ok(Some(payload)) => ToolDispatchResult::Response(tool_response(redaction, payload, false)),
        Ok(None) => ToolDispatchResult::Cancelled,
        Err((code, message)) => {
            ToolDispatchResult::Response(tool_error(redaction, code.as_ref(), &message))
        }
    }
}

// ---------------------------------------------------------------------------
// Failure evidence
// ---------------------------------------------------------------------------

/// Saves what `deja_fix` needs to explain a failed attempt, redacted, next to the evidence of CLI runs.
pub(super) fn save_failure_evidence(
    config: &McpServerConfig,
    redaction: &RedactionContext,
    report_rel: &str,
    attempt: u32,
    outcome: &FlowExecutionOutcome,
    duration_ms: u64,
) -> Vec<RunArtifact> {
    let run = Path::new(report_rel)
        .file_stem()
        .unwrap_or_default()
        .to_string_lossy();
    let step = outcome.failed_step.as_ref();
    let visible_context = step.and_then(|step| step.visible_context.as_ref());
    let files = [
        (
            ArtifactKind::FailureHierarchy,
            "hierarchy",
            json!({
                "schemaVersion": 1,
                "attempt": attempt,
                "hierarchy": outcome.last_hierarchy,
                "visibleContext": visible_context,
            }),
        ),
        (
            ArtifactKind::FailureTrace,
            "trace",
            json!({
                "schemaVersion": 1,
                "attempt": attempt,
                "failedStep": step.map(|step| redact_failed_step(redaction, &step.to_report())),
                "command": step.map(|step| step.command.as_str()),
                "failureCategory": outcome.failure.as_ref().map(|failure| failure.category),
                "errorCode": step.map(|step| step.kind),
                "errorMessage": step.map(|step| step.message.as_str()),
                "visibleContext": visible_context,
                "durationMs": duration_ms,
                // Not next to this directory if the server uses a store of its own.
                "reportPath": report_rel,
            }),
        ),
    ];
    let root = &config.canonical_workspace_root;
    let mut artifacts = Vec::new();
    for (kind, name, value) in files {
        let path = format!("{FAILURES_DIR}/{run}/failure-attempt-{attempt}-{name}.json");
        let text = serde_json::to_string_pretty(&redaction.redact_json(&value))
            .expect("JSON values serialize");
        match write_private_confined(root, &root.join(&path), text.as_bytes()) {
            Ok(()) => artifacts.push(RunArtifact {
                kind,
                path,
                sha256: None,
                unavailable: false,
                attempt: Some(attempt),
            }),
            Err(err) => tracing::warn!(error = %err, "could not save failure evidence"),
        }
    }
    artifacts
}

// ---------------------------------------------------------------------------
// deja_fix
// ---------------------------------------------------------------------------

pub(super) fn handle_fix(ctx: &ToolContext, raw_args: &Value) -> ToolDispatchResult {
    let redaction = flow_redaction(&ctx.config);
    respond(&redaction, fix(ctx, raw_args, &redaction).map(Some))
}

fn fix(
    ctx: &ToolContext,
    raw_args: &Value,
    redaction: &RedactionContext,
) -> Result<Value, Stopped> {
    let map = parse_arguments_object(raw_args, &["failure"]).map_err(invalid)?;
    let failure = optional_non_empty_string(map, "failure").map_err(invalid)?;
    let root = &ctx.config.canonical_workspace_root;
    let missing = |message: String| ("NO_FAILURE_EVIDENCE", message);

    let relative = failure.as_deref().unwrap_or(FAILURES_DIR);
    let segments =
        parse_safe_relative_segments(relative).map_err(|message| ("PATH_CONFINEMENT", message))?;
    let allowed: Vec<&str> = FAILURES_DIR.split('/').collect();
    if !segments.iter().map(String::as_str).take(3).eq(allowed)
        || (failure.is_some() && segments.len() < 4)
    {
        return Err((
            "PATH_CONFINEMENT",
            format!("`failure` must be inside `{FAILURES_DIR}/`"),
        ));
    }
    let path = verify_no_symlink_components(root, &segments).map_err(|err| match err.kind() {
        ErrorKind::NotFound => missing(format!("no failure evidence found at {relative}")),
        _ => ("PATH_CONFINEMENT", format!("`{relative}`: {err}")),
    })?;
    let path = failure.is_some().then_some(path);
    let bundle = load_failure(root, path.as_deref()).map_err(|err| missing(err.to_string()))?;
    let packet = diagnose_failure(root, &bundle, &|value| redaction.redact_json(value));
    Ok(json!({ "packet": packet, "markdown": format_fix_markdown(&packet) }))
}

// ---------------------------------------------------------------------------
// deja_heal
// ---------------------------------------------------------------------------

struct HealArgs {
    goal: Option<String>,
    flow: Option<String>,
    candidate_yaml: Option<String>,
    apply: bool,
    limits: HealLimits,
}

impl HealArgs {
    fn parse(raw_args: &Value) -> Result<Self, String> {
        let allowed = ["goal", "flow", "candidateYaml", "apply", "maxChangedSteps"];
        let map = parse_arguments_object(raw_args, &allowed)?;
        let goal = optional_non_empty_string(map, "goal")?;
        let flow = optional_non_empty_string(map, "flow")?;
        if goal.is_some() == flow.is_some() {
            return Err("give either `goal` or `flow`".to_string());
        }
        let candidate_yaml = optional_non_empty_string(map, "candidateYaml")?;
        if candidate_yaml
            .as_ref()
            .is_some_and(|yaml| yaml.len() > MAX_CANDIDATE_YAML_BYTES)
        {
            return Err(format!(
                "`candidateYaml` must not exceed {MAX_CANDIDATE_YAML_BYTES} bytes"
            ));
        }
        let mut limits = HealLimits::default();
        if let Some(max) = optional_u64_in_range(map, "maxChangedSteps", 1, MAX_HEAL_CHANGED_STEPS)?
        {
            limits.max_changed_steps = max as usize;
        }
        Ok(Self {
            goal,
            flow,
            candidate_yaml,
            apply: optional_bool(map, "apply", false)?,
            limits,
        })
    }
}

/// Every key that the result of `deja_heal` can have. A secret can be equal to one, and tools read them.
const HEAL_KEYS: &[&str] = &[
    "affectedFiles",
    "after",
    "applied",
    "assertionsExecuted",
    "assertionsSha256",
    "attemptId",
    "autoCommit",
    "before",
    "category",
    "changedSteps",
    "cleanState",
    "closureSha256",
    "confidence",
    "contents",
    "detail",
    "diff",
    "durationMs",
    "flowPath",
    "goal",
    "id",
    "kind",
    "line",
    "modelCalls",
    "notes",
    "passed",
    "patchPath",
    "path",
    "recorded",
    "replacements",
    "role",
    "runs",
    "schemaVersion",
    "score",
    "source",
    "status",
    "text",
    "uniqueId",
    "uniqueText",
    "verification",
    "warning",
    "writtenFiles",
];

pub(super) async fn handle_heal(
    ctx: &ToolContext,
    raw_args: Value,
    cancel: &CancellationToken,
) -> ToolDispatchResult {
    let mut redaction = flow_redaction(&ctx.config);
    let args = match HealArgs::parse(&raw_args) {
        Ok(args) => args,
        Err(message) => return respond(&redaction, Err(invalid(message))),
    };
    let mut session = tokio::select! {
        biased;
        () = cancel.cancelled() => return ToolDispatchResult::Cancelled,
        guard = ctx.exec_mutex.lock() => guard,
    };
    let result = match SqliteWalkStore::open_writable(store_options(&ctx.config)) {
        Ok(store) => {
            let result = heal(ctx, &args, &mut redaction, &store, &mut session, cancel).await;
            store.close();
            result
        }
        Err(err) => Err((err.code(), err.to_string())),
    };
    if cancel.is_cancelled() {
        session.teardown_driver().await;
    }
    session.release_daemon_lease_if_any().await;
    match result {
        Ok(Some((report, payload))) => {
            let mut shown = redaction.redact_json_keeping_keys(&payload, HEAL_KEYS);
            keep_fixed_words(&report, &mut shown);
            ToolDispatchResult::Response(tool_response_as_is(shown, false))
        }
        Ok(None) => ToolDispatchResult::Cancelled,
        Err(stopped) => respond(&redaction, Err(stopped)),
    }
}

/// The rules that every flow run over MCP follows.
fn check_policy(
    config: &McpServerConfig,
    closure: &FlowClosure,
    owner: &FlowOwner,
    has_manifest: bool,
) -> Result<(), Stopped> {
    validate_closure_app_id_confinement(closure, &config.app_id, &config.env)
        .map_err(|message| ("APP_ID_CONFINEMENT", message))?;
    validate_closure_mcp_policy(
        closure,
        &config.platform,
        &config.app_id,
        &mcp_screenshots_dir(config),
        &config.canonical_workspace_root,
        &config.env,
    )?;
    if has_manifest {
        check_closure_forbidden_values(closure, &config.forbidden_values)
            .map_err(|message| ("FORBIDDEN_SECRET", message))?;
    }
    if let FlowOwner::Manifest(entry) = owner {
        closure_assertions(closure)
            .and_then(|assertions| {
                check_owner_rules(entry.owner_rules.as_ref(), &assertions, Some(closure))
            })
            .map_err(|err| ("OWNER_RULES", err.to_string()))?;
    }
    Ok(())
}

/// The report and the answer with it, or `None` if the heal was cancelled. Adds the secrets of the flow to
/// `redaction` as soon as the flow is known.
async fn heal(
    ctx: &ToolContext,
    args: &HealArgs,
    redaction: &mut RedactionContext,
    store: &SqliteWalkStore,
    session: &mut WarmSessionState,
    cancel: &CancellationToken,
) -> Result<Option<(HealReport, Value)>, Stopped> {
    let config = &ctx.config;
    let root = &config.canonical_workspace_root;
    let store_error = |err: StoreError| (err.code(), err.to_string());
    let timeout_ms = config.verification_timeout_ms;
    config.driver_context_requiring_build(timeout_ms, None)?;
    let build_path = config.build_path.as_ref().expect("validated build_path");

    let consumer = build_consumer_flows(config).map_err(|message| ("INVALID_MANIFEST", message))?;
    let flow_path = match args.flow {
        Some(ref flow) => Some(validate_remember_flow_path(root, flow)?.0),
        None => None,
    };
    let (name, goal) = match (&flow_path, &args.goal) {
        (Some(path), _) => (FlowName::File(path), "heal"),
        (None, goal) => {
            let goal = goal.as_deref().unwrap_or_default();
            (FlowName::Goal(goal), goal)
        }
    };
    let goal = normalize_goal(goal).map_err(|err| invalid(err.to_string()))?;
    let fingerprint = session
        .fingerprint_build(root, build_path, &config.platform)
        .map_err(|err| ("FINGERPRINT_ERROR", err.to_string()))?;
    let identity = make_walk_identity(config, &goal, fingerprint.clone());
    let flow =
        resolve_flow(root, name, &identity, Some(store), consumer.as_ref()).map_err(store_error)?;
    // From here on, texts can quote the flow, which can set variables of its own.
    let flow_env = closure_env(&flow.closure, &config.env, &BTreeMap::new());
    *redaction = flow_redaction_with(config, &flow_env);
    let redaction = &*redaction;
    verify_closure_files_nofollow(root, &flow.closure)
        .map_err(|message| ("PATH_CONFINEMENT", message))?;
    check_policy(config, &flow.closure, &flow.owner, consumer.is_some())?;
    let chooser = match args.candidate_yaml {
        Some(_) => None,
        None => ModelChooser::from_env(&config.process_env)
            .map_err(|message| ("CONFIG_ERROR", message))?,
    };

    let driver_ctx =
        config.driver_context_requiring_build(timeout_ms, Some(fingerprint.clone()))?;
    let runtime = match ctx.factory.resolve_runtime(&driver_ctx, cancel).await {
        Ok(runtime) => runtime,
        Err(_) if cancel.is_cancelled() => return Ok(None),
        Err(err) => return Err(("DRIVER_ERROR", err.to_string())),
    };
    let factory = ctx.factory.as_ref();
    let fingerprint = Some(fingerprint.as_str());
    match ensure_warm_driver_and_install(
        session,
        factory,
        &driver_ctx,
        &runtime,
        fingerprint,
        cancel,
    )
    .await
    {
        Ok(_) => {}
        Err(WarmAcquireError::Cancelled) => return Ok(None),
        Err(WarmAcquireError::Driver(message)) => return Err(("DRIVER_ATTACH_FAILED", message)),
    }

    let execution = |closure: &FlowClosure| {
        let screenshots = allocate_mcp_attempt_screenshots_dir(config);
        if closure_has_take_screenshot(closure)
            && let Err(err) = create_confined_private_dir(root, &screenshots)
        {
            // The screenshot step will fail and say so.
            tracing::warn!(error = %err, "could not create the screenshot directory");
        }
        closure_execution_config(config, closure, timeout_ms, screenshots, redaction)
    };
    let policy = |closure: &FlowClosure| {
        // A plain flow may already hold a configured value. A repair must not add another one.
        check_added_forbidden_values(&flow.closure, closure, &config.forbidden_values)?;
        check_policy(config, closure, &flow.owner, consumer.is_some())
            .map_err(|(_, message)| message)
    };
    let report = heal_flow(
        &HealRequest {
            driver: session.driver.as_deref().expect("warm driver present"),
            app_id: &config.app_id,
            closure: &flow.closure,
            config: &execution,
            policy: &policy,
            limits: args.limits,
            candidate_yaml: args.candidate_yaml.as_deref(),
            may_clear_state: true,
            chooser: chooser.as_ref().map(|c| c as &dyn ElementChooser),
            ocr: None,
        },
        cancel,
    )
    .await;
    if cancel.is_cancelled() {
        return Ok(None);
    }

    let mut payload = serde_json::to_value(&report).expect("heal report serializes");
    payload["goal"] = json!(flow.goal);
    payload["flowPath"] = json!(flow.flow_path);
    payload["applied"] = Value::Null;
    if args.apply
        && report.status == HealStatus::Healed
        && let (Some(patch), Some(diff)) = (&report.patch, &report.diff)
    {
        let diff = SourceDiff {
            contents: redaction.redact_str(&diff.contents),
            ..diff.clone()
        };
        let context = ApplyContext {
            workspace_root: root,
            identity: &identity,
            runtime: runtime.as_deref(),
            store: Some(store),
            consumer: consumer.as_ref(),
            duration_ms: report.verification.as_ref().map_or(0, |v| v.duration_ms),
        };
        let applied = apply_heal(&context, &flow, patch, &diff).map_err(|err| match err {
            ApplyError::Store(err) => store_error(err),
            err => ("APPLY_FAILED", err.to_string()),
        })?;
        payload["applied"] = json!(applied);
    }
    Ok(Some((report, payload)))
}

// ---------------------------------------------------------------------------
// deja_verify
// ---------------------------------------------------------------------------

/// What a receipt says about one run of [`handle_deja_run`].
#[derive(Default)]
pub(super) struct VerifiedRun {
    pub(super) build_fingerprint: String,
    pub(super) runtime: Option<String>,
    /// `closureSha256` and `assertionsSha256` of the flow that ran.
    pub(super) hashes: Option<(String, String)>,
    pub(super) attempts: u32,
}

/// Plans a run of the remembered flow on the current build, and refuses a flow that is not that one.
pub(super) fn plan_verification(
    config: &McpServerConfig,
    consumer: Option<&ConsumerFlows>,
    store: &SqliteWalkStore,
    identity: &WalkIdentity,
    runtime: Option<&str>,
) -> Result<RunPlan, StoreError> {
    let refuse = |miss_reason, outcome, detail, yaml_path| RunPlan::Refuse {
        cache_status: CacheStatus::Miss,
        miss_reason,
        outcome,
        detail,
        yaml_path,
    };
    if consumer.is_some() {
        let plan = plan_run_execution(config, consumer, store, identity, runtime, true)?;
        return Ok(match plan {
            // A pass would write the new hash to the manifest, and a receipt must not bless a flow that
            // nobody has reviewed.
            RunPlan::Execute(plan) if !plan.closure_matches_manifest => refuse(
                CacheMissReason::FlowChanged,
                RunOutcome::FlowChanged,
                format!(
                    "{} no longer matches the manifest; call `deja_run` with `verify` for this goal first",
                    plan.display_flow_path
                ),
                Some(plan.display_flow_path),
            ),
            plan => plan,
        });
    }
    let Some(walk) = stored_walk(store, identity)? else {
        return Ok(refuse(
            CacheMissReason::NotFound,
            RunOutcome::NotValidated,
            format!("no remembered walk found for {:?}", identity.goal),
            None,
        ));
    };
    let closure = match stored_closure(&config.canonical_workspace_root, &walk) {
        Ok(closure) => closure,
        Err(err) => {
            return Ok(refuse(
                CacheMissReason::FlowChanged,
                RunOutcome::FlowChanged,
                err.to_string(),
                Some(walk.flow_path),
            ));
        }
    };
    Ok(RunPlan::Execute(Box::new(ExecutionPlan {
        flow_abs_path: config.canonical_workspace_root.join(&walk.flow_path),
        display_flow_path: walk.flow_path.clone(),
        closure,
        cache_status: CacheStatus::NotChecked,
        miss_reason: None,
        validation_origin: Some(WalkOrigin::Verify),
        closure_matches_manifest: false,
        new_build_replay: None,
        mode: ExecMode::ClassicVerify {
            walk: Box::new(walk),
        },
    })))
}

pub(super) async fn handle_verify(
    ctx: &ToolContext,
    raw_args: &Value,
    cancel: &CancellationToken,
) -> ToolDispatchResult {
    let redaction = flow_redaction(&ctx.config);
    respond(&redaction, verify(ctx, raw_args, &redaction, cancel).await)
}

fn required_goals(
    config: &McpServerConfig,
    consumer: Option<&ConsumerFlows>,
    raw_args: &Value,
) -> Result<Vec<String>, Stopped> {
    let map = parse_arguments_object(raw_args, &["goals"]).map_err(invalid)?;
    let named: Vec<String> = match map.get("goals") {
        Some(Value::Array(goals)) => goals
            .iter()
            .map(|goal| goal.as_str().map(str::to_string))
            .collect::<Option<_>>()
            .ok_or_else(|| invalid("`goals` must be an array of strings"))?,
        Some(_) => return Err(invalid("`goals` must be an array of strings")),
        None => {
            let consumer = consumer.ok_or_else(|| {
                invalid("give `goals`; without them, `manifest` must be set in deja.config.json")
            })?;
            let manifest = consumer
                .load()
                .map_err(|err| (err.code(), err.to_string()))?;
            let is_target = |walk: &ManifestWalk| {
                walk.app_id == config.app_id
                    && walk.platform == config.platform
                    && Some(walk.adapter.as_str()) == config.adapter.as_deref()
                    && walk.browser == config.browser
            };
            let walks = manifest.walks.into_iter().filter(is_target);
            walks.map(|walk| walk.goal).collect()
        }
    };
    let mut goals = BTreeMap::new();
    for goal in named {
        let goal = normalize_goal(&goal).map_err(|err| invalid(err.to_string()))?;
        goals.entry(goal.key).or_insert(goal.text);
    }
    if goals.is_empty() {
        return Err(invalid("there are no goals to verify"));
    }
    if goals.len() > MAX_VERIFY_GOALS {
        return Err(invalid(format!(
            "at most {MAX_VERIFY_GOALS} goals can be verified in one call"
        )));
    }
    Ok(goals.into_values().collect())
}

/// `None` if the verification was cancelled.
async fn verify(
    ctx: &ToolContext,
    raw_args: &Value,
    redaction: &RedactionContext,
    cancel: &CancellationToken,
) -> Result<Option<Value>, Stopped> {
    let config = &ctx.config;
    let root = &config.canonical_workspace_root;
    let consumer = build_consumer_flows(config).map_err(|message| ("INVALID_MANIFEST", message))?;
    let goals = required_goals(config, consumer.as_ref(), raw_args)?;
    config.driver_context_requiring_build(config.verification_timeout_ms, None)?;
    let manifest_hash = || match consumer {
        Some(ref consumer) => manifest_sha256(consumer).map_err(|err| {
            (
                "INVALID_MANIFEST",
                format!("cannot read the manifest: {err}"),
            )
        }),
        None => Ok(None),
    };
    // The digest and the positions of the goals come from the same bytes.
    let snapshot = consumer.as_ref().map(ConsumerFlows::snapshot).transpose();
    let snapshot = snapshot.map_err(|err| (err.code(), err.to_string()))?;
    let (walks, manifest) = snapshot.map(|s| (s.manifest, s.sha256)).unzip();
    let manifest = manifest.flatten();

    // An old receipt must not outlive a verification that does not finish.
    let receipt_path = root.join(RECEIPT_PATH);
    let segments: Vec<String> = RECEIPT_PATH.split('/').map(str::to_string).collect();
    match verify_no_symlink_components(root, &segments) {
        Ok(path) => {
            let is_receipt = read_bytes_nofollow_bounded(&path, MAX_RECEIPT_BYTES, false)
                .is_ok_and(|bytes| is_receipt_text(&String::from_utf8_lossy(&bytes)));
            if !is_receipt {
                return Err((
                    "OUTPUT_ERROR",
                    format!(
                        "`{RECEIPT_PATH}` is not a receipt, so it is not replaced; move it away first"
                    ),
                ));
            }
            fs::remove_file(path).map_err(|err| ("OUTPUT_ERROR", err.to_string()))?;
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(("PATH_CONFINEMENT", format!("`{RECEIPT_PATH}`: {err}"))),
    }

    let mut build: Option<(String, Option<String>)> = None;
    let mut entries = Vec::with_capacity(goals.len());
    let mut failures = Vec::new();
    for goal in &goals {
        let mut run = VerifiedRun::default();
        let started = Instant::now();
        let args = json!({ "goal": goal });
        let response = match handle_deja_run(ctx, args, cancel, Some(&mut run)).await {
            ToolDispatchResult::Response(response) => response,
            ToolDispatchResult::Cancelled => return Ok(None),
        };
        let result = &response["structuredContent"];
        if response["isError"] == true {
            let text = |key: &str| result[key].as_str().unwrap_or("unknown").to_string();
            return Err((
                "VERIFICATION_ERROR",
                format!("{goal}: {} ({})", text("message"), text("code")),
            ));
        }
        let ran_on = (run.build_fingerprint, run.runtime);
        if *build.get_or_insert_with(|| ran_on.clone()) != ran_on {
            return Err((
                "BUILD_CHANGED",
                "the build or the device changed during the verification; no receipt was written"
                    .to_string(),
            ));
        }
        let (closure, assertions) = run.hashes.unzip();
        let passed = result["passed"] == true;
        if !passed {
            failures.push(json!({
                "goal": goal,
                "outcome": result["outcome"],
                "errors": result["errors"],
                "reportPath": result["reportPath"],
            }));
        }
        let shown = redaction.redact_str(goal);
        let goal_redacted = shown != *goal;
        let index = |walks: &WalkManifest| {
            let goal = normalize_goal(goal).ok()?;
            let identity = make_walk_identity(config, &goal, String::new());
            manifest_index(walks, &goal.text, &identity)
        };
        entries.push(ReceiptGoalEntry {
            goal_redacted,
            manifest_index: walks.as_ref().filter(|_| goal_redacted).and_then(index),
            goal: shown,
            outcome: if passed {
                RECEIPT_OUTCOME_PASSED.to_string()
            } else {
                result["outcome"].as_str().unwrap_or("failed").to_string()
            },
            healed: is_healed(config, goal, closure.as_deref())?,
            closure_sha256: closure,
            assertions_sha256: assertions,
            duration_ms: started.elapsed().as_millis() as u64,
            attempts: run.attempts,
        });
    }
    if manifest_hash()? != manifest {
        return Err((
            "MANIFEST_CHANGED",
            "the walk manifest changed during the verification; no receipt was written".to_string(),
        ));
    }

    let (build_fingerprint, runtime) = build.expect("at least one goal ran");
    let subject = ReceiptSubject {
        app_id: redaction.redact_str(&config.app_id),
        platform: config.platform.clone(),
        adapter: config.adapter.clone(),
        browser: config.browser.clone(),
        runtime,
        build_fingerprint,
        manifest_sha256: manifest,
        generated_at: now_iso8601(),
    };
    let receipt = VerificationReceipt::seal(subject, entries)
        .map_err(|err| ("INVALID_RECEIPT", err.to_string()))?;
    let mut text = serde_json::to_string_pretty(&receipt).expect("receipt serializes");
    text.push('\n');
    write_private_confined(root, &receipt_path, text.as_bytes())
        .map_err(|err| ("OUTPUT_ERROR", format!("cannot write the receipt: {err}")))?;
    Ok(Some(json!({
        "receipt": receipt,
        "markdown": format_receipt_markdown(&receipt),
        "receiptPath": RECEIPT_PATH,
        "failures": failures,
    })))
}

fn is_healed(
    config: &McpServerConfig,
    goal: &str,
    closure_sha256: Option<&str>,
) -> Result<bool, Stopped> {
    let Some(closure_sha256) = closure_sha256 else {
        return Ok(false);
    };
    let store_error = |err: StoreError| (err.code(), err.to_string());
    let store = SqliteWalkStore::open_readonly(store_options(config)).map_err(store_error)?;
    let goal = normalize_goal(goal).map_err(|err| invalid(err.to_string()))?;
    let identity = make_walk_identity(config, &goal, String::new());
    let walk = stored_walk(&store, &identity).map_err(store_error)?;
    store.close();
    let repairs = walk.and_then(|walk| walk.repair_history);
    Ok(is_healed_closure(repairs.as_deref(), closure_sha256))
}
