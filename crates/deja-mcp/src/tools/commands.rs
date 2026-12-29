//! `deja_test`, `deja_shots`, `deja_stats` and `deja_gate`: Déjà commands that the composition root runs.
//! This checks what a client may ask for, and shortens the reports.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use deja_core::audit::{AuditCategories, AuditCategory};
use deja_core::{FlowClosure, assertions_sha256, collect_flow_closure, normalize_goal};
use deja_flow::{
    DEFAULT_MAX_ROWS, DataRow, FlowFrontmatter, Suite, SuiteOptions, TagFilter,
    WorkspaceConfigError, closure_env_for_each, run_overrides,
    validate_closure_app_id_confinement_with_overrides,
    validate_workspace_hooks_app_id_confinement, workspace_hooks_env,
};
use deja_store::validate_store_id;
use serde_json::{Map, Value, json};
use tokio_util::sync::CancellationToken;

use super::agent::{flow_redaction_with, respond};
use super::args::{
    optional_bool, optional_non_empty_string, optional_number_up_to, optional_strings,
    optional_u64_in_range, parse_arguments_object, require_non_empty_string,
};
use super::policy::{
    check_closure_forbidden_values, validate_closure_mcp_policy_with_overrides,
    verify_unchanged_closure,
};
use super::session::mcp_screenshots_dir;
use super::{ToolContext, ToolDispatchResult};
use crate::backend::{
    McpApprovedSuite, McpCommand, McpCommandError, McpCommandReport, McpGateCommand,
    McpServerConfig, McpShotsCommand, McpStatsCommand, McpTestCommand,
};
use crate::fs_safe::{
    open_read_nofollow_regular, parse_safe_relative_segments, verify_closure_files_nofollow,
    verify_no_symlink_components, workspace_relative_display,
};
use crate::redaction::RedactionContext;

const MAX_TAGS: usize = 50;
const MAX_ENV: usize = 100;
const MAX_ENV_VALUE_BYTES: usize = 64 * 1024;
const MAX_SHARDS: u64 = 64;
const MAX_SHOTS_FLOWS: usize = 50;
const MAX_GATE_GOALS: usize = 500;
const MAX_GATE_STORES: usize = 50;
const MAX_STATS_DAYS: u64 = 36_500;
const MAX_STATS_LIMIT: u64 = 100;
const MAX_BUDGET_PCT: f64 = 100_000.0;
const THEMES: [&str; 2] = ["light", "dark"];

/// A tool that stopped: error code, which can come from the command, and message.
type Stopped = (Cow<'static, str>, String);

fn invalid(message: impl Into<String>) -> Stopped {
    ("INVALID_INPUT".into(), message.into())
}

pub(super) fn definitions() -> Vec<Value> {
    let audits: Vec<&str> = AuditCategory::ALL.iter().map(|a| a.as_str()).collect();
    vec![
        json!({
            "name": "deja_test",
            "description": "Run a maestro/v1 flow file or suite directory of the workspace on the server's device, without remembering anything. Returns counts, and for every flow the outcome, failure class, failed step, and paths of its report and trace.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Workspace-relative flow file or suite directory outside `.deja/`."
                    },
                    "tags": {
                        "type": "array",
                        "items": { "type": "string" },
                        "minItems": 1,
                        "maxItems": MAX_TAGS,
                        "description": "Only flows with one of these tags."
                    },
                    "excludeTags": {
                        "type": "array",
                        "items": { "type": "string" },
                        "minItems": 1,
                        "maxItems": MAX_TAGS,
                        "description": "Skip flows with one of these tags."
                    },
                    "env": {
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "maxProperties": MAX_ENV,
                        "description": "Flow variables, which win over every `env` in files. Values with secret-like names are hidden in the answer."
                    },
                    "shards": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_SHARDS,
                        "description": "Devices to run on in parallel. The server drives one device, so more than 1 is refused; use `deja test --shards` for that."
                    },
                    "rerunFailed": {
                        "type": "boolean",
                        "description": "Rerun a failed flow once to detect flakiness (default: false)."
                    },
                    "audit": {
                        "type": "array",
                        "items": { "type": "string", "enum": audits },
                        "minItems": 1,
                        "maxItems": AuditCategory::ALL.len(),
                        "description": "Also check the captured screens and timings. Findings never fail a flow."
                    },
                    "trace": {
                        "type": "boolean",
                        "description": "Save an HTML trace of every flow in `.deja/reports/traces/` (default: false)."
                    }
                },
                "required": ["path"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "deja_shots",
            "description": "Run flows and save their screenshots with a contact sheet in `.deja/shots/`, and optionally compare them with the screenshots of an earlier run. Returns the status and the difference of every screenshot.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "flows": {
                        "type": "array",
                        "items": { "type": "string" },
                        "minItems": 1,
                        "maxItems": MAX_SHOTS_FLOWS,
                        "description": "Workspace-relative flow files or suite directories outside `.deja/`."
                    },
                    "themes": {
                        "type": "array",
                        "items": { "type": "string", "enum": THEMES },
                        "minItems": 1,
                        "maxItems": THEMES.len(),
                        "description": "Run every flow once per theme."
                    },
                    "baseline": {
                        "type": "string",
                        "description": "Workspace-relative directory with the screenshots of an earlier `deja shots`, other than `.deja/shots`."
                    },
                    "threshold": {
                        "type": "number",
                        "minimum": 0,
                        "maximum": 100,
                        "description": "With `baseline`: percent of the pixels of a screenshot that may differ (default: 0)."
                    }
                },
                "required": ["flows"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "deja_stats",
            "description": "Pass and flake rates, median (p50) and p95 durations, and the steps that fail most, from the runs in the server's store. Needs no device. With a budget, also says whether the latest passed run of each goal keeps it.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "goal": {
                        "type": "string",
                        "description": "Only this goal, or this flow path for runs of `deja test`."
                    },
                    "days": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_STATS_DAYS,
                        "description": "Only runs from the last N days (default: 30)."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_STATS_LIMIT,
                        "description": "Most failing steps to return (default: 10)."
                    },
                    "budgetMs": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Longest time the latest passed run of a goal may take."
                    },
                    "budgetRegressionPct": {
                        "type": "number",
                        "minimum": 0,
                        "maximum": MAX_BUDGET_PCT,
                        "description": "How many percent longer than the p95 of the passed runs before it the latest passed run may take."
                    }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "deja_gate",
            "description": "Check whether every required goal has passed on the current build, like `deja gate` in CI, from the local stores. Needs no device, runs nothing, and writes no evidence file. Returns the verdict and the goals that are missing or failing.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "goals": {
                        "type": "array",
                        "items": { "type": "string" },
                        "minItems": 1,
                        "maxItems": MAX_GATE_GOALS,
                        "description": "Required goals (default: every goal of the configured manifest)."
                    },
                    "requiredTags": {
                        "type": "array",
                        "items": { "type": "string" },
                        "minItems": 1,
                        "maxItems": MAX_TAGS,
                        "description": "Only require manifest goals whose flow has one of these tags (mutually exclusive with `goals`)."
                    },
                    "stores": {
                        "type": "array",
                        "items": { "type": "string" },
                        "minItems": 1,
                        "maxItems": MAX_GATE_STORES,
                        "description": "Read-only: store ids to combine, as for device shards (default: the server's store)."
                    },
                    "runtime": {
                        "type": "string",
                        "description": "Only count runs on this runtime, for example `ios-27.2`."
                    }
                },
                "additionalProperties": false
            }
        }),
    ]
}

/// Runs `command`, or returns `None` if the request was cancelled.
async fn run_command(
    ctx: &ToolContext,
    command: McpCommand,
    cancel: &CancellationToken,
) -> Result<Option<McpCommandReport>, Stopped> {
    let result = ctx.config.commands.run(command, cancel).await;
    if cancel.is_cancelled() {
        return Ok(None);
    }
    result
        .map(Some)
        .map_err(|McpCommandError { code, message }| (code.into(), message))
}

/// [`run_command`] for a command that only reads, so that nothing has to wait for it to end.
async fn run_reading_command(
    ctx: &ToolContext,
    command: McpCommand,
    cancel: &CancellationToken,
) -> Result<Option<McpCommandReport>, Stopped> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Ok(None),
        result = run_command(ctx, command, cancel) => result,
    }
}

// ---------------------------------------------------------------------------
// Flows of the workspace
// ---------------------------------------------------------------------------

/// A flow as it was when it was checked.
struct CheckedFlow {
    path: PathBuf,
    closure_sha256: String,
    assertions_sha256: String,
}

/// What a command does with the `data` or `matrix` of a flow.
#[derive(Clone, Copy)]
enum Rows {
    /// Runs the flow once for each row, and never without one.
    Run,
    /// Runs the flow once, without a row.
    Ignored,
}

/// Checks flows before a command runs them, by the same rules as `deja_remember`.
struct FlowChecker<'a> {
    config: &'a McpServerConfig,
    /// Variables of the request, which win over all others.
    overrides: &'a BTreeMap<String, String>,
    /// Every variable the flows can see, for `redaction`.
    env: BTreeSet<(String, String)>,
    redaction: RedactionContext,
    flows: Vec<CheckedFlow>,
}

impl<'a> FlowChecker<'a> {
    fn new(config: &'a McpServerConfig, overrides: &'a BTreeMap<String, String>) -> Self {
        let mut checker = Self {
            config,
            overrides,
            env: BTreeSet::new(),
            redaction: flow_redaction_with(config, &BTreeSet::new()),
            flows: Vec::new(),
        };
        checker.learn(overrides.clone());
        checker
    }

    /// Hides the secrets in `env` from here on.
    fn learn(&mut self, env: impl IntoIterator<Item = (String, String)>) {
        self.env.extend(env);
        self.redaction = flow_redaction_with(self.config, &self.env);
    }

    /// Checks the flow file or suite directory `relative`, and returns the clean path and what may run.
    fn check(
        &mut self,
        relative: &str,
        tags: &TagFilter,
        rows: Rows,
    ) -> Result<(String, McpApprovedSuite), Stopped> {
        let root = &self.config.canonical_workspace_root;
        let (path, relative) = existing_path(root, relative)?;
        let mut suite = Suite::discover(&SuiteOptions {
            workspace_root: root,
            path: &path,
            config_file: None,
        })
        .map_err(suite_error)?;
        self.learn(suite.config.env.clone());
        if let Some(config) = &suite.config_path {
            check_plain_file(root, config)?;
        }
        suite.select(tags).map_err(suite_error)?;

        // The project's own variables win over the suite's.
        let mut base_env = suite.config.env.clone();
        base_env.extend(self.config.env.clone());
        let confinement = |message| ("APP_ID_CONFINEMENT".into(), message);
        let screenshots = mcp_screenshots_dir(self.config);
        let app_id = &self.config.app_id;
        if let Some(hooks) = &suite.hooks {
            self.learn(workspace_hooks_env(hooks, &base_env, [self.overrides]));
            verify_closure_files_nofollow(root, &hooks.closure)
                .map_err(|message| ("PATH_CONFINEMENT".into(), message))?;
        }
        let mut approved = McpApprovedSuite {
            hooks_sha256: suite
                .hooks
                .as_ref()
                .map(|hooks| hooks.closure.sha256.clone()),
            ..McpApprovedSuite::default()
        };
        let mut hooks_checked_without_row = false;
        for flow in &suite.flows {
            let closure = collect_flow_closure(root, &flow.path)
                .map_err(|err| ("CLOSURE_ERROR".into(), err.to_string()))?;
            let runs = match rows {
                Rows::Run => self.run_overrides(&closure)?,
                Rows::Ignored => vec![self.overrides.clone()],
            };
            self.learn(closure_env_for_each(&closure, &base_env, &runs));
            verify_closure_files_nofollow(root, &closure)
                .map_err(|message| ("PATH_CONFINEMENT".into(), message))?;
            if let Some(hooks) = &suite.hooks {
                self.learn(workspace_hooks_env(hooks, &base_env, &runs));
            }
            let mut hook_runs =
                hook_runs_to_check(&runs, self.overrides, &mut hooks_checked_without_row);
            for overrides in &runs {
                // The hooks see the variables of the run.
                if let Some(hooks) = &suite.hooks
                    && hook_runs.remove(overrides)
                {
                    validate_workspace_hooks_app_id_confinement(
                        hooks, app_id, &base_env, overrides,
                    )
                    .map_err(confinement)?;
                    validate_closure_mcp_policy_with_overrides(
                        &hooks.closure,
                        Some(&hooks.flow),
                        &self.config.platform,
                        app_id,
                        &screenshots,
                        root,
                        &base_env,
                        overrides,
                    )
                    .map_err(|(code, message)| (code.into(), message))?;
                }
                validate_closure_app_id_confinement_with_overrides(
                    &closure, app_id, &base_env, overrides,
                )
                .map_err(confinement)?;
                validate_closure_mcp_policy_with_overrides(
                    &closure,
                    None,
                    &self.config.platform,
                    app_id,
                    &screenshots,
                    root,
                    &base_env,
                    overrides,
                )
                .map_err(|(code, message)| (code.into(), message))?;
            }
            if self.config.manifest_path.is_some() {
                check_closure_forbidden_values(&closure, &self.config.forbidden_values)
                    .map_err(|message| ("FORBIDDEN_SECRET".into(), message))?;
            }
            approved.flows.insert(
                workspace_relative_display(root, &flow.path),
                closure.sha256.clone(),
            );
            self.flows.push(CheckedFlow {
                path: flow.path.clone(),
                assertions_sha256: assertions_sha256(&closure)
                    .map_err(|err| ("CLOSURE_ERROR".into(), err.to_string()))?,
                closure_sha256: closure.sha256,
            });
        }
        approved.env = base_env;
        Ok((relative, approved))
    }

    /// The variables that win over all others, for each run of the flow `closure`: those of the request, on
    /// top of those of a row if the flow has `data` or `matrix`.
    fn run_overrides(&self, closure: &FlowClosure) -> Result<Vec<DataRow>, Stopped> {
        let main = closure.files.iter().find(|file| file.path == closure.main);
        let main = main.map_or(&[][..], |file| file.bytes.as_slice());
        let invalid = |message: String| ("INVALID_SUITE".into(), message);
        let header = FlowFrontmatter::parse(&String::from_utf8_lossy(main)).map_err(invalid)?;
        let Some(data) = header.data else {
            return Ok(vec![self.overrides.clone()]);
        };
        let rows = data
            .rows(DEFAULT_MAX_ROWS)
            .map_err(|err| invalid(err.to_string()))?;
        let runs = rows.iter().map(|row| run_overrides(row, self.overrides));
        Ok(runs.collect())
    }

    /// Fails if a flow is no longer the one that was checked, so the command may have run another one.
    fn check_unchanged(&self) -> Result<(), Stopped> {
        for flow in &self.flows {
            verify_unchanged_closure(
                &self.config.canonical_workspace_root,
                &flow.path,
                &flow.closure_sha256,
                &flow.assertions_sha256,
            )
            .map_err(|message| {
                let flow =
                    workspace_relative_display(&self.config.canonical_workspace_root, &flow.path);
                ("FLOW_CHANGED".into(), format!("{flow}: {message}"))
            })?;
        }
        Ok(())
    }
}

/// The different `runs` of one flow for which the hooks of the workspace still have to be checked. From one flow to
/// the next, only whether they were checked with the variables of the `request` alone is remembered: that is the
/// same for all flows without rows, while the rows of a whole suite would take a lot of memory.
fn hook_runs_to_check<'r>(
    runs: &'r [DataRow],
    request: &DataRow,
    checked_without_row: &mut bool,
) -> BTreeSet<&'r DataRow> {
    let mut to_check: BTreeSet<&DataRow> = runs.iter().collect();
    if to_check.contains(request) && std::mem::replace(checked_without_row, true) {
        to_check.remove(request);
    }
    to_check
}

fn suite_error(err: WorkspaceConfigError) -> Stopped {
    let code = match err {
        WorkspaceConfigError::Invalid(_) => "INVALID_SUITE",
        WorkspaceConfigError::NoMatchingFlows(_) => "NO_MATCHING_FLOWS",
    };
    (code.into(), err.to_string())
}

/// The absolute and the clean relative path of something in the workspace, but not in `.deja/`.
fn existing_path(root: &Path, relative: &str) -> Result<(PathBuf, String), Stopped> {
    let refused = |message: String| ("PATH_CONFINEMENT".into(), message);
    let segments = parse_safe_relative_segments(relative).map_err(refused)?;
    if segments
        .iter()
        .any(|segment| segment.eq_ignore_ascii_case(".deja"))
    {
        return Err(refused(format!("`{relative}` must be outside `.deja/`")));
    }
    let path = verify_no_symlink_components(root, &segments).map_err(|err| match err.kind() {
        ErrorKind::NotFound => (
            "PATH_NOT_FOUND".into(),
            format!("`{relative}` does not exist"),
        ),
        _ => refused(format!("`{relative}`: {err}")),
    })?;
    Ok((path, segments.join("/")))
}

fn check_plain_file(root: &Path, path: &Path) -> Result<(), Stopped> {
    let relative = workspace_relative_display(root, path);
    let refused = |message: String| {
        (
            "PATH_CONFINEMENT".into(),
            format!("`{relative}`: {message}"),
        )
    };
    let segments = parse_safe_relative_segments(&relative).map_err(refused)?;
    verify_no_symlink_components(root, &segments)
        .and_then(|path| open_read_nofollow_regular(&path, true))
        .map(drop)
        .map_err(|err| refused(err.to_string()))
}

/// Runs a command that uses the device. The warm session of the server gives it up first.
async fn run_on_device(
    ctx: &ToolContext,
    cancel: &CancellationToken,
    checker: &mut FlowChecker<'_>,
    command: impl FnOnce(&mut FlowChecker<'_>) -> Result<McpCommand, Stopped>,
) -> Result<Option<McpCommandReport>, Stopped> {
    ctx.config
        .driver_context_requiring_build(ctx.config.timeout_ms, None)
        .map_err(|(code, message)| (code.into(), message))?;
    let mut session = tokio::select! {
        biased;
        () = cancel.cancelled() => return Ok(None),
        guard = ctx.exec_mutex.lock() => guard,
    };
    let command = command(checker)?;
    session.teardown_driver().await;
    let report = run_command(ctx, command, cancel).await?;
    if report.is_some() {
        checker.check_unchanged()?;
    }
    Ok(report)
}

// ---------------------------------------------------------------------------
// deja_test
// ---------------------------------------------------------------------------

fn parse_env(map: &Map<String, Value>) -> Result<BTreeMap<String, String>, String> {
    let values = match map.get("env") {
        None | Some(Value::Null) => return Ok(BTreeMap::new()),
        Some(Value::Object(values)) => values,
        Some(_) => return Err("`env` must be an object with string values".to_string()),
    };
    if values.len() > MAX_ENV {
        return Err(format!("`env` must not have more than {MAX_ENV} variables"));
    }
    let mut env = BTreeMap::new();
    for (index, (name, value)) in values.iter().enumerate() {
        // A wrong name can be a value in the wrong place, so it is not repeated.
        if name.is_empty()
            || name.starts_with(|c: char| c.is_ascii_digit())
            || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return Err(format!(
                "name {} in `env` is invalid; use letters, digits and `_`, not starting with a digit",
                index + 1
            ));
        }
        let Some(value) = value.as_str() else {
            return Err(format!("`env.{name}` must be a string"));
        };
        if value.len() > MAX_ENV_VALUE_BYTES {
            return Err(format!(
                "`env.{name}` must not exceed {MAX_ENV_VALUE_BYTES} bytes"
            ));
        }
        env.insert(name.clone(), value.to_string());
    }
    Ok(env)
}

fn parse_test(raw_args: &Value) -> Result<McpTestCommand, String> {
    let allowed = [
        "path",
        "tags",
        "excludeTags",
        "env",
        "shards",
        "rerunFailed",
        "audit",
        "trace",
    ];
    let map = parse_arguments_object(raw_args, &allowed)?;
    if optional_u64_in_range(map, "shards", 1, MAX_SHARDS)?.is_some_and(|shards| shards > 1) {
        return Err(
            "`shards` above 1 needs several devices, but this server drives one. Run `deja test --shards` with several `--device` ids instead"
                .to_string(),
        );
    }
    let audit = optional_strings(map, "audit", AuditCategory::ALL.len())?;
    let audit = (!audit.is_empty())
        .then(|| audit.join(",").parse::<AuditCategories>())
        .transpose()
        .map_err(|message| format!("`audit`: {message}"))?;
    Ok(McpTestCommand {
        path: require_non_empty_string(map, "path")?,
        tags: optional_strings(map, "tags", MAX_TAGS)?,
        exclude_tags: optional_strings(map, "excludeTags", MAX_TAGS)?,
        env: parse_env(map)?,
        rerun_failed: optional_bool(map, "rerunFailed", false)?,
        audit,
        trace: optional_bool(map, "trace", false)?,
        approved: McpApprovedSuite::default(),
    })
}

pub(super) async fn handle_test(
    ctx: &ToolContext,
    raw_args: &Value,
    cancel: &CancellationToken,
) -> ToolDispatchResult {
    let mut args = match parse_test(raw_args) {
        Ok(args) => args,
        Err(message) => return respond(&ctx.redaction, Err(invalid(message))),
    };
    let overrides = args.env.clone();
    let mut checker = FlowChecker::new(&ctx.config, &overrides);
    let result = run_on_device(ctx, cancel, &mut checker, |checker| {
        let tags = TagFilter {
            include: args.tags.clone(),
            exclude: args.exclude_tags.clone(),
        };
        (args.path, args.approved) = checker.check(&args.path, &tags, Rows::Run)?;
        Ok(McpCommand::Test(args))
    })
    .await
    .map(|report| report.map(|report| test_summary(&report)));
    respond(&checker.redaction, result)
}

/// The report of `deja test` without what an agent does not need to decide what to do next.
fn test_summary(result: &McpCommandReport) -> Value {
    let report = &result.report;
    let flows: Vec<Value> = list(&report["goals"])
        .iter()
        .map(|flow| {
            let run = &flow["report"];
            let errors = match list(&flow["errors"]) {
                [] => &run["errors"],
                _ => &flow["errors"],
            };
            let trace = list(&run["artifacts"])
                .iter()
                .find(|artifact| artifact["kind"] == "trace");
            without_nulls(json!({
                "flow": flow["goal"],
                "outcome": flow["outcome"],
                "passed": flow["passed"],
                "durationMs": flow["durationMs"],
                "failureClass": run["failure"]["category"],
                "failedStep": run["failedStep"],
                "errors": errors,
                "audit": run["audit"],
                "reportPath": flow["reportPath"],
                "tracePath": trace.map(|trace| &trace["path"]),
            }))
        })
        .collect();
    without_nulls(json!({
        "passed": report["passed"],
        "outcome": report["outcome"],
        "exitCode": result.exit_code,
        "path": report["suite"]["path"],
        "durationMs": report["durationMs"],
        "buildFingerprint": report["buildFingerprint"],
        "counts": report["counts"],
        "flows": flows,
        "errors": report["errors"],
    }))
}

fn list(value: &Value) -> &[Value] {
    value.as_array().map_or(&[], Vec::as_slice)
}

/// `value`, an object, without its members that are `null`.
fn without_nulls(mut value: Value) -> Value {
    if let Some(members) = value.as_object_mut() {
        members.retain(|_, member| !member.is_null());
    }
    value
}

// ---------------------------------------------------------------------------
// deja_shots
// ---------------------------------------------------------------------------

fn parse_shots(raw_args: &Value) -> Result<McpShotsCommand, String> {
    let map = parse_arguments_object(raw_args, &["flows", "themes", "baseline", "threshold"])?;
    let flows = optional_strings(map, "flows", MAX_SHOTS_FLOWS)?;
    if flows.is_empty() {
        return Err("missing required field `flows`".to_string());
    }
    let themes = optional_strings(map, "themes", THEMES.len())?;
    if let Some(theme) = themes
        .iter()
        .find(|theme| !THEMES.contains(&theme.as_str()))
    {
        return Err(format!("unknown theme `{theme}`; use `light` or `dark`"));
    }
    let baseline = optional_non_empty_string(map, "baseline")?;
    let threshold = optional_number_up_to(map, "threshold", 100.0)?;
    if threshold.is_some() && baseline.is_none() {
        return Err("`threshold` needs `baseline`".to_string());
    }
    Ok(McpShotsCommand {
        flows,
        themes,
        baseline,
        threshold,
        approved: Vec::new(),
    })
}

pub(super) async fn handle_shots(
    ctx: &ToolContext,
    raw_args: &Value,
    cancel: &CancellationToken,
) -> ToolDispatchResult {
    let mut args = match parse_shots(raw_args) {
        Ok(args) => args,
        Err(message) => return respond(&ctx.redaction, Err(invalid(message))),
    };
    let overrides = BTreeMap::new();
    let mut checker = FlowChecker::new(&ctx.config, &overrides);
    let result = run_on_device(ctx, cancel, &mut checker, |checker| {
        for flow in &mut args.flows {
            let (path, approved) = checker.check(flow, &TagFilter::default(), Rows::Ignored)?;
            *flow = path;
            args.approved.push(approved);
        }
        if let Some(baseline) = &mut args.baseline {
            *baseline = baseline_dir(&ctx.config.canonical_workspace_root, baseline)?;
        }
        Ok(McpCommand::Shots(args))
    })
    .await
    .map(|report| report.map(|report| shots_summary(&report.report)));
    respond(&checker.redaction, result)
}

/// A baseline can be in `.deja/`, where people copy earlier screenshots, but not in its other parts.
fn baseline_dir(root: &Path, relative: &str) -> Result<String, Stopped> {
    let refused = |message: String| ("PATH_CONFINEMENT".into(), message);
    let segments = parse_safe_relative_segments(relative).map_err(refused)?;
    let path = verify_no_symlink_components(root, &segments).map_err(|err| match err.kind() {
        ErrorKind::NotFound => (
            "PATH_NOT_FOUND".into(),
            format!("`{relative}` does not exist"),
        ),
        _ => refused(format!("`{relative}`: {err}")),
    })?;
    if !path.is_dir() {
        return Err(invalid(format!("`{relative}` is not a directory")));
    }
    Ok(segments.join("/"))
}

/// The report of `deja shots`, which has judged every screenshot if there was a baseline.
fn shots_summary(report: &Value) -> Value {
    let baseline = &report["baseline"];
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut shots = Vec::new();
    for shot in list(&report["shots"]) {
        for image in list(&shot["images"]) {
            let status = match image["baseline"]["status"].as_str() {
                None => "captured",
                Some("compared") if image["baselinePassed"] == true => "matched",
                Some("compared") => "changed",
                Some("size-differs") => "size-differs",
                Some("missing") => "new",
                Some(_) => "unreadable-baseline",
            };
            *counts.entry(status).or_default() += 1;
            shots.push(without_nulls(json!({
                "flow": shot["flow"],
                "name": shot["name"],
                "theme": image["theme"],
                "status": status,
                "diffPct": image["baseline"]["changedPct"],
                "path": image["path"],
                "diffPath": image["diff"]["path"],
            })));
        }
    }
    let runs = list(&report["runs"]);
    without_nulls(json!({
        "passed": report["passed"],
        "flowsPassed": runs.iter().all(|run| run["passed"] == true),
        "matchesBaseline": baseline["failed"].as_u64().map(|failed| failed == 0),
        "thresholdPct": baseline["thresholdPct"],
        "outDir": report["outDir"],
        "contactSheet": report["contactSheet"],
        "counts": counts,
        "runs": runs,
        "shots": shots,
    }))
}

// ---------------------------------------------------------------------------
// deja_stats
// ---------------------------------------------------------------------------

fn parse_stats(raw_args: &Value) -> Result<McpStatsCommand, String> {
    let allowed = ["goal", "days", "limit", "budgetMs", "budgetRegressionPct"];
    let map = parse_arguments_object(raw_args, &allowed)?;
    let goal = optional_non_empty_string(map, "goal")?;
    if let Some(goal) = &goal {
        normalize_goal(goal).map_err(|err| err.to_string())?;
    }
    let small = |value: Option<u64>| value.and_then(|value| u32::try_from(value).ok());
    Ok(McpStatsCommand {
        goal,
        days: small(optional_u64_in_range(map, "days", 1, MAX_STATS_DAYS)?),
        limit: small(optional_u64_in_range(map, "limit", 1, MAX_STATS_LIMIT)?),
        budget_ms: optional_u64_in_range(map, "budgetMs", 0, u64::MAX)?,
        budget_regression_pct: optional_number_up_to(map, "budgetRegressionPct", MAX_BUDGET_PCT)?,
    })
}

pub(super) async fn handle_stats(
    ctx: &ToolContext,
    raw_args: &Value,
    cancel: &CancellationToken,
) -> ToolDispatchResult {
    let result = match parse_stats(raw_args) {
        Ok(args) => run_reading_command(ctx, McpCommand::Stats(args), cancel).await,
        Err(message) => Err(invalid(message)),
    };
    respond(
        &ctx.redaction,
        result.map(|report| report.map(|report| report.report)),
    )
}

// ---------------------------------------------------------------------------
// deja_gate
// ---------------------------------------------------------------------------

fn parse_gate(raw_args: &Value) -> Result<McpGateCommand, String> {
    let map = parse_arguments_object(raw_args, &["goals", "requiredTags", "stores", "runtime"])?;
    let goals = optional_strings(map, "goals", MAX_GATE_GOALS)?;
    for goal in &goals {
        normalize_goal(goal).map_err(|err| err.to_string())?;
    }
    let required_tags = optional_strings(map, "requiredTags", MAX_TAGS)?;
    if !goals.is_empty() && !required_tags.is_empty() {
        return Err("give either `goals` or `requiredTags`".to_string());
    }
    let stores = optional_strings(map, "stores", MAX_GATE_STORES)?;
    if stores.iter().any(|store| validate_store_id(store).is_err()) {
        return Err(
            "`stores` entries must be 1 to 64 characters of `[a-z0-9._-]`, starting with `[a-z0-9]`"
                .to_string(),
        );
    }
    let runtime = optional_non_empty_string(map, "runtime")?;
    if runtime
        .as_ref()
        .is_some_and(|runtime| runtime.chars().any(char::is_control))
    {
        return Err("`runtime` must not contain control characters".to_string());
    }
    Ok(McpGateCommand {
        goals: (!goals.is_empty()).then_some(goals),
        required_tags,
        stores,
        runtime,
    })
}

pub(super) async fn handle_gate(
    ctx: &ToolContext,
    raw_args: &Value,
    cancel: &CancellationToken,
) -> ToolDispatchResult {
    let result = async {
        let args = parse_gate(raw_args).map_err(invalid)?;
        ctx.config
            .require_build()
            .map_err(|(code, message)| (code.into(), message))?;
        let Some(result) = run_reading_command(ctx, McpCommand::Gate(args), cancel).await? else {
            return Ok(None);
        };
        gate_summary(&result.report).map(Some)
    };
    let result = result.await;
    respond(&ctx.redaction, result)
}

/// The evidence document of `deja gate`, with the goals that keep the gate closed listed by kind.
fn gate_summary(report: &Value) -> Result<Value, Stopped> {
    if let Some(error) = report["error"].as_str() {
        return Err(("GATE_ERROR".into(), error.to_string()));
    }
    let goals = list(&report["goals"]);
    let named = |wanted: &dyn Fn(&str) -> bool| -> Vec<&Value> {
        goals
            .iter()
            .filter(|goal| goal["outcome"].as_str().is_some_and(wanted))
            .map(|goal| &goal["goal"])
            .collect()
    };
    let missing = named(&|outcome| outcome == "not-run");
    let failing = named(&|outcome| !matches!(outcome, "passed" | "not-run"));
    Ok(without_nulls(json!({
        "passed": report["verdict"] == "passed",
        "verdict": report["verdict"],
        "evaluatedAt": report["evaluatedAt"],
        "runtime": report["runtime"],
        "stores": report["stores"],
        "identity": report["identity"],
        "counts": {
            "total": goals.len(),
            "passed": goals.len() - missing.len() - failing.len(),
            "missing": missing.len(),
            "failing": failing.len(),
        },
        "missingGoals": missing,
        "failingGoals": failing,
        "goals": goals,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hooks_are_checked_once_per_row_of_a_flow_and_once_without_a_row() {
        let row = |who: &str| DataRow::from([("WHO".to_string(), who.to_string())]);
        let request = DataRow::new();
        let mut without_row = false;
        let mut count =
            |runs: &[DataRow]| hook_runs_to_check(runs, &request, &mut without_row).len();
        assert_eq!(count(&[row("a"), row("b"), row("a")]), 2);
        assert_eq!(count(&[DataRow::new()]), 1);
        assert_eq!(count(&[DataRow::new()]), 0);
        // Nothing is kept of the rows of another flow.
        assert_eq!(count(&[row("a"), DataRow::new()]), 1);
    }
}
