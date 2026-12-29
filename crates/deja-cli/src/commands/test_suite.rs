//! `deja test <PATH>` — runs a Maestro flow or suite directory as is, with no `deja.walks.json` and
//! nothing remembered first. This plans the suite; the batch engine of `deja run --all` runs it.

use std::borrow::Borrow;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use deja_core::flow_closure::{MAX_FILE_BYTES, MAX_FILES};
use deja_core::{
    CoreError, FlowClosure, FlowReferenceKind, collect_flow_closure, find_flow_references,
};
use deja_driver_android::validate_serial;
use deja_driver_ios::{IosDriverError, validate_bundle_id, validate_udid};
use deja_driver_web::validate_http_url;
use deja_explore::ModelChooser;
use deja_flow::{
    DEFAULT_MAX_ROWS, DataRow, EnvStack, FlowData, MAX_ROWS, RowSelector, Suite, SuiteFlow,
    SuiteOptions, TagFilter, WorkspaceConfigError, closure_env_for_each, name_rows, run_overrides,
    validate_workspace_hooks_app_id_confinement, workspace_hooks_env,
};

use crate::CliDeps;
use crate::cli::{AuditArgs, NetFlags, Platform, RunArgs, TestArgs, TestOrder, WatchArgs};
use crate::commands::exec_common::{
    collect_config_manifest_protected_paths, emit_early_exec_error, parse_env_args,
    parse_tag_filter, validate_distinct_outputs, validate_early_output_path,
    validate_explicit_output_path_with_precomputed_manifest,
};
use crate::commands::manifest::has_unsafe_control_or_bidi_char;
use crate::commands::net::{self, NetRequest};
use crate::commands::quarantine::{quarantine_key, read_quarantine};
use crate::commands::report::{is_html, render_error, write_page};
use crate::commands::run_batch::{
    SuiteBatch, SuiteBatchFlow, SuiteHeal, quarantine_runs, run_suite,
};
use crate::config::{CommandCapability, LoadConfigOptions, LoadedConfig, load_config};
use crate::exit_codes::EXIT_USAGE_OR_CONFIG;
use crate::fs_safe::{
    lexical_normalize, path_inside, read_to_string_nofollow_bounded, resolve_with_nearest_ancestor,
    write_atomic_nofollow_excl,
};
use crate::markdown_summary::render_error_markdown;
use crate::output::{
    RedactionContext, SuiteReport, prepare_safe_junit, workspace_relative_display,
};
use crate::run_approval::{FLOW_CHANGED, RunApproval};

/// A refusal before any flow runs: error code and message.
type Refusal = (&'static str, String);

#[derive(Default)]
struct Outputs {
    /// `--junit`, or once the config is loaded, also its `junit`.
    junit: Option<PathBuf>,
    report: Option<PathBuf>,
    markdown: Option<PathBuf>,
    html: Option<PathBuf>,
}

impl Outputs {
    fn labelled(&self) -> [(&'static str, Option<&Path>); 4] {
        [
            ("--junit", self.junit.as_deref()),
            ("--report", self.report.as_deref()),
            ("--markdown-summary", self.markdown.as_deref()),
            ("--html-report", self.html.as_deref()),
        ]
    }
}

/// What an error report may use, as far as planning got.
struct ErrorReporting {
    /// Only paths that [`check_outputs`] accepted. Any other may be a file the suite needs, so not
    /// even an error is written there.
    outputs: Outputs,
    redaction: Arc<RedactionContext>,
}

/// What a caller inside Déjà adds to the command line.
#[derive(Debug, Clone, Default)]
pub struct Selection {
    /// Of the flows that the suite and the tags select, only these (`--watch`).
    pub only: Option<BTreeSet<PathBuf>>,
    /// The store to use instead of the default one (`deja mcp --store`).
    pub store: Option<String>,
    /// Refuse to run anything but this (`deja mcp`).
    pub approval: Option<Arc<RunApproval>>,
}

/// One `deja test`, with its network proxy if a flag asks for one.
pub async fn run_once(
    args: &TestArgs,
    explicit_config: Option<&Path>,
    json_mode: bool,
    deps: &CliDeps,
    selection: &Selection,
) -> u8 {
    let net = NetRequest {
        command: "test",
        flags: &args.net,
        explicit_config,
        capability: CommandCapability::Test {
            installed_app: args.installed_app,
        },
        usage: parse_flags(args).map(drop),
        platform: args.platform,
        devices: args.devices.iter().map(String::as_str).collect(),
        shards: args.shards,
        env: &args.env,
        junit: args.junit.as_deref(),
        outputs: vec![
            args.report.as_deref(),
            args.markdown_summary.as_deref(),
            args.html_report.as_deref(),
            args.trace.as_ref().and_then(Option::as_deref),
            // Only read, but a cassette must not replace it either.
            args.quarantine.as_deref(),
        ],
        traced: args.trace.is_some(),
        json_mode,
        summary: false,
    };
    match net::begin(net, deps).await {
        Ok(None) => run(args, explicit_config, json_mode, deps, selection).await,
        Ok(Some(net)) => {
            let code = run(args, explicit_config, json_mode, net.deps(), selection).await;
            net.finish(code).await
        }
        Err(code) => code,
    }
}

async fn run(
    args: &TestArgs,
    explicit_config: Option<&Path>,
    json_mode: bool,
    deps: &CliDeps,
    selection: &Selection,
) -> u8 {
    let early_redaction = RedactionContext::with_flow_env(
        &deps.cwd,
        deps.home_dir.as_deref(),
        &[],
        &deps.env,
        &parse_env_args(&args.env).unwrap_or_default(),
    );
    let absolute = |path: &PathBuf| lexical_normalize(&deps.cwd.join(path));
    let suite_path = absolute(&args.path);
    let config_yaml = args.config_yaml.as_ref().map(absolute);
    let quarantine = args.quarantine.as_ref().map(absolute);
    let data_file = args.data.as_ref().map(absolute);
    let outputs = Outputs {
        junit: args.junit.as_ref().map(absolute),
        report: args.report.as_ref().map(absolute),
        markdown: args.markdown_summary.as_ref().map(absolute),
        html: args.html_report.as_ref().map(absolute),
    };

    let inputs: Vec<&Path> = [
        Some(suite_path.as_path()),
        config_yaml.as_deref(),
        quarantine.as_deref(),
        data_file.as_deref(),
    ]
    .into_iter()
    .flatten()
    .collect();
    if let Err((code, msg)) = check_outputs_early(&outputs, explicit_config, &inputs, deps) {
        return emit_early_exec_error(
            deps,
            "test",
            "suite",
            None,
            json_mode,
            false,
            &early_redaction,
            code,
            &msg,
            EXIT_USAGE_OR_CONFIG,
        );
    }

    let mut reporting = ErrorReporting {
        outputs: Outputs::default(),
        redaction: Arc::new(early_redaction),
    };
    let planned = plan(
        args,
        explicit_config,
        &suite_path,
        config_yaml.as_deref(),
        outputs,
        &mut reporting,
        deps,
        selection,
    );
    let ErrorReporting { outputs, redaction } = reporting;
    let (suite, run_args) = match planned {
        Ok(planned) => planned,
        Err((code, msg)) => {
            if let Some(ref path) = outputs.markdown {
                write_error_markdown(path, &msg, &redaction, deps);
            }
            if let Some(ref path) = outputs.html {
                write_error_html(path, &msg, &redaction, deps);
            }
            return emit_early_exec_error(
                deps,
                "test",
                "suite",
                outputs.junit.as_deref(),
                json_mode,
                false,
                &redaction,
                code,
                &msg,
                EXIT_USAGE_OR_CONFIG,
            );
        }
    };

    let exit_code = run_suite(
        &run_args,
        json_mode,
        deps,
        outputs.junit,
        outputs.report,
        Arc::clone(&suite),
    )
    .await;
    if let Some(ref path) = suite.markdown
        && !suite.markdown_handled.load(Ordering::SeqCst)
    {
        let msg = format!("see the log for the error (exit code {exit_code})");
        write_error_markdown(path, &msg, &redaction, deps);
    }
    if let Some(ref path) = suite.html
        && !suite.html_handled.load(Ordering::SeqCst)
    {
        let msg = format!("see the log for the error (exit code {exit_code})");
        write_error_html(path, &msg, &redaction, deps);
    }
    exit_code
}

fn write_error_html(path: &Path, msg: &str, redaction: &RedactionContext, deps: &CliDeps) {
    if let Err(err) = write_page(path, &render_error(msg, redaction)) {
        deps.output.writeln_stderr(&redaction.redact_str(&format!(
            "deja warning: failed to write --html-report {}: {err}",
            path.display()
        )));
    }
}

fn write_error_markdown(path: &Path, msg: &str, redaction: &RedactionContext, deps: &CliDeps) {
    let text = render_error_markdown(msg, redaction);
    if let Err(err) = write_atomic_nofollow_excl(path, text.as_bytes()) {
        deps.output.writeln_stderr(&redaction.redact_str(&format!(
            "deja warning: failed to write --markdown-summary {}: {err}",
            path.display()
        )));
    }
}

/// Refuses a source file by its extension. This also covers flows that the suite does not select or
/// cannot read.
fn refuse_source_file(flag: &str, path: &Path) -> Result<(), Refusal> {
    let extension = path.extension().and_then(|ext| ext.to_str()).unwrap_or("");
    if ["yaml", "yml", "js", "ts"]
        .iter()
        .any(|source| extension.eq_ignore_ascii_case(source))
    {
        return Err((
            "OUTPUT_PATH_REFUSED",
            format!(
                "refusing to write {flag} to a flow or script file: {}",
                path.display()
            ),
        ));
    }
    Ok(())
}

/// Checks that need no config. They do not make a path safe to write to; [`check_outputs`] does.
fn check_outputs_early(
    outputs: &Outputs,
    explicit_config: Option<&Path>,
    inputs: &[&Path],
    deps: &CliDeps,
) -> Result<(), Refusal> {
    let labelled = outputs.labelled();
    for (at, first) in labelled.iter().enumerate() {
        for second in &labelled[at + 1..] {
            validate_distinct_outputs(*first, *second)
                .map_err(|msg| ("OUTPUT_PATH_COLLISION", msg))?;
        }
    }
    if let Some(path) = outputs.html.as_deref().filter(|path| !is_html(path)) {
        return Err((
            "OUTPUT_PATH_REFUSED",
            format!(
                "refusing to write --html-report to {}: it must be an .html file",
                path.display()
            ),
        ));
    }
    for (flag, path) in outputs.labelled() {
        let Some(path) = path else { continue };
        refuse_source_file(flag, path)?;
        validate_early_output_path(path, flag, &deps.cwd, explicit_config, None, inputs)
            .map_err(|msg| ("OUTPUT_PATH_REFUSED", msg))?;
    }
    Ok(())
}

fn usage(msg: impl Into<String>) -> Refusal {
    ("USAGE_ERROR", msg.into())
}

/// The values of flags that need no config.
struct ParsedFlags {
    env: BTreeMap<String, String>,
    tags: TagFilter,
    shard: Option<(usize, usize)>,
    rows: Vec<RowSelector>,
}

fn parse_flags(args: &TestArgs) -> Result<ParsedFlags, Refusal> {
    let env = parse_env_args(&args.env).map_err(usage)?;
    let tags = parse_tag_filter(&args.include_tags, &args.exclude_tags).map_err(usage)?;
    let shard = args
        .shard
        .as_deref()
        .map(parse_shard)
        .transpose()
        .map_err(usage)?;
    if args.smart_retry && args.retries == Some(0) {
        return Err(usage(
            "`--smart-retry` needs at least one retry and cannot be used with `--retries 0`",
        ));
    }
    for device in &args.devices {
        if device.trim().is_empty() {
            return Err(usage("`--device` must not be empty"));
        }
        if has_unsafe_control_or_bidi_char(device) {
            return Err(usage(
                "`--device` must not contain control, line-break, bidi, or zero-width characters",
            ));
        }
    }
    if args.data.is_some() && args.heal {
        return Err(usage(
            "`--heal` cannot be used with `--data`: a repair for one row could break the flow for the others",
        ));
    }
    let rows = args.row.iter().map(|row| RowSelector::parse(row));
    let rows = rows
        .collect::<Result<_, _>>()
        .map_err(|err| usage(err.to_string()))?;
    Ok(ParsedFlags {
        env,
        tags,
        shard,
        rows,
    })
}

/// The rows of the `--data` file at `path`. Errors never show a value.
fn load_rows(path: &Path, max_rows: u32) -> Result<Vec<DataRow>, Refusal> {
    let refuse = |message: String| ("INVALID_DATA", message);
    let extension = path.extension().and_then(|ext| ext.to_str()).unwrap_or("");
    let parse = if extension.eq_ignore_ascii_case("csv") {
        FlowData::from_csv
    } else if extension.eq_ignore_ascii_case("json") {
        FlowData::from_json
    } else {
        return Err(refuse(format!(
            "`--data` must be a `.csv` or `.json` file (got {})",
            path.display()
        )));
    };
    let text = read_to_string_nofollow_bounded(path, MAX_FILE_BYTES)
        .map_err(|err| refuse(format!("cannot read `--data` {}: {err}", path.display())))?;
    parse(&text)
        .and_then(|data| data.rows(max_rows as usize))
        .map_err(|err| refuse(format!("`--data` {}: {err}", path.display())))
}

fn row_vars(rows: &[DataRow]) -> impl Iterator<Item = (&String, &String)> {
    rows.iter().flatten()
}

/// The runs of the flows in `suite`: one for each row of a flow that has rows, and one for any other flow.
#[allow(clippy::too_many_arguments)]
fn expand_rows(
    suite: &Suite,
    args: &TestArgs,
    selectors: &[RowSelector],
    file_rows: Option<&[DataRow]>,
    selection: &Selection,
    quarantined: &BTreeSet<String>,
    config: &LoadedConfig,
    redaction: &RedactionContext,
    deps: &CliDeps,
) -> Result<Vec<SuiteBatchFlow>, Refusal> {
    let mut cases = Vec::with_capacity(suite.flows.len());
    let mut skipped = 0;
    let mut has_rows = false;
    let mut unused: Vec<bool> = vec![true; selectors.len()];
    for flow in &suite.flows {
        if selection
            .only
            .as_ref()
            .is_some_and(|only| !only.contains(&flow.path))
        {
            continue;
        }
        let flow_name = workspace_relative_display(&config.workspace_root, &flow.path);
        if has_unsafe_control_or_bidi_char(&flow_name) {
            return Err((
                "INVALID_SUITE",
                format!(
                    "flow path contains unsafe control, line-break, bidi, or zero-width characters: {flow_name:?}"
                ),
            ));
        }
        // An entry names the flow, so it covers all of its rows.
        let is_quarantined = quarantined.contains(&quarantine_key(&flow_name));
        let inline = flow.frontmatter.data.as_ref();
        let rows = match (file_rows, inline) {
            (Some(_), Some(_)) => {
                return Err(usage(format!(
                    "{flow_name} has rows of its own (`data` or `matrix`), so it cannot run with `--data`; remove one of them, or leave the flow out"
                )));
            }
            (Some(rows), None) => rows.to_vec(),
            (None, Some(data)) => data
                .rows(args.max_rows as usize)
                .map_err(|err| ("INVALID_DATA", format!("{flow_name}: {err}")))?,
            (None, None) if selectors.is_empty() => {
                cases.push(SuiteBatchFlow {
                    name: flow_name.clone(),
                    flow_name,
                    path: flow.path.clone(),
                    row_env: DataRow::new(),
                    flow_rows: 1,
                    inline_data: None,
                    quarantined: is_quarantined,
                });
                continue;
            }
            (None, None) => {
                skipped += 1;
                continue;
            }
        };
        has_rows = true;
        let flow_rows = rows.len();
        // Named before any is left out, so that a row has the same name in every shard.
        let names = name_rows(&rows, |name| redaction.redact_str(name) == name);
        let mut selected = BTreeSet::new();
        for (selector, unused) in selectors.iter().zip(&mut unused) {
            let found = selector
                .find(&rows, &names)
                .map_err(|err| usage(format!("{flow_name}: {err}")))?;
            if let Some(index) = found {
                selected.insert(index);
                *unused = false;
            }
        }
        for (index, (row, name)) in rows.into_iter().zip(names).enumerate() {
            if selectors.is_empty() || selected.contains(&index) {
                cases.push(SuiteBatchFlow {
                    name: format!("{flow_name}[{name}]"),
                    flow_name: flow_name.clone(),
                    path: flow.path.clone(),
                    row_env: row,
                    flow_rows,
                    // Shares the rows with the other cases.
                    inline_data: inline.cloned(),
                    quarantined: is_quarantined,
                });
            }
        }
    }
    // With `--watch`, the flow with that row may just not be affected by a change.
    if selection.only.is_none() {
        if !selectors.is_empty() && !has_rows {
            return Err(usage(
                "`--row` needs `--data`, or a flow with `data` or `matrix` in its header",
            ));
        }
        if let Some(i) = unused.iter().position(|unused| *unused) {
            return Err(usage(format!(
                "`--row {}` matches no row; use a number from 1, or the `name` or `case` of a row",
                args.row[i].trim()
            )));
        }
    }
    if skipped > 0 {
        deps.output.writeln_stderr(&format!(
            "deja note: `--row` leaves out {skipped} flow(s) that have no rows"
        ));
    }
    Ok(cases)
}

/// `--platform` never selects a platform. It only makes sure that the config is the right one.
pub(crate) fn check_platform(wanted: Option<Platform>, configured: &str) -> Result<(), String> {
    match wanted.map(Platform::as_str) {
        Some(wanted) if wanted != configured => Err(format!(
            "`--platform {wanted}` does not match the config, which is for {configured}; pass the {wanted} config with `--config`"
        )),
        _ => Ok(()),
    }
}

#[allow(clippy::too_many_arguments)]
fn plan(
    args: &TestArgs,
    explicit_config: Option<&Path>,
    suite_path: &Path,
    config_yaml: Option<&Path>,
    outputs: Outputs,
    reporting: &mut ErrorReporting,
    deps: &CliDeps,
    selection: &Selection,
) -> Result<(Arc<SuiteBatch>, RunArgs), Refusal> {
    let ParsedFlags {
        env: env_overrides,
        tags,
        shard,
        rows: row_selectors,
    } = parse_flags(args)?;
    let data_file = args
        .data
        .as_ref()
        .map(|path| lexical_normalize(&deps.cwd.join(path)));
    let file_rows = data_file
        .as_deref()
        .map(|path| load_rows(path, args.max_rows))
        .transpose()?;
    let mut config = load_config(&LoadConfigOptions {
        cwd: &deps.cwd,
        explicit_config,
        capability: CommandCapability::Test {
            installed_app: args.installed_app,
        },
        device_override: args.devices.first().map(|device| device.trim()),
        build_override: None,
        env: &deps.env,
    })
    .map_err(|err| {
        let mut msg = err.to_string();
        if msg.contains("configuration file not found") {
            msg.push_str(
                "; `deja test` needs one with at least `workspaceRoot`, `platform`, `appId` and `buildPath` (optional on iOS, for an app that is already installed)",
            );
        }
        ("CONFIG_ERROR", msg)
    })?;
    // The suite can add more values to hide, but looking for it can already fail with a text to hide.
    reporting.redaction = Arc::new(RedactionContext::with_flow_env(
        &config.workspace_root,
        deps.home_dir.as_deref(),
        &config.forbidden_values,
        &deps.env,
        config
            .env
            .iter()
            .chain(&env_overrides)
            .chain(row_vars(file_rows.as_deref().unwrap_or_default())),
    ));
    for warning in &config.warnings {
        deps.output
            .writeln_stderr(&reporting.redaction.redact_str(warning));
    }
    check_platform(args.platform, &config.platform).map_err(usage)?;
    let devices = if config.remote.is_some() {
        resolve_remote_devices(&args.devices, args.shards)
    } else {
        resolve_devices(&args.devices, args.shards, &config.platform)
    }
    .map_err(usage)?;
    if let Some(ref app_id) = args.app_id {
        if app_id.trim().is_empty() || has_unsafe_control_or_bidi_char(app_id) {
            return Err(usage("`--app-id` is not a valid app id"));
        }
        if config.platform == "web" {
            validate_http_url(app_id, config.allow_remote_url)
                .map_err(|err| usage(format!("web `--app-id` is not allowed: {err}")))?;
        }
        config.app_id.clone_from(app_id);
    }
    if let Some(secs) = args.timeout {
        config.timeout_ms = secs * 1000;
    }
    config.step_timeout_ms = args.step_timeout.map(|secs| secs * 1000);
    if args.no_checkpoints {
        config.checkpoints_requested = false;
    }

    let suite_error = |err: WorkspaceConfigError| {
        let code = match err {
            WorkspaceConfigError::Invalid(_) => "INVALID_SUITE",
            WorkspaceConfigError::NoMatchingFlows(_) => "NO_MATCHING_FLOWS",
        };
        (code, err.to_string())
    };
    let mut suite = Suite::discover(&SuiteOptions {
        workspace_root: &config.workspace_root,
        path: suite_path,
        config_file: config_yaml,
    })
    .map_err(suite_error)?;

    // The project's own config wins over the suite's.
    let mut env = suite.config.env.clone();
    env.extend(std::mem::take(&mut config.env));
    config.env = env;
    config.env_overrides = env_overrides;
    config.audit = args.audit.settings();
    config.attach_net(deps.net.clone());

    // Every flow and row counts here, also those that tags, `--row` or `--shard` leave out below.
    let mut inputs = SuiteInputs::collect(&suite, &config, file_rows.as_deref(), |flow| {
        collect_flow_closure(&config.workspace_root, flow)
    });
    inputs.protected.extend(data_file.clone());
    let quarantine_file = args
        .quarantine
        .as_ref()
        .map(|path| lexical_normalize(&deps.cwd.join(path)));
    inputs.protected.extend(quarantine_file.clone());
    let redaction = Arc::new(RedactionContext::with_flow_env(
        &config.workspace_root,
        deps.home_dir.as_deref(),
        &config.forbidden_values,
        &deps.env,
        inputs.env.iter().map(|(name, value)| (name, value)),
    ));
    reporting.redaction = Arc::clone(&redaction);
    // Only now: the app id may hold a `redact` value, also in the error for an invalid one.
    if config.installed_app {
        if config.remote.is_none() {
            validate_bundle_id(&config.app_id).map_err(|err| usage(err.to_string()))?;
        }
        deps.output.writeln_stderr(&redaction.redact_str(&format!(
            "deja note: driving the installed app {}; no build is installed or fingerprinted",
            config.app_id
        )));
        if args.checkpoints || config.checkpoints_requested {
            deps.output.writeln_stderr(
                "deja note: checkpoints need a build fingerprint, so every flow is replayed in full",
            );
        }
    }
    check_outputs(
        outputs,
        &config,
        &suite.root,
        &inputs,
        &mut reporting.outputs,
    )?;
    if let Some(message) = config.net_failure() {
        return Err(("NET_ERROR", message.to_string()));
    }

    for warning in &suite.warnings {
        deps.output
            .writeln_stderr(&redaction.redact_str(&format!("deja warning: {warning}")));
    }
    let quarantined = quarantined_goals(&suite, &config, quarantine_file.as_deref(), |warning| {
        deps.output.writeln_stderr(&redaction.redact_str(&warning));
    })
    .map_err(|msg| ("INVALID_QUARANTINE", msg))?;
    let covered: BTreeMap<PathBuf, String> = suite
        .flows
        .iter()
        .map(|flow| {
            let name = workspace_relative_display(&config.workspace_root, &flow.path);
            (flow.path.clone(), quarantine_key(&name))
        })
        .filter(|(_, key)| quarantined.contains(key))
        .collect();
    suite.select(&tags).map_err(suite_error)?;

    let mut flows = expand_rows(
        &suite,
        args,
        &row_selectors,
        file_rows.as_deref(),
        selection,
        &quarantined,
        &config,
        &redaction,
        deps,
    )?;
    // The hooks see the variables of the row.
    let rows: BTreeSet<&DataRow> = flows.iter().map(|flow| &flow.row_env).collect();
    for row in rows {
        let overrides = run_overrides(row, &config.env_overrides);
        check_suite_app(&suite, &config, &overrides).map_err(|msg| ("APP_ID_CONFINEMENT", msg))?;
    }
    if args.heal && flows.iter().any(|flow| !flow.row_env.is_empty()) {
        deps.output.writeln_stderr(
            "deja note: `--heal` does not repair flows with `data` or `matrix`, because a repair for one row could break the others",
        );
    }

    let quarantine_runs = quarantine_runs(covered, &flows);
    let selected_flows = flows.len();
    if let Some((index, total)) = shard {
        flows = flows
            .into_iter()
            .enumerate()
            .filter(|(i, _)| i % total == index - 1)
            .map(|(_, flow)| flow)
            .collect();
        if flows.is_empty() {
            deps.output.writeln_stderr(&format!(
                "deja note: shard {index}/{total} has nothing to run; the suite has {selected_flows} flow(s)"
            ));
        }
    }

    let continue_on_failure = if args.fail_fast {
        false
    } else {
        args.continue_on_failure
            || suite
                .config
                .execution_order
                .continue_on_failure
                .unwrap_or(true)
    };
    config.workspace_hooks = suite.hooks.take().map(Arc::new);
    if let Some(approval) = &selection.approval {
        approval
            .check_config(&config)
            .and_then(|()| approval.check_members(flows.iter().map(|flow| flow.flow_name.as_str())))
            .map_err(|message| (FLOW_CHANGED, message))?;
        // Every flow is checked again once its files are read.
        config.approval = Some(Arc::clone(approval));
    }
    let report = SuiteReport {
        path: match workspace_relative_display(&config.workspace_root, suite_path) {
            path if path.is_empty() => ".".to_string(),
            path => path,
        },
        config_path: suite
            .config_path
            .as_ref()
            .map(|path| workspace_relative_display(&config.workspace_root, path)),
        shard: shard.map(|(index, total)| format!("{index}/{total}")),
        selected_flows,
    };
    let run_args = RunArgs {
        goal: Vec::new(),
        goals: None,
        all: false,
        // One device is already the config's device, and uses the default store like `deja run`.
        devices: if devices.len() > 1 {
            devices
        } else {
            Vec::new()
        },
        changed_from: None,
        always_include: Vec::new(),
        fallback_all_on: Vec::new(),
        verify: false,
        checkpoints: args.checkpoints,
        // The proxy already runs, and reaches the batch through the config.
        net: NetFlags::default(),
        include_tags: Vec::new(),
        exclude_tags: Vec::new(),
        env: Vec::new(),
        trace: args.trace.clone(),
        flow: None,
        device: None,
        store: selection.store.clone(),
        junit: None,
        report: None,
        summary: false,
        rerun_failed: args.rerun_failed,
        retries: args.retries,
        // Already in the config.
        audit: AuditArgs::default(),
    };
    let heal = if args.heal {
        Some(SuiteHeal {
            apply: args.apply_heal,
            chooser: ModelChooser::from_env(&deps.env).map_err(usage)?,
        })
    } else {
        None
    };
    let batch = SuiteBatch {
        config: Arc::new(config),
        redaction,
        flows,
        quarantine_runs,
        protected: inputs.protected.into_iter().collect(),
        data_file,
        continue_on_failure,
        markdown: reporting.outputs.markdown.clone(),
        markdown_handled: AtomicBool::new(false),
        html: reporting.outputs.html.clone(),
        html_handled: AtomicBool::new(false),
        report,
        heal,
        order: args.order,
        smart_retry: args.smart_retry,
        quarantine_file,
    };
    Ok((Arc::new(batch), run_args))
}

/// The keys of the quarantined flows, from the config and `file`. Warns about an entry that names
/// neither a flow of the suite nor another file, such as a flow that was renamed.
fn quarantined_goals(
    suite: &Suite,
    config: &LoadedConfig,
    file: Option<&Path>,
    warn: impl Fn(String),
) -> Result<BTreeSet<String>, String> {
    let mut entries = config.quarantine.clone();
    if let Some(file) = file {
        entries.extend(read_quarantine(file)?);
    }
    let known: BTreeSet<String> = suite
        .flows
        .iter()
        .map(|flow| workspace_relative_display(&config.workspace_root, &flow.path))
        .map(|name| quarantine_key(&name))
        .collect();
    let mut keys = BTreeSet::new();
    for entry in entries {
        let key = quarantine_key(&entry);
        if !known.contains(&key) && !config.workspace_root.join(&entry).exists() {
            warn(format!(
                "deja warning: quarantine entry {entry:?} is not a flow of this suite; use the flow's path from the workspace root"
            ));
        }
        keys.insert(key);
    }
    Ok(keys)
}

/// The arguments of `deja test <path>` without any flag.
pub(crate) fn new_test_args(path: PathBuf) -> TestArgs {
    TestArgs {
        path,
        config_yaml: None,
        include_tags: Vec::new(),
        exclude_tags: Vec::new(),
        env: Vec::new(),
        data: None,
        row: Vec::new(),
        max_rows: DEFAULT_MAX_ROWS as u32,
        platform: None,
        app_id: None,
        installed_app: false,
        devices: Vec::new(),
        shards: None,
        shard: None,
        continue_on_failure: false,
        fail_fast: false,
        rerun_failed: false,
        retries: None,
        smart_retry: false,
        order: TestOrder::Default,
        quarantine: None,
        checkpoints: false,
        no_checkpoints: false,
        net: NetFlags::default(),
        audit: AuditArgs::default(),
        timeout: None,
        step_timeout: None,
        junit: None,
        report: None,
        markdown_summary: None,
        html_report: None,
        trace: None,
        heal: false,
        apply_heal: false,
        watch: WatchArgs::default(),
    }
}

/// The configuration and the redaction with which `deja test <flow>` would run one flow file.
pub(crate) fn plan_single_flow(
    flow: &Path,
    device: Option<&str>,
    env: &[String],
    explicit_config: Option<&Path>,
    deps: &CliDeps,
) -> Result<(LoadedConfig, RedactionContext), Refusal> {
    let args = TestArgs {
        env: env.to_vec(),
        devices: device.map(str::to_string).into_iter().collect(),
        no_checkpoints: true,
        ..new_test_args(flow.to_path_buf())
    };
    let mut reporting = ErrorReporting {
        outputs: Outputs::default(),
        redaction: Arc::new(RedactionContext::new(
            &deps.cwd,
            deps.home_dir.as_deref(),
            &[],
            &deps.env,
        )),
    };
    let outputs = Outputs::default();
    match plan(
        &args,
        explicit_config,
        flow,
        None,
        outputs,
        &mut reporting,
        deps,
        &Selection::default(),
    ) {
        Ok((suite, _)) => Ok(((*suite.config).clone(), (*suite.redaction).clone())),
        Err((code, msg)) => Err((code, reporting.redaction.redact_str(&msg))),
    }
}

/// The files of a flow, itself included. All paths are absolute.
#[derive(Debug, Clone, Default)]
pub(crate) struct WatchedFlow {
    /// Files that are missing are here too, if something names them.
    pub(crate) files: BTreeSet<PathBuf>,
    /// Whether these are all files. If not, one of them is missing or cannot be used.
    pub(crate) complete: bool,
}

/// The files behind a `deja test`, for `--watch`. All paths are absolute.
pub(crate) struct WatchedSuite {
    pub(crate) workspace_root: PathBuf,
    /// The suite directory, or `None` for a single flow.
    pub(crate) dir: Option<PathBuf>,
    /// The selected flows.
    pub(crate) flows: BTreeMap<PathBuf, WatchedFlow>,
    /// Files that every flow depends on: the configuration, and what the suite's hooks use.
    pub(crate) shared: BTreeSet<PathBuf>,
    /// Files and directories that a run writes.
    pub(crate) outputs: Vec<PathBuf>,
    pub(crate) redaction: RedactionContext,
}

impl WatchedSuite {
    /// A file that is missing or broken for a while hides what it uses, so those flows keep the files
    /// that they had in `before`.
    pub(crate) fn keep_known(&mut self, before: &Self) {
        for (path, flow) in self.flows.iter_mut().filter(|(_, flow)| !flow.complete) {
            let known = before.flows.get(path).into_iter();
            flow.files.extend(known.flat_map(|flow| flow.files.clone()));
        }
    }
}

/// `main` and what it uses, directly or not, as far as the files can be read. Unlike
/// [`collect_flow_closure`], this also names files that are missing.
pub(crate) fn named_files(root: &Path, main: &Path) -> BTreeSet<PathBuf> {
    let mut found = BTreeSet::from([main.to_path_buf()]);
    let mut flows = vec![main.to_path_buf()];
    let mut read = 0;
    while let Some(flow) = flows.pop() {
        read += 1;
        if read > MAX_FILES {
            break;
        }
        let text = read_to_string_nofollow_bounded(&flow, MAX_FILE_BYTES).unwrap_or_default();
        for reference in find_flow_references(&text).unwrap_or_default() {
            let Some(dir) = flow.parent() else { continue };
            let path = lexical_normalize(&dir.join(&reference.path));
            if path.starts_with(root)
                && found.insert(path.clone())
                && reference.kind == FlowReferenceKind::Flow
            {
                flows.push(path);
            }
        }
    }
    found
}

/// Finds the files of the suite like [`plan`] does, but without checking whether it can run.
pub(crate) fn watched_suite(
    args: &TestArgs,
    explicit_config: Option<&Path>,
    deps: &CliDeps,
) -> Result<WatchedSuite, (Refusal, RedactionContext)> {
    let absolute = |path: &PathBuf| lexical_normalize(&deps.cwd.join(path));
    let env_overrides = parse_env_args(&args.env).unwrap_or_default();
    let mut redaction = RedactionContext::with_flow_env(
        &deps.cwd,
        deps.home_dir.as_deref(),
        &[],
        &deps.env,
        &env_overrides,
    );
    let load = |redaction: &mut RedactionContext| -> Result<WatchedSuite, Refusal> {
        let tags = parse_flags(args)?.tags;
        let data_file = args.data.as_ref().map(absolute);
        let file_rows = data_file
            .as_deref()
            .map(|path| load_rows(path, args.max_rows))
            .transpose()?;
        let mut config = load_config(&LoadConfigOptions {
            cwd: &deps.cwd,
            explicit_config,
            capability: CommandCapability::Test {
                installed_app: args.installed_app,
            },
            device_override: args.devices.first().map(|device| device.trim()),
            build_override: None,
            env: &deps.env,
        })
        .map_err(|err| ("CONFIG_ERROR", err.to_string()))?;
        config.env_overrides = env_overrides.clone();
        *redaction = RedactionContext::with_flow_env(
            &config.workspace_root,
            deps.home_dir.as_deref(),
            &config.forbidden_values,
            &deps.env,
            config
                .env
                .iter()
                .chain(&config.env_overrides)
                .chain(row_vars(file_rows.as_deref().unwrap_or_default())),
        );
        let invalid = |err: WorkspaceConfigError| ("INVALID_SUITE", err.to_string());
        let path = absolute(&args.path);
        let mut suite = Suite::discover(&SuiteOptions {
            workspace_root: &config.workspace_root,
            path: &path,
            config_file: args.config_yaml.as_ref().map(absolute).as_deref(),
        })
        .map_err(invalid)?;
        let in_workspace = |source: &str| lexical_normalize(&config.workspace_root.join(source));
        let files = |closure: &FlowClosure| -> BTreeSet<PathBuf> {
            let sources = closure.files.iter().map(|file| in_workspace(&file.source));
            sources.collect()
        };
        let mut flow_env = BTreeSet::new();
        for (name, value) in row_vars(file_rows.as_deref().unwrap_or_default()) {
            flow_env.insert((name.clone(), value.clone()));
        }
        let mut flows = BTreeMap::new();
        for flow in &suite.flows {
            let closure = collect_flow_closure(&config.workspace_root, &flow.path).ok();
            flow_env.extend(flow.frontmatter.env.clone());
            if let Some(closure) = &closure {
                let overrides = all_overrides(flow, file_rows.as_deref(), &config.env_overrides);
                flow_env.extend(closure_env_for_each(closure, &config.env, &overrides));
            }
            flows.insert(
                flow.path.clone(),
                match &closure {
                    Some(closure) => {
                        let mut files = files(closure);
                        files.insert(flow.path.clone());
                        WatchedFlow {
                            files,
                            complete: true,
                        }
                    }
                    None => WatchedFlow {
                        files: named_files(&config.workspace_root, &flow.path),
                        complete: false,
                    },
                },
            );
        }
        flow_env.extend(suite.config.env.clone());
        *redaction = RedactionContext::with_flow_env(
            &config.workspace_root,
            deps.home_dir.as_deref(),
            &config.forbidden_values,
            &deps.env,
            config
                .env
                .iter()
                .chain(&config.env_overrides)
                .chain(flow_env.iter().map(|(name, value)| (name, value))),
        );
        suite.select(&tags).map_err(invalid)?;
        flows.retain(|path, _| suite.flows.iter().any(|flow| flow.path == *path));

        let mut shared = BTreeSet::from([config.config_path.clone()]);
        shared.extend(suite.config_path.clone());
        shared.extend(args.quarantine.as_ref().map(absolute));
        shared.extend(data_file);
        if let Some(hooks) = &suite.hooks {
            shared.extend(files(&hooks.closure));
        }
        let outputs = [
            &args.junit,
            &args.report,
            &args.markdown_summary,
            &args.html_report,
        ];
        let trace = args.trace.as_ref().and_then(Option::as_ref);
        let outputs = outputs.into_iter().flatten().chain(trace).map(absolute);
        Ok(WatchedSuite {
            outputs: outputs.chain(config.junit.clone()).collect(),
            dir: path.is_dir().then(|| suite.root.clone()),
            workspace_root: config.workspace_root,
            flows,
            shared,
            redaction: redaction.clone(),
        })
    };
    load(&mut redaction).map_err(|refusal| (refusal, redaction))
}

/// `K/N` with `1 <= K <= N`.
fn parse_shard(raw: &str) -> Result<(usize, usize), String> {
    let parsed = raw.split_once('/').and_then(|(index, total)| {
        let index: usize = index.trim().parse().ok()?;
        let total: usize = total.trim().parse().ok()?;
        (index >= 1 && index <= total).then_some((index, total))
    });
    parsed.ok_or_else(|| {
        format!("`--shard` must be K/N with K from 1 to N, for example `1/2` (got {raw:?})")
    })
}

/// The device of a remote runner. A runner is one session, so two workers would disturb each other.
pub(crate) fn resolve_remote_devices(
    raw: &[impl AsRef<str>],
    shards: Option<u32>,
) -> Result<Vec<String>, String> {
    let mut devices: Vec<String> = raw.iter().map(|d| d.as_ref().trim().to_string()).collect();
    devices.sort();
    devices.dedup();
    if devices.len() > 1 || shards.is_some_and(|shards| shards > 1) {
        return Err(
            "a remote runner drives one device at a time, so `remote` cannot be used with several devices or shards"
                .to_string(),
        );
    }
    Ok(devices)
}

/// The distinct devices to run on, by their canonical names. Empty means the configured one: Déjà never picks others itself.
pub(crate) fn resolve_devices(
    raw: &[impl AsRef<str>],
    shards: Option<u32>,
    platform: &str,
) -> Result<Vec<String>, String> {
    let mut devices: Vec<String> = Vec::new();
    for device in raw {
        let device = device.as_ref().trim();
        let device = if platform == "ios" {
            validate_udid(device).map_err(|err| match err {
                IosDriverError::PhysicalDevice(message) => message,
                err => format!("iOS `--device` must be a simulator UDID (got {device:?}): {err}"),
            })?
        } else if platform == "android" {
            validate_serial(device).map_err(|err| {
                format!("Android `--device` must be an ADB serial (got {device:?}): {err}")
            })?
        } else {
            device.to_string()
        };
        if !devices.contains(&device) {
            devices.push(device);
        }
    }
    if let Some(shards) = shards {
        let shards = shards as usize;
        if shards > devices.len().max(1) {
            return Err(format!(
                "`--shards {shards}` needs `--devices` with at least {shards} different targets (got {}); Déjà never picks devices itself",
                devices.len()
            ));
        }
        devices.truncate(shards);
    }
    Ok(devices)
}

/// The command-line variables of every run that `flow` can have: without a row, and with each one.
fn all_overrides(
    flow: &SuiteFlow,
    file_rows: Option<&[DataRow]>,
    cli: &BTreeMap<String, String>,
) -> Vec<BTreeMap<String, String>> {
    let inline = flow.frontmatter.data.as_ref();
    // A flow with more rows never runs.
    let inline = inline.and_then(|data| data.rows(MAX_ROWS).ok());
    let rows = file_rows
        .into_iter()
        .flatten()
        .chain(inline.iter().flatten());
    std::iter::once(cli.clone())
        .chain(rows.map(|row| run_overrides(row, cli)))
        .collect()
}

/// The workspace `appId` and hooks must stay with the app under test, like every flow. `overrides` are the
/// variables of the run that win over all others.
pub(crate) fn check_suite_app(
    suite: &Suite,
    config: &LoadedConfig,
    overrides: &BTreeMap<String, String>,
) -> Result<(), String> {
    if let Some(ref app_id) = suite.config.app_id {
        let resolved = EnvStack::with_overrides(config.env.clone(), overrides.clone())
            .interpolate(app_id)
            .map_err(|err| err.to_string())?;
        if resolved != config.app_id {
            return Err(format!(
                "the suite's config.yaml is for app {resolved:?}, but this run targets {:?}; change `appId` in deja.config.json or pass `--app-id`",
                config.app_id
            ));
        }
    }
    if let Some(ref hooks) = suite.hooks {
        validate_workspace_hooks_app_id_confinement(hooks, &config.app_id, &config.env, overrides)?;
    }
    Ok(())
}

/// What has to be known about the suite's files before anything is written or printed.
#[derive(Default)]
pub(crate) struct SuiteInputs {
    /// Every file the suite is known to read.
    protected: BTreeSet<PathBuf>,
    /// Every variable the suite may set, for redaction.
    pub(crate) env: BTreeSet<(String, String)>,
    /// The first flow whose files could not all be listed. `protected` is incomplete then. The error is
    /// not kept: it can quote a secret from a flow that was not loaded, which redaction does not know.
    incomplete: Option<PathBuf>,
}

impl SuiteInputs {
    /// Looks at all flows of `suite`, with all their rows, and its hooks. `file_rows` are those of `--data`.
    /// `load` lists the files of one flow; they come with
    /// their contents, so each result is dropped before the next flow is loaded.
    pub(crate) fn collect<C: Borrow<FlowClosure>>(
        suite: &Suite,
        config: &LoadedConfig,
        file_rows: Option<&[DataRow]>,
        mut load: impl FnMut(&Path) -> Result<C, CoreError>,
    ) -> Self {
        let mut inputs = Self::default();
        let (base, overrides) = (&config.env, &config.env_overrides);
        for env in [&suite.config.env, base, overrides] {
            inputs.env.extend(env.clone());
        }
        for row in file_rows.into_iter().flatten() {
            inputs.env.extend(row.clone());
        }
        inputs.protected.extend(suite.config_path.clone());
        if let Some(ref hooks) = suite.hooks {
            inputs.protect(&hooks.closure, config);
            inputs
                .env
                .extend(workspace_hooks_env(hooks, base, [overrides]));
        }
        for flow in &suite.flows {
            if let Some(ref data) = flow.frontmatter.data {
                let pairs = data.pairs();
                let pairs = pairs.map(|(name, value)| (name.to_string(), value.to_string()));
                inputs.env.extend(pairs);
            }
            let overrides = all_overrides(flow, file_rows, overrides);
            if let Some(ref hooks) = suite.hooks {
                let vars = workspace_hooks_env(hooks, base, &overrides);
                inputs.env.extend(vars);
            }
            inputs.protected.insert(flow.path.clone());
            inputs.env.extend(flow.frontmatter.env.clone());
            match load(&flow.path) {
                Ok(closure) => {
                    let closure = closure.borrow();
                    inputs.protect(closure, config);
                    inputs
                        .env
                        .extend(closure_env_for_each(closure, base, &overrides));
                }
                // The flow fails on its own later, if it is selected.
                Err(_) => {
                    inputs.incomplete.get_or_insert_with(|| flow.path.clone());
                }
            }
        }
        inputs
    }

    fn protect(&mut self, closure: &FlowClosure, config: &LoadedConfig) {
        let sources = closure.files.iter().map(|file| &file.source);
        self.protected
            .extend(sources.map(|source| lexical_normalize(&config.workspace_root.join(source))));
    }

    /// If a flow's files are not all known, refuses every path that could be one of them: any in the
    /// suite, and any existing file in the workspace. Flows cannot use files outside the workspace.
    fn refuse_unknown_file(
        &self,
        flag: &str,
        path: &Path,
        suite_root: &Path,
        workspace_root: &Path,
    ) -> Result<(), Refusal> {
        let Some(ref flow) = self.incomplete else {
            return Ok(());
        };
        let resolved = resolve_with_nearest_ancestor(path).unwrap_or_else(|_| path.to_path_buf());
        let is_inside = |root: &Path| path_inside(root, path) || path_inside(root, &resolved);
        let reason = if is_inside(suite_root) {
            "is in the suite"
        } else if is_inside(workspace_root) && fs::symlink_metadata(path).is_ok() {
            "already exists"
        } else {
            return Ok(());
        };
        Err((
            "OUTPUT_PATH_REFUSED",
            format!(
                "refusing to write {flag} to {}: it {reason} and could be a file that {} uses (could not enumerate flow inputs); fix that flow, or use a new file outside the suite",
                path.display(),
                workspace_relative_display(workspace_root, flow),
            ),
        ))
    }
}

/// Checks the outputs against every file of the project and the suite, and moves those that are safe to
/// write into `accepted`. The JUnit file is also made ready, which removes a stale one.
fn check_outputs(
    outputs: Outputs,
    config: &LoadedConfig,
    suite_root: &Path,
    inputs: &SuiteInputs,
    accepted: &mut Outputs,
) -> Result<(), Refusal> {
    // `junit` in deja.config.json applies here too, when `--junit` is not given.
    let (junit_flag, junit) = match outputs.junit {
        Some(path) => ("--junit", Some(path)),
        None => ("config `junit`", config.junit.clone()),
    };
    for (flag, other) in [
        ("--report", &outputs.report),
        ("--markdown-summary", &outputs.markdown),
        ("--html-report", &outputs.html),
    ] {
        validate_distinct_outputs((junit_flag, junit.as_deref()), (flag, other.as_deref()))
            .map_err(|msg| ("OUTPUT_PATH_COLLISION", msg))?;
    }

    let manifest = collect_config_manifest_protected_paths(config);
    let protected: Vec<&Path> = inputs.protected.iter().map(PathBuf::as_path).collect();
    let check = |flag: &str, path: &Path| {
        refuse_source_file(flag, path)?;
        validate_explicit_output_path_with_precomputed_manifest(
            path, flag, config, None, &manifest, &protected,
        )
        .map_err(|msg| ("OUTPUT_PATH_REFUSED", msg))?;
        inputs.refuse_unknown_file(flag, path, suite_root, &config.workspace_root)
    };
    // All are checked, so that one refused path does not keep the error out of the others.
    let mut refusals = Vec::new();
    let mut accept = |flag: &str, path: Option<PathBuf>| {
        let path = path?;
        check(flag, &path)
            .map_err(|refusal| refusals.push(refusal))
            .ok()
            .map(|()| path)
    };
    accepted.markdown = accept("--markdown-summary", outputs.markdown);
    accepted.html = accept("--html-report", outputs.html);
    accepted.report = accept("--report", outputs.report);
    accepted.junit = accept(junit_flag, junit);
    if let Some(path) = accepted.junit.as_deref()
        && let Err(err) = prepare_safe_junit(path)
    {
        refusals.push((
            "JUNIT_ERROR",
            format!("cannot prepare JUnit path {}: {err}", path.display()),
        ));
        accepted.junit = None;
    }
    refusals.into_iter().next().map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    #[test]
    fn shard_must_be_k_of_n() {
        assert_eq!(parse_shard("1/2"), Ok((1, 2)));
        assert_eq!(parse_shard("3/3"), Ok((3, 3)));
        for bad in ["", "1", "0/2", "3/2", "1/0", "a/b", "1/2/3", "-1/2"] {
            assert!(parse_shard(bad).is_err(), "{bad:?}");
        }
    }

    /// Closures hold the contents of flows and media, so a large suite must not keep them all.
    #[test]
    fn closures_are_loaded_one_at_a_time() {
        struct Loaded<'a>(FlowClosure, &'a Cell<usize>);
        impl Borrow<FlowClosure> for Loaded<'_> {
            fn borrow(&self) -> &FlowClosure {
                &self.0
            }
        }
        impl Drop for Loaded<'_> {
            fn drop(&mut self) {
                self.1.set(self.1.get() - 1);
            }
        }

        let root = std::env::temp_dir().join(format!("deja-one-closure-{}", std::process::id()));
        fs::create_dir_all(root.join("suite")).unwrap();
        let root = fs::canonicalize(&root).unwrap();
        for name in ["a", "b", "c"] {
            let flow = format!(
                "appId: com.example.app\nenv:\n  {name}_TOKEN: tok-{name}\n---\n- addMedia:\n    - {name}.png\n"
            );
            fs::write(root.join(format!("suite/{name}.yaml")), flow).unwrap();
            fs::write(root.join(format!("suite/{name}.png")), "png").unwrap();
        }
        fs::write(root.join("app.bin"), "app").unwrap();
        fs::write(
            root.join("deja.config.json"),
            r#"{"workspaceRoot":".","platform":"android","appId":"com.example.app","buildPath":"app.bin","device":"d1"}"#,
        )
        .unwrap();
        let config = load_config(&LoadConfigOptions {
            cwd: &root,
            explicit_config: None,
            capability: CommandCapability::Execute,
            device_override: None,
            build_override: None,
            env: &std::collections::BTreeMap::new(),
        })
        .unwrap();
        let suite = Suite::discover(&SuiteOptions {
            workspace_root: &root,
            path: &root.join("suite"),
            config_file: None,
        })
        .unwrap();

        let alive = Cell::new(0);
        let mut loads = 0;
        let inputs = SuiteInputs::collect(&suite, &config, None, |flow| {
            assert_eq!(alive.get(), 0, "the previous closure is still in memory");
            alive.set(1);
            loads += 1;
            Ok(Loaded(collect_flow_closure(&root, flow)?, &alive))
        });
        assert_eq!((loads, alive.get()), (3, 0));
        for name in ["a", "b", "c"] {
            let png = root.join(format!("suite/{name}.png"));
            assert!(inputs.protected.contains(&png), "{name}");
            let token = (format!("{name}_TOKEN"), format!("tok-{name}"));
            assert!(inputs.env.contains(&token), "{name}");
        }
        assert!(inputs.incomplete.is_none());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn shards_need_that_many_different_devices() {
        let resolve = |raw: &[&str], shards| {
            let raw: Vec<String> = raw.iter().map(ToString::to_string).collect();
            resolve_devices(&raw, shards, "android")
        };
        assert_eq!(resolve(&[], None).unwrap(), Vec::<String>::new());
        assert_eq!(resolve(&[], Some(1)).unwrap(), Vec::<String>::new());
        assert_eq!(resolve(&["d1", " d2", "d1"], None).unwrap(), ["d1", "d2"]);
        assert_eq!(resolve(&["d1", "d2", "d3"], Some(2)).unwrap(), ["d1", "d2"]);
        for devices in [&[][..], &["d1"], &["d1", "d1"]] {
            let err = resolve(devices, Some(2)).unwrap_err();
            assert!(
                err.contains("`--devices` with at least 2 different targets"),
                "{err}"
            );
        }
        assert!(resolve_devices(&["iPhone 17".to_string()], None, "ios").is_err());
    }
}
