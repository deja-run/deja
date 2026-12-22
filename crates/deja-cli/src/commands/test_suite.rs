//! `deja test <PATH>` — runs a Maestro flow or suite directory as is, with no `deja.walks.json` and
//! nothing remembered first. This plans the suite; the batch engine of `deja run --all` runs it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use deja_core::{FlowClosure, MAX_FILE_BYTES, collect_flow_closure};
use deja_driver_ios::validate_udid;
use deja_driver_web::validate_loopback_http_url;
use deja_flow::{
    EnvStack, Suite, SuiteOptions, WorkspaceConfigError, closure_env,
    validate_workspace_hooks_app_id_confinement,
};

use crate::CliDeps;
use crate::cli::{RunArgs, TestArgs};
use crate::commands::exec_common::{
    collect_config_manifest_protected_paths, emit_early_exec_error, parse_env_args,
    parse_tag_filter, validate_distinct_outputs, validate_early_output_path,
    validate_explicit_output_path_with_precomputed_manifest,
};
use crate::commands::manifest::has_unsafe_control_or_bidi_char;
use crate::commands::run_batch::{SuiteBatch, SuiteBatchFlow, run_suite};
use crate::config::{CommandCapability, LoadConfigOptions, LoadedConfig, load_config};
use crate::exit_codes::EXIT_USAGE_OR_CONFIG;
use crate::fs_safe::{
    lexical_normalize, path_inside, read_to_string_nofollow_bounded, write_atomic_nofollow_excl,
};
use crate::markdown_summary::render_error_markdown;
use crate::output::{
    RedactionContext, SuiteReport, prepare_safe_junit, workspace_relative_display,
};

/// A refusal before any flow runs: error code and message.
type Refusal = (&'static str, String);

#[derive(Default)]
struct Outputs {
    /// `--junit`, or once the config is loaded, also its `junit`.
    junit: Option<PathBuf>,
    report: Option<PathBuf>,
    markdown: Option<PathBuf>,
}

impl Outputs {
    fn labelled(&self) -> [(&'static str, Option<&Path>); 3] {
        [
            ("--junit", self.junit.as_deref()),
            ("--report", self.report.as_deref()),
            ("--markdown-summary", self.markdown.as_deref()),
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

pub async fn run(
    args: &TestArgs,
    explicit_config: Option<&Path>,
    json_mode: bool,
    deps: &CliDeps,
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
    let outputs = Outputs {
        junit: args.junit.as_ref().map(absolute),
        report: args.report.as_ref().map(absolute),
        markdown: args.markdown_summary.as_ref().map(absolute),
    };

    let inputs: Vec<&Path> = [Some(suite_path.as_path()), config_yaml.as_deref()]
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
    );
    let ErrorReporting { outputs, redaction } = reporting;
    let (suite, run_args) = match planned {
        Ok(planned) => planned,
        Err((code, msg)) => {
            if let Some(ref path) = outputs.markdown {
                write_error_markdown(path, &msg, &redaction, deps);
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
    exit_code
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
    let [junit, report, markdown] = outputs.labelled();
    for (first, second) in [(junit, report), (junit, markdown), (report, markdown)] {
        validate_distinct_outputs(first, second).map_err(|msg| ("OUTPUT_PATH_COLLISION", msg))?;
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

fn plan(
    args: &TestArgs,
    explicit_config: Option<&Path>,
    suite_path: &Path,
    config_yaml: Option<&Path>,
    outputs: Outputs,
    reporting: &mut ErrorReporting,
    deps: &CliDeps,
) -> Result<(Arc<SuiteBatch>, RunArgs), Refusal> {
    let env_overrides = parse_env_args(&args.env).map_err(usage)?;
    let tags = parse_tag_filter(&args.include_tags, &args.exclude_tags).map_err(usage)?;
    let shard = args
        .shard
        .as_deref()
        .map(parse_shard)
        .transpose()
        .map_err(usage)?;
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

    let mut config = load_config(&LoadConfigOptions {
        cwd: &deps.cwd,
        explicit_config,
        capability: CommandCapability::Execute,
        device_override: args.devices.first().map(|device| device.trim()),
        build_override: None,
        env: &deps.env,
    })
    .map_err(|err| {
        let mut msg = err.to_string();
        if msg.contains("configuration file not found") {
            msg.push_str(
                "; `deja test` needs one with at least `workspaceRoot`, `platform`, `appId` and `buildPath`",
            );
        }
        ("CONFIG_ERROR", msg)
    })?;
    for warning in &config.warnings {
        deps.output.writeln_stderr(warning);
    }
    if let Some(platform) = args.platform
        && platform.as_str() != config.platform
    {
        return Err(usage(format!(
            "`--platform {}` does not match the config, which is for {}; pass the {} config with `--config`",
            platform.as_str(),
            config.platform,
            platform.as_str()
        )));
    }
    let devices = resolve_devices(&args.devices, args.shards, &config.platform).map_err(usage)?;
    if let Some(ref app_id) = args.app_id {
        if app_id.trim().is_empty() || has_unsafe_control_or_bidi_char(app_id) {
            return Err(usage("`--app-id` is not a valid app id"));
        }
        if config.platform == "web" {
            validate_loopback_http_url(app_id)
                .map_err(|err| usage(format!("web `--app-id` must be a loopback URL: {err}")))?;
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

    // Every flow counts here, also those that tags or `--shard` leave out below.
    let (closures, unreadable) = suite_closures(&suite, &config);
    let flow_env = suite_env(&suite, &closures, &config);
    let redaction = Arc::new(RedactionContext::with_flow_env(
        &config.workspace_root,
        deps.home_dir.as_deref(),
        &config.forbidden_values,
        &deps.env,
        flow_env.iter().map(|(name, value)| (name, value)),
    ));
    reporting.redaction = Arc::clone(&redaction);
    let protected = protected_files(&suite, &closures, &unreadable, &config);
    check_outputs(outputs, &config, &protected, &mut reporting.outputs)?;

    for warning in &suite.warnings {
        deps.output
            .writeln_stderr(&redaction.redact_str(&format!("deja warning: {warning}")));
    }
    suite.select(&tags).map_err(suite_error)?;

    check_suite_app(&suite, &config).map_err(|msg| ("APP_ID_CONFINEMENT", msg))?;

    let mut flows = Vec::with_capacity(suite.flows.len());
    for flow in &suite.flows {
        let name = workspace_relative_display(&config.workspace_root, &flow.path);
        if has_unsafe_control_or_bidi_char(&name) {
            return Err((
                "INVALID_SUITE",
                format!(
                    "flow path contains unsafe control, line-break, bidi, or zero-width characters: {name:?}"
                ),
            ));
        }
        flows.push(SuiteBatchFlow {
            name,
            path: flow.path.clone(),
        });
    }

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
        verify: false,
        checkpoints: args.checkpoints,
        include_tags: Vec::new(),
        exclude_tags: Vec::new(),
        env: Vec::new(),
        flow: None,
        device: None,
        store: None,
        junit: None,
        report: None,
        summary: false,
        rerun_failed: args.rerun_failed,
        retries: args.retries,
    };
    let batch = SuiteBatch {
        config: Arc::new(config),
        redaction,
        flows,
        protected,
        continue_on_failure,
        markdown: reporting.outputs.markdown.clone(),
        markdown_handled: AtomicBool::new(false),
        report,
    };
    Ok((Arc::new(batch), run_args))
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

/// The distinct devices to run on. Empty means the configured one: Déjà never picks others itself.
fn resolve_devices(
    raw: &[String],
    shards: Option<u32>,
    platform: &str,
) -> Result<Vec<String>, String> {
    let mut devices: Vec<String> = Vec::new();
    for device in raw {
        let device = device.trim();
        let device = if platform == "ios" {
            validate_udid(device).map_err(|err| {
                format!("iOS `--device` must be a simulator UDID (got {device:?}): {err}")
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
                "`--shards {shards}` needs `--devices` with at least {shards} different targets (got {}); Déjà never boots or picks devices itself",
                devices.len()
            ));
        }
        devices.truncate(shards);
    }
    Ok(devices)
}

/// The workspace `appId` and hooks must stay with the app under test, like every flow.
fn check_suite_app(suite: &Suite, config: &LoadedConfig) -> Result<(), String> {
    if let Some(ref app_id) = suite.config.app_id {
        let resolved = EnvStack::with_overrides(config.env.clone(), config.env_overrides.clone())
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
        validate_workspace_hooks_app_id_confinement(
            hooks,
            &config.app_id,
            &config.env,
            &config.env_overrides,
        )?;
    }
    Ok(())
}

/// The files of every flow in the suite and of its hooks, and the flows whose files cannot all be
/// read. Such a flow fails on its own later, if it is selected.
fn suite_closures(suite: &Suite, config: &LoadedConfig) -> (Vec<FlowClosure>, Vec<PathBuf>) {
    let mut closures: Vec<FlowClosure> = suite
        .hooks
        .iter()
        .map(|hooks| hooks.closure.clone())
        .collect();
    let mut unreadable = Vec::new();
    for flow in &suite.flows {
        match collect_flow_closure(&config.workspace_root, &flow.path) {
            Ok(closure) => closures.push(closure),
            Err(_) => unreadable.push(flow.path.clone()),
        }
    }
    (closures, unreadable)
}

/// Every existing file that the text of `flow`, or of a flow it names, seems to refer to. For flows
/// that do not parse, such as unfinished ones, whose files must not be overwritten either.
fn mentioned_files(root: &Path, flow: &Path) -> BTreeSet<PathBuf> {
    let mut found = BTreeSet::new();
    let mut pending = vec![flow.to_path_buf()];
    while let Some(flow) = pending.pop() {
        let Ok(text) = read_to_string_nofollow_bounded(&flow, MAX_FILE_BYTES) else {
            continue;
        };
        let dir = flow.parent().unwrap_or(root);
        for line in text.lines() {
            let words = line.split(|c: char| c.is_whitespace() || "\"'[]{},".contains(c));
            // A name may have spaces, so also the whole value after a `- ` or `key: `.
            let values = line
                .match_indices(": ")
                .chain(line.match_indices("- "))
                .map(|(at, _)| line[at + 2..].trim().trim_matches(['"', '\'']));
            for name in words.chain(values).filter(|name| !name.is_empty()) {
                let path = lexical_normalize(&dir.join(name));
                if path_inside(root, &path) && path.is_file() && found.insert(path.clone()) {
                    let extension = path.extension().and_then(|ext| ext.to_str());
                    if matches!(extension, Some("yaml" | "yml")) {
                        pending.push(path);
                    }
                }
            }
        }
    }
    found
}

/// Every variable the suite may set, for redaction: from the configs, the command line, and all `env`
/// blocks of flows, subflows and hooks. A value that refers to others is also listed resolved.
fn suite_env(
    suite: &Suite,
    closures: &[FlowClosure],
    config: &LoadedConfig,
) -> Vec<(String, String)> {
    /// Longest chain of variables that refer to each other.
    const MAX_REFERENCES: usize = 8;

    let owned = |env: &BTreeMap<String, String>| -> Vec<(String, String)> {
        env.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
    };
    let headers = suite.flows.iter().map(|flow| owned(&flow.frontmatter.env));
    let mut all = Vec::new();
    for vars in closures.iter().map(closure_env).chain(headers) {
        let mut base = config.env.clone();
        base.extend(vars.iter().cloned());
        let env = EnvStack::with_overrides(base, config.env_overrides.clone());
        for (name, value) in vars {
            let mut resolved = value.clone();
            for _ in 0..MAX_REFERENCES {
                match env.interpolate(&resolved) {
                    Ok(next) if next != resolved => {
                        all.push((name.clone(), next.clone()));
                        resolved = next;
                    }
                    _ => break,
                }
            }
            all.push((name, value));
        }
    }
    for env in [&suite.config.env, &config.env, &config.env_overrides] {
        all.extend(owned(env));
    }
    all
}

/// Every file the suite reads.
fn protected_files(
    suite: &Suite,
    closures: &[FlowClosure],
    unreadable: &[PathBuf],
    config: &LoadedConfig,
) -> Vec<PathBuf> {
    let root = &config.workspace_root;
    let mut files: BTreeSet<PathBuf> = suite.config_path.iter().cloned().collect();
    for file in closures.iter().flat_map(|closure| &closure.files) {
        files.insert(lexical_normalize(&root.join(&file.source)));
    }
    files.extend(
        unreadable
            .iter()
            .flat_map(|flow| mentioned_files(root, flow)),
    );
    files.extend(suite.flows.iter().map(|flow| flow.path.clone()));
    files.into_iter().collect()
}

/// Checks the outputs against every file of the project and the suite, and moves those that are safe to
/// write into `accepted`. The JUnit file is also made ready, which removes a stale one.
fn check_outputs(
    outputs: Outputs,
    config: &LoadedConfig,
    protected: &[PathBuf],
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
    ] {
        validate_distinct_outputs((junit_flag, junit.as_deref()), (flag, other.as_deref()))
            .map_err(|msg| ("OUTPUT_PATH_COLLISION", msg))?;
    }

    let manifest = collect_config_manifest_protected_paths(config);
    let protected: Vec<&Path> = protected.iter().map(PathBuf::as_path).collect();
    let check = |flag: &str, path: &Path| {
        refuse_source_file(flag, path)?;
        validate_explicit_output_path_with_precomputed_manifest(
            path, flag, config, None, &manifest, &protected,
        )
        .map_err(|msg| ("OUTPUT_PATH_REFUSED", msg))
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
    use super::*;

    #[test]
    fn shard_must_be_k_of_n() {
        assert_eq!(parse_shard("1/2"), Ok((1, 2)));
        assert_eq!(parse_shard("3/3"), Ok((3, 3)));
        for bad in ["", "1", "0/2", "3/2", "1/0", "a/b", "1/2/3", "-1/2"] {
            assert!(parse_shard(bad).is_err(), "{bad:?}");
        }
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
