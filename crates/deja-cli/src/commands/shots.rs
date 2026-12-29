//! `deja shots` — runs flows and collects their screenshots, by theme, with a contact sheet.
//!
//! Records no runs and no validations: how an app looks says nothing about whether a walk still works.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use deja_core::{CoreError, FlowClosure, RunCommand, collect_flow_closure};
use deja_driver_ios::Appearance;
use deja_flow::{
    CancellationToken, ColorScheme, Comparison, PixelDiff, Pixels, PlatformDriver, Suite,
    SuiteOptions, closure_env,
};
use deja_store::{SqliteStoreOptions, SqliteWalkStore, StoreError};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tracing::warn;

use crate::CliDeps;
use crate::cli::{ShotsArgs, Theme};
use crate::commands::exec_common::{
    AttemptOutput, INSTALLED_APP_FINGERPRINT, RunEvidence, allocate_report_rel_path,
    build_consumer_flows, build_driver_context, check_closure_forbidden_values,
    emit_early_exec_error, execute_single_attempt, make_walk_identity, parse_env_args,
    parse_goal_tokens, validate_run_app_id_confinement,
};
use crate::commands::run::{RunPlan, plan_execution};
use crate::commands::test_suite::{Selection, SuiteInputs, check_suite_app};
use crate::config::{CommandCapability, LoadConfigOptions, LoadedConfig, load_config};
use crate::contact_sheet::{SheetBaseline, SheetCard, SheetImage, embed, embed_overlay, render};
use crate::driver_factory::{DriverContext, DriverFactory, SimulatorScreen};
use crate::exit_codes::{
    EXIT_FAILURE, EXIT_OK, EXIT_USAGE_OR_CONFIG, exit_code_for_cancel_signal,
    exit_code_for_outcome, exit_code_for_store_error,
};
use crate::fs_safe::{
    FileIdentity, create_private_dir_confined, is_symlink_or_escapes, lexical_normalize,
    open_read_nofollow, path_inside, write_atomic_nofollow_excl_with_mode,
    write_new_confined_with_mode,
};
use crate::output::{OutputSink, RedactionContext, workspace_relative_display};
use crate::run_approval::FLOW_CHANGED;

const REPORT_KIND: &str = "deja-shots";
const REPORT_SCHEMA_VERSION: u32 = 1;
const REPORT_FILE: &str = "shots.json";
const SHEET_FILE: &str = "contact-sheet.html";
/// Below `--out`, next to the directories of the themes.
const DIFF_DIR: &str = "diff";
const MAX_SCREENSHOT_BYTES: u64 = 64 * 1024 * 1024;
/// Name of the screenshot of a flow that takes none itself.
const FINAL_SHOT: &str = "final";
const MAX_SLUG_CHARS: usize = 80;

/// An error code for `--json`, a message, and the exit code.
struct ShotsError(&'static str, String, u8);

fn usage(message: impl Into<String>) -> ShotsError {
    ShotsError("USAGE_ERROR", message.into(), EXIT_USAGE_OR_CONFIG)
}

fn store_error(err: &StoreError) -> ShotsError {
    ShotsError(err.code(), err.to_string(), exit_code_for_store_error(err))
}

/// One flow to run, with the environment and hooks of the suite it came from.
struct PlannedFlow {
    /// The path of the flow or the name of the goal. Redacted once everything is planned.
    label: String,
    slug: String,
    config: Arc<LoadedConfig>,
    closure: Arc<FlowClosure>,
}

struct Plan {
    config: LoadedConfig,
    flows: Vec<PlannedFlow>,
    fingerprint: String,
    out: PathBuf,
    baseline: Option<Baseline>,
    /// How much a color channel may differ.
    tolerance: u8,
    /// Percent of the pixels that may differ from the baseline. `None` if nobody asked to judge that.
    threshold: Option<f64>,
    /// `None` runs the flows once, with the theme the device has.
    themes: Vec<Option<Appearance>>,
}

/// The result of one flow in one theme.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct FlowRun {
    flow: String,
    theme: &'static str,
    passed: bool,
    duration_ms: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    errors: Vec<String>,
    /// Workspace-relative failure evidence.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    failure_artifacts: Vec<String>,
}

/// One screenshot in one theme, still in the staging directory.
struct Capture {
    flow: usize,
    theme: &'static str,
    /// Shown to people. The same in every theme.
    name: String,
    file: PathBuf,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ShotImage {
    theme: &'static str,
    /// Workspace-relative.
    path: String,
    /// Of the PNG file, so that a later run deletes it only if nobody changed it.
    sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    baseline: Option<PixelDiff>,
    /// Whether that is within the threshold.
    #[serde(skip_serializing_if = "Option::is_none")]
    baseline_passed: Option<bool>,
    /// The changed pixels in red.
    #[serde(skip_serializing_if = "Option::is_none")]
    diff: Option<DiffImage>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DiffImage {
    /// Workspace-relative.
    path: String,
    sha256: String,
}

/// How the screenshots compare with the baseline. All of them count, in every theme.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct BaselineSummary {
    pixel_tolerance: u8,
    changed: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    threshold_pct: Option<f64>,
    fail_on_diff: bool,
    /// Over the threshold, of another size, or not in the baseline. `0` without a threshold.
    failed: usize,
}

impl BaselineSummary {
    fn new(args: &ShotsArgs, plan: &Plan, shots: &[Shot]) -> Option<Self> {
        plan.baseline.as_ref()?;
        let images = || shots.iter().flat_map(|shot| &shot.images);
        let is_changed = |image: &&ShotImage| image.baseline.is_some_and(|d| !d.is_unchanged());
        Some(Self {
            pixel_tolerance: plan.tolerance,
            changed: images().filter(is_changed).count(),
            threshold_pct: plan.threshold,
            fail_on_diff: args.fail_on_diff,
            failed: images()
                .filter(|image| image.baseline_passed == Some(false))
                .count(),
        })
    }

    /// Whether the command has to fail.
    fn blocks(&self) -> bool {
        self.fail_on_diff && self.failed > 0
    }
}

/// One screen in all its themes.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Shot {
    flow: String,
    name: String,
    images: Vec<ShotImage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    light_vs_dark: Option<PixelDiff>,
}

const fn theme_name(theme: Option<Appearance>) -> &'static str {
    match theme {
        Some(theme) => theme.as_str(),
        None => "default",
    }
}

pub async fn run(
    args: &ShotsArgs,
    explicit_config: Option<&Path>,
    json_mode: bool,
    deps: &CliDeps,
) -> u8 {
    run_for(
        args,
        explicit_config,
        json_mode,
        deps,
        &Selection::default(),
    )
    .await
}

/// [`run`] for a caller inside Déjà. `selection.only` is for `deja test`.
pub(crate) async fn run_for(
    args: &ShotsArgs,
    explicit_config: Option<&Path>,
    json_mode: bool,
    deps: &CliDeps,
    selection: &Selection,
) -> u8 {
    let mut redaction = RedactionContext::with_flow_env(
        &deps.cwd,
        deps.home_dir.as_deref(),
        &[],
        &deps.env,
        &parse_env_args(&args.env).unwrap_or_default(),
    );
    let result = match plan(args, explicit_config, deps, selection, &mut redaction).await {
        Ok(plan) => shoot(args, &plan, json_mode, deps, &redaction).await,
        Err(err) => Err(err),
    };
    match result {
        Ok(code) => code,
        // Cancelling makes whatever was going on fail, so that error is of no use.
        Err(_) if deps.cancel.is_cancelled() => emit_error(
            deps,
            json_mode,
            &redaction,
            "CANCELLED",
            "cancelled; no screenshots were saved",
            exit_code_for_cancel_signal(deps.cancel_signal.load(Ordering::SeqCst)),
        ),
        Err(ShotsError(code, message, exit)) => {
            emit_error(deps, json_mode, &redaction, code, &message, exit)
        }
    }
}

fn emit_error(
    deps: &CliDeps,
    json_mode: bool,
    redaction: &RedactionContext,
    code: &str,
    message: &str,
    exit: u8,
) -> u8 {
    emit_early_exec_error(
        deps, "shots", "shots", None, json_mode, false, redaction, code, message, exit,
    )
}

/// Checks everything that can be checked before touching a device. `redaction` is updated as soon as
/// more is known about what is secret.
async fn plan(
    args: &ShotsArgs,
    explicit_config: Option<&Path>,
    deps: &CliDeps,
    selection: &Selection,
    redaction: &mut RedactionContext,
) -> Result<Plan, ShotsError> {
    let env_overrides = parse_env_args(&args.env).map_err(usage)?;
    let mut config = load_config(&LoadConfigOptions {
        cwd: &deps.cwd,
        explicit_config,
        capability: CommandCapability::Test {
            installed_app: false,
        },
        device_override: args.device.as_deref(),
        build_override: None,
        env: &deps.env,
    })
    .map_err(|err| ShotsError("CONFIG_ERROR", err.to_string(), EXIT_USAGE_OR_CONFIG))?;
    for warning in &config.warnings {
        deps.output.writeln_stderr(warning);
    }
    config.env_overrides = env_overrides;
    config.approval.clone_from(&selection.approval);
    let mut known_env: BTreeSet<(String, String)> = config
        .env
        .iter()
        .chain(&config.env_overrides)
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    *redaction = redaction_with(&config, deps, &known_env);

    if args.status_bar_clean && config.platform == "web" {
        return Err(usage(
            "`--status-bar-clean` works only on iOS simulators and Android devices; a web page has no status bar",
        ));
    }
    let mut themes: Vec<Option<Appearance>> = Vec::new();
    for theme in &args.themes {
        let theme = Some(match theme {
            Theme::Light => Appearance::Light,
            Theme::Dark => Appearance::Dark,
        });
        if !themes.contains(&theme) {
            themes.push(theme);
        }
    }
    if themes.is_empty() {
        themes.push(None);
    }

    let out = resolve_out_dir(&args.out, &deps.cwd, &config.workspace_root)
        .map_err(|message| ShotsError("OUTPUT_PATH_REFUSED", message, EXIT_USAGE_OR_CONFIG))?;
    let baseline = args
        .baseline
        .as_deref()
        .map(|dir| Baseline::open(dir, &deps.cwd, &out))
        .transpose()
        .map_err(|message| ShotsError("INVALID_BASELINE", message, EXIT_USAGE_OR_CONFIG))?;

    let mut flows = Vec::new();
    let mut goals = Vec::new();
    let mut seen_paths = HashSet::new();
    for arg in &args.flows {
        let path = lexical_normalize(&deps.cwd.join(arg));
        if path.exists() {
            let mut context = SuiteContext {
                config: &config,
                deps,
                known_env: &mut known_env,
                redaction,
            };
            plan_path(&path, &mut context, &mut seen_paths, &mut flows)?;
        } else if arg.ends_with(".yaml") || arg.ends_with(".yml") {
            return Err(usage(format!("no such flow file: {arg}")));
        } else {
            goals.push(arg.clone());
        }
    }
    let fingerprint = plan_goals(
        goals,
        SuiteContext {
            config: &config,
            deps,
            known_env: &mut known_env,
            redaction,
        },
        selection.store.as_deref(),
        &mut flows,
    )
    .await?;

    if let Some(approval) = &config.approval {
        let labels = flows.iter().map(|flow| flow.label.as_str());
        approval
            .check_members(labels)
            .map_err(|message| ShotsError(FLOW_CHANGED, message, EXIT_USAGE_OR_CONFIG))?;
    }
    let mut slugs = HashSet::new();
    for flow in &mut flows {
        flow.config
            .check_approved(&flow.closure)
            .map_err(|message| ShotsError(FLOW_CHANGED, message, EXIT_USAGE_OR_CONFIG))?;
        validate_run_app_id_confinement(&flow.closure, &flow.config)
            .map_err(|message| ShotsError("APP_ID_CONFINEMENT", message, EXIT_USAGE_OR_CONFIG))?;
        flow.label = redaction.redact_str(&flow.label);
        let stem = flow.label.trim_end_matches(".yaml");
        flow.slug = unique_slug(stem.trim_end_matches(".yml"), &mut slugs);
    }
    Ok(Plan {
        config,
        flows,
        fingerprint,
        out,
        baseline,
        tolerance: args.pixel_tolerance,
        threshold: args.threshold.or(args.fail_on_diff.then_some(0.0)),
        themes,
    })
}

fn redaction_with(
    config: &LoadedConfig,
    deps: &CliDeps,
    env: &BTreeSet<(String, String)>,
) -> RedactionContext {
    RedactionContext::with_flow_env(
        &config.workspace_root,
        deps.home_dir.as_deref(),
        &config.forbidden_values,
        &deps.env,
        env.iter().map(|(name, value)| (name, value)),
    )
}

/// What planning learns about secrets on the way.
struct SuiteContext<'a> {
    config: &'a LoadedConfig,
    deps: &'a CliDeps,
    known_env: &'a mut BTreeSet<(String, String)>,
    redaction: &'a mut RedactionContext,
}

impl SuiteContext<'_> {
    /// Hides the secrets in `env` from here on. Call this before anything that can fail with a message
    /// about the flows they come from.
    fn learn(&mut self, env: impl IntoIterator<Item = (String, String)>) {
        self.known_env.extend(env);
        *self.redaction = redaction_with(self.config, self.deps, self.known_env);
    }
}

/// Adds the flow at `path`, or all flows of the suite there, set up as `deja test` would.
fn plan_path(
    path: &Path,
    context: &mut SuiteContext<'_>,
    seen_paths: &mut HashSet<PathBuf>,
    flows: &mut Vec<PlannedFlow>,
) -> Result<(), ShotsError> {
    let config = context.config;
    let invalid = |message: String| ShotsError("INVALID_SUITE", message, EXIT_USAGE_OR_CONFIG);
    let mut suite = Suite::discover(&SuiteOptions {
        workspace_root: &config.workspace_root,
        path,
        config_file: None,
    })
    .map_err(|err| invalid(err.to_string()))?;
    let mut config = config.clone();
    let mut env = suite.config.env.clone();
    env.extend(std::mem::take(&mut config.env));
    config.env = env;
    let mut closures: BTreeMap<PathBuf, Result<Arc<FlowClosure>, CoreError>> = BTreeMap::new();
    let inputs = SuiteInputs::collect(&suite, &config, None, |flow| {
        let closure = collect_flow_closure(&config.workspace_root, flow).map(Arc::new);
        let shared = match &closure {
            Ok(closure) => Ok(Arc::clone(closure)),
            // `collect` only looks at whether it failed.
            Err(_) => Err(CoreError::Cancelled),
        };
        closures.insert(flow.to_path_buf(), closure);
        shared
    });
    context.learn(inputs.env);
    suite
        .select(&Default::default())
        .map_err(|err| invalid(err.to_string()))?;
    check_suite_app(&suite, &config, &config.env_overrides)
        .map_err(|message| ShotsError("APP_ID_CONFINEMENT", message, EXIT_USAGE_OR_CONFIG))?;
    config.workspace_hooks = suite.hooks.take().map(Arc::new);
    let config = Arc::new(config);
    for flow in suite.flows {
        let Some(closure) = closures.remove(&flow.path) else {
            continue;
        };
        if !seen_paths.insert(flow.path.clone()) {
            continue;
        }
        flows.push(PlannedFlow {
            label: workspace_relative_display(&config.workspace_root, &flow.path),
            slug: String::new(),
            closure: closure.map_err(|err| {
                ShotsError("CLOSURE_ERROR", err.to_string(), EXIT_USAGE_OR_CONFIG)
            })?,
            config: Arc::clone(&config),
        });
    }
    Ok(())
}

/// Fingerprints the build and adds the remembered flows of `goals`. The store is closed again before
/// any flow runs.
async fn plan_goals(
    goals: Vec<String>,
    mut context: SuiteContext<'_>,
    store_id: Option<&str>,
    flows: &mut Vec<PlannedFlow>,
) -> Result<String, ShotsError> {
    let (config, deps) = (context.config, context.deps);
    let Some(ref build_path) = config.build_path else {
        if let Some(goal) = goals.first() {
            return Err(usage(format!(
                "no flow file {goal:?}; goals can only be used with `buildPath` in deja.config.json"
            )));
        }
        return Ok(INSTALLED_APP_FINGERPRINT.to_string());
    };
    let mut options = SqliteStoreOptions::new(&config.workspace_root);
    if let Some(store_id) = store_id {
        options = options.with_store_id(store_id);
    }
    let store = SqliteWalkStore::open_writable(options)
        .map(Arc::new)
        .map_err(|err| store_error(&err))?;
    let result = async {
        let fingerprint = fingerprint(&store, config, build_path, deps).await?;
        if goals.is_empty() {
            return Ok(fingerprint);
        }
        let consumer = build_consumer_flows(config)
            .map_err(|message| ShotsError("INVALID_MANIFEST", message, EXIT_USAGE_OR_CONFIG))?;
        let driver_context =
            build_driver_context(config, deps, config.timeout_ms, Some(fingerprint.clone()));
        let runtime = deps
            .driver_factory
            .resolve_runtime(&driver_context, &deps.cancel)
            .await
            .map_err(|err| ShotsError("DRIVER_ERROR", err.to_string(), err.exit_code()))?;
        let shared = Arc::new(config.clone());
        let mut seen = HashSet::new();
        for raw in goals {
            let (_, goal) = parse_goal_tokens(std::slice::from_ref(&raw))
                .map_err(|message| ShotsError("INVALID_GOAL", message, EXIT_USAGE_OR_CONFIG))?;
            if !seen.insert(goal.key.clone()) {
                continue;
            }
            let identity = make_walk_identity(config, &goal, fingerprint.clone());
            let plan = plan_execution(
                config,
                consumer.as_ref(),
                &store,
                &identity,
                runtime.as_deref(),
                false,
            )
            .map_err(|err| store_error(&err))?;
            let closure = match plan {
                RunPlan::Execute(plan) => plan.closure,
                RunPlan::Refuse {
                    outcome, detail, ..
                } => {
                    return Err(ShotsError(
                        "GOAL_NOT_RUNNABLE",
                        format!("{}: {detail}", goal.text),
                        exit_code_for_outcome(outcome),
                    ));
                }
            };
            context.learn(closure_env(&closure, &config.env, &config.env_overrides));
            if consumer.is_some() {
                check_closure_forbidden_values(&closure, &config.forbidden_values).map_err(
                    |message| ShotsError("FORBIDDEN_SECRET", message, EXIT_USAGE_OR_CONFIG),
                )?;
            }
            flows.push(PlannedFlow {
                label: goal.text,
                slug: String::new(),
                config: Arc::clone(&shared),
                closure: Arc::new(closure),
            });
        }
        Ok(fingerprint)
    }
    .await;
    store.close();
    result
}

async fn fingerprint(
    store: &Arc<SqliteWalkStore>,
    config: &LoadedConfig,
    build_path: &Path,
    deps: &CliDeps,
) -> Result<String, ShotsError> {
    let stop = Arc::new(AtomicBool::new(false));
    let mut task = tokio::task::spawn_blocking({
        let (store, stop) = (Arc::clone(store), Arc::clone(&stop));
        let (root, build) = (config.workspace_root.clone(), build_path.to_path_buf());
        let platform = config.platform.clone();
        move || store.fingerprint_with_cache_cancellable(&root, &build, &platform, &stop)
    });
    let joined = tokio::select! {
        joined = &mut task => joined,
        () = deps.cancel.cancelled() => {
            stop.store(true, Ordering::SeqCst);
            task.await
        }
    };
    joined
        .map_err(|err| {
            ShotsError(
                "BUILD_ERROR",
                format!("fingerprinting the build failed: {err}"),
                EXIT_FAILURE,
            )
        })?
        .map(|result| result.digest)
        .map_err(|err| store_error(&err))
}

/// The directory for the results, after checking that nothing else is in it. Creates nothing.
fn resolve_out_dir(raw: &Path, cwd: &Path, workspace_root: &Path) -> Result<PathBuf, String> {
    let shown = raw.display();
    if raw.components().any(|part| part == Component::ParentDir) {
        return Err(format!("`--out` must not contain `..`: {shown}"));
    }
    let cwd = fs::canonicalize(cwd).map_err(|err| format!("cannot open the directory: {err}"))?;
    let out = lexical_normalize(&cwd.join(raw));
    if out == workspace_root || !path_inside(workspace_root, &out) {
        return Err(format!(
            "`--out` must be a directory inside the workspace: {shown}"
        ));
    }
    let relative = out.strip_prefix(workspace_root).unwrap_or(&out);
    let parts: Vec<_> = relative.iter().collect();
    // Case-insensitive, like the file systems of macOS and Windows.
    let is = |index: usize, name: &str| {
        parts
            .get(index)
            .is_some_and(|part| part.eq_ignore_ascii_case(name))
    };
    if is(0, ".git") || (is(0, ".deja") && !is(1, "shots")) {
        return Err(format!(
            "`--out` must not be in `.git`, or in `.deja` outside `.deja/shots`: {shown}"
        ));
    }
    let mut path = workspace_root.to_path_buf();
    for part in &parts {
        path.push(part);
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!("`--out` must not contain symbolic links: {shown}"));
            }
            Ok(meta) if !meta.is_dir() => {
                return Err(format!("`--out` is not a directory: {shown}"));
            }
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(out),
            Err(err) => return Err(format!("cannot open `--out` {shown}: {err}")),
        }
    }
    let mut entries =
        fs::read_dir(&out).map_err(|err| format!("cannot open `--out` {shown}: {err}"))?;
    if entries.next().is_some() && !is_shots_report(&out.join(REPORT_FILE)) {
        return Err(format!(
            "`--out` {shown} already has other files in it; use an empty or new directory"
        ));
    }
    Ok(out)
}

fn is_shots_report(path: &Path) -> bool {
    read_bounded(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .is_some_and(|report| report["kind"] == REPORT_KIND)
}

/// Identifies a screenshot across runs. File names do not: which one of `a?` and `a!` becomes
/// `a.png` depends on the order.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ShotKey {
    flow: String,
    name: String,
    theme: String,
    /// Counts screens whose flow and name are the same, which redaction can cause.
    occurrence: usize,
}

impl ShotKey {
    fn new(flow: &str, name: &str, theme: &str, occurrence: usize) -> Self {
        Self {
            flow: flow.to_string(),
            name: name.to_string(),
            theme: theme.to_string(),
            occurrence,
        }
    }
}

/// The results of an earlier `deja shots`.
struct Baseline {
    dir: PathBuf,
    /// Files relative to `dir`, from its report. `None` if it has no report, for example because only
    /// the pictures were kept; then files are matched by name.
    files: Option<BTreeMap<ShotKey, ListedShot>>,
}

impl Baseline {
    fn open(raw: &Path, cwd: &Path, out: &Path) -> Result<Self, String> {
        let shown = raw.display();
        let path = lexical_normalize(&cwd.join(raw));
        let is_dir = fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_dir());
        let dir = fs::canonicalize(&path)
            .ok()
            .filter(|_| is_dir)
            .ok_or_else(|| format!("`--baseline` is not a directory: {shown}"))?;
        if is_same_or_inside(&dir, out) || is_same_or_inside(out, &dir) {
            return Err(format!(
                "`--baseline` and `--out` must be separate directories: {shown}"
            ));
        }
        let report = dir.join(REPORT_FILE);
        let files = match fs::symlink_metadata(&report) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => None,
            _ => Some(
                read_bounded(&report)
                    .ok()
                    .and_then(|bytes| baseline_files(&serde_json::from_slice(&bytes).ok()?))
                    .ok_or_else(|| {
                        format!("`--baseline` {shown} has no complete report in {REPORT_FILE}")
                    })?,
            ),
        };
        Ok(Self { dir, files })
    }

    /// `relative` is where the new screenshot is in its own directory.
    fn compare(
        &self,
        key: &ShotKey,
        relative: &Path,
        png: &[u8],
        pixels: Option<&Pixels>,
        tolerance: u8,
    ) -> Compared {
        let old = match &self.files {
            Some(files) => files.get(key).map(|old| old.image.file.as_path()),
            None => Some(relative),
        };
        match old {
            Some(old) => compare_with_baseline(&self.dir, old, png, pixels, tolerance),
            None => PixelDiff::Missing.into(),
        }
    }
}

/// A screenshot next to its baseline.
struct Compared {
    diff: PixelDiff,
    overlay: Option<Pixels>,
    /// The baseline as a file and decoded, if it looks different.
    old: Option<(Vec<u8>, Option<Pixels>)>,
}

impl From<PixelDiff> for Compared {
    fn from(diff: PixelDiff) -> Self {
        Self {
            diff,
            overlay: None,
            old: None,
        }
    }
}

/// A screenshot listed in a report.
#[derive(Debug, Clone)]
struct ListedShot {
    image: ListedFile,
    diff: Option<ListedFile>,
}

#[derive(Debug, Clone)]
struct ListedFile {
    /// Below the directory of the report.
    file: PathBuf,
    /// Missing in older reports.
    sha256: Option<String>,
}

/// The screenshots listed in a report, or `None` if it is not a finished report of `deja shots`.
fn baseline_files(report: &Value) -> Option<BTreeMap<ShotKey, ListedShot>> {
    if report["kind"] != REPORT_KIND || report["schemaVersion"] != REPORT_SCHEMA_VERSION {
        return None;
    }
    // The directory can have been moved since, so only the part below it counts.
    let out_dir = Path::new(report["outDir"].as_str()?);
    let mut files = BTreeMap::new();
    let mut occurrences: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for shot in report["shots"].as_array()? {
        let (flow, name) = (shot["flow"].as_str()?, shot["name"].as_str()?);
        let count = occurrences.entry((flow, name)).or_insert(0);
        for image in shot["images"].as_array()? {
            let listed = ListedShot {
                image: listed_file(image, out_dir)?,
                diff: match &image["diff"] {
                    Value::Null => None,
                    diff => Some(listed_file(diff, out_dir)?),
                },
            };
            let key = ShotKey::new(flow, name, image["theme"].as_str()?, *count);
            files.insert(key, listed);
        }
        *count += 1;
    }
    Some(files)
}

fn listed_file(entry: &Value, out_dir: &Path) -> Option<ListedFile> {
    let file = Path::new(entry["path"].as_str()?)
        .strip_prefix(out_dir)
        .ok()?;
    file.components()
        .all(|part| matches!(part, Component::Normal(_)))
        .then(|| ListedFile {
            file: file.to_path_buf(),
            sha256: entry["sha256"].as_str().map(str::to_string),
        })
}

/// Whether `path` is `dir` or below it. Compares the directories themselves where possible, since a
/// file system that ignores case knows one directory by several names. `path` need not exist.
fn is_same_or_inside(path: &Path, dir: &Path) -> bool {
    let identity = |path: &Path| {
        let meta = fs::metadata(path).ok().filter(|_| cfg!(unix))?;
        Some(FileIdentity::from_metadata(&meta))
    };
    let dir_identity = identity(dir);
    path.ancestors().any(|ancestor| {
        ancestor == dir || (dir_identity.is_some() && identity(ancestor) == dir_identity)
    })
}

fn read_bounded(path: &Path) -> io::Result<Vec<u8>> {
    let file = open_read_nofollow(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_SCREENSHOT_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_SCREENSHOT_BYTES {
        return Err(io::Error::other("the file is too large"));
    }
    Ok(bytes)
}

/// A file name made from `text`, not used before in `taken`.
fn unique_slug(text: &str, taken: &mut HashSet<String>) -> String {
    let mut slug = String::new();
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.') {
            slug.push(ch);
        } else if !slug.ends_with('-') {
            slug.push('-');
        }
        if slug.len() >= MAX_SLUG_CHARS {
            break;
        }
    }
    let slug = match slug.trim_matches(['-', '.']) {
        "" => "unnamed",
        slug => slug,
    };
    let mut candidate = slug.to_string();
    let mut number = 2;
    // File systems can ignore case.
    while !taken.insert(candidate.to_ascii_lowercase()) {
        candidate = format!("{slug}-{number}");
        number += 1;
    }
    candidate
}

/// A private directory below `.deja/` for screenshots until all flows have run. Deleted when dropped.
struct Staging(PathBuf);

impl Staging {
    fn create(workspace_root: &Path) -> io::Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        let name = format!("shots-staging-{}-{nanos}", std::process::id());
        let dir = workspace_root.join(".deja").join(name);
        if fs::symlink_metadata(&dir).is_ok() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        create_private_dir_confined(workspace_root, &dir).map(Self)
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        if let Err(err) = fs::remove_dir_all(&self.0) {
            warn!(error = %err, "could not delete the staging directory of `deja shots`");
        }
    }
}

/// Puts the device back as it was, also when a run fails, panics or is cancelled.
struct ScreenGuard {
    screen: Arc<dyn SimulatorScreen>,
    clear_status_bar: bool,
    prior_appearance: Option<Appearance>,
    output: OutputSink,
}

impl Drop for ScreenGuard {
    fn drop(&mut self) {
        let mut errors = Vec::new();
        if self.clear_status_bar {
            errors.extend(self.screen.clear_status_bar().err());
        }
        if let Some(prior) = self.prior_appearance {
            errors.extend(self.screen.restore_appearance(prior).err());
        }
        if !errors.is_empty() {
            // The error itself names the command and device, and `simctl` can quote paths.
            warn!(?errors, "could not restore the device");
            let hint = self.screen.restore_hint();
            self.output.writeln_stderr(&format!("deja warning: {hint}"));
        }
    }
}

fn screen_error(message: String) -> ShotsError {
    ShotsError("SIMULATOR_ERROR", message, EXIT_FAILURE)
}

/// Runs a blocking simulator call without holding up the async runtime.
async fn on_screen<T: Send + 'static>(
    screen: &Arc<dyn SimulatorScreen>,
    call: impl FnOnce(&dyn SimulatorScreen) -> Result<T, String> + Send + 'static,
) -> Result<T, ShotsError> {
    let screen = Arc::clone(screen);
    tokio::task::spawn_blocking(move || call(screen.as_ref()))
        .await
        .map_err(|err| screen_error(err.to_string()))?
        .map_err(screen_error)
}

/// `None` if neither the theme nor the status bar of a device is to change. A browser has none: its theme
/// belongs to the driver.
async fn prepare_screen(
    args: &ShotsArgs,
    context: &DriverContext,
    deps: &CliDeps,
) -> Result<Option<ScreenGuard>, ShotsError> {
    if context.platform == "web" || (args.themes.is_empty() && !args.status_bar_clean) {
        return Ok(None);
    }
    let screen = deps
        .driver_factory
        .simulator_screen(context, &deps.cancel)
        .await
        .map_err(|err| ShotsError("SIMULATOR_ERROR", err.to_string(), err.exit_code()))?
        .ok_or_else(|| usage("this device cannot change its theme or status bar"))?;
    let mut guard = ScreenGuard {
        screen,
        clear_status_bar: false,
        prior_appearance: None,
        output: deps.output.clone(),
    };
    if !args.themes.is_empty() {
        guard.prior_appearance = on_screen(&guard.screen, |screen| screen.appearance()).await?;
        if guard.prior_appearance.is_none() {
            return Err(screen_error(
                "this device has no light and dark appearance".to_string(),
            ));
        }
    }
    if args.status_bar_clean {
        // First, so that a failure halfway is cleaned up too.
        guard.clear_status_bar = true;
        on_screen(&guard.screen, |screen| screen.override_status_bar()).await?;
    }
    Ok(Some(guard))
}

/// Runs all flows and writes the results. Returns the exit code.
async fn shoot(
    args: &ShotsArgs,
    plan: &Plan,
    json_mode: bool,
    deps: &CliDeps,
    redaction: &RedactionContext,
) -> Result<u8, ShotsError> {
    let root = &plan.config.workspace_root;
    let staging = Staging::create(root).map_err(|err| output_error(&err))?;
    // A theme is set in the browser itself, so it must be one of our own: if this process is killed, a warm
    // browser of the daemon would keep the theme for whoever gets it next.
    let is_web_themed = plan.config.platform == "web" && !args.themes.is_empty();
    let factory: Arc<dyn DriverFactory> = if is_web_themed {
        Arc::clone(&deps.driver_factory).without_daemon()
    } else {
        Arc::clone(&deps.driver_factory)
    };
    let mut context = build_driver_context(
        &plan.config,
        deps,
        plan.config.timeout_ms,
        Some(plan.fingerprint.clone()),
    );
    let driver_error = |err: crate::driver_factory::DriverFactoryError| {
        ShotsError("DRIVER_ERROR", err.to_string(), err.exit_code())
    };
    context.resolved_runtime = factory
        .resolve_runtime(&context, &deps.cancel)
        .await
        .map_err(driver_error)?;
    let driver = factory
        .create(&context, &deps.cancel)
        .await
        .map_err(driver_error)?;
    let captured = async {
        driver
            .ensure_session(&deps.cancel)
            .await
            .map_err(|err| ShotsError("DRIVER_ATTACH_FAILED", err.to_string(), EXIT_FAILURE))?;
        factory
            .install_app(&context, &deps.cancel)
            .await
            .map_err(driver_error)?;
        let guard = prepare_screen(args, &context, deps).await?;
        let captured = capture_all(
            plan,
            driver.as_ref(),
            guard.as_ref(),
            &staging,
            deps,
            redaction,
        )
        .await;
        // Not with the token of the run, which can be cancelled by now.
        if is_web_themed
            && let Err(err) = driver
                .set_color_scheme(None, &CancellationToken::new())
                .await
        {
            warn!(error = %err, "could not reset the theme of the browser");
        }
        // Restoring blocks; if this task is dropped instead, the guard still restores.
        let _ = tokio::task::spawn_blocking(move || drop(guard)).await;
        captured
    }
    .await;
    let _ = driver.shutdown().await;
    let (runs, captures) = captured?;
    if deps.cancel.is_cancelled() {
        return Err(ShotsError(
            "CANCELLED",
            "cancelled".to_string(),
            EXIT_FAILURE,
        ));
    }

    let (shots, cards) =
        save_shots(plan, &captures, args.contact_sheet).map_err(|err| output_error(&err))?;
    let baseline = BaselineSummary::new(args, plan, &shots);
    let passed = runs.iter().all(|run| run.passed)
        && !baseline.as_ref().is_some_and(BaselineSummary::blocks);
    let sheet_path = plan.out.join(SHEET_FILE);
    if args.contact_sheet {
        let mut subtitle = format!(
            "{} · {} flow(s) · {} screen(s)",
            redaction.redact_str(&plan.config.app_id),
            plan.flows.len(),
            shots.len()
        );
        if let Some(ref baseline) = baseline {
            let _ = write!(subtitle, " · {}", baseline_text(baseline));
        }
        let html = render("Déjà screenshots", &subtitle, &cards);
        write_private(&sheet_path, html.as_bytes()).map_err(|err| output_error(&err))?;
    } else if let Err(err) = fs::remove_file(&sheet_path)
        // One from an earlier run would show other screenshots.
        && err.kind() != io::ErrorKind::NotFound
    {
        return Err(output_error(&err));
    }
    let report = redaction.redact_json(&json!({
        "schemaVersion": REPORT_SCHEMA_VERSION,
        "kind": REPORT_KIND,
        "passed": passed,
        "appId": plan.config.app_id,
        "platform": plan.config.platform,
        "runtime": context.resolved_runtime,
        "outDir": workspace_relative_display(root, &plan.out),
        "contactSheet": args
            .contact_sheet
            .then(|| workspace_relative_display(root, &sheet_path)),
        "statusBarClean": args.status_bar_clean,
        "baseline": baseline,
        "runs": runs,
        "shots": shots,
    }));
    let text = serde_json::to_string_pretty(&report).expect("shots JSON");
    write_private(&plan.out.join(REPORT_FILE), format!("{text}\n").as_bytes())
        .map_err(|err| output_error(&err))?;

    if json_mode {
        deps.output.writeln_stdout(&text);
    } else {
        for line in human_lines(passed, &runs, &shots, baseline.as_ref(), &report) {
            deps.output.writeln_stdout(&redaction.redact_str(&line));
        }
    }
    Ok(if passed { EXIT_OK } else { EXIT_FAILURE })
}

fn output_error(err: &io::Error) -> ShotsError {
    ShotsError(
        "OUTPUT_ERROR",
        format!("cannot write the screenshots: {err}"),
        EXIT_USAGE_OR_CONFIG,
    )
}

fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_atomic_nofollow_excl_with_mode(path, bytes, Some(0o600))
}

async fn capture_all(
    plan: &Plan,
    driver: &dyn PlatformDriver,
    guard: Option<&ScreenGuard>,
    staging: &Staging,
    deps: &CliDeps,
    redaction: &RedactionContext,
) -> Result<(Vec<FlowRun>, Vec<Capture>), ShotsError> {
    let mut runs = Vec::new();
    let mut captures = Vec::new();
    for &theme in &plan.themes {
        match (theme, guard) {
            (Some(theme), Some(guard)) => {
                on_screen(&guard.screen, move |screen| screen.set_appearance(theme)).await?;
            }
            (Some(theme), None) => {
                let scheme = match theme {
                    Appearance::Light => ColorScheme::Light,
                    Appearance::Dark => ColorScheme::Dark,
                };
                driver
                    .set_color_scheme(Some(scheme), &deps.cancel)
                    .await
                    .map_err(|err| ShotsError("DRIVER_ERROR", err.to_string(), EXIT_FAILURE))?;
            }
            (None, _) => {}
        }
        let theme = theme_name(theme);
        let theme_dir =
            create_private_dir_confined(&plan.config.workspace_root, &staging.0.join(theme))
                .map_err(|err| output_error(&err))?;
        for (index, flow) in plan.flows.iter().enumerate() {
            if deps.cancel.is_cancelled() {
                return Ok((runs, captures));
            }
            let dir = create_private_dir_confined(
                &plan.config.workspace_root,
                &theme_dir.join(&flow.slug),
            )
            .map_err(|err| output_error(&err))?;
            let (run, shots) = run_flow(flow, theme, &dir, driver, deps, redaction).await;
            runs.push(run);
            captures.extend(shots.into_iter().map(|(name, file)| Capture {
                flow: index,
                theme,
                name,
                file,
            }));
        }
    }
    Ok((runs, captures))
}

/// Runs one flow and returns its screenshots as names and files in `dir`.
async fn run_flow(
    flow: &PlannedFlow,
    theme: &'static str,
    dir: &Path,
    driver: &dyn PlatformDriver,
    deps: &CliDeps,
    redaction: &RedactionContext,
) -> (FlowRun, Vec<(String, PathBuf)>) {
    let mut evidence = RunEvidence::new(
        &flow.config.workspace_root,
        &allocate_report_rel_path(RunCommand::Run),
        None,
    );
    let attempt = execute_single_attempt(
        driver,
        &flow.config,
        &flow.closure,
        flow.config.timeout_ms,
        AttemptOutput {
            attempt: 1,
            evidence: &evidence,
            screenshot_dir: Some(dir),
            capture_final_screenshot: true,
        },
        redaction,
        &deps.cancel,
    )
    .await;
    let mut attempts = [attempt];
    evidence.settle(&mut attempts, &deps.cancel);
    let [attempt] = attempts;

    let mut shots: Vec<(String, PathBuf)> = Vec::new();
    for shot in attempt.screenshots {
        // In a loop, a later screenshot replaces an earlier one with the same name.
        if !shots.iter().any(|(_, file)| *file == shot.path) {
            shots.push((shot.name.trim_end_matches(".png").to_string(), shot.path));
        }
    }
    let mut run = FlowRun {
        flow: flow.label.clone(),
        theme,
        passed: attempt.passed,
        duration_ms: attempt.duration_ms,
        errors: attempt.errors,
        failure_artifacts: attempt
            .artifacts
            .into_iter()
            .filter(|artifact| artifact.attempt.is_some())
            .map(|artifact| artifact.path)
            .collect(),
    };
    let file = dir.join(format!("{FINAL_SHOT}.png"));
    // The flow's own hooks can have taken one with this name since, which is the one to keep.
    let is_taken = fs::symlink_metadata(&file).is_ok();
    if let Some(taken) = attempt.final_screenshot.filter(|_| !is_taken) {
        let saved = taken.and_then(|png| write_private(&file, &png).map_err(|err| err.to_string()));
        match saved {
            Ok(()) => shots.insert(0, (FINAL_SHOT.to_string(), file)),
            Err(message) => {
                run.passed = false;
                run.errors.push(
                    redaction
                        .redact_str(&format!("could not take the final screenshot: {message}")),
                );
            }
        }
    }
    (run, shots)
}

/// Copies the screenshots from staging into the output directory and compares them. Handles one screen
/// at a time, so that only one is decoded in memory.
fn save_shots(
    plan: &Plan,
    captures: &[Capture],
    with_cards: bool,
) -> io::Result<(Vec<Shot>, Vec<SheetCard>)> {
    let root = &plan.config.workspace_root;
    create_private_dir_confined(root, &plan.out)?;
    let report_path = plan.out.join(REPORT_FILE);
    let old = read_bounded(&report_path)
        .ok()
        .and_then(|bytes| baseline_files(&serde_json::from_slice(&bytes).ok()?))
        .unwrap_or_default();
    let old: Vec<ListedFile> = old
        .into_values()
        .flat_map(|shot| std::iter::once(shot.image).chain(shot.diff))
        .collect();
    let mut screens: Vec<(usize, &str, Vec<&Capture>)> = Vec::new();
    for capture in captures {
        // Names can become equal by redaction, so each theme fills the first screen without it.
        let screen = screens.iter_mut().find(|(flow, name, captures)| {
            *flow == capture.flow
                && *name == capture.name
                && captures.iter().all(|other| other.theme != capture.theme)
        });
        match screen {
            Some((_, _, captures)) => captures.push(capture),
            None => screens.push((capture.flow, &capture.name, vec![capture])),
        }
    }
    screens.sort_by_key(|(flow, ..)| *flow);

    let mut taken: BTreeMap<usize, HashSet<String>> = BTreeMap::new();
    let screens: Vec<_> = screens
        .into_iter()
        .map(|(flow, name, captures)| {
            let slug = unique_slug(name, taken.entry(flow).or_default());
            (flow, name, format!("{slug}.png"), captures)
        })
        .collect();
    for (flow, _, file_name, captures) in &screens {
        for capture in captures {
            let relative = Path::new(capture.theme)
                .join(&plan.flows[*flow].slug)
                .join(file_name);
            refuse_to_replace_foreign_file(root, &plan.out, &relative, &old)?;
            if plan.baseline.is_some() {
                let diff = Path::new(DIFF_DIR).join(&relative);
                refuse_to_replace_foreign_file(root, &plan.out, &diff, &old)?;
            }
        }
    }

    // Written first and again at the end: from here on the directory is recognizably ours, even if
    // this is interrupted.
    let marker =
        json!({ "schemaVersion": REPORT_SCHEMA_VERSION, "kind": REPORT_KIND, "passed": false });
    write_private(&report_path, marker.to_string().as_bytes())?;
    remove_old_shots(&plan.out, &old)?;

    let mut occurrences: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    let (mut shots, mut cards) = (Vec::new(), Vec::new());
    for (flow_index, name, file_name, captures) in screens {
        let flow = &plan.flows[flow_index];
        let count = occurrences.entry((flow.label.as_str(), name)).or_insert(0);
        let occurrence = *count;
        *count += 1;
        let mut images = Vec::new();
        let mut sheet_images = Vec::new();
        let mut decoded = Vec::new();
        for capture in captures {
            let png = read_bounded(&capture.file)?;
            let pixels = Pixels::decode(&png);
            let relative = Path::new(capture.theme).join(&flow.slug).join(&file_name);
            let key = ShotKey::new(&flow.label, name, capture.theme, occurrence);
            // The last run's screenshot is gone by now, so whatever is there is somebody else's.
            let path = write_shot(root, &plan.out, &relative, &png)?;
            let compared = plan.baseline.as_ref().map(|baseline| {
                baseline.compare(&key, &relative, &png, pixels.as_ref(), plan.tolerance)
            });
            let overlay = compared
                .as_ref()
                .and_then(|compared| compared.overlay.as_ref())
                .and_then(|overlay| Some((overlay, overlay.encode()?)));
            let diff = match &overlay {
                Some((_, png)) => Some(DiffImage {
                    path: write_shot(root, &plan.out, &Path::new(DIFF_DIR).join(&relative), png)?,
                    sha256: hex::encode(Sha256::digest(png)),
                }),
                None => None,
            };
            let is_passed = |diff: PixelDiff| Some(diff.is_within(plan.threshold?));
            if with_cards {
                sheet_images.push(SheetImage {
                    theme: capture.theme.to_string(),
                    data_uri: embed(&png, pixels.as_ref()),
                    baseline: compared.as_ref().map(|compared| SheetBaseline {
                        diff: compared.diff,
                        passed: is_passed(compared.diff),
                        old_uri: compared
                            .old
                            .as_ref()
                            .map(|(png, pixels)| embed(png, pixels.as_ref())),
                        overlay_uri: overlay
                            .as_ref()
                            .map(|(overlay, png)| embed_overlay(png, overlay)),
                    }),
                });
            }
            let baseline = compared.map(|compared| compared.diff);
            images.push(ShotImage {
                theme: capture.theme,
                path,
                sha256: hex::encode(Sha256::digest(&png)),
                baseline,
                baseline_passed: baseline.and_then(is_passed),
                diff,
            });
            decoded.push((capture.theme, pixels));
        }
        let in_theme = |theme: Appearance| decoded.iter().find(|(name, _)| *name == theme.as_str());
        let light_vs_dark = in_theme(Appearance::Light)
            .zip(in_theme(Appearance::Dark))
            .map(|((_, light), (_, dark))| {
                PixelDiff::between(light.as_ref(), dark.as_ref(), plan.tolerance)
            });
        if with_cards {
            cards.push(SheetCard {
                flow: flow.label.clone(),
                name: name.to_string(),
                images: sheet_images,
                theme_diff: light_vs_dark,
            });
        }
        shots.push(Shot {
            flow: flow.label.clone(),
            name: name.to_string(),
            images,
            light_vs_dark,
        });
    }
    Ok((shots, cards))
}

/// Writes a new file at `relative` below `out` and returns its workspace-relative path.
fn write_shot(root: &Path, out: &Path, relative: &Path, png: &[u8]) -> io::Result<String> {
    let mut dir = out.to_path_buf();
    for part in relative.parent().into_iter().flatten() {
        dir.push(part);
        create_private_dir_confined(root, &dir)?;
    }
    let path = out.join(relative);
    write_new_confined_with_mode(root, &path, png, Some(0o600))?;
    Ok(workspace_relative_display(root, &path))
}

/// Whether the file at `path` is still the one with the digest from the report.
fn is_unchanged(path: &Path, sha256: Option<&str>) -> bool {
    read_bounded(path).is_ok_and(|png| Some(hex::encode(Sha256::digest(png)).as_str()) == sha256)
}

/// Fails if a new screenshot would replace a file that is not exactly one that the last run wrote.
fn refuse_to_replace_foreign_file(
    root: &Path,
    out: &Path,
    relative: &Path,
    old: &[ListedFile],
) -> io::Result<()> {
    let path = out.join(relative);
    match fs::symlink_metadata(&path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
        Ok(_) => {}
    }
    let is_ours = old
        .iter()
        .any(|listed| listed.file == relative && is_unchanged(&path, listed.sha256.as_deref()));
    if is_ours {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!(
            "refusing to replace {}: it was edited, or `deja shots` did not write it; move it away or use another `--out`",
            workspace_relative_display(root, &path)
        ),
    ))
}

/// Deletes the screenshots that the last report in `out` lists, so that none of them looks like a new one.
/// Leaves everything else alone, also if someone edited the report, and every file that is not exactly
/// what the report says was written.
fn remove_old_shots(out: &Path, old: &[ListedFile]) -> io::Result<()> {
    let themes = [
        theme_name(None),
        theme_name(Some(Appearance::Light)),
        theme_name(Some(Appearance::Dark)),
    ];
    for ListedFile {
        file: relative,
        sha256,
    } in old
    {
        let screenshot = relative.strip_prefix(DIFF_DIR).unwrap_or(relative);
        let parts: Vec<_> = screenshot.iter().collect();
        let is_generated = parts.len() == 3
            && themes.iter().any(|theme| parts[0] == *theme)
            && relative.extension().is_some_and(|ext| ext == "png");
        let path = out.join(relative);
        // Also without links on the way to it.
        if !is_generated
            || !fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_file())
            || fs::canonicalize(&path)? != fs::canonicalize(out)?.join(relative)
        {
            continue;
        }
        if !is_unchanged(&path, sha256.as_deref()) {
            continue;
        }
        fs::remove_file(&path)?;
        // Only if nothing else is in them.
        for dir in path.ancestors().skip(1).take(relative.iter().count() - 1) {
            if fs::remove_dir(dir).is_err() {
                break;
            }
        }
    }
    Ok(())
}

fn compare_with_baseline(
    baseline: &Path,
    relative: &Path,
    png: &[u8],
    pixels: Option<&Pixels>,
    tolerance: u8,
) -> Compared {
    let path = baseline.join(relative);
    match fs::symlink_metadata(&path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return PixelDiff::Missing.into(),
        _ => {}
    }
    if is_symlink_or_escapes(baseline, &path).unwrap_or(true) {
        return PixelDiff::Unreadable.into();
    }
    let Ok(old) = read_bounded(&path) else {
        return PixelDiff::Unreadable.into();
    };
    // Only for a real picture: two copies of a broken file are not a passed comparison.
    if let Some(pixels) = pixels
        && old == png
    {
        let size = pixels.size();
        return PixelDiff::Compared {
            changed_pct: 0.0,
            changed_pixels: 0,
            total_pixels: u64::from(size.width) * u64::from(size.height),
        }
        .into();
    }
    let old_pixels = Pixels::decode(&old);
    let Comparison { diff, overlay } = Comparison::new(old_pixels.as_ref(), pixels, tolerance);
    // A file that is no picture cannot be shown either.
    let is_shown = !diff.is_unchanged() && old_pixels.is_some();
    Compared {
        diff,
        overlay,
        old: is_shown.then_some((old, old_pixels)),
    }
}

/// `2 changed since the baseline, 1 failed at 0.5%`.
fn baseline_text(baseline: &BaselineSummary) -> String {
    let changed = format!("{} changed since the baseline", baseline.changed);
    match baseline.threshold_pct {
        Some(threshold) => format!("{changed}, {} failed at {threshold}%", baseline.failed),
        None => changed,
    }
}

fn human_lines(
    passed: bool,
    runs: &[FlowRun],
    shots: &[Shot],
    baseline: Option<&BaselineSummary>,
    report: &Value,
) -> Vec<String> {
    let images: usize = shots.iter().map(|shot| shot.images.len()).sum();
    let mut lines = vec![format!(
        "Déjà shots: {} ({} run(s), {images} screenshot(s))",
        if passed { "passed" } else { "failed" },
        runs.len(),
    )];
    for run in runs {
        lines.push(format!(
            "  {} [{}]: {} ({} ms)",
            run.flow,
            run.theme,
            if run.passed { "passed" } else { "failed" },
            run.duration_ms
        ));
        lines.extend(run.errors.iter().map(|err| format!("    error: {err}")));
        lines.extend(
            run.failure_artifacts
                .iter()
                .map(|path| format!("    evidence: {path}")),
        );
    }
    for shot in shots {
        for image in &shot.images {
            let diff = image
                .baseline
                .map(|diff| match image.baseline_passed {
                    Some(false) => format!(" (baseline: {}, failed)", diff.label()),
                    _ => format!(" (baseline: {})", diff.label()),
                })
                .unwrap_or_default();
            lines.push(format!("  {}{diff}", image.path));
            if let Some(ref diff) = image.diff {
                lines.push(format!("    difference: {}", diff.path));
            }
        }
    }
    if let Some(baseline) = baseline {
        lines.push(format!("  {}", baseline_text(baseline)));
    }
    if let Some(path) = report["contactSheet"].as_str() {
        lines.push(format!("  contact sheet: {path}"));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs_are_safe_file_names_and_unique() {
        let mut taken = HashSet::new();
        let mut slug = |text: &str| unique_slug(text, &mut taken);
        assert_eq!(slug("flows/Login screen"), "flows-Login-screen");
        assert_eq!(slug("flows/login-screen"), "flows-login-screen-2");
        assert_eq!(slug("../../etc/passwd"), "etc-passwd");
        assert_eq!(slug("<b>\"x\"</b>"), "b-x-b");
        assert_eq!(slug("日本"), "unnamed");
        assert_eq!(slug(".."), "unnamed-2");
        assert!(slug(&"a".repeat(500)).len() <= MAX_SLUG_CHARS);
    }
}
