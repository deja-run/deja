//! `deja heal <flow-or-goal>`: repairs a flow whose element moved, and shares its pieces with
//! `deja test --heal`.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use deja_core::{FlowClosure, WalkIdentity};
use deja_core::{
    Goal, RepairResult, RepairStatus, SourceDiff, check_owner_rules, closure_assertions,
    normalize_goal,
};
use deja_explore::{
    AppliedHeal, ApplyContext, CleanState, ElementChooser, FlowName, FlowOwner, HealLimits,
    HealReport, HealRequest, HealStatus, ModelChooser, OcrFallback, ResolvedFlow, apply_heal,
    check_added_forbidden_values, heal_flow, keep_fixed_words, resolve_flow,
};
use deja_flow::{PlatformDriver, closure_env};
use deja_store::{ConsumerFlows, SqliteStoreOptions, SqliteWalkStore, StoreError};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use crate::CliDeps;
use crate::cli::HealArgs;
use crate::commands::exec_common::{
    INSTALLED_APP_FINGERPRINT, build_consumer_flows, build_driver_context,
    check_closure_forbidden_values, emit_early_exec_error, flow_execution_config,
    make_walk_identity, ocr_error_code, parse_env_args, prepare_ocr_fallback,
    validate_run_app_id_confinement,
};
use crate::commands::manifest::has_unsafe_control_or_bidi_char;
use crate::commands::test_suite::plan_single_flow;
use crate::config::{CommandCapability, LoadConfigOptions, LoadedConfig, load_config};
use crate::driver_factory::DriverFactoryError;
use crate::exit_codes::{
    EXIT_FAILURE, EXIT_OK, EXIT_USAGE_OR_CONFIG, exit_code_for_cancel_signal,
    exit_code_for_store_error,
};
use crate::fs_safe::{lexical_normalize, read_to_string_nofollow_bounded};
use crate::output::{RedactionContext, hidden_values};

const MAX_CANDIDATE_BYTES: u64 = 1024 * 1024;

/// One heal on a driver that is attached and has the app installed.
pub(crate) struct HealOnDriver<'a> {
    pub(crate) driver: &'a dyn PlatformDriver,
    pub(crate) config: &'a LoadedConfig,
    pub(crate) redaction: &'a RedactionContext,
    pub(crate) closure: &'a FlowClosure,
    pub(crate) owner: &'a FlowOwner,
    pub(crate) limits: HealLimits,
    pub(crate) candidate_yaml: Option<&'a str>,
    pub(crate) chooser: Option<&'a dyn ElementChooser>,
    /// Only `deja heal` offers this.
    pub(crate) ocr: Option<&'a OcrFallback>,
    pub(crate) cancel: &'a CancellationToken,
}

/// Screenshots of one heal, which nobody asked for. Each run has a directory of its own, so that it
/// neither replaces files of the workspace nor meets the files of another run. All of them are removed
/// when the heal ends.
struct HealScreenshots {
    dir: PathBuf,
    runs: AtomicU32,
}

impl HealScreenshots {
    fn new(workspace_root: &Path) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis());
        // A screenshot cannot be written outside the workspace.
        let dir = workspace_root.join(format!(
            ".deja/reports/heal-screenshots/{millis}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        Self {
            dir,
            runs: AtomicU32::new(0),
        }
    }

    fn next_run(&self) -> PathBuf {
        let run = self.runs.fetch_add(1, Ordering::Relaxed) + 1;
        self.dir.join(format!("run-{run}"))
    }
}

impl Drop for HealScreenshots {
    fn drop(&mut self) {
        // Does not exist if the flow takes no screenshot.
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Heals with the rules that every run of the CLI follows.
pub(crate) async fn heal_on_driver(run: &HealOnDriver<'_>) -> HealReport {
    let config = run.config;
    let policy = |closure: &FlowClosure| {
        validate_run_app_id_confinement(closure, config)?;
        // A plain flow may already hold a configured value. A repair must not add another one.
        check_added_forbidden_values(run.closure, closure, &config.forbidden_values)?;
        if config.manifest.is_some() {
            check_closure_forbidden_values(closure, &config.forbidden_values)?;
        }
        if let FlowOwner::Manifest(entry) = run.owner {
            let assertions = closure_assertions(closure).map_err(|err| err.to_string())?;
            check_owner_rules(entry.owner_rules.as_ref(), &assertions, Some(closure))
                .map_err(|err| err.to_string())?;
        }
        Ok(())
    };
    let screenshots = HealScreenshots::new(&config.workspace_root);
    let execution = |closure: &FlowClosure| {
        let timeout_ms = config.verification_timeout_ms;
        let mut execution = flow_execution_config(config, closure, timeout_ms, run.redaction);
        execution.screenshot_dir_override = Some(screenshots.next_run());
        execution
    };
    heal_flow(
        &HealRequest {
            driver: run.driver,
            app_id: &config.app_id,
            closure: run.closure,
            config: &execution,
            policy: &policy,
            limits: run.limits,
            candidate_yaml: run.candidate_yaml,
            // Déjà did not install it, so its data is not Déjà's to delete.
            may_clear_state: !config.installed_app,
            chooser: run.chooser,
            ocr: run.ocr,
        },
        run.cancel,
    )
    .await
}

fn redact_diff(diff: &SourceDiff, redaction: &RedactionContext) -> SourceDiff {
    SourceDiff {
        path: diff.path.clone(),
        affected_files: diff
            .affected_files
            .iter()
            .map(|file| redaction.redact_str(file))
            .collect(),
        contents: redaction.redact_str(&diff.contents),
        auto_commit: false,
    }
}

/// Writes the repair of a healed `report`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_report(
    config: &LoadedConfig,
    redaction: &RedactionContext,
    flow: &ResolvedFlow,
    report: &HealReport,
    identity: &WalkIdentity,
    runtime: Option<&str>,
    store: Option<&SqliteWalkStore>,
    consumer: Option<&ConsumerFlows>,
) -> Result<AppliedHeal, (u8, String)> {
    let (Some(patch), Some(diff)) = (&report.patch, &report.diff) else {
        return Err((EXIT_FAILURE, "there is no verified repair".to_string()));
    };
    // Such runs are not validations of a build, and the store and the manifest are only for those.
    let is_validation = !config.installed_app && !config.is_ad_hoc();
    if !is_validation && !matches!(flow.owner, FlowOwner::File) {
        return Err((
            EXIT_USAGE_OR_CONFIG,
            "a remembered flow can only be changed by a run with a build and without `-e`"
                .to_string(),
        ));
    }
    let context = ApplyContext {
        workspace_root: &config.workspace_root,
        identity,
        runtime,
        store: store.filter(|_| is_validation),
        consumer,
        duration_ms: report.verification.as_ref().map_or(0, |v| v.duration_ms),
    };
    apply_heal(&context, flow, patch, &redact_diff(diff, redaction)).map_err(|err| {
        let code = match &err {
            deja_explore::ApplyError::Store(err) => exit_code_for_store_error(err),
            _ => EXIT_FAILURE,
        };
        (code, err.to_string())
    })
}

/// A heal as schema-1 reports record it.
pub(crate) fn repair_result(
    outcome: Result<(HealReport, Option<AppliedHeal>), String>,
    duration_ms: u64,
    redaction: &RedactionContext,
) -> RepairResult {
    let mut result = RepairResult {
        status: RepairStatus::Rejected,
        passed: false,
        duration_ms,
        model_calls: 0,
        repair_count: 0,
        assertions: None,
        flow_path: None,
        flow_sha256: None,
        failure: None,
        artifacts: Vec::new(),
        diffs: Vec::new(),
        errors: Vec::new(),
        details: None,
    };
    let (report, applied) = match outcome {
        Ok(healed) => healed,
        Err(err) => {
            result.errors.push(redaction.redact_str(&err));
            return result;
        }
    };
    result.status = RepairStatus::Repaired;
    result.passed = true;
    result.model_calls = u64::from(report.model_calls);
    result.repair_count = u8::try_from(report.changed_steps.len()).unwrap_or(u8::MAX);
    result.assertions = report.verification.as_ref().map(|v| v.assertions_executed);
    if let Some(ref patch) = report.patch {
        let closure = patch.closure();
        let main = closure.files.iter().find(|f| f.path == closure.main);
        result.flow_path = main.map(|f| f.source.clone());
        result.flow_sha256 = main.map(|f| f.sha256.clone());
    }
    if let Some(ref diff) = report.diff {
        result.diffs.push(SourceDiff {
            path: applied.as_ref().map(|applied| applied.patch_path.clone()),
            ..redact_diff(diff, redaction)
        });
    }
    let details = json!({
        "source": report.source,
        "confidence": report.confidence,
        "originalFailure": report.category,
        "verification": report.verification,
        "applied": applied,
        "notes": report.notes,
    });
    result.details = redaction.redact_json(&details).as_object().cloned();
    result
}

/// A command that stopped: exit code, error code and message.
struct Stopped(u8, String, String);

impl Stopped {
    fn usage(code: &str, message: impl Into<String>) -> Self {
        Self(EXIT_USAGE_OR_CONFIG, code.to_string(), message.into())
    }
}

impl From<StoreError> for Stopped {
    fn from(err: StoreError) -> Self {
        Self(
            exit_code_for_store_error(&err),
            err.code().to_string(),
            err.to_string(),
        )
    }
}

impl From<DriverFactoryError> for Stopped {
    fn from(err: DriverFactoryError) -> Self {
        Self(err.exit_code(), "DRIVER_ERROR".to_string(), err.to_string())
    }
}

struct Healed {
    flow: ResolvedFlow,
    report: HealReport,
    applied: Option<Result<AppliedHeal, (u8, String)>>,
}

struct Command<'a> {
    deps: &'a CliDeps,
    config: &'a LoadedConfig,
    /// Also hides the variables of the flow, once the flow is known.
    redaction: RedactionContext,
    target: Target,
    limits: HealLimits,
    candidate_yaml: Option<String>,
    chooser: Option<ModelChooser>,
    ocr_fallback: bool,
    apply: bool,
}

enum Target {
    Goal(String),
    File(PathBuf),
}

pub async fn run(
    args: &HealArgs,
    explicit_config: Option<&Path>,
    json_mode: bool,
    deps: &CliDeps,
) -> u8 {
    let raw_target = args.target.join(" ");
    let early_redaction = RedactionContext::with_flow_env(
        &deps.cwd,
        deps.home_dir.as_deref(),
        &[],
        &deps.env,
        &parse_env_args(&args.env).unwrap_or_default(),
    );
    let stop = |Stopped(exit, code, message): Stopped, redaction: &RedactionContext| {
        let goal = &raw_target;
        emit_early_exec_error(
            deps, "heal", goal, None, json_mode, false, redaction, &code, &message, exit,
        )
    };
    let (config, redaction, target) = match prepare(args, &raw_target, explicit_config, deps) {
        Ok(prepared) => prepared,
        Err(stopped) => return stop(stopped, &early_redaction),
    };
    let mut command = match command(args, deps, &config, &redaction, target) {
        Ok(command) => command,
        Err(stopped) => return stop(stopped, &redaction),
    };
    let healed = command.execute().await;
    match healed {
        _ if deps.cancel.is_cancelled() => {
            let exit = exit_code_for_cancel_signal(
                deps.cancel_signal.load(std::sync::atomic::Ordering::SeqCst),
            );
            let message = "the heal was cancelled; nothing was written".to_string();
            match healed {
                // Cancelled too late to matter.
                Ok(healed) if healed.applied.is_some() => {
                    print(&command, &healed, json_mode);
                    exit
                }
                _ => stop(
                    Stopped(exit, "CANCELLED".to_string(), message),
                    &command.redaction,
                ),
            }
        }
        Ok(healed) => print(&command, &healed, json_mode),
        Err(stopped) => stop(stopped, &command.redaction),
    }
}

/// Hides the secret-like variables of the configuration and of `-e`, and those in `flow_env`.
fn heal_redaction(
    config: &LoadedConfig,
    deps: &CliDeps,
    flow_env: &BTreeSet<(String, String)>,
) -> RedactionContext {
    let flow_env = flow_env.iter().map(|(name, value)| (name, value));
    RedactionContext::with_flow_env(
        &config.workspace_root,
        deps.home_dir.as_deref(),
        &config.forbidden_values,
        &deps.env,
        // Both, because a flow can still hold a value that `-e` replaces.
        config
            .env
            .iter()
            .chain(&config.env_overrides)
            .chain(flow_env),
    )
}

fn prepare(
    args: &HealArgs,
    raw_target: &str,
    explicit_config: Option<&Path>,
    deps: &CliDeps,
) -> Result<(LoadedConfig, RedactionContext, Target), Stopped> {
    if has_unsafe_control_or_bidi_char(raw_target) {
        return Err(Stopped::usage(
            "USAGE_ERROR",
            "the flow or goal contains control, line-break, bidi, or zero-width characters",
        ));
    }
    let env_overrides =
        parse_env_args(&args.env).map_err(|msg| Stopped::usage("USAGE_ERROR", msg))?;
    let path = lexical_normalize(&deps.cwd.join(raw_target));
    let is_yaml = path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml"));
    if is_yaml && path.is_file() {
        let device = args.device.as_deref();
        let (config, redaction) = plan_single_flow(&path, device, &args.env, explicit_config, deps)
            .map_err(|(code, msg)| Stopped::usage(code, msg))?;
        return Ok((config, redaction, Target::File(path)));
    }
    let mut config = load_config(&LoadConfigOptions {
        cwd: &deps.cwd,
        explicit_config,
        capability: CommandCapability::Execute,
        device_override: args.device.as_deref(),
        build_override: None,
        env: &deps.env,
    })
    .map_err(|err| Stopped::usage("CONFIG_ERROR", err.to_string()))?;
    config.env_overrides = env_overrides;
    let redaction = heal_redaction(&config, deps, &BTreeSet::new());
    for warning in &config.warnings {
        deps.output.writeln_stderr(&redaction.redact_str(warning));
    }
    Ok((config, redaction, Target::Goal(raw_target.to_string())))
}

fn command<'a>(
    args: &HealArgs,
    deps: &'a CliDeps,
    config: &'a LoadedConfig,
    redaction: &RedactionContext,
    target: Target,
) -> Result<Command<'a>, Stopped> {
    let candidate_yaml = match args.candidate {
        Some(ref path) => {
            let path = lexical_normalize(&deps.cwd.join(path));
            let text = read_to_string_nofollow_bounded(&path, MAX_CANDIDATE_BYTES);
            Some(text.map_err(|err| {
                // Neither its path nor an error that quotes it: it can be outside the workspace.
                let name = path.file_name().unwrap_or_default().to_string_lossy();
                let message = format!("cannot read --candidate {name}: {}", err.kind());
                Stopped::usage("CANDIDATE_ERROR", message)
            })?)
        }
        None => None,
    };
    // A supplied candidate is the only one that is tried.
    let chooser = match candidate_yaml {
        Some(_) => None,
        None => {
            ModelChooser::from_env(&deps.env).map_err(|msg| Stopped::usage("CONFIG_ERROR", msg))?
        }
    };
    // Nothing is looked for on a screen if the candidate is given.
    let ocr_fallback = candidate_yaml.is_none() && (args.ocr_fallback || config.ocr_fallback);
    Ok(Command {
        deps,
        config,
        redaction: redaction.clone(),
        target,
        limits: HealLimits {
            max_changed_steps: args.max_changed_steps as usize,
            ..HealLimits::default()
        },
        candidate_yaml,
        chooser,
        ocr_fallback,
        apply: args.apply,
    })
}

impl Command<'_> {
    async fn execute(&mut self) -> Result<Healed, Stopped> {
        let store =
            SqliteWalkStore::open_writable(SqliteStoreOptions::new(&self.config.workspace_root))?;
        let result = self.with_store(&store).await;
        store.close();
        result
    }

    async fn with_store(&mut self, store: &SqliteWalkStore) -> Result<Healed, Stopped> {
        let (config, deps) = (self.config, self.deps);
        let consumer =
            build_consumer_flows(config).map_err(|msg| Stopped::usage("INVALID_MANIFEST", msg))?;
        let fingerprint = match config.build_path {
            Some(ref build) => {
                store
                    .fingerprint_with_cache(&config.workspace_root, build, &config.platform)?
                    .digest
            }
            None => INSTALLED_APP_FINGERPRINT.to_string(),
        };
        let unnamed = Goal {
            text: "heal".to_string(),
            key: "heal".to_string(),
        };
        let goal = match self.target {
            Target::Goal(ref goal) => normalize_goal(goal)
                .map_err(|err| Stopped::usage("USAGE_ERROR", err.to_string()))?,
            Target::File(_) => unnamed,
        };
        let identity = make_walk_identity(config, &goal, fingerprint);
        let name = match self.target {
            Target::Goal(ref goal) => FlowName::Goal(goal),
            Target::File(ref path) => FlowName::File(path),
        };
        let flow = resolve_flow(
            &config.workspace_root,
            name,
            &identity,
            Some(store),
            consumer.as_ref(),
        )?;
        // From here on, texts can quote the flow, which can set variables of its own.
        let flow_env = closure_env(&flow.closure, &config.env, &config.env_overrides);
        if matches!(self.target, Target::Goal(_)) {
            self.redaction = heal_redaction(config, deps, &flow_env);
        }
        validate_run_app_id_confinement(&flow.closure, config)
            .map_err(|msg| Stopped::usage("APP_ID_CONFINEMENT", msg))?;
        if consumer.is_some() {
            check_closure_forbidden_values(&flow.closure, &config.forbidden_values)
                .map_err(|msg| Stopped::usage("FORBIDDEN_SECRET", msg))?;
        }

        let all_env = config.env.iter().chain(&config.env_overrides);
        let all_env = all_env.chain(flow_env.iter().map(|(name, value)| (name, value)));
        let secrets = hidden_values(&config.forbidden_values, all_env);
        let ocr = prepare_ocr_fallback(self.ocr_fallback, &secrets, deps)
            .await
            .map_err(|err| Stopped::usage(ocr_error_code(&err), err.to_string()))?;

        let build = Some(identity.build_fingerprint.clone());
        let mut context = build_driver_context(config, deps, config.verification_timeout_ms, build);
        let factory = &deps.driver_factory;
        let runtime = factory.resolve_runtime(&context, &deps.cancel).await?;
        context.resolved_runtime.clone_from(&runtime);
        let driver = factory.create(&context, &deps.cancel).await?;
        let attached = match driver.ensure_session(&deps.cancel).await {
            Ok(()) => factory
                .install_app(&context, &deps.cancel)
                .await
                .map_err(Stopped::from),
            Err(err) => Err(Stopped(
                EXIT_FAILURE,
                "DRIVER_ATTACH_FAILED".to_string(),
                err.to_string(),
            )),
        };
        let report = match attached {
            Ok(_) => Ok(heal_on_driver(&HealOnDriver {
                driver: &*driver,
                config,
                redaction: &self.redaction,
                closure: &flow.closure,
                owner: &flow.owner,
                limits: self.limits,
                candidate_yaml: self.candidate_yaml.as_deref(),
                chooser: self.chooser.as_ref().map(|c| c as &dyn ElementChooser),
                ocr: ocr.as_ref(),
                cancel: &deps.cancel,
            })
            .await),
            Err(stopped) => Err(stopped),
        };
        let _ = driver.shutdown().await;
        let report = report?;

        let should_apply =
            self.apply && report.status == HealStatus::Healed && !deps.cancel.is_cancelled();
        let applied = should_apply.then(|| {
            apply_report(
                config,
                &self.redaction,
                &flow,
                &report,
                &identity,
                runtime.as_deref(),
                Some(store),
                consumer.as_ref(),
            )
        });
        Ok(Healed {
            flow,
            report,
            applied,
        })
    }
}

/// Prints the result and returns the exit code.
fn print(command: &Command<'_>, healed: &Healed, json_mode: bool) -> u8 {
    let Healed {
        flow,
        report,
        applied,
    } = healed;
    let out = &command.deps.output;
    let redaction = &command.redaction;
    let exit = match (report.status, applied) {
        (_, Some(Err((code, _)))) => *code,
        (HealStatus::Healed | HealStatus::NotNeeded, _) => EXIT_OK,
        _ => EXIT_FAILURE,
    };
    if json_mode {
        let mut value = serde_json::to_value(report).unwrap_or_default();
        value["goal"] = json!(flow.goal);
        value["flowPath"] = json!(flow.flow_path);
        value["applied"] = match applied {
            Some(Ok(applied)) => json!(applied),
            _ => Value::Null,
        };
        if let Some(Err((_, message))) = applied {
            value["applyError"] = json!(message);
        }
        let mut shown = redaction.redact_json(&value);
        keep_fixed_words(report, &mut shown);
        let text = serde_json::to_string_pretty(&shown);
        out.writeln_stdout(&text.unwrap_or_default());
        return exit;
    }

    let say = |line: &str| out.writeln_stdout(&redaction.redact_str(line));
    say(&format!(
        "Déjà heal: {} ({})",
        report.status.as_str(),
        flow.flow_path
    ));
    say(&format!("  {}", report.detail));
    for note in &report.notes {
        say(&format!("  note: {note}"));
    }
    if let Some(ref diff) = report.diff {
        say(&format!("\n{}", diff.contents));
    }
    if let Some(ref verification) = report.verification {
        say(&format!(
            "Verified {} with {} assertion(s) in {} ms.",
            match verification.clean_state {
                CleanState::Cleared => "from a clean state",
                CleanState::Relaunched => "after a relaunch (the app's data was kept)",
            },
            verification.assertions_executed,
            verification.duration_ms
        ));
    }
    match applied {
        Some(Ok(applied)) => {
            let files = if applied.written_files.is_empty() {
                "Déjà's copy of the flow".to_string()
            } else {
                applied.written_files.join(", ")
            };
            say(&format!("Wrote {files} (patch: {}).", applied.patch_path));
            if let Some(ref warning) = applied.warning {
                out.writeln_stderr(&redaction.redact_str(&format!("deja warning: {warning}")));
            }
        }
        Some(Err((_, message))) => {
            let line = format!("deja heal error: {message}");
            out.writeln_stderr(&redaction.redact_str(&line));
        }
        None if report.status == HealStatus::Healed => {
            say("Nothing was written. Run again with `--apply` to keep this repair.");
        }
        None => {}
    }
    exit
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_run_of_every_heal_has_its_own_screenshot_directory() {
        let root = Path::new("workspace");
        let heals = [HealScreenshots::new(root), HealScreenshots::new(root)];
        let dirs: BTreeSet<PathBuf> = heals
            .iter()
            .flat_map(|heal| [heal.next_run(), heal.next_run()])
            .collect();
        assert_eq!(dirs.len(), 4);
        let reports = root.join(".deja/reports");
        assert!(dirs.iter().all(|dir| dir.starts_with(&reports)));
    }
}
