//! `deja explore` — finds a way to a goal in the running app, writes it as a flow, and verifies that
//! flow from a clean state. Works without a model; with `DEJA_MODEL_*` set, a model picks the steps.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use deja_core::{
    ExplorationDetails, Goal, WalkIdentity, WalkOrigin, assertions_sha256,
    check_manifest_flow_path, collect_flow_closure,
};
use deja_explore::{
    Chooser, ExploreError, ExploreOptions, ExploreReport, GraphFrontierChooser, OcrFallback,
    OpenAiCompatibleChooser, StopReason, explore_goal,
};
use deja_flow::{DriverError, FlowExecutionConfig};
use deja_store::{
    PersistVerifiedCandidateOptions, RecordValidationInput, SaveManifestWalkOptions,
    SqliteStoreOptions, SqliteWalkStore, StoreError, now_iso8601, validate_store_id,
};
use serde_json::{Value, json};

use crate::CliDeps;
use crate::cli::ExploreArgs;
use crate::commands::exec_common::{
    build_consumer_flows, build_driver_context, make_walk_identity, ocr_error_code,
    parse_goal_tokens, prepare_ocr_fallback,
};
use crate::config::{CommandCapability, LoadConfigOptions, LoadedConfig, load_config};
use crate::driver_factory::DriverFactoryError;
use crate::exit_codes::{
    EXIT_EXPLORATION_REJECTED, EXIT_FAILURE, EXIT_OK, EXIT_USAGE_OR_CONFIG,
    exit_code_for_cancel_signal, exit_code_for_store_error,
};
use crate::fs_safe::{
    FileIdentity, create_private_dir_confined, lexical_normalize, path_inside, remove_created_file,
    temp_nonce, write_new_confined,
};
use crate::output::{RedactionContext, hidden_values, workspace_relative_display};

const EXPLORE_SCHEMA_VERSION: u32 = 1;
const SETTLE_INTERVAL: Duration = Duration::from_millis(250);

struct CommandError {
    code: &'static str,
    message: String,
    exit: u8,
}

impl CommandError {
    fn usage(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            exit: EXIT_USAGE_OR_CONFIG,
        }
    }
}

impl From<StoreError> for CommandError {
    fn from(err: StoreError) -> Self {
        Self {
            code: err.code(),
            message: err.to_string(),
            exit: exit_code_for_store_error(&err),
        }
    }
}

impl From<DriverFactoryError> for CommandError {
    fn from(err: DriverFactoryError) -> Self {
        Self {
            code: "DRIVER_ERROR",
            message: err.to_string(),
            exit: err.exit_code(),
        }
    }
}

impl From<DriverError> for CommandError {
    fn from(err: DriverError) -> Self {
        Self {
            code: "DRIVER_ERROR",
            message: err.to_string(),
            exit: EXIT_FAILURE,
        }
    }
}

/// A finished exploration, whether or not it passed.
struct Finished {
    identity: WalkIdentity,
    report: ExploreReport,
    /// Workspace-relative path of `--out`, once written.
    flow_path: Option<String>,
    remembered: bool,
}

pub async fn run(
    args: &ExploreArgs,
    explicit_config: Option<&Path>,
    json_mode: bool,
    deps: &CliDeps,
) -> u8 {
    let mut redaction = RedactionContext::new(&deps.cwd, deps.home_dir.as_deref(), &[], &deps.env);
    let result = explore(args, explicit_config, deps, &mut redaction).await;
    if deps.cancel.is_cancelled() {
        deps.output.writeln_stderr("deja explore: cancelled");
        return exit_code_for_cancel_signal(
            deps.cancel_signal.load(std::sync::atomic::Ordering::SeqCst),
        );
    }
    match result {
        Ok(finished) => {
            if json_mode {
                let payload = redaction.redact_json(&report_json(&finished));
                deps.output
                    .writeln_stdout(&serde_json::to_string_pretty(&payload).expect("explore JSON"));
            } else {
                deps.output
                    .write_stdout(&redaction.redact_str(&report_text(&finished)));
            }
            if finished.report.passed {
                EXIT_OK
            } else {
                EXIT_EXPLORATION_REJECTED
            }
        }
        Err(err) => {
            let message = redaction.redact_str(&err.message);
            if json_mode {
                let payload = json!({
                    "schemaVersion": EXPLORE_SCHEMA_VERSION,
                    "passed": false,
                    "code": err.code,
                    "message": message,
                });
                deps.output
                    .writeln_stdout(&serde_json::to_string_pretty(&payload).expect("explore JSON"));
            } else {
                deps.output
                    .writeln_stderr(&format!("deja explore error: {message}"));
            }
            err.exit
        }
    }
}

/// Checks everything that can be wrong before touching the device, then explores.
async fn explore(
    args: &ExploreArgs,
    explicit_config: Option<&Path>,
    deps: &CliDeps,
    redaction: &mut RedactionContext,
) -> Result<Finished, CommandError> {
    let (_, goal) = parse_goal_tokens(&args.goal)
        .map_err(|message| CommandError::usage("INVALID_GOAL", message))?;
    if let Some(store) = &args.store {
        validate_store_id(store)
            .map_err(|err| CommandError::usage("INVALID_STORE_ID", err.to_string()))?;
    }
    let config = load_config(&LoadConfigOptions {
        cwd: &deps.cwd,
        explicit_config,
        capability: CommandCapability::Execute,
        device_override: args.device.as_deref(),
        build_override: None,
        env: &deps.env,
    })
    .map_err(|err| CommandError::usage("CONFIG_ERROR", err.to_string()))?;
    for warning in &config.warnings {
        deps.output.writeln_stderr(warning);
    }
    // A model sees the screens, so secret-like variables are hidden even if nothing lists them.
    *redaction = RedactionContext::with_flow_env(
        &config.workspace_root,
        deps.home_dir.as_deref(),
        &config.forbidden_values,
        &deps.env,
        &config.env,
    );
    let out = args
        .out
        .as_deref()
        .map(|path| check_out_path(path, &config, deps))
        .transpose()?;
    if args.remember && config.manifest.is_some() && out.is_none() {
        return Err(CommandError::usage(
            "USAGE_ERROR",
            "`--remember` needs `--out <flow.yaml>` here, since `manifest` is configured and the project owns its flows",
        ));
    }
    let chooser: Box<dyn Chooser> = if args.deterministic {
        Box::new(GraphFrontierChooser)
    } else {
        match OpenAiCompatibleChooser::from_env(&deps.env)
            .map_err(|message| CommandError::usage("MODEL_CONFIG_ERROR", message))?
        {
            Some(model) => Box::new(model),
            None => Box::new(GraphFrontierChooser),
        }
    };

    let ocr = prepare_ocr_fallback(
        args.ocr_fallback || config.ocr_fallback,
        &hidden_values(&config.forbidden_values, &config.env),
        deps,
    )
    .await
    .map_err(|err| CommandError::usage(ocr_error_code(&err), err.to_string()))?;

    let mut store_options = SqliteStoreOptions::new(&config.workspace_root);
    if let Some(store) = &args.store {
        store_options = store_options.with_store_id(store);
    }
    let store = SqliteWalkStore::open_writable(store_options)?;
    let result = explore_with_store(
        args,
        &goal,
        &config,
        deps,
        redaction,
        out.as_deref(),
        chooser.as_ref(),
        ocr,
        &store,
    )
    .await;
    store.close();
    result
}

#[allow(clippy::too_many_arguments)]
async fn explore_with_store(
    args: &ExploreArgs,
    goal: &Goal,
    config: &LoadedConfig,
    deps: &CliDeps,
    redaction: &RedactionContext,
    out: Option<&Path>,
    chooser: &dyn Chooser,
    ocr: Option<OcrFallback>,
    store: &SqliteWalkStore,
) -> Result<Finished, CommandError> {
    let build_path = config
        .build_path
        .as_ref()
        .expect("Execute capability requires build_path");
    let fingerprint =
        store.fingerprint_with_cache(&config.workspace_root, build_path, &config.platform)?;
    let identity = make_walk_identity(config, goal, fingerprint.digest);
    let mut graph = store.load_graph(&config.app_id, &config.platform, None)?;

    let mut context = build_driver_context(
        config,
        deps,
        config.verification_timeout_ms,
        Some(identity.build_fingerprint.clone()),
    );
    let runtime = deps
        .driver_factory
        .resolve_runtime(&context, &deps.cancel)
        .await?;
    context.resolved_runtime.clone_from(&runtime);
    let driver = deps.driver_factory.create(&context, &deps.cancel).await?;

    let mut flow = FlowExecutionConfig::new(config.workspace_root.clone());
    flow.app_id_override = Some(config.app_id.clone());
    flow.env.clone_from(&config.env);
    flow.redactor = redaction.redactor.clone();
    flow.provider_redactor = redaction.provider.clone();
    if let Some(ms) = config.action_fail_fast_min_wait_ms {
        flow.action_fail_fast_min_wait = Duration::from_millis(ms);
    }
    let options = ExploreOptions {
        goal: goal.text.clone(),
        app_id: config.app_id.clone(),
        build_fingerprint: identity.build_fingerprint.clone(),
        max_steps: args.max_steps as usize,
        max_depth: None,
        flow,
        forbidden_values: config.forbidden_values.clone(),
        verification_timeout: Duration::from_millis(config.verification_timeout_ms),
        settle_interval: SETTLE_INTERVAL,
        ocr,
    };
    let explored: Result<ExploreReport, CommandError> = async {
        driver.ensure_session(&deps.cancel).await?;
        deps.driver_factory
            .install_app(&context, &deps.cancel)
            .await?;
        explore_goal(
            driver.as_ref(),
            chooser,
            &mut graph,
            Some(store),
            &options,
            &deps.cancel,
        )
        .await
        .map_err(|err| match err {
            ExploreError::Driver(err) => err.into(),
            ExploreError::Cancelled => DriverError::Cancelled.into(),
            err @ ExploreError::ForbiddenValue => {
                CommandError::usage("FORBIDDEN_SECRET", err.to_string())
            }
            ExploreError::Ocr(err) => CommandError {
                code: ocr_error_code(&err),
                message: err.to_string(),
                exit: EXIT_FAILURE,
            },
            ExploreError::InvalidOptions(message) => CommandError::usage("USAGE_ERROR", message),
        })
    }
    .await;
    // Guaranteed driver shutdown before persisting.
    let _ = driver.shutdown().await;
    let report = explored?;

    let mut finished = Finished {
        identity,
        report,
        flow_path: None,
        remembered: false,
    };
    // Nothing unverified leaves this command as a file or a walk.
    let Some(yaml) = finished
        .report
        .yaml
        .as_deref()
        .filter(|_| finished.report.passed)
    else {
        return Ok(finished);
    };
    if let Some(out) = out {
        write_new_flow(config, out, yaml)?;
        finished.flow_path = Some(workspace_relative_display(&config.workspace_root, out));
    }
    if args.remember {
        let staged = if out.is_none() {
            Some(StagedFlow::write(config, yaml)?)
        } else {
            None
        };
        let flow = staged
            .as_ref()
            .map(|staged| staged.path.as_path())
            .or(out)
            .expect("staged without --out");
        remember(config, store, &finished, flow, runtime)?;
        finished.remembered = true;
    }
    Ok(finished)
}

/// A flow file that only exists until it is remembered. Deletes itself, but never another file.
struct StagedFlow {
    root: PathBuf,
    path: PathBuf,
    created: FileIdentity,
}

impl StagedFlow {
    fn write(config: &LoadedConfig, yaml: &str) -> Result<Self, CommandError> {
        let root = &config.workspace_root;
        let failed = |err: std::io::Error| {
            CommandError::usage("OUTPUT_ERROR", format!("cannot stage the flow: {err}"))
        };
        let dir = create_private_dir_confined(root, &root.join(".deja/explore")).map_err(failed)?;
        // Another run can be in the same directory, also one with the same process id in a container.
        let path = dir.join(format!("{}.yaml", temp_nonce()));
        write_new_flow(config, &path, yaml)?;
        let meta = fs::symlink_metadata(&path).map_err(failed)?;
        Ok(Self {
            root: root.clone(),
            path,
            created: FileIdentity::from_metadata(&meta),
        })
    }
}

impl Drop for StagedFlow {
    fn drop(&mut self) {
        let _ = remove_created_file(&self.root, &self.path, self.created);
    }
}

/// Resolves `--out` and refuses what must not be written.
fn check_out_path(
    raw: &Path,
    config: &LoadedConfig,
    deps: &CliDeps,
) -> Result<PathBuf, CommandError> {
    let refuse = |why: &str| {
        CommandError::usage(
            "OUTPUT_PATH_REFUSED",
            format!("cannot write `--out` {}: {why}", raw.display()),
        )
    };
    let absolute = if raw.is_absolute() {
        lexical_normalize(raw)
    } else {
        lexical_normalize(&deps.cwd.join(raw))
    };
    // The workspace root is canonical, but the working directory may not be.
    let parent = absolute.parent().ok_or_else(|| refuse("not a file path"))?;
    let path = match (fs::canonicalize(parent), absolute.file_name()) {
        (Ok(parent), Some(name)) => parent.join(name),
        (Err(_), _) => return Err(refuse("its directory does not exist")),
        (_, None) => return Err(refuse("not a file path")),
    };
    if !path_inside(&config.workspace_root, &path) {
        return Err(refuse("it is outside the workspace"));
    }
    let relative = workspace_relative_display(&config.workspace_root, &path);
    check_manifest_flow_path(&relative, "--out").map_err(|err| refuse(&err.to_string()))?;
    if fs::symlink_metadata(&path).is_ok() {
        return Err(refuse("it already exists"));
    }
    Ok(path)
}

fn write_new_flow(config: &LoadedConfig, path: &Path, yaml: &str) -> Result<(), CommandError> {
    write_new_confined(&config.workspace_root, path, yaml.as_bytes()).map_err(|err| {
        CommandError::usage(
            "OUTPUT_ERROR",
            format!("cannot write {}: {err}", path.display()),
        )
    })
}

/// Stores the flow file `flow`, whose exact text just passed its verification.
fn remember(
    config: &LoadedConfig,
    store: &SqliteWalkStore,
    finished: &Finished,
    flow: &Path,
    runtime: Option<String>,
) -> Result<(), CommandError> {
    let report = &finished.report;
    let closure = collect_flow_closure(&config.workspace_root, flow).map_err(StoreError::Core)?;
    let is_verified_text = closure.files.len() == 1
        && Some(closure.files[0].bytes.as_slice()) == report.yaml.as_deref().map(str::as_bytes);
    if !is_verified_text {
        return Err(StoreError::ManifestChanged(
            "the flow file changed after its verification".to_string(),
        )
        .into());
    }
    let mut validation = RecordValidationInput::new(true, now_iso8601())
        .with_origin(WalkOrigin::Explore)
        .with_duration_ms(report.verification_duration_ms.unwrap_or_default());
    if let Some(runtime) = runtime {
        validation = validation.with_runtime(runtime);
    }
    let consumer = build_consumer_flows(config)
        .map_err(|message| CommandError::usage("INVALID_MANIFEST", message))?;
    if let Some(consumer) = consumer {
        let assertions = assertions_sha256(&closure).map_err(StoreError::Core)?;
        consumer.save_verified_manifest_walk(
            store,
            &SaveManifestWalkOptions {
                identity: finished.identity.clone(),
                flow_path: workspace_relative_display(&config.workspace_root, flow),
                expected_closure_sha256: closure.sha256.clone(),
                expected_assertions_sha256: Some(assertions),
                validation,
                accept_assertion_change: false,
            },
        )?;
    } else {
        store.persist_verified_candidate(
            &finished.identity,
            &PersistVerifiedCandidateOptions {
                candidate_path: flow.to_path_buf(),
                validation,
                expected_flow_sha256: Some(closure.files[0].sha256.clone()),
                expected_closure_sha256: Some(closure.sha256.clone()),
                exploration: Some(ExplorationDetails {
                    exploration_duration_ms: Some(report.exploration_duration_ms),
                    verification_duration_ms: report.verification_duration_ms,
                    mcp_calls: None,
                    model_calls: Some(report.model_calls),
                    model_call_basis: "chooser-requests".to_string(),
                }),
                repair_history: None,
            },
        )?;
    }
    Ok(())
}

fn report_json(finished: &Finished) -> Value {
    let mut json = serde_json::to_value(&finished.report).expect("explore JSON");
    json["schemaVersion"] = json!(EXPLORE_SCHEMA_VERSION);
    json["appId"] = json!(finished.identity.app_id);
    json["platform"] = json!(finished.identity.platform);
    json["buildFingerprint"] = json!(finished.identity.build_fingerprint);
    json["flowPath"] = json!(finished.flow_path);
    json["remembered"] = json!(finished.remembered);
    json
}

fn report_text(finished: &Finished) -> String {
    let report = &finished.report;
    let mut lines = Vec::new();
    for (index, step) in report.steps.iter().enumerate() {
        let action = serde_json::to_string(&step.action).unwrap_or_default();
        let mark = if step.ok { "ok" } else { "failed" };
        let note = if step.note.is_empty() {
            String::new()
        } else {
            format!(": {}", step.note)
        };
        lines.push(format!(
            "{}. [{}] {action} {mark}{note}",
            index + 1,
            step.screen
        ));
    }
    let verdict = match report.stop_reason {
        StopReason::Done if report.passed => "PASSED: the written flow reached the goal on its own",
        StopReason::Done => "FAILED: the written flow did not pass its verification",
        StopReason::MaxSteps => "FAILED: not there within --max-steps",
        StopReason::MaxDepth => "FAILED: not there within the maximum depth",
        StopReason::Loop => "FAILED: the app did not get any further",
        StopReason::NothingLeft => "FAILED: nothing left to try",
        StopReason::ModelFailed => "FAILED: the model could not be used",
        StopReason::LaunchFailed => "FAILED: the app did not launch",
    };
    lines.push(format!(
        "{verdict} (chooser {}, {} model calls, {} new screens)",
        report.chooser, report.model_calls, report.new_screens
    ));
    lines.extend(report.errors.iter().map(|error| format!("  {error}")));
    if let Some(path) = &finished.flow_path {
        lines.push(format!("Flow written to {path}"));
    } else if let Some(yaml) = &report.yaml {
        lines.push(String::new());
        lines.push(yaml.trim_end().to_string());
    }
    if finished.remembered {
        lines.push("Remembered; replay it with `deja run`".to_string());
    }
    lines.push(String::new());
    lines.join("\n")
}
