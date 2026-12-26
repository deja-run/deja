//! `deja verify`: runs required goals on the current build and writes a receipt, or checks a receipt
//! against the workspace (`--check`). Receipts can be signed (`keygen`, `--sign-key`, `--verify-key`).

use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError};

use deja_core::{
    Goal, RECEIPT_OUTCOME_PASSED, ReceiptGoalEntry, ReceiptSubject, VerificationReceipt,
    WalkIdentity, format_receipt_markdown, is_receipt_text,
};
use deja_explore::{
    ReceiptCheckContext, ReceiptManifest, check_receipt, is_healed_closure, manifest_index,
    manifest_sha256, stored_walk,
};
use deja_store::{
    ConsumerFlows, ManifestSnapshot, SqliteStoreOptions, SqliteWalkStore, StoreError, now_iso8601,
};
use serde_json::{Value, json};

use crate::CliDeps;
use crate::cli::{AuditArgs, NetFlags, RunArgs, VerifyArgs, VerifyCommand, VerifyKeygenArgs};
use crate::commands::exec_common::{
    GoalTargetFilter, build_consumer_flows, emit_early_exec_error, make_walk_identity,
    parse_goals_file_for_target, validate_distinct_outputs, validate_explicit_output_path,
};
use crate::commands::run_batch::{Verification, run_verification};
use crate::config::{CommandCapability, LoadConfigOptions, LoadedConfig, load_config};
use crate::exit_codes::{
    EXIT_GATE_CLOSED, EXIT_OK, EXIT_USAGE_OR_CONFIG, exit_code_for_cancel_signal,
    exit_code_for_store_error,
};
use crate::fs_safe::{
    ensure_confined_parent_dir, lexical_normalize, path_inside, read_to_string_nofollow_bounded,
    write_atomic_nofollow_excl, write_atomic_nofollow_excl_with_mode,
};
use crate::output::{CliBatchRunReport, OutputSink, RedactionContext};
use crate::receipt_signing::{
    ALGORITHM, ReceiptFile, ReceiptSigner, ReceiptVerifier, SIGNING_KEY_ENV, generate,
};

const MAX_RECEIPT_BYTES: u64 = 16 * 1024 * 1024;

/// A command that stopped: exit code, error code and message.
struct Stopped(u8, &'static str, String);

fn usage(message: impl Into<String>) -> Stopped {
    Stopped(EXIT_USAGE_OR_CONFIG, "USAGE_ERROR", message.into())
}

fn store_error(err: &StoreError) -> Stopped {
    Stopped(
        exit_code_for_store_error(err),
        "STORE_ERROR",
        err.to_string(),
    )
}

pub async fn run(
    args: &VerifyArgs,
    explicit_config: Option<&Path>,
    json_mode: bool,
    deps: &CliDeps,
) -> u8 {
    let early = RedactionContext::new(&deps.cwd, deps.home_dir.as_deref(), &[], &deps.env);
    let stop = |Stopped(exit, code, message): Stopped, redaction: &RedactionContext| {
        emit_early_exec_error(
            deps, "verify", "verify", None, json_mode, false, redaction, code, &message, exit,
        )
    };
    if let Some(VerifyCommand::Keygen(ref keygen_args)) = args.command {
        return keygen(keygen_args, json_mode, deps)
            .unwrap_or_else(|stopped| stop(stopped, &early));
    }
    if args.installed_app {
        return stop(
            usage(
                "`--installed-app` cannot be verified: a receipt is for an exact build, and an installed app has none",
            ),
            &early,
        );
    }
    let config = match load_config(&LoadConfigOptions {
        cwd: &deps.cwd,
        explicit_config,
        capability: if args.check.is_some() {
            CommandCapability::Static
        } else {
            CommandCapability::Execute
        },
        device_override: args.device.as_deref(),
        build_override: None,
        env: &deps.env,
    }) {
        Ok(config) => config,
        Err(err) => {
            let stopped = Stopped(EXIT_USAGE_OR_CONFIG, "CONFIG_ERROR", err.to_string());
            return stop(stopped, &early);
        }
    };
    let redaction = RedactionContext::new(
        &config.workspace_root,
        deps.home_dir.as_deref(),
        &config.forbidden_values,
        &deps.env,
    );
    let result = match args.check {
        Some(ref receipt) => check(args, receipt, &config, &redaction, json_mode, deps),
        None => verify(args, explicit_config, &config, &redaction, json_mode, deps).await,
    };
    result.unwrap_or_else(|stopped| stop(stopped, &redaction))
}

fn keygen(args: &VerifyKeygenArgs, json_mode: bool, deps: &CliDeps) -> Result<u8, Stopped> {
    let keys = generate(&deps.cwd, &args.out, args.force)
        .map_err(|message| Stopped(EXIT_USAGE_OR_CONFIG, "KEYGEN_ERROR", message))?;
    // The paths are the ones the user gave, and are not redacted: other tools need them.
    deps.output.writeln_stdout(&if json_mode {
        json!({
            "algorithm": ALGORITHM,
            "privateKey": keys.private_key,
            "publicKey": keys.public_key,
            "publicKeyFingerprint": keys.fingerprint,
        })
        .to_string()
    } else {
        format!(
            "Private key: {}\nPublic key:  {}\nFingerprint: {}\nKeep the private key secret and out of version control. Whoever checks receipts needs the public key.",
            keys.private_key.display(),
            keys.public_key.display(),
            keys.fingerprint
        )
    });
    Ok(EXIT_OK)
}

/// The file of `--sign-key`, or else of the environment variable.
fn sign_key_path(args: &VerifyArgs, deps: &CliDeps) -> Option<(PathBuf, &'static str)> {
    let from_env = || {
        let path = deps
            .env
            .get(SIGNING_KEY_ENV)
            .filter(|path| !path.is_empty());
        path.map(|path| (PathBuf::from(path), SIGNING_KEY_ENV))
    };
    let from_flag = args.sign_key.clone().map(|path| (path, "--sign-key"));
    let (path, source) = from_flag.or_else(from_env)?;
    Some((lexical_normalize(&deps.cwd.join(path)), source))
}

/// An unusable key file. Never shows the path: someone can have put the key itself into the variable.
fn key_error(source: &str, reason: &str) -> Stopped {
    Stopped(
        EXIT_USAGE_OR_CONFIG,
        "KEY_ERROR",
        format!("cannot use the key file of `{source}`: {reason}"),
    )
}

/// What `--check` says about the signature, or `None` if there is none and nobody asked. Adds a problem
/// unless the receipt is what the flags ask for.
fn check_signature(
    file: &ReceiptFile,
    verifier: Option<&ReceiptVerifier>,
    require_signed: bool,
    problems: &mut Vec<String>,
) -> Option<Value> {
    let verified = match verifier.map(|verifier| verifier.verify(file)) {
        Some(Ok(())) => true,
        Some(Err(problem)) => {
            problems.push(problem);
            false
        }
        None => {
            if require_signed {
                problems.push(match file.signature {
                    Some(_) => "the signature cannot be verified without `--verify-key`: anyone can sign a receipt with a key of their own".to_string(),
                    None => "the receipt is not signed".to_string(),
                });
            }
            false
        }
    };
    if file.signature.is_none() && verifier.is_none() && !require_signed {
        return None;
    }
    let signature = file.signature.as_ref();
    Some(json!({
        "signed": signature.is_some(),
        "verified": verified,
        "algorithm": signature.map(|signature| &signature.algorithm),
        "publicKeyFingerprint": signature.map(|signature| &signature.public_key_fingerprint),
    }))
}

fn consumer_of(config: &LoadedConfig) -> Result<Option<ConsumerFlows>, Stopped> {
    build_consumer_flows(config)
        .map_err(|msg| Stopped(EXIT_USAGE_OR_CONFIG, "INVALID_MANIFEST", msg))
}

/// The app and the target. The goal and the build are placeholders.
fn target_identity(config: &LoadedConfig) -> WalkIdentity {
    let goal = Goal {
        text: "verify".to_string(),
        key: "verify".to_string(),
    };
    make_walk_identity(config, &goal, String::new())
}

fn check(
    args: &VerifyArgs,
    receipt: &Path,
    config: &LoadedConfig,
    redaction: &RedactionContext,
    json_mode: bool,
    deps: &CliDeps,
) -> Result<u8, Stopped> {
    let verifier = args
        .verify_key
        .as_ref()
        .map(|key| ReceiptVerifier::load(&lexical_normalize(&deps.cwd.join(key))))
        .transpose()
        .map_err(|reason| key_error("--verify-key", &reason))?;
    let path = lexical_normalize(&deps.cwd.join(receipt));
    let refuse = |message: String| Stopped(EXIT_GATE_CLOSED, "INVALID_RECEIPT", message);
    let text = read_to_string_nofollow_bounded(&path, MAX_RECEIPT_BYTES)
        .map_err(|err| refuse(format!("cannot read the receipt: {err}")))?;
    let file = ReceiptFile::parse(&text).map_err(|err| refuse(err.to_string()))?;

    let required = match args.goals {
        Some(ref goals) => {
            let goals = lexical_normalize(&deps.cwd.join(goals));
            let filter = GoalTargetFilter::from_config(config);
            Some(parse_goals_file_for_target(&goals, Some(filter)).map_err(usage)?)
        }
        None => None,
    };
    let consumer = consumer_of(config)?;
    // Read only here, so that everything is compared with the same manifest.
    let snapshot = consumer.as_ref().map(ConsumerFlows::snapshot);
    let required = match (required, &snapshot) {
        (None, Some(snapshot)) if args.all => {
            let filter = GoalTargetFilter::from_config(config);
            let manifest = &snapshot.as_ref().map_err(store_error)?.manifest;
            let walks = manifest.walks.iter();
            let goals = walks.filter(|walk| filter.matches_manifest_walk(walk));
            Some(goals.map(|walk| walk.goal.clone()).collect())
        }
        (None, None) if args.all => {
            return Err(usage("`--all` requires `manifest` in deja.config.json"));
        }
        (required, _) => required,
    };
    // The manifest has all that is needed; otherwise only the store knows the flows.
    let store = match consumer {
        Some(_) => None,
        None => {
            let options = SqliteStoreOptions::new(&config.workspace_root);
            Some(SqliteWalkStore::open_readonly(options).map_err(|err| store_error(&err))?)
        }
    };
    let identity = target_identity(config);
    let mut result = check_receipt(
        &file.receipt,
        &ReceiptCheckContext {
            workspace_root: &config.workspace_root,
            identity: &identity,
            store: store.as_ref(),
            manifest: consumer
                .as_ref()
                .zip(snapshot.as_ref())
                .map(|(consumer, snapshot)| ReceiptManifest {
                    consumer,
                    snapshot: snapshot.as_ref(),
                }),
            required_goals: required.as_deref(),
            redact: &|goal| redaction.redact_str(goal),
        },
    );
    let signature = check_signature(
        &file,
        verifier.as_ref(),
        args.require_signed,
        &mut result.problems,
    );
    result.valid = result.problems.is_empty();
    if json_mode {
        let mut value = serde_json::to_value(&result).expect("receipt check serializes");
        if let Some(ref signature) = signature {
            value["signature"] = signature.clone();
        }
        let text = serde_json::to_string_pretty(&redaction.redact_json(&value));
        deps.output
            .writeln_stdout(&text.expect("receipt check serializes"));
    } else if result.valid {
        deps.output.writeln_stdout(&format!(
            "Déjà verify: receipt is valid ({} goal(s), build {})",
            result.goals_checked, result.build_fingerprint
        ));
        if let Some(ref signature) = file.signature {
            let key = &signature.public_key_fingerprint;
            deps.output.writeln_stdout(&if verifier.is_some() {
                format!("  signature verified ({ALGORITHM}, key {key})")
            } else {
                format!("  signed with key {key}, but NOT verified; pass `--verify-key`")
            });
        }
    } else {
        deps.output
            .writeln_stdout("Déjà verify: receipt is NOT valid");
        for problem in &result.problems {
            deps.output
                .writeln_stdout(&redaction.redact_str(&format!("  - {problem}")));
        }
    }
    Ok(if result.valid {
        EXIT_OK
    } else {
        EXIT_GATE_CLOSED
    })
}

struct Outputs {
    receipt: PathBuf,
    markdown: Option<PathBuf>,
}

fn check_outputs(
    args: &VerifyArgs,
    goals: Option<&Path>,
    sign_key: Option<&Path>,
    config: &LoadedConfig,
    deps: &CliDeps,
) -> Result<Outputs, Stopped> {
    let refuse = |message: String| Stopped(EXIT_USAGE_OR_CONFIG, "OUTPUT_PATH_REFUSED", message);
    // The default belongs to the workspace, even if the command runs in another directory.
    let base = if args.out.starts_with(".deja") {
        &config.workspace_root
    } else {
        &deps.cwd
    };
    let receipt = lexical_normalize(&base.join(&args.out));
    let markdown = args
        .markdown
        .as_ref()
        .map(|path| lexical_normalize(&deps.cwd.join(path)));
    validate_distinct_outputs(
        ("--out", Some(receipt.as_path())),
        ("--markdown", markdown.as_deref()),
    )
    .map_err(refuse)?;
    let inputs: Vec<&Path> = goals.into_iter().chain(sign_key).collect();
    for (flag, path) in [("--out", Some(&receipt)), ("--markdown", markdown.as_ref())] {
        if let Some(path) = path {
            validate_explicit_output_path(path, flag, config, None, &inputs).map_err(refuse)?;
        }
    }

    // The configured root is canonical, but the working directory may go through a link.
    let parent = receipt.parent().unwrap_or(&receipt);
    let inside = crate::fs_safe::resolve_with_nearest_ancestor(parent)
        .is_ok_and(|parent| path_inside(&config.workspace_root, &parent));
    if !inside {
        return Err(refuse("`--out` must be inside the workspace".to_string()));
    }
    // An old receipt must not outlive a run that does not get as far as writing a new one.
    if receipt.exists() {
        let is_receipt = read_to_string_nofollow_bounded(&receipt, MAX_RECEIPT_BYTES)
            .is_ok_and(|text| is_receipt_text(&text));
        if !is_receipt {
            return Err(refuse(
                "`--out` names an existing file that is not a receipt".to_string(),
            ));
        }
        std::fs::remove_file(&receipt)
            .map_err(|err| refuse(format!("cannot replace the old receipt: {err}")))?;
    }
    Ok(Outputs { receipt, markdown })
}

async fn verify(
    args: &VerifyArgs,
    explicit_config: Option<&Path>,
    config: &LoadedConfig,
    redaction: &RedactionContext,
    json_mode: bool,
    deps: &CliDeps,
) -> Result<u8, Stopped> {
    if config.manifest.is_none() && args.goals.is_none() {
        return Err(usage(
            "name the required goals with `--goals <file>`; `--all` needs `manifest` in deja.config.json",
        ));
    }
    let goals = args
        .goals
        .as_ref()
        .map(|goals| lexical_normalize(&deps.cwd.join(goals)));
    // First, so that a key that cannot be used is found before anything runs or is deleted.
    let sign_key = sign_key_path(args, deps);
    let signer = match sign_key {
        Some((ref path, source)) => {
            Some(ReceiptSigner::load(path).map_err(|reason| key_error(source, &reason))?)
        }
        None => None,
    };
    let sign_key = sign_key.as_ref().map(|(path, _)| path.as_path());
    let outputs = check_outputs(args, goals.as_deref(), sign_key, config, deps)?;
    let consumer = consumer_of(config)?;
    let manifest_hash = || {
        let hash = consumer.as_ref().map(manifest_sha256).transpose();
        hash.map(Option::flatten).map_err(|err| {
            let message = format!("cannot read the walk manifest: {err}");
            Stopped(EXIT_USAGE_OR_CONFIG, "INVALID_MANIFEST", message)
        })
    };
    let manifest_before = manifest_hash()?;

    let verification = Arc::new(Verification::default());
    let exit = run_verification(
        &batch_args(args),
        explicit_config,
        json_mode,
        deps,
        goals,
        Arc::clone(&verification),
    )
    .await;
    let report = verification
        .report
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    let Some(report) = report else {
        // The batch engine has already said why nothing ran.
        return Ok(exit);
    };
    if report.cancelled || deps.cancel.is_cancelled() {
        let signal = deps.cancel_signal.load(std::sync::atomic::Ordering::SeqCst);
        return Err(Stopped(
            exit_code_for_cancel_signal(signal),
            "CANCELLED",
            "the verification was cancelled; no receipt was written".to_string(),
        ));
    }
    // The digest and the positions of the goals come from the same bytes.
    let manifest = consumer.as_ref().map(ConsumerFlows::snapshot).transpose();
    let manifest = manifest.map_err(|err| store_error(&err))?;
    if manifest
        .as_ref()
        .and_then(|manifest| manifest.sha256.as_ref())
        != manifest_before.as_ref()
    {
        return Err(Stopped(
            EXIT_GATE_CLOSED,
            "MANIFEST_CHANGED",
            "the walk manifest changed during the verification; no receipt was written".to_string(),
        ));
    }

    let receipt = build_receipt(&report, &verification, config, redaction, manifest)?;
    let signature = signer
        .map(|signer| signer.sign(&receipt))
        .transpose()
        .map_err(|message| Stopped(EXIT_GATE_CLOSED, "SIGNING_ERROR", message))?;
    let file = ReceiptFile { receipt, signature };
    let receipt = &file.receipt;
    let text = file.to_json();
    let markdown = format!(
        "{}\n{}\n",
        format_receipt_markdown(receipt),
        file.markdown_line()
    );
    let write_error = |flag: &str, err: std::io::Error| {
        let message = format!("cannot write {flag}: {err}");
        Stopped(EXIT_USAGE_OR_CONFIG, "OUTPUT_ERROR", message)
    };
    ensure_confined_parent_dir(&config.workspace_root, &outputs.receipt)
        .and_then(|_| {
            write_atomic_nofollow_excl_with_mode(&outputs.receipt, text.as_bytes(), Some(0o600))
        })
        .map_err(|err| write_error("--out", err))?;
    if let Some(ref path) = outputs.markdown {
        write_atomic_nofollow_excl(path, markdown.as_bytes())
            .map_err(|err| write_error("--markdown", err))?;
    }
    if json_mode {
        deps.output.write_stdout(&text);
    } else {
        print(&deps.output, &markdown, &report, redaction);
    }
    Ok(if receipt.all_passed && exit == EXIT_OK {
        EXIT_OK
    } else {
        EXIT_GATE_CLOSED
    })
}

fn print(
    out: &OutputSink,
    markdown: &str,
    report: &CliBatchRunReport,
    redaction: &RedactionContext,
) {
    out.write_stdout(markdown);
    for goal in report.goals.iter().filter(|goal| !goal.passed) {
        for error in &goal.errors {
            let name = redaction.redact_line(&goal.goal);
            out.writeln_stderr(&redaction.redact_str(&format!("{name}: {error}")));
        }
    }
}

fn batch_args(args: &VerifyArgs) -> RunArgs {
    RunArgs {
        goal: Vec::new(),
        goals: args.goals.clone(),
        all: args.goals.is_none(),
        devices: Vec::new(),
        changed_from: None,
        always_include: Vec::new(),
        fallback_all_on: Vec::new(),
        verify: false,
        rerun_failed: false,
        retries: None,
        device: args.device.clone(),
        store: None,
        report: None,
        junit: None,
        summary: false,
        checkpoints: false,
        net: NetFlags::default(),
        audit: AuditArgs::default(),
        include_tags: Vec::new(),
        exclude_tags: Vec::new(),
        env: Vec::new(),
        trace: None,
        flow: None,
    }
}

fn build_receipt(
    report: &CliBatchRunReport,
    verification: &Verification,
    config: &LoadedConfig,
    redaction: &RedactionContext,
    manifest: Option<ManifestSnapshot>,
) -> Result<VerificationReceipt, Stopped> {
    let store = SqliteWalkStore::open_readonly(SqliteStoreOptions::new(&config.workspace_root))
        .map_err(|err| store_error(&err))?;
    let hashes = verification
        .hashes
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let mut goals = Vec::with_capacity(report.goals.len());
    for goal in &report.goals {
        let (closure, assertions) = hashes.get(&goal.index).cloned().unzip();
        let identity = WalkIdentity {
            goal: goal.goal.clone(),
            ..target_identity(config)
        };
        let walk = stored_walk(&store, &identity).map_err(|err| store_error(&err))?;
        let repairs = walk.and_then(|walk| walk.repair_history);
        let healed = closure
            .as_deref()
            .is_some_and(|closure| is_healed_closure(repairs.as_deref(), closure));
        let attempts = goal.report.as_ref().map_or(0, |run| {
            let several = run.core.attempts.as_ref().map(Vec::len);
            several.unwrap_or(usize::from(run.core.execution.is_some()))
        });
        let shown = redaction.redact_str(&goal.goal);
        let goal_redacted = shown != goal.goal;
        goals.push(ReceiptGoalEntry {
            goal_redacted,
            manifest_index: manifest
                .as_ref()
                .filter(|_| goal_redacted)
                .and_then(|snapshot| manifest_index(&snapshot.manifest, &goal.goal, &identity)),
            goal: shown,
            outcome: if goal.passed {
                RECEIPT_OUTCOME_PASSED.to_string()
            } else {
                goal.outcome.clone()
            },
            closure_sha256: closure,
            assertions_sha256: assertions,
            duration_ms: goal.duration_ms,
            attempts: u32::try_from(attempts).unwrap_or(u32::MAX),
            healed,
        });
    }
    let subject = ReceiptSubject {
        app_id: redaction.redact_str(&report.app_id),
        platform: report.platform.clone(),
        adapter: report.adapter.clone(),
        browser: config.browser.clone(),
        runtime: report
            .shards
            .first()
            .and_then(|shard| shard.runtime.clone()),
        build_fingerprint: report.build_fingerprint.clone(),
        manifest_sha256: manifest.and_then(|snapshot| snapshot.sha256),
        generated_at: now_iso8601(),
    };
    VerificationReceipt::seal(subject, goals)
        .map_err(|err| Stopped(EXIT_GATE_CLOSED, "INVALID_RECEIPT", err.to_string()))
}
