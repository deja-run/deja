//! `deja net proxy` and `deja net inspect`, and the network flags of `deja run` and `deja test`.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use deja_core::{FaultRule, NetworkCassette};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::CliDeps;
use crate::cli::{NetArgs, NetCommand, NetFlags, NetInspectArgs, NetProxyArgs};
use crate::commands::exec_common::{
    emit_early_exec_error, parse_env_args, validate_explicit_output_path,
};
use crate::config::{CommandCapability, LoadConfigOptions, load_config};
use crate::exit_codes::{EXIT_FAILURE, EXIT_OK, EXIT_USAGE_OR_CONFIG};
use crate::fs_safe::{lexical_normalize, path_inside, resolve_with_nearest_ancestor};
use crate::net_proxy::{
    NetMode, NetOutcome, NetProxy, NetProxyOptions, OriginalCassette, load_cassette, save_cassette,
};
use crate::output::RedactionContext;

/// The network of one `deja run` or `deja test`, as the rest of the run sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetSession {
    pub proxy_url: String,
    /// Describes what the app gets from the network. Part of every checkpoint key.
    pub signature: String,
    /// Whether restoring a checkpoint, which skips requests, leaves later answers as they are.
    pub allows_checkpoints: bool,
    /// Why there is no proxy. The command then reports this like its own errors, also in its JUnit file,
    /// and runs nothing.
    pub failure: Option<String>,
}

/// How the proxy was asked to work, after all checks.
struct Plan {
    mode: NetMode,
    faults: Vec<FaultRule>,
    record_to: Option<Recording>,
    signature: String,
    allows_checkpoints: bool,
}

/// Where a recording goes.
#[derive(Debug, Clone)]
struct Recording {
    path: PathBuf,
    /// The cassette that was already there.
    original: Option<OriginalCassette>,
}

/// Reads the flags. `check_record_path` returns the path to write to.
fn plan(
    flags: &NetFlags,
    cwd: &Path,
    check_record_path: impl FnOnce(&Path) -> Result<Recording, String>,
) -> Result<Plan, String> {
    // `--offline` comes first, so that no other rule can make an exception.
    let mut faults = Vec::new();
    if flags.offline {
        faults.push(FaultRule::offline());
    }
    for raw in &flags.net_fault {
        faults.push(FaultRule::parse(raw).map_err(|err| err.to_string())?);
    }
    let absolute = |path: &Path| lexical_normalize(&cwd.join(path));
    let mut record_to = None;
    let (mode, mut signature, allows_checkpoints) = if let Some(path) = &flags.replay_net {
        let (cassette, text) = load_cassette(&absolute(path))?;
        let signature = format!("replay:{}", hex::encode(Sha256::digest(text)));
        let allows_checkpoints = !cassette.is_order_dependent();
        (NetMode::Replay(cassette), signature, allows_checkpoints)
    } else if let Some(path) = &flags.record_net {
        record_to = Some(check_record_path(&absolute(path))?);
        // A restored checkpoint would leave the requests of the skipped steps out of the cassette.
        (NetMode::Record, "live".to_string(), false)
    } else {
        (NetMode::Passthrough, "live".to_string(), true)
    };
    for rule in &faults {
        let _ = write!(signature, "\n{rule}");
    }
    Ok(Plan {
        mode,
        faults,
        record_to,
        signature,
        allows_checkpoints,
    })
}

/// Refuses to record over anything that is not a cassette, and anywhere outside `root`.
fn check_record_path(root: &Path, path: &Path) -> Result<Recording, String> {
    let shown = path.display();
    if path.extension().is_none_or(|extension| extension != "json") {
        return Err(format!("the cassette path must end in `.json`: {shown}"));
    }
    let original =
        match path.symlink_metadata() {
            Ok(meta) if !meta.is_file() => {
                return Err(format!("refusing to replace a link or directory: {shown}"));
            }
            Ok(_) => Some(OriginalCassette::read(path).map_err(|err| {
                format!("refusing to replace a file that is not a cassette: {err}")
            })?),
            Err(_) => None,
        };
    let resolved = resolve_with_nearest_ancestor(path)
        .map_err(|err| format!("cannot resolve cassette path {shown}: {err}"))?;
    if !path_inside(root, &resolved) {
        return Err(format!(
            "the cassette must be inside {}: {shown}",
            root.display()
        ));
    }
    Ok(Recording {
        path: resolved,
        original,
    })
}

/// What [`begin`] needs to know about the command it works for.
pub struct NetRequest<'a> {
    pub command: &'static str,
    pub flags: &'a NetFlags,
    pub explicit_config: Option<&'a Path>,
    pub capability: CommandCapability,
    pub device: Option<&'a str>,
    /// The `-e KEY=VAL` values.
    pub env: &'a [String],
    /// `--junit`. Without it, the command writes to the config's `junit`.
    pub junit: Option<&'a Path>,
    /// Other files that the command writes.
    pub outputs: Vec<Option<&'a Path>>,
    pub json_mode: bool,
    pub summary: bool,
}

/// A run whose network goes through the proxy.
pub struct ActiveNet {
    /// `None` when it could not be started.
    proxy: Option<NetProxy>,
    record: Option<(PathBuf, Recording)>,
    redaction: RedactionContext,
    deps: CliDeps,
}

/// Starts the proxy when a network flag was given. If that fails, the command still has to run: it finds
/// the reason in [`NetSession::failure`] and reports it. `Err` is an exit code, and the error is printed.
/// That is only for a cassette that the command itself could overwrite.
pub async fn begin(request: NetRequest<'_>, deps: &CliDeps) -> Result<Option<ActiveNet>, u8> {
    let NetRequest {
        command,
        flags,
        explicit_config,
        capability,
        device,
        env,
        junit,
        outputs,
        json_mode,
        summary,
    } = request;
    if !flags.is_active() {
        return Ok(None);
    }
    let early_redaction =
        RedactionContext::new(&deps.cwd, deps.home_dir.as_deref(), &[], &deps.env);
    let refuse = |redaction: &RedactionContext, code: &str, message: &str| {
        emit_early_exec_error(
            deps,
            command,
            command,
            None,
            json_mode,
            summary,
            redaction,
            code,
            message,
            EXIT_USAGE_OR_CONFIG,
        )
    };
    // A command prepares its own outputs, which would delete a cassette with the same path.
    let refuse_shared_path = |junit: Option<&Path>, redaction: &RedactionContext| {
        let resolve = |path: &Path| {
            let path = lexical_normalize(&deps.cwd.join(path));
            resolve_with_nearest_ancestor(&path).unwrap_or(path)
        };
        for (flag, cassette) in [
            ("--record-net", &flags.record_net),
            ("--replay-net", &flags.replay_net),
        ] {
            let Some(cassette) = cassette.as_deref().map(resolve) else {
                continue;
            };
            let mut outputs = outputs.iter().copied().chain([junit]).flatten();
            if outputs.any(|output| resolve(output) == cassette) {
                let message = format!("`{flag}` and another output have the same path");
                return Err(refuse(redaction, "NET_ERROR", &message));
            }
        }
        Ok(())
    };
    refuse_shared_path(junit, &early_redaction)?;
    let failed = |redaction: RedactionContext, message: &str| {
        let mut run_deps = deps.clone();
        run_deps.net = Some(Arc::new(NetSession {
            proxy_url: String::new(),
            signature: String::new(),
            allows_checkpoints: false,
            failure: Some(redaction.redact_str(message)),
        }));
        Ok(Some(ActiveNet {
            proxy: None,
            record: None,
            redaction,
            deps: run_deps,
        }))
    };
    let env_overrides = match parse_env_args(env) {
        Ok(env) => env,
        Err(err) => return failed(early_redaction, &err),
    };
    let config = match load_config(&LoadConfigOptions {
        cwd: &deps.cwd,
        explicit_config,
        capability,
        device_override: device.map(str::trim),
        build_override: None,
        env: &deps.env,
    }) {
        Ok(config) => config,
        Err(err) => return failed(early_redaction, &err.to_string()),
    };
    let redaction = RedactionContext::with_flow_env(
        &config.workspace_root,
        deps.home_dir.as_deref(),
        &config.forbidden_values,
        &deps.env,
        // Both, because a flow can still send a value that `-e` replaces.
        config.env.iter().chain(&env_overrides),
    );

    let root = config.workspace_root.clone();
    refuse_shared_path(junit.or(config.junit.as_deref()), &redaction)?;
    let plan = plan(flags, &deps.cwd, |path| {
        let recording = check_record_path(&root, path)?;
        validate_explicit_output_path(&recording.path, "--record-net", &config, None, &[])?;
        Ok(recording)
    });
    let plan = match plan {
        Ok(plan) => plan,
        Err(err) => return failed(redaction, &err),
    };

    let started = NetProxy::start(NetProxyOptions {
        mode: plan.mode,
        faults: plan.faults,
        port: 0,
        redaction: redaction.clone(),
    })
    .await;
    let proxy = match started {
        Ok(proxy) => proxy,
        Err(err) => {
            return failed(redaction, &format!("cannot start the network proxy: {err}"));
        }
    };

    if config.platform != "web" {
        deps.output.writeln_stderr(&format!(
            "deja note: on {}, only requests that the app itself sends through DEJA_NET_PROXY are recorded, replayed or faulted",
            config.platform
        ));
    }
    let mut run_deps = deps.clone();
    run_deps.net = Some(Arc::new(NetSession {
        proxy_url: proxy.url(),
        signature: plan.signature,
        allows_checkpoints: plan.allows_checkpoints,
        failure: None,
    }));
    if config.platform == "web" {
        // The address of the proxy is a launch argument of the browser, so a warm one is of no use.
        run_deps.driver_factory = Arc::clone(&deps.driver_factory).without_daemon();
    }
    Ok(Some(ActiveNet {
        proxy: Some(proxy),
        record: plan.record_to.map(|recording| (root, recording)),
        redaction,
        deps: run_deps,
    }))
}

impl ActiveNet {
    /// The dependencies to run the command with.
    #[must_use]
    pub fn deps(&self) -> &CliDeps {
        &self.deps
    }

    /// Stops the proxy, writes the cassette, and returns the exit code of the whole command.
    pub async fn finish(self, exit_code: u8) -> u8 {
        let Some(proxy) = self.proxy else {
            // The command reported the failure, and must not pass in any case.
            return if exit_code == EXIT_OK {
                EXIT_USAGE_OR_CONFIG
            } else {
                exit_code
            };
        };
        let outcome = proxy.stop().await;
        let record = self
            .record
            .as_ref()
            .map(|(root, recording)| (root.as_path(), recording));
        let saved = report(&outcome, record, &self.redaction, &self.deps);
        if outcome.stats.requests == 0 {
            self.deps
                .output
                .writeln_stderr("deja warning: no request reached the network proxy");
        }
        if exit_code == EXIT_OK && !saved {
            EXIT_FAILURE
        } else {
            exit_code
        }
    }
}

/// Writes the recording and prints what happened. Returns `false` when a recording could not be saved.
fn report(
    outcome: &NetOutcome,
    record: Option<(&Path, &Recording)>,
    redaction: &RedactionContext,
    deps: &CliDeps,
) -> bool {
    let say = |line: &str| deps.output.writeln_stderr(&redaction.redact_str(line));
    let stats = &outcome.stats;
    say(&format!(
        "deja net: requests={} recorded={} replayed={} faulted={} missed={}",
        stats.requests, stats.recorded, stats.replayed, stats.faulted, stats.missed
    ));
    for miss in &outcome.misses {
        say(&format!(
            "deja net: not in the cassette: {}",
            miss.escape_debug()
        ));
    }
    if stats.tunnelled > 0 {
        say(&format!(
            "deja warning: {} encrypted connection(s) went to the network without being recorded or faulted",
            stats.tunnelled
        ));
    }
    if stats.encoded > 0 {
        say(&format!(
            "deja warning: {} answer(s) had a Content-Encoding such as gzip and are not in the cassette, because secrets in them cannot be found",
            stats.encoded
        ));
    }
    let too_large = stats.unrecorded - stats.encoded;
    if too_large > 0 {
        say(&format!(
            "deja warning: {} answer(s) were too large or endless and are not in the cassette",
            too_large
        ));
    }
    if stats.upstream_errors > 0 {
        say(&format!(
            "deja warning: {} request(s) got no answer from their server",
            stats.upstream_errors
        ));
    }
    let (Some((root, Recording { path, original })), Some(cassette)) = (record, &outcome.cassette)
    else {
        return true;
    };
    if cassette.entries.is_empty() {
        say("deja warning: nothing was recorded, so no cassette was written");
        return true;
    }
    match save_cassette(root, path, cassette, original.as_ref()) {
        Ok(()) => {
            say(&format!("deja net: wrote {}", path.display()));
            true
        }
        Err(err) => {
            say(&format!(
                "deja net error: cannot write {}: {err}",
                path.display()
            ));
            false
        }
    }
}

pub async fn run(args: &NetArgs, json_mode: bool, deps: &CliDeps) -> u8 {
    let redaction = RedactionContext::new(&deps.cwd, deps.home_dir.as_deref(), &[], &deps.env);
    let result = match &args.command {
        NetCommand::Proxy(args) => proxy(args, json_mode, &redaction, deps).await,
        NetCommand::Inspect(args) => inspect(args, json_mode, &redaction, deps),
    };
    result.unwrap_or_else(|message| {
        emit_early_exec_error(
            deps,
            "net",
            "net",
            None,
            json_mode,
            false,
            &redaction,
            "NET_ERROR",
            &message,
            EXIT_USAGE_OR_CONFIG,
        )
    })
}

/// Runs a proxy until the process is told to stop.
async fn proxy(
    args: &NetProxyArgs,
    json_mode: bool,
    redaction: &RedactionContext,
    deps: &CliDeps,
) -> Result<u8, String> {
    let flags = NetFlags {
        record_net: args.record.clone(),
        replay_net: args.replay.clone(),
        net_fault: args.fault.clone(),
        offline: args.offline,
    };
    let root = deps
        .cwd
        .canonicalize()
        .map_err(|err| format!("cannot resolve the current directory: {err}"))?;
    let plan = plan(&flags, &deps.cwd, |path| check_record_path(&root, path))?;
    let mode = match plan.mode {
        NetMode::Passthrough => "passthrough",
        NetMode::Record => "record",
        NetMode::Replay(_) => "replay",
    };
    let proxy = NetProxy::start(NetProxyOptions {
        mode: plan.mode,
        faults: plan.faults,
        port: args.port,
        redaction: redaction.clone(),
    })
    .await
    .map_err(|err| format!("cannot listen on 127.0.0.1:{}: {err}", args.port))?;
    let url = proxy.url();
    deps.output.writeln_stdout(&if json_mode {
        json!({ "event": "listening", "proxyUrl": url, "mode": mode }).to_string()
    } else {
        format!("deja net {mode} proxy on {url} (stop with Ctrl-C)")
    });

    deps.cancel.cancelled().await;
    let outcome = proxy.stop().await;
    let record = plan
        .record_to
        .as_ref()
        .map(|recording| (root.as_path(), recording));
    let saved = report(&outcome, record, redaction, deps);
    if json_mode {
        deps.output.writeln_stdout(
            &json!({ "event": "stopped", "stats": outcome.stats, "saved": saved }).to_string(),
        );
    }
    Ok(if saved { EXIT_OK } else { EXIT_FAILURE })
}

/// Shows what a cassette holds, without the bodies.
fn inspect(
    args: &NetInspectArgs,
    json_mode: bool,
    redaction: &RedactionContext,
    deps: &CliDeps,
) -> Result<u8, String> {
    let path = lexical_normalize(&deps.cwd.join(&args.cassette));
    let (cassette, _) = load_cassette(&path)?;
    let text = if json_mode {
        let value = redaction.redact_json(&inspect_json(&cassette)?);
        serde_json::to_string_pretty(&value).map_err(|err| err.to_string())?
    } else {
        redaction.redact_str(&inspect_text(&cassette)?)
    };
    deps.output.writeln_stdout(&text);
    Ok(EXIT_OK)
}

fn inspect_json(cassette: &NetworkCassette) -> Result<serde_json::Value, String> {
    let mut entries = Vec::with_capacity(cassette.entries.len());
    for entry in &cassette.entries {
        let body = entry.response_body().map_err(|err| err.to_string())?;
        entries.push(json!({
            "method": entry.method,
            "url": entry.url,
            "requestHeaders": entry.request_headers,
            "requestBodySha256": entry.request_body_sha256,
            "status": entry.status,
            "responseHeaders": entry.response_headers,
            "responseBytes": body.len(),
            "durationMs": entry.duration_ms,
        }));
    }
    Ok(json!({
        "schemaVersion": cassette.schema_version,
        "recordedAt": cassette.recorded_at,
        "orderDependent": cassette.is_order_dependent(),
        "entries": entries,
    }))
}

fn inspect_text(cassette: &NetworkCassette) -> Result<String, String> {
    let mut out = format!(
        "{} request(s), recorded {}",
        cassette.entries.len(),
        cassette.recorded_at.escape_debug()
    );
    for entry in &cassette.entries {
        let body = entry.response_body().map_err(|err| err.to_string())?;
        // A cassette can come from anyone, so nothing in it may control the terminal.
        let _ = write!(
            out,
            "\n{} {:<7} {} ({} bytes, {} ms)",
            entry.status,
            entry.method,
            entry.url.escape_debug(),
            body.len(),
            entry.duration_ms
        );
    }
    Ok(out)
}
