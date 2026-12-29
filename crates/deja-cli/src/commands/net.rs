//! `deja net proxy`, `inspect` and `ca`, and the network flags of `deja run` and `deja test`.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use deja_core::NetworkCassette;
use deja_driver_android::validate_serial;
use deja_driver_ios::{Simctl, validate_udid};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::CliDeps;
use crate::cli::{
    NetArgs, NetCaArgs, NetCaCommand, NetCaTrustArgs, NetCommand, NetFlags, NetInspectArgs,
    NetProxyArgs, Platform,
};
use crate::commands::exec_common::{
    emit_early_exec_error, parse_env_args, validate_explicit_output_path,
};
use crate::commands::manifest::posix_single_quote;
use crate::commands::test_suite::{check_platform, resolve_devices};
use crate::config::{CommandCapability, LoadConfigOptions, load_config};
use crate::driver_factory::{DriverFactoryError, ProxyGuard, ProxyWiring, simctl_env_from_map};
use crate::exit_codes::{EXIT_FAILURE, EXIT_OK, EXIT_USAGE_OR_CONFIG};
use crate::fs_safe::{lexical_normalize, path_inside, resolve_with_nearest_ancestor};
use crate::net_ca::{CA_CERT_FILE, CA_KEY_FILE, CertAuthority, DEFAULT_CA_DIR};
use crate::net_proxy::{
    NetFault, NetLog, NetMode, NetOutcome, NetProxy, NetProxyOptions, OriginalCassette,
    load_cassette, save_cassette,
};
use crate::output::RedactionContext;

/// How many ports are tried when a device already uses the port of the proxy for something else.
const MAX_PROXY_PORTS: usize = 5;

/// The network of one `deja run` or `deja test`, as the rest of the run sees it.
#[derive(Debug, Clone)]
pub struct NetSession {
    pub proxy_url: String,
    /// Describes what the app gets from the network. Part of every checkpoint key.
    pub signature: String,
    /// Whether restoring a checkpoint, which skips requests, leaves later answers as they are.
    pub allows_checkpoints: bool,
    /// Whether all answers come from a cassette, so that a request it does not have fails.
    pub is_replay: bool,
    /// The CA of the proxy, with `--https`.
    pub ca: Option<NetCa>,
    /// The requests so far, for traces.
    pub log: Option<Arc<NetLog>>,
    /// Why there is no proxy. The command then reports this like its own errors, also in its JUnit file,
    /// and runs nothing.
    pub failure: Option<String>,
}

/// The public part of the CA.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetCa {
    /// See [`CertAuthority::spki_sha256`].
    pub spki_sha256: String,
    pub cert_der: Vec<u8>,
}

/// How the proxy was asked to work, after all checks.
struct Plan {
    mode: NetMode,
    faults: Vec<NetFault>,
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
        faults.push(NetFault::offline());
    }
    for raw in &flags.net_fault {
        faults.push(NetFault::parse(raw)?);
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
    /// Whether the command accepts its other flags. If not, no device may be touched.
    pub usage: Result<(), (&'static str, String)>,
    /// `--platform`
    pub platform: Option<Platform>,
    /// The devices given on the command line. Without any, the configured one is used.
    pub devices: Vec<&'a str>,
    /// `--shards`: only this many different devices are used.
    pub shards: Option<u32>,
    /// The `-e KEY=VAL` values.
    pub env: &'a [String],
    /// `--junit`. Without it, the command writes to the config's `junit`.
    pub junit: Option<&'a Path>,
    /// Other files that the command writes, and the directory of `--trace`.
    pub outputs: Vec<Option<&'a Path>>,
    /// Whether the command records traces, which then also show its requests.
    pub traced: bool,
    pub json_mode: bool,
    pub summary: bool,
}

/// A run whose network goes through the proxy.
pub struct ActiveNet {
    /// What to undo on devices. This happens before the proxy stops, so that no device is left with a
    /// closed port.
    guards: Vec<Box<dyn ProxyGuard>>,
    /// `None` when it could not be started.
    proxy: Option<NetProxy>,
    record: Option<(PathBuf, Recording)>,
    redaction: RedactionContext,
    deps: CliDeps,
}

/// Opens or creates the CA for `--https`. `root` is where the default directory is.
fn open_ca(
    https: bool,
    ca_dir: Option<&Path>,
    root: &Path,
    deps: &CliDeps,
) -> Result<Option<Arc<CertAuthority>>, String> {
    if !https {
        return Ok(None);
    }
    let dir = ca_dir_or_default(ca_dir, root, deps);
    let (ca, created) = CertAuthority::load_or_create(&dir)?;
    if created {
        deps.output.writeln_stderr(&format!(
            "deja note: created a local CA for `--https`, SHA-256 {}",
            ca.fingerprint()
        ));
    }
    Ok(Some(Arc::new(ca)))
}

fn ca_dir_or_default(ca_dir: Option<&Path>, root: &Path, deps: &CliDeps) -> PathBuf {
    match ca_dir {
        Some(dir) => lexical_normalize(&deps.cwd.join(dir)),
        None => root.join(DEFAULT_CA_DIR),
    }
}

/// Undoes what was done to devices, and warns about what stays.
async fn detach(guards: Vec<Box<dyn ProxyGuard>>, redaction: &RedactionContext, deps: &CliDeps) {
    let undone = tokio::task::spawn_blocking(move || {
        let undo = |mut guard: Box<dyn ProxyGuard>| guard.detach().err();
        guards.into_iter().filter_map(undo).collect::<Vec<_>>()
    });
    for err in undone.await.unwrap_or_default() {
        deps.output
            .writeln_stderr(&redaction.redact_str(&format!("deja warning: {err}")));
    }
}

/// Says what goes through the proxy where Déjà cannot decide that.
fn note_app_traffic(platform: &str, flags: &NetFlags, deps: &CliDeps) {
    let say = |line: &str| deps.output.writeln_stderr(&format!("deja note: {line}"));
    if platform == "android" && flags.auto_proxy {
        say(
            "apps on the device use the proxy until the run ends, unless they ignore the system's proxy setting",
        );
    } else if platform != "web" {
        say(&format!(
            "on {platform}, only requests that the app itself sends through DEJA_NET_PROXY are recorded, replayed or faulted"
        ));
    }
    if platform == "ios" {
        say(
            "`URLSession` ignores HTTP_PROXY and HTTPS_PROXY; a debug build has to set its `connectionProxyDictionary`",
        );
    }
    if flags.auto_proxy && platform != "android" {
        say(&format!("`--auto-proxy` changes nothing on {platform}"));
    }
    if flags.https && platform == "ios" && !flags.trust_ca {
        say(
            "the simulator has to trust the CA for HTTPS; add `--trust-ca` once, or run `deja net ca trust`",
        );
    }
    if flags.https && platform == "android" {
        say(
            "the app has to trust the CA for HTTPS; `deja net ca trust --android-serial <serial>` shows how",
        );
    }
    if flags.trust_ca && platform != "ios" {
        say(&format!("`--trust-ca` changes nothing on {platform}"));
    }
}

/// Starts the proxy when a network flag was given. If that fails, the command still has to run: it finds
/// the reason in [`NetSession::failure`] and reports it. `Err` is an exit code, and the error is printed.
/// That is only for a cassette or CA that the command itself could overwrite.
pub async fn begin(request: NetRequest<'_>, deps: &CliDeps) -> Result<Option<ActiveNet>, u8> {
    let NetRequest {
        command,
        flags,
        explicit_config,
        capability,
        usage,
        platform,
        devices,
        shards,
        env,
        junit,
        outputs,
        traced,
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
    // A command prepares its own outputs, which would delete a cassette or CA with the same path.
    // `root` is where the default directory of the CA is. Without it, only `--ca-dir` is checked.
    let refuse_shared_path =
        |junit: Option<&Path>, root: Option<&Path>, redaction: &RedactionContext| {
            let resolve = |path: &Path| {
                let path = lexical_normalize(&deps.cwd.join(path));
                resolve_with_nearest_ancestor(&path).unwrap_or(path)
            };
            let written = || outputs.iter().copied().chain([junit]).flatten();
            let cassettes = [
                ("--record-net", &flags.record_net),
                ("--replay-net", &flags.replay_net),
            ];
            for (flag, cassette) in cassettes {
                let Some(cassette) = cassette.as_deref().map(resolve) else {
                    continue;
                };
                if written().any(|output| resolve(output) == cassette) {
                    let message = format!("`{flag}` and another output have the same path");
                    return Err(refuse(redaction, "NET_ERROR", &message));
                }
            }
            let ca_dir = flags.ca_dir.as_deref();
            if flags.https && (ca_dir.is_some() || root.is_some()) {
                let dir = ca_dir_or_default(ca_dir, root.unwrap_or(&deps.cwd), deps);
                // Most disks of a Mac do not tell `CA.PEM` from `ca.pem`, and the file may not exist yet.
                let folded = |path: &Path| resolve(path).to_string_lossy().to_lowercase();
                for name in [CA_CERT_FILE, CA_KEY_FILE] {
                    let file = folded(&dir.join(name));
                    let mut written =
                        written().chain(cassettes.iter().filter_map(|(_, path)| path.as_deref()));
                    if written.any(|output| folded(output) == file) {
                        let message = format!("an output has the path of the CA's `{name}`");
                        return Err(refuse(redaction, "NET_ERROR", &message));
                    }
                }
            }
            Ok(())
        };
    refuse_shared_path(junit, None, &early_redaction)?;
    let failed = |redaction: RedactionContext, message: &str| {
        let mut run_deps = deps.clone();
        run_deps.net = Some(Arc::new(NetSession {
            proxy_url: String::new(),
            signature: String::new(),
            allows_checkpoints: false,
            is_replay: false,
            ca: None,
            log: None,
            failure: Some(redaction.redact_str(message)),
        }));
        Ok(Some(ActiveNet {
            proxy: None,
            record: None,
            guards: Vec::new(),
            redaction,
            deps: run_deps,
        }))
    };
    let config = match load_config(&LoadConfigOptions {
        cwd: &deps.cwd,
        explicit_config,
        capability,
        device_override: devices.first().map(|device| device.trim()),
        build_override: None,
        env: &deps.env,
    }) {
        Ok(config) => config,
        Err(err) => {
            // The command still writes its error report. Nobody knows `workspaceRoot`, but it mostly is
            // this directory.
            refuse_shared_path(junit, Some(&deps.cwd), &early_redaction)?;
            return failed(early_redaction, &err.to_string());
        }
    };
    let root = config.workspace_root.clone();
    // From here on, the command may write its error report to these paths.
    refuse_shared_path(
        junit.or(config.junit.as_deref()),
        Some(&root),
        &early_redaction,
    )?;
    let env_overrides = match parse_env_args(env) {
        Ok(env) => env,
        Err(err) => return failed(early_redaction, &err),
    };
    let redaction = RedactionContext::with_flow_env(
        &config.workspace_root,
        deps.home_dir.as_deref(),
        &config.forbidden_values,
        &deps.env,
        // Both, because a flow can still send a value that `-e` replaces.
        config.env.iter().chain(&env_overrides),
    );

    if config.remote.is_some() {
        return failed(
            redaction,
            "network flags do not work with `remote`: the device of a remote runner cannot reach the proxy on this machine",
        );
    }
    // The same checks as in the command, because it only runs after devices were changed.
    let targets = usage
        .map_err(|(_, message)| message)
        .and_then(|()| check_platform(platform, &config.platform))
        .and_then(|()| resolve_devices(&devices, shards, &config.platform))
        .and_then(|targets| match &config.device {
            Some(device) if targets.is_empty() => {
                resolve_devices(&[device], None, &config.platform)
            }
            _ => Ok(targets),
        });
    let targets = match targets {
        Ok(targets) => targets,
        Err(err) => return failed(redaction, &err),
    };
    let plan = plan(flags, &deps.cwd, |path| {
        let recording = check_record_path(&root, path)?;
        validate_explicit_output_path(&recording.path, "--record-net", &config, None, &[])?;
        Ok(recording)
    });
    let plan = match plan {
        Ok(plan) => plan,
        Err(err) => return failed(redaction, &err),
    };
    let ca = match open_ca(flags.https, flags.ca_dir.as_deref(), &root, deps) {
        Ok(ca) => ca,
        Err(err) => return failed(redaction, &err),
    };

    // Without a trace, nobody asks for the requests.
    let log = traced.then(|| Arc::new(NetLog::new(targets.len() > 1, redaction.clone())));
    let start = async || {
        NetProxy::start(NetProxyOptions {
            mode: plan.mode.clone(),
            faults: plan.faults.clone(),
            port: 0,
            redaction: redaction.clone(),
            ca: ca.clone(),
            server_roots: Vec::new(),
            log: log.clone(),
        })
        .await
        .map_err(|err| format!("cannot start the network proxy: {err}"))
    };
    let mut proxy = match start().await {
        Ok(proxy) => proxy,
        Err(err) => return failed(redaction, &err),
    };

    note_app_traffic(&config.platform, flags, deps);
    // Proxies whose port a device uses for something else. They keep their ports until another one is
    // found, so that none is tried twice.
    let mut rejected: Vec<NetProxy> = Vec::new();
    let wired = 'ports: loop {
        let mut guards = Vec::new();
        for device in &targets {
            let wiring = ProxyWiring {
                platform: config.platform.clone(),
                device: device.clone(),
                env: deps.env.clone(),
                port: proxy.port(),
                system_proxy: flags.auto_proxy,
                trusted_ca: ca
                    .as_ref()
                    .filter(|_| flags.trust_ca)
                    .map(|ca| ca.cert_path().to_path_buf()),
            };
            let err = match deps
                .driver_factory
                .attach_proxy(&wiring, &deps.cancel)
                .await
            {
                Ok(guard) => {
                    guards.extend(guard);
                    continue;
                }
                Err(err) => err,
            };
            let port_in_use = matches!(err, DriverFactoryError::ProxyPortInUse(_));
            let err = format!("cannot set up the network proxy for {device}: {err}");
            if port_in_use {
                // All devices get the same address, so the others have to change as well.
                detach(guards, &redaction, deps).await;
                if rejected.len() + 1 == MAX_PROXY_PORTS {
                    break 'ports Err(err);
                }
                match start().await {
                    Ok(next) => rejected.push(std::mem::replace(&mut proxy, next)),
                    Err(err) => break 'ports Err(err),
                }
                continue 'ports;
            }
            if flags.auto_proxy || flags.trust_ca {
                detach(guards, &redaction, deps).await;
                break 'ports Err(err);
            }
            // The app may reach the proxy in another way, and a missing device fails the run anyway.
            deps.output
                .writeln_stderr(&redaction.redact_str(&format!("deja warning: {err}")));
        }
        break Ok(guards);
    };
    for proxy in rejected {
        proxy.stop().await;
    }
    let guards = match wired {
        Ok(guards) => guards,
        Err(err) => {
            proxy.stop().await;
            return failed(redaction, &err);
        }
    };
    let mut signature = plan.signature;
    if let Some(ca) = &ca {
        // Rules and cassettes then also apply to HTTPS, but only for an app that trusts this CA.
        let _ = write!(signature, "\nhttps:{}", ca.fingerprint());
    }
    let mut run_deps = deps.clone();
    run_deps.net = Some(Arc::new(NetSession {
        proxy_url: proxy.url(),
        signature,
        allows_checkpoints: plan.allows_checkpoints,
        is_replay: flags.replay_net.is_some(),
        ca: ca.map(|ca| NetCa {
            spki_sha256: ca.spki_sha256(),
            cert_der: ca.cert_der().to_vec(),
        }),
        log,
        failure: None,
    }));
    // The address of the proxy is a launch argument of the browser, so a warm one is of no use. An Android
    // device now belongs to this process, so a daemon cannot use it.
    if matches!(config.platform.as_str(), "web" | "android") {
        run_deps.driver_factory = Arc::clone(&deps.driver_factory).without_daemon();
    }
    Ok(Some(ActiveNet {
        proxy: Some(proxy),
        record: plan.record_to.map(|recording| (root, recording)),
        guards,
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
        detach(self.guards, &self.redaction, &self.deps).await;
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
            "deja warning: {} encrypted connection(s) went to the network without being recorded or faulted{}",
            stats.tunnelled,
            if outcome.reads_https {
                ""
            } else {
                "; `--https` can read HTTPS"
            }
        ));
    }
    if stats.tls_failed > 0 {
        say(&format!(
            "deja warning: {} HTTPS connection(s) failed because the app gave up, mostly because it does not trust the CA (`deja net ca trust`): {}",
            stats.tls_failed,
            outcome.untrusted_hosts.join(", ").escape_debug()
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
        NetCommand::Ca(args) => ca(args, json_mode, &redaction, deps).await,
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
        https: args.https,
        ca_dir: args.ca_dir.clone(),
        ..NetFlags::default()
    };
    let root = deps
        .cwd
        .canonicalize()
        .map_err(|err| format!("cannot resolve the current directory: {err}"))?;
    let plan = plan(&flags, &deps.cwd, |path| check_record_path(&root, path))?;
    let ca = open_ca(flags.https, flags.ca_dir.as_deref(), &root, deps)?;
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
        ca: ca.clone(),
        server_roots: Vec::new(),
        log: None,
    })
    .await
    .map_err(|err| format!("cannot listen on 127.0.0.1:{}: {err}", args.port))?;
    let url = proxy.url();
    let mut started = json!({ "event": "listening", "proxyUrl": url, "mode": mode });
    let mut text = format!("deja net {mode} proxy on {url} (stop with Ctrl-C)");
    if let Some(ca) = &ca {
        started["ca"] = ca_json(ca);
        let _ = write!(text, "\n{}", ca_text(ca));
    }
    deps.output
        .writeln_stdout(&if json_mode { started.to_string() } else { text });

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

/// The paths here are not redacted: other tools need them as they are.
fn ca_json(ca: &CertAuthority) -> serde_json::Value {
    json!({
        "certificate": ca.cert_path(),
        "sha256": ca.fingerprint(),
        "spkiSha256": ca.spki_sha256(),
    })
}

fn ca_text(ca: &CertAuthority) -> String {
    format!(
        "CA certificate: {}\nSHA-256:        {}\nSPKI SHA-256:   {}",
        ca.cert_path().display(),
        ca.fingerprint(),
        ca.spki_sha256()
    )
}

async fn ca(
    args: &NetCaArgs,
    json_mode: bool,
    redaction: &RedactionContext,
    deps: &CliDeps,
) -> Result<u8, String> {
    let dir = ca_dir_or_default(args.ca_dir.as_deref(), &deps.cwd, deps);
    let print = |value: serde_json::Value, text: String| {
        deps.output
            .writeln_stdout(&if json_mode { value.to_string() } else { text });
        Ok(EXIT_OK)
    };
    match &args.command {
        NetCaCommand::Init => {
            let (ca, created) = CertAuthority::load_or_create(&dir)?;
            let mut value = ca_json(&ca);
            value["created"] = created.into();
            let what = if created {
                "Created a local CA. Its private key never leaves this directory; do not share it."
            } else {
                "This CA already exists."
            };
            print(value, format!("{what}\n{}", ca_text(&ca)))
        }
        NetCaCommand::Path => {
            let ca = CertAuthority::load(&dir)?;
            let path = ca.cert_path();
            print(json!({ "certificate": path }), path.display().to_string())
        }
        NetCaCommand::Info => {
            let ca = CertAuthority::load(&dir)?;
            print(ca_json(&ca), ca_text(&ca))
        }
        NetCaCommand::Trust(NetCaTrustArgs {
            ios_udid: Some(udid),
            ..
        }) => {
            let udid = validate_udid(udid).map_err(|err| err.to_string())?;
            let ca = CertAuthority::load(&dir)?;
            let simctl = Simctl::with_env(simctl_env_from_map(&deps.env));
            let trusted = tokio::select! {
                () = deps.cancel.cancelled() => Err("cancelled".to_string()),
                trusted = simctl.add_root_cert(&udid, ca.cert_path()) => {
                    trusted.map_err(|err| err.to_string())
                }
            };
            if let Err(err) = trusted {
                return Ok(emit_early_exec_error(
                    deps,
                    "net",
                    "net",
                    None,
                    json_mode,
                    false,
                    redaction,
                    "NET_ERROR",
                    &format!("cannot install the CA; is the simulator booted? {err}"),
                    EXIT_FAILURE,
                ));
            }
            let mut value = ca_json(&ca);
            value["trustedBy"] = udid.clone().into();
            let text = format!(
                "Simulator {udid} now trusts the CA with SHA-256 {}.\nOnly erasing the simulator removes it for sure.",
                ca.fingerprint()
            );
            print(value, text)
        }
        NetCaCommand::Trust(NetCaTrustArgs { android_serial, .. }) => {
            let serial = validate_serial(android_serial.as_deref().unwrap_or_default())
                .map_err(|err| err.to_string())?;
            let ca = CertAuthority::load(&dir)?;
            let mut value = ca_json(&ca);
            value["networkSecurityConfig"] = ANDROID_NETWORK_SECURITY_CONFIG.into();
            print(value, android_instructions(&ca, &serial))
        }
    }
}

const ANDROID_NETWORK_SECURITY_CONFIG: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <debug-overrides>
        <trust-anchors>
            <certificates src="system" />
            <certificates src="@raw/deja_ca" />
        </trust-anchors>
    </debug-overrides>
</network-security-config>"#;

fn android_instructions(ca: &CertAuthority, serial: &str) -> String {
    let cert = posix_single_quote(&ca.cert_path().display().to_string());
    format!(
        r#"Nothing was changed on {serial}. Android apps only trust a CA that they name themselves, so change the
debug build of your app:

1. Copy the certificate into the app. Keep it out of version control, as every computer has its own CA:
   mkdir -p app/src/debug/res/raw app/src/debug/res/xml
   cp {cert} app/src/debug/res/raw/deja_ca.pem

2. Write app/src/debug/res/xml/network_security_config.xml. Release builds ignore `debug-overrides`:
{ANDROID_NETWORK_SECURITY_CONFIG}

3. Name it in app/src/debug/AndroidManifest.xml:
   <application android:networkSecurityConfig="@xml/network_security_config" />

Then build the app again and run, for example:
   deja test .maestro --device {serial} --record-net net/app.json --https --auto-proxy

To use a browser or another app that trusts certificates of the user, install it by hand instead:
   adb -s {serial} push {cert} /sdcard/Download/deja-ca.pem
   Settings > Security > Encryption & credentials > Install a certificate > CA certificate"#
    )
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
