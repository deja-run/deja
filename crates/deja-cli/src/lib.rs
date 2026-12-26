//! Internal library exports and testable CLI entrypoint for `deja-cli`.

pub mod android_proxy;
pub mod android_screen;
pub mod cli;
pub mod commands;
pub mod config;
pub mod contact_sheet;
pub mod daemon;
pub mod driver_factory;
pub mod exit_codes;
pub mod fs_safe;
pub mod glob;
pub mod markdown_summary;
pub mod net_ca;
pub mod net_proxy;
pub mod output;
pub mod private_files;
pub mod repo_check;
pub mod script_http;
pub mod sim_lock;
#[cfg(all(test, unix))]
#[path = "../../deja-core/tests/support/executable.rs"]
mod test_executable;
pub mod trace;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicU8;

use clap::Parser;
use tokio_util::sync::CancellationToken;

use crate::cli::{Cli, Commands};
use crate::commands::net::NetRequest;
use crate::config::CommandCapability;
use crate::driver_factory::{DoctorProbes, DriverFactory, RealDoctorProbes, RealDriverFactory};
use crate::exit_codes::{EXIT_OK, EXIT_USAGE_OR_CONFIG};
use crate::output::OutputSink;

/// Embedded Déjà agent workflow guide (`docs/AGENT_GUIDE.md`).
pub use crate::commands::guide::EMBEDDED_AGENT_GUIDE_MD;

/// Linked workspace crates verifying `deja-cli` stays the sole composition root.
pub const LINKED_WORKSPACE_CRATES: [&str; 8] = [
    deja_core::CRATE_NAME,
    deja_store::CRATE_NAME,
    deja_flow::CRATE_NAME,
    deja_driver_ios::CRATE_NAME,
    deja_driver_android::CRATE_NAME,
    deja_driver_web::CRATE_NAME,
    deja_explore::CRATE_NAME,
    deja_mcp::CRATE_NAME,
];

/// Dependency bundle for running `deja` in production or in deterministic in-process tests.
#[derive(Clone)]
pub struct CliDeps {
    pub cwd: PathBuf,
    pub env: BTreeMap<String, String>,
    pub home_dir: Option<PathBuf>,
    pub output: OutputSink,
    pub driver_factory: Arc<dyn DriverFactory>,
    pub doctor_probes: Arc<dyn DoctorProbes>,
    pub cancel: CancellationToken,
    /// OS termination signal recorded BEFORE `cancel.cancel()` (`0` = none/token, `2` = SIGINT, `15` = SIGTERM).
    pub cancel_signal: Arc<AtomicU8>,
    /// Set while `deja run` or `deja test` works with a network flag such as `--replay-net`.
    pub net: Option<Arc<commands::net::NetSession>>,
}

impl CliDeps {
    /// Construct production [`CliDeps`] reading real process cwd, environment, stdio,
    /// `RealDriverFactory`, and `RealDoctorProbes`.
    #[must_use]
    pub fn real(cancel: CancellationToken) -> Self {
        Self::real_with_signal(cancel, Arc::new(AtomicU8::new(0)))
    }

    /// Construct production [`CliDeps`] wired with a shared `cancel_signal` slot so signal
    /// handlers can report exact POSIX exit codes (`130` for `SIGINT`, `143` for `SIGTERM`).
    #[must_use]
    pub fn real_with_signal(cancel: CancellationToken, cancel_signal: Arc<AtomicU8>) -> Self {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let env: BTreeMap<String, String> = std::env::vars().collect();
        let home_dir = env
            .get("HOME")
            .or_else(|| env.get("USERPROFILE"))
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let direct_factory: Arc<dyn DriverFactory> = Arc::new(RealDriverFactory);
        #[cfg(unix)]
        let driver_factory: Arc<dyn DriverFactory> = Arc::new(
            crate::daemon::client::DaemonDriverFactory::new(direct_factory, env.clone(), true),
        );
        #[cfg(not(unix))]
        let driver_factory = direct_factory;

        Self {
            cwd,
            env,
            home_dir,
            output: OutputSink::Stdio,
            driver_factory,
            doctor_probes: Arc::new(RealDoctorProbes),
            cancel,
            cancel_signal,
            net: None,
        }
    }
}

/// The directory of `--trace=DIR`.
fn trace_dir(trace: &Option<Option<PathBuf>>) -> Option<&Path> {
    trace.as_ref()?.as_deref()
}

/// Dispatch a parsed [`Cli`] command using `deps` and return its exact CLI exit code.
pub async fn run_cli(cli: Cli, deps: &CliDeps) -> u8 {
    let _ = LINKED_WORKSPACE_CRATES;
    let explicit_config = cli.config.as_deref();

    let bypass_daemon = cli.no_daemon || crate::daemon::is_no_daemon_env(&deps.env);
    let owned_deps;
    let effective_deps = if bypass_daemon || cli.device_profile.is_some() || cli.allow_remote_url {
        let mut d = deps.clone();
        if bypass_daemon {
            d.driver_factory = Arc::clone(&deps.driver_factory).without_daemon();
        }
        // Every command loads the config with these variables.
        if let Some(profile) = cli.device_profile {
            d.env
                .insert(config::DEVICE_PROFILE_ENV.to_string(), profile);
        }
        if cli.allow_remote_url {
            d.env
                .insert(config::ALLOW_REMOTE_URL_ENV.to_string(), "1".to_string());
        }
        owned_deps = d;
        &owned_deps
    } else {
        deps
    };

    match cli.command {
        None => {
            effective_deps.output.writeln_stderr(
                "No command specified. Run `deja --help` for usage or `deja guide` for the agent workflow guide.",
            );
            EXIT_USAGE_OR_CONFIG
        }
        Some(Commands::Init(ref args)) => {
            commands::init::run(args, explicit_config, cli.json, effective_deps)
        }
        Some(Commands::Run(ref args)) => {
            let net = NetRequest {
                command: "run",
                flags: &args.net,
                explicit_config,
                capability: CommandCapability::Execute,
                usage: commands::run::check_flags(args),
                platform: None,
                devices: args
                    .device
                    .iter()
                    .chain(&args.devices)
                    .map(String::as_str)
                    .collect(),
                shards: None,
                env: &args.env,
                junit: args.junit.as_deref(),
                outputs: vec![args.report.as_deref(), trace_dir(&args.trace)],
                json_mode: cli.json,
                summary: args.summary,
            };
            match commands::net::begin(net, effective_deps).await {
                Ok(None) => {
                    commands::run::run(args, explicit_config, cli.json, effective_deps).await
                }
                Ok(Some(net)) => {
                    let code =
                        commands::run::run(args, explicit_config, cli.json, net.deps()).await;
                    net.finish(code).await
                }
                Err(code) => code,
            }
        }
        Some(Commands::Test(ref args)) => {
            let net = NetRequest {
                command: "test",
                flags: &args.net,
                explicit_config,
                capability: CommandCapability::Test {
                    installed_app: args.installed_app,
                },
                usage: commands::test_suite::check_flags(args),
                platform: args.platform,
                devices: args.devices.iter().map(String::as_str).collect(),
                shards: args.shards,
                env: &args.env,
                junit: args.junit.as_deref(),
                outputs: vec![
                    args.report.as_deref(),
                    args.markdown_summary.as_deref(),
                    trace_dir(&args.trace),
                ],
                json_mode: cli.json,
                summary: false,
            };
            match commands::net::begin(net, effective_deps).await {
                Ok(None) => {
                    commands::test_suite::run(args, explicit_config, cli.json, effective_deps).await
                }
                Ok(Some(net)) => {
                    let code =
                        commands::test_suite::run(args, explicit_config, cli.json, net.deps())
                            .await;
                    net.finish(code).await
                }
                Err(code) => code,
            }
        }
        Some(Commands::Heal(ref args)) => {
            commands::heal::run(args, explicit_config, cli.json, effective_deps).await
        }
        Some(Commands::Fix(ref args)) => {
            commands::fix::run(args, explicit_config, cli.json, effective_deps)
        }
        Some(Commands::Verify(ref args)) => {
            commands::verify::run(args, explicit_config, cli.json, effective_deps).await
        }
        Some(Commands::Shots(ref args)) => {
            commands::shots::run(args, explicit_config, cli.json, effective_deps).await
        }
        Some(Commands::Remember(ref args)) => {
            commands::remember::run(args, explicit_config, cli.json, effective_deps).await
        }
        Some(Commands::List(ref args)) => {
            commands::list::run(args, explicit_config, cli.json, effective_deps)
        }
        Some(Commands::Inspect(ref args)) => {
            commands::inspect::run(args, explicit_config, cli.json, effective_deps)
        }
        Some(Commands::Trace(ref args)) => {
            commands::trace::run(args, explicit_config, cli.json, effective_deps)
        }
        Some(Commands::Stats(ref args)) => {
            commands::stats::run(args, explicit_config, cli.json, effective_deps)
        }
        Some(Commands::Graph(ref args)) => {
            commands::graph::run(args, explicit_config, cli.json, effective_deps)
        }
        Some(Commands::Serve(ref args)) => {
            commands::serve::run(args, explicit_config, cli.json, effective_deps).await
        }
        Some(Commands::Explore(ref args)) => {
            commands::explore::run(args, explicit_config, cli.json, effective_deps).await
        }
        Some(Commands::Manifest(ref args)) => {
            commands::manifest::run(args, explicit_config, cli.json, effective_deps)
        }
        Some(Commands::Gate(ref args)) => {
            commands::gate::run(args, explicit_config, cli.json, effective_deps)
        }
        Some(Commands::Doctor(ref args)) => {
            commands::doctor::run(args, explicit_config, cli.json, effective_deps).await
        }
        Some(Commands::Migrate(ref args)) => {
            commands::migrate::run(args, explicit_config, cli.json, effective_deps)
        }
        Some(Commands::Bench(ref args)) => {
            commands::bench::run(args, explicit_config, cli.json, effective_deps).await
        }
        Some(Commands::Guide) => commands::guide::run(effective_deps),
        Some(Commands::Completions(ref args)) => commands::completions::run(args, effective_deps),
        Some(Commands::Engine(ref args)) => commands::engine::run(args, cli.json, effective_deps),
        Some(Commands::Mcp(ref args)) => {
            commands::mcp::run(args, explicit_config, cli.json, effective_deps).await
        }
        Some(Commands::Runner(ref args)) => {
            commands::runner::run(args, cli.json, effective_deps).await
        }
        Some(Commands::Net(ref args)) => commands::net::run(args, cli.json, effective_deps).await,
        Some(Commands::Checkpoints(ref args)) => {
            commands::checkpoints::run(args, cli.json, effective_deps)
        }
        Some(Commands::Daemon(ref args)) => {
            commands::daemon::run(args, cli.json, effective_deps).await
        }
    }
}

/// Parse CLI arguments from an iterator and execute [`run_cli`], mapping `--help`/`--version`
/// to exit `0` and `clap` parse errors cleanly to exit `2`.
pub async fn run_cli_from_args<I, T>(args: I, deps: &CliDeps) -> u8
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    match Cli::try_parse_from(args) {
        Ok(cli) => run_cli(cli, deps).await,
        Err(err) => {
            use clap::error::ErrorKind;
            match err.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                    deps.output.write_stdout(&err.to_string());
                    EXIT_OK
                }
                _ => {
                    deps.output.write_stderr(&err.to_string());
                    EXIT_USAGE_OR_CONFIG
                }
            }
        }
    }
}
