//! Native Rust `deja` CLI binary entrypoint.

use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

use deja_cli::exit_codes::{
    CANCEL_SIGNAL_SIGINT, CANCEL_SIGNAL_SIGTERM, exit_code_for_cancel_signal,
};
use deja_cli::{CliDeps, run_cli_from_args};
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

pub use deja_cli::EMBEDDED_AGENT_GUIDE_MD;

fn main() -> ExitCode {
    let filter = EnvFilter::try_from_env("DEJA_LOG").unwrap_or_else(|_| EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_target(false)
        .try_init();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("failed to build Tokio runtime");

    let cancel_signal = Arc::new(AtomicU8::new(0));
    let signal_slot = Arc::clone(&cancel_signal);

    let exit_code = runtime.block_on(async move {
        let cancel = CancellationToken::new();
        let signal_cancel = cancel.clone();
        let signal_task = tokio::spawn(async move {
            let sig = wait_for_termination_signal().await;
            signal_slot.store(sig, Ordering::SeqCst);
            signal_cancel.cancel();
        });

        let deps = CliDeps::real_with_signal(cancel, Arc::clone(&cancel_signal));
        let code = run_cli_from_args(std::env::args_os(), &deps).await;
        signal_task.abort();
        let sig = cancel_signal.load(Ordering::SeqCst);
        if sig != 0 && code == 0 {
            exit_code_for_cancel_signal(sig)
        } else {
            code
        }
    });

    // Bounded runtime shutdown so a blocked Tokio blocking-pool `stdin` read (`read(0, ...)`)
    // cannot hang process exit on SIGTERM/SIGINT after `deja_mcp::serve` has already finished
    // draining tasks, shutting down drivers, releasing SQLite locks, and flushing stdio.
    runtime.shutdown_timeout(Duration::from_millis(200));
    ExitCode::from(exit_code)
}

async fn wait_for_termination_signal() -> u8 {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => CANCEL_SIGNAL_SIGINT,
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => CANCEL_SIGNAL_SIGTERM,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        CANCEL_SIGNAL_SIGINT
    }
}

#[cfg(test)]
mod tests {
    use super::EMBEDDED_AGENT_GUIDE_MD;
    use clap::CommandFactory;
    use deja_cli::{LINKED_WORKSPACE_CRATES, cli::Cli};

    #[test]
    fn verify_cli_definition() {
        Cli::command().debug_assert();
    }

    #[test]
    fn composition_root_links_all_workspace_crates() {
        assert_eq!(LINKED_WORKSPACE_CRATES.len(), 8);
    }

    #[test]
    fn embedded_agent_guide_is_present_and_well_formed() {
        assert!(EMBEDDED_AGENT_GUIDE_MD.starts_with("# Déjà Agent Guide\n"));
        for command in [
            "init",
            "doctor",
            "test",
            "run",
            "remember",
            "gate",
            "manifest check",
            "list",
            "stats",
            "graph",
            "serve",
            "explore",
            "shots",
            "inspect",
            "trace build",
            "trace inspect",
            "runner warmup",
            "daemon",
            "net proxy",
            "net inspect",
            "checkpoints",
            "mcp",
            "guide",
        ] {
            assert!(
                EMBEDDED_AGENT_GUIDE_MD.contains(&format!("deja {command}")),
                "guide does not document `deja {command}`"
            );
        }
    }
}
