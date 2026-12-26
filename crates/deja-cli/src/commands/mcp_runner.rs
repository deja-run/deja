//! Runs the commands behind `deja_test`, `deja_shots`, `deja_stats` and `deja_gate` for `deja mcp`, in
//! this process and with their output captured, because stdout belongs to the protocol.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicU8;

use deja_flow::DEFAULT_PIXEL_TOLERANCE;
use deja_mcp::{
    McpBoxFuture, McpCommand, McpCommandError, McpCommandReport, McpCommandRunner, McpGateCommand,
    McpShotsCommand, McpStatsCommand, McpTestCommand,
};
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use crate::CliDeps;
use crate::cli::{ShotsArgs, StatsArgs, Theme};
use crate::commands::gate::{GateGoals, evaluate_without_evidence};
use crate::commands::test_suite::{Selection, new_test_args, run_once};
use crate::commands::{shots, stats};
use crate::config::{LoadedConfig, MAX_CONFIG_BYTES, NO_DEVICE_CLIPBOARD_ENV};
use crate::fs_safe::read_to_string_nofollow_bounded;
use crate::output::{CapturedOutput, OutputSink};

/// What the server was started with. No request can change it.
pub(crate) struct CliCommandRunner {
    deps: CliDeps,
    config_path: PathBuf,
    /// The configuration file as the server read it.
    config_text: String,
    workspace_root: PathBuf,
    device: Option<String>,
    store: Option<String>,
}

impl std::fmt::Debug for CliCommandRunner {
    // The rest can hold secrets.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CliCommandRunner").finish_non_exhaustive()
    }
}

fn error(code: &str, message: impl Into<String>) -> McpCommandError {
    McpCommandError {
        code: code.to_string(),
        message: message.into(),
    }
}

impl CliCommandRunner {
    pub(crate) fn new(
        config: &LoadedConfig,
        store: Option<&str>,
        deps: &CliDeps,
    ) -> Result<Self, String> {
        let mut deps = deps.clone();
        // The clipboard belongs to every app on the device.
        deps.env
            .insert(NO_DEVICE_CLIPBOARD_ENV.to_string(), "1".to_string());
        Ok(Self {
            deps,
            config_text: read_to_string_nofollow_bounded(&config.config_path, MAX_CONFIG_BYTES)
                .map_err(|err| format!("cannot read the configuration: {err}"))?,
            config_path: config.config_path.clone(),
            workspace_root: config.workspace_root.clone(),
            device: config.device.clone(),
            store: store.map(str::to_string),
        })
    }

    /// Commands read the configuration again. A changed one could name another app or workspace than
    /// the server was started for.
    fn check_config(&self) -> Result<(), McpCommandError> {
        match read_to_string_nofollow_bounded(&self.config_path, MAX_CONFIG_BYTES) {
            Ok(text) if text == self.config_text => Ok(()),
            _ => Err(error(
                "CONFIG_CHANGED",
                "deja.config.json changed after the MCP server started; restart the server to use it",
            )),
        }
    }

    fn in_workspace(&self, relative: &str) -> PathBuf {
        self.workspace_root.join(relative)
    }

    async fn test(&self, command: McpTestCommand, deps: &CliDeps) -> u8 {
        let mut args = new_test_args(self.in_workspace(&command.path));
        args.include_tags = command.tags;
        args.exclude_tags = command.exclude_tags;
        args.env = command
            .env
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect();
        args.devices = self.device.clone().into_iter().collect();
        args.rerun_failed = command.rerun_failed;
        args.audit.audit = command.audit;
        args.trace = command.trace.then_some(None);
        let selection = Selection {
            only: None,
            store: self.store.clone(),
        };
        run_once(&args, Some(&self.config_path), true, deps, &selection).await
    }

    async fn shots(&self, command: McpShotsCommand, deps: &CliDeps) -> u8 {
        let absolute = |relative: &String| self.in_workspace(relative);
        let args = ShotsArgs {
            flows: command
                .flows
                .iter()
                .map(|flow| absolute(flow).to_string_lossy().into_owned())
                .collect(),
            out: self.in_workspace(".deja/shots"),
            themes: command
                .themes
                .iter()
                .map(|theme| match theme.as_str() {
                    "dark" => Theme::Dark,
                    _ => Theme::Light,
                })
                .collect(),
            status_bar_clean: false,
            contact_sheet: true,
            baseline: command.baseline.as_ref().map(absolute),
            threshold: command.threshold,
            fail_on_diff: command.baseline.is_some(),
            pixel_tolerance: DEFAULT_PIXEL_TOLERANCE,
            device: self.device.clone(),
            env: Vec::new(),
        };
        shots::run(&args, Some(&self.config_path), true, deps).await
    }

    async fn stats(&self, command: McpStatsCommand, deps: &CliDeps) -> Result<u8, McpCommandError> {
        let args = StatsArgs {
            goal: command.goal,
            days: command.days.unwrap_or(30),
            limit: command.limit.unwrap_or(10),
            stores: self.store.clone().into_iter().collect(),
            budget_ms: command.budget_ms,
            budget_regression_pct: command.budget_regression_pct,
        };
        let (deps, config) = (deps.clone(), self.config_path.clone());
        blocking(move || stats::run(&args, Some(&config), true, &deps)).await
    }

    async fn gate(
        &self,
        command: McpGateCommand,
        deps: &CliDeps,
    ) -> Result<McpCommandReport, McpCommandError> {
        let goals = match command.goals {
            Some(goals) => GateGoals::Named(goals),
            None => GateGoals::Manifest {
                tags: command.required_tags,
            },
        };
        let mut stores = command.stores;
        if stores.is_empty() {
            stores.extend(self.store.clone());
        }
        let (deps, config) = (deps.clone(), self.config_path.clone());
        blocking(move || {
            let runtime = command.runtime.as_deref();
            evaluate_without_evidence(goals, &stores, runtime, Some(&config), &deps)
        })
        .await?
        .map(|(report, exit_code)| McpCommandReport { exit_code, report })
        .map_err(|(code, message)| error(code, message))
    }
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, McpCommandError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|err| error("INTERNAL_ERROR", err.to_string()))
}

impl McpCommandRunner for CliCommandRunner {
    fn run<'a>(
        &'a self,
        command: McpCommand,
        cancel: &'a CancellationToken,
    ) -> McpBoxFuture<'a, Result<McpCommandReport, McpCommandError>> {
        Box::pin(async move {
            self.check_config()?;
            let (output, captured) = OutputSink::captured();
            let deps = CliDeps {
                output,
                cancel: cancel.clone(),
                cancel_signal: Arc::new(AtomicU8::new(0)),
                ..self.deps.clone()
            };
            let exit_code = match command {
                McpCommand::Test(command) => self.test(command, &deps).await,
                McpCommand::Shots(command) => self.shots(command, &deps).await,
                McpCommand::Stats(command) => self.stats(command, &deps).await?,
                McpCommand::Gate(command) => {
                    let report = self.gate(command, &deps).await?;
                    self.check_config()?;
                    return Ok(report);
                }
            };
            self.check_config()?;
            let captured = captured.lock().map(|output| output.clone());
            read_report(exit_code, &captured.unwrap_or_default())
        })
    }
}

/// The JSON that a command printed: a report, or `{"error": {"code", "message"}}`.
fn read_report(
    exit_code: u8,
    output: &CapturedOutput,
) -> Result<McpCommandReport, McpCommandError> {
    let Ok(report) = serde_json::from_str::<Value>(&output.stdout) else {
        let reason = output.stderr.lines().next_back().unwrap_or("no report");
        return Err(error(
            "COMMAND_FAILED",
            format!("the command ended with code {exit_code}: {reason}"),
        ));
    };
    if let (Some(code), Some(message)) = (
        report["error"]["code"].as_str(),
        report["error"]["message"].as_str(),
    ) {
        return Err(error(code, message));
    }
    Ok(McpCommandReport { exit_code, report })
}
