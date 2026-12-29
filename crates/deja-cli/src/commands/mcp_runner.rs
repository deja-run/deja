//! Runs the commands behind `deja_test`, `deja_shots`, `deja_stats` and `deja_gate` for `deja mcp`, in
//! this process and with their output captured, because stdout belongs to the protocol.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicU8;

use deja_flow::DEFAULT_PIXEL_TOLERANCE;
use deja_mcp::{
    McpApprovedSuite, McpBoxFuture, McpCommand, McpCommandError, McpCommandReport,
    McpCommandRunner, McpGateCommand, McpShotsCommand, McpStatsCommand, McpTestCommand,
};
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use crate::CliDeps;
use crate::cli::{ShotsArgs, StatsArgs, Theme};
use crate::commands::gate::{GateGoals, evaluate_without_evidence};
use crate::commands::test_suite::{Selection, new_test_args, run_once};
use crate::commands::{shots, stats};
use crate::config::{LoadedConfig, MAX_CONFIG_BYTES, NO_DEVICE_CLIPBOARD_ENV, config_sha256};
use crate::fs_safe::read_to_string_nofollow_bounded;
use crate::output::{CapturedOutput, OutputSink};
use crate::run_approval::RunApproval;

/// What the server was started with. No request can change it.
pub(crate) struct CliCommandRunner {
    deps: CliDeps,
    config_path: PathBuf,
    /// The configuration that the server loaded.
    config_sha256: String,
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
    pub(crate) fn new(config: &LoadedConfig, store: Option<&str>, deps: &CliDeps) -> Self {
        let mut deps = deps.clone();
        // The clipboard belongs to every app on the device.
        deps.env
            .insert(NO_DEVICE_CLIPBOARD_ENV.to_string(), "1".to_string());
        Self {
            deps,
            config_sha256: config.config_sha256.clone(),
            config_path: config.config_path.clone(),
            workspace_root: config.workspace_root.clone(),
            device: config.device.clone(),
            store: store.map(str::to_string),
        }
    }

    /// Commands read the configuration again. A changed one could name another app or workspace than
    /// the server was started for.
    fn check_config(&self) -> Result<(), McpCommandError> {
        match read_to_string_nofollow_bounded(&self.config_path, MAX_CONFIG_BYTES) {
            Ok(text) if config_sha256(&text) == self.config_sha256 => Ok(()),
            _ => Err(error(
                "CONFIG_CHANGED",
                "deja.config.json changed after the MCP server started; restart the server to use it",
            )),
        }
    }

    fn in_workspace(&self, relative: &str) -> PathBuf {
        self.workspace_root.join(relative)
    }

    /// What a run may use: the server's store, and only what the server checked.
    fn selection(
        &self,
        env_overrides: BTreeMap<String, String>,
        suites: Vec<McpApprovedSuite>,
    ) -> Selection {
        Selection {
            only: None,
            store: self.store.clone(),
            approval: Some(Arc::new(RunApproval {
                config_sha256: self.config_sha256.clone(),
                workspace_root: self.workspace_root.clone(),
                env_overrides,
                suites,
            })),
        }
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
        let selection = self.selection(command.env, vec![command.approved]);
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
        let selection = self.selection(BTreeMap::new(), command.approved);
        shots::run_for(&args, Some(&self.config_path), true, deps, &selection).await
    }

    async fn stats(&self, command: McpStatsCommand, deps: &CliDeps) -> Result<u8, McpCommandError> {
        let args = StatsArgs {
            goal: command.goal,
            days: command.days.unwrap_or(30),
            limit: command.limit.unwrap_or(10),
            stores: self.store.clone().into_iter().collect(),
            budget_ms: command.budget_ms,
            budget_regression_pct: command.budget_regression_pct,
            regressions: false,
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

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use deja_flow::{Suite, SuiteOptions};

    use super::*;
    use crate::config::{CommandCapability, LoadConfigOptions, load_config};
    use crate::driver_factory::{RealDoctorProbes, RealDriverFactory};
    use crate::run_approval::FLOW_CHANGED;

    const CONFIG: &str = r#"{
        "workspaceRoot": ".", "platform": "ios", "appId": "com.example.app",
        "adapter": "maestro-ios/v1", "buildPath": "build/App.bin",
        "device": "00000000-0000-4000-8000-000000000001"
    }"#;
    const FLOW: &str = "appId: com.example.app\n---\n- launchApp\n";

    struct Ws(PathBuf);

    impl Ws {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("deja-mcp-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            let ws = Self(dir.canonicalize().unwrap());
            for (path, text) in [
                ("deja.config.json", CONFIG),
                ("build/App.bin", "build"),
                ("suite/a.yaml", FLOW),
                (
                    "suite/b.yaml",
                    "appId: com.example.app\n---\n- runFlow: steps/open.yaml\n",
                ),
                ("suite/steps/open.yaml", FLOW),
                ("suite/hook.js", "output.ready = 1"),
                (
                    "suite/config.yaml",
                    "flows: ['*']\nenv:\n  WHO: qa\nonFlowStart:\n  - runScript: hook.js\n",
                ),
            ] {
                ws.write(path, text);
            }
            ws
        }

        fn write(&self, path: &str, text: &str) {
            let path = self.0.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }

        fn deps(&self) -> CliDeps {
            CliDeps {
                cwd: self.0.clone(),
                home_dir: None,
                env: BTreeMap::new(),
                output: OutputSink::captured().0,
                driver_factory: Arc::new(RealDriverFactory),
                doctor_probes: Arc::new(RealDoctorProbes),
                cancel: CancellationToken::new(),
                cancel_signal: Arc::new(AtomicU8::new(0)),
                net: None,
            }
        }

        fn runner(&self) -> CliCommandRunner {
            let deps = self.deps();
            let config = load_config(&LoadConfigOptions {
                cwd: &self.0,
                explicit_config: None,
                capability: CommandCapability::Test {
                    installed_app: false,
                },
                device_override: None,
                build_override: None,
                env: &deps.env,
            })
            .unwrap();
            CliCommandRunner::new(&config, None, &deps)
        }

        /// What the server passes on after it checked `suite`.
        fn approved(&self) -> McpApprovedSuite {
            let suite = Suite::discover(&SuiteOptions {
                workspace_root: &self.0,
                path: &self.0.join("suite"),
                config_file: None,
            })
            .unwrap();
            let digest = |path: &Path| {
                let closure = deja_core::collect_flow_closure(&self.0, path).unwrap();
                closure.sha256
            };
            McpApprovedSuite {
                env: suite.config.env.clone(),
                hooks_sha256: suite.hooks.map(|hooks| hooks.closure.sha256),
                flows: suite
                    .flows
                    .iter()
                    .map(|flow| (format!("suite/{}", flow.rel_path), digest(&flow.path)))
                    .collect(),
            }
        }
    }

    impl Drop for Ws {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn commands(approved: &McpApprovedSuite) -> [McpCommand; 2] {
        [
            McpCommand::Test(McpTestCommand {
                path: "suite".to_string(),
                approved: approved.clone(),
                ..McpTestCommand::default()
            }),
            McpCommand::Shots(McpShotsCommand {
                flows: vec!["suite".to_string()],
                approved: vec![approved.clone()],
                ..McpShotsCommand::default()
            }),
        ]
    }

    /// The error code of `command`, or nothing if it got to the report.
    async fn code_of(ws: &Ws, command: McpCommand, cancel: &CancellationToken) -> String {
        match ws.runner().run(command, cancel).await {
            Ok(_) => String::new(),
            Err(err) => err.code,
        }
    }

    #[tokio::test]
    async fn only_the_checked_suite_runs() {
        let open = CancellationToken::new();
        // Cancelled, so that the unchanged suite never gets to a device.
        let cancelled = CancellationToken::new();
        cancelled.cancel();

        let changes: [(&str, &str, &str); 6] = [
            ("a new flow", "suite/c.yaml", FLOW),
            (
                "another selection",
                "suite/config.yaml",
                "flows: [a.yaml]\nenv:\n  WHO: qa\nonFlowStart:\n  - runScript: hook.js\n",
            ),
            (
                "other variables",
                "suite/config.yaml",
                "flows: ['*']\nenv:\n  WHO: root\nonFlowStart:\n  - runScript: hook.js\n",
            ),
            (
                "other hooks",
                "suite/config.yaml",
                "flows: ['*']\nenv:\n  WHO: qa\nonFlowStart:\n  - clearState\n",
            ),
            (
                "no hooks",
                "suite/config.yaml",
                "flows: ['*']\nenv:\n  WHO: qa\n",
            ),
            ("another hook script", "suite/hook.js", "output.ready = 2"),
        ];
        for (change, path, text) in changes {
            let ws = Ws::new("approved");
            let approved = ws.approved();
            for command in commands(&approved) {
                let code = code_of(&ws, command, &cancelled).await;
                assert_ne!(code, FLOW_CHANGED, "unchanged suite");
            }
            ws.write(path, text);
            for command in commands(&approved) {
                let shown = format!("{change}: {command:?}");
                assert_eq!(code_of(&ws, command, &open).await, FLOW_CHANGED, "{shown}");
            }
        }

        // Screenshots read all flows first, so a changed step is found then. `deja test` finds it when it
        // gets to the flow; see `cli_integration.rs`.
        let ws = Ws::new("approved");
        let [_, shots] = commands(&ws.approved());
        ws.write(
            "suite/steps/open.yaml",
            "appId: com.example.app\n---\n- back\n",
        );
        assert_eq!(code_of(&ws, shots, &open).await, FLOW_CHANGED);

        // Nothing was checked at all.
        for command in commands(&McpApprovedSuite::default()) {
            assert_eq!(code_of(&ws, command, &open).await, FLOW_CHANGED);
        }
    }
}
