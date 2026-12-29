//! `remote` in `deja.config.json`: whole commands against a mock runner on loopback.

#[path = "../../deja-driver-remote/tests/support/mod.rs"]
mod support;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use deja_cli::commands::exec_common::build_driver_context;
use deja_cli::config::{CommandCapability, LoadConfigOptions, load_config};
use deja_cli::output::{CapturedOutput, OutputSink};
use deja_cli::{CliDeps, run_cli_from_args};
use serde_json::{Value, json};
use support::{APP_ID, CAPABILITIES, MockRunner, Request, shop};
use tokio_util::sync::CancellationToken;

const TOKEN: &str = "remote-token-123";
const FLOW: &str = "appId: com.example.shop\n---\n- launchApp\n- tapOn:\n    id: name\n- inputText: Ada\n- tapOn: Log in\n- assertVisible: Hello Ada\n";

struct Workspace(PathBuf);

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Workspace {
    fn new(name: &str, runner: &MockRunner, extra: &Value) -> Self {
        let dir =
            std::env::temp_dir().join(format!("deja-cli-remote-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut config = json!({
            "platform": "ios",
            "appId": APP_ID,
            "adapter": "maestro-ios/v1",
            "crashReportGraceMs": 0,
            "remote": { "url": runner.url, "bearerTokenEnv": "DEJA_REMOTE_TOKEN" }
        });
        for (key, value) in extra.as_object().unwrap() {
            config[key] = value.clone();
        }
        fs::write(dir.join("deja.config.json"), config.to_string()).unwrap();
        fs::write(dir.join("flow.yaml"), FLOW).unwrap();
        Self(fs::canonicalize(dir).unwrap())
    }

    /// Runs a command with the real drivers and the real daemon wrapper, but with no `PATH`, so that no
    /// tool of this machine can be found.
    async fn run(&self, args: &[&str]) -> (u8, String) {
        let (output, captured) = OutputSink::captured();
        let mut deps = CliDeps::real(CancellationToken::new());
        deps.cwd.clone_from(&self.0);
        deps.env = BTreeMap::from([
            ("DEJA_REMOTE_TOKEN".to_string(), TOKEN.to_string()),
            (
                "DEJA_HOME".to_string(),
                self.0.join("home").display().to_string(),
            ),
        ]);
        deps.output = output;
        let args = ["deja"].iter().chain(args).copied();
        let code = run_cli_from_args(args, &deps).await;
        (code, text(&captured))
    }
}

fn text(captured: &Mutex<CapturedOutput>) -> String {
    let captured = captured.lock().unwrap();
    format!("{}\n{}", captured.stdout, captured.stderr)
}

/// Every file below `dir` that has the token in it.
fn leaks(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir).unwrap().map(Result::unwrap) {
        let path = entry.path();
        if path.is_dir() {
            found.extend(leaks(&path));
        } else if fs::read(&path).is_ok_and(|bytes| {
            bytes
                .windows(TOKEN.len())
                .any(|window| window == TOKEN.as_bytes())
        }) {
            found.push(path);
        }
    }
    found
}

#[tokio::test(flavor = "multi_thread")]
async fn test_runs_a_flow_on_the_remote_device_without_a_daemon() {
    let runner = MockRunner::start(shop(&CAPABILITIES)).await;
    let workspace = Workspace::new("test", &runner, &json!({}));
    let (code, output) = workspace.run(&["test", "flow.yaml"]).await;
    assert_eq!(code, 0, "{output}");
    let requests = runner.requests();
    let count = |name: &str| requests.iter().filter(|r| r.name() == name).count();
    assert_eq!((count("launchApp"), count("shutdown")), (1, 1));
    for Request { headers, .. } in &requests {
        assert_eq!(headers["authorization"], format!("Bearer {TOKEN}"));
    }
    assert!(!output.contains(TOKEN), "{output}");
    assert_eq!(leaks(&workspace.0), Vec::<PathBuf>::new());
    assert!(!workspace.0.join("home").exists(), "no daemon was started");
}

#[tokio::test]
async fn a_driver_gets_the_token_but_not_in_its_environment() {
    let runner = MockRunner::start(shop(&CAPABILITIES)).await;
    let workspace = Workspace::new("env", &runner, &json!({}));
    let mut deps = CliDeps::real(CancellationToken::new());
    deps.env = BTreeMap::from([
        ("DEJA_REMOTE_TOKEN".to_string(), TOKEN.to_string()),
        ("LANG".to_string(), "C".to_string()),
    ]);
    let config = load_config(&LoadConfigOptions {
        cwd: &workspace.0,
        explicit_config: None,
        capability: CommandCapability::Test {
            installed_app: false,
        },
        device_override: None,
        build_override: None,
        env: &deps.env,
    })
    .unwrap();
    let context = build_driver_context(&config, &deps, 5_000, None);
    assert_eq!(context.env.keys().collect::<Vec<_>>(), ["LANG"]);
    assert!(context.remote.as_ref().unwrap().bearer_token.is_some());
    assert!(!format!("{context:?}").contains(TOKEN));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_remembered_flow_replays_on_the_remote_device() {
    let runner = MockRunner::start(shop(&CAPABILITIES)).await;
    let workspace = Workspace::new("run", &runner, &json!({ "buildPath": "app.bin" }));
    fs::write(workspace.0.join("app.bin"), "build 1").unwrap();
    fs::write(workspace.0.join("goals.txt"), "log in\n").unwrap();
    let (code, output) = workspace
        .run(&["remember", "log in", "--flow", "flow.yaml"])
        .await;
    assert_eq!(code, 0, "{output}");
    let (code, output) = workspace.run(&["run", "log in"]).await;
    assert_eq!(code, 0, "{output}");
    assert!(output.contains("cache=hit"), "{output}");
    assert!(output.contains("runtime: remote-ios"), "{output}");
    let (code, output) = workspace.run(&["gate", "--goals", "goals.txt"]).await;
    assert_eq!(code, 0, "{output}");
    let launches = runner.names().iter().filter(|n| *n == "launchApp").count();
    assert_eq!(launches, 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn what_a_remote_runner_cannot_do_is_refused_before_it_is_asked() {
    let runner = MockRunner::start(shop(&CAPABILITIES)).await;
    let workspace = Workspace::new("refused", &runner, &json!({}));
    for (args, expected) in [
        (
            &["test", "flow.yaml", "--devices", "one,two"][..],
            "one device at a time",
        ),
        (
            &["test", "flow.yaml", "--record-net", "net.json"][..],
            "do not work with `remote`",
        ),
    ] {
        let (code, output) = workspace.run(args).await;
        assert_eq!(code, 2, "{output}");
        assert!(output.contains(expected), "{output}");
    }
    assert!(runner.requests().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn doctor_checks_the_runner_instead_of_this_machine() {
    let runner = MockRunner::start(shop(&CAPABILITIES)).await;
    let workspace = Workspace::new("doctor", &runner, &json!({}));
    let (code, output) = workspace.run(&["doctor"]).await;
    assert_eq!(code, 0, "{output}");
    assert!(output.contains("remote-runner"), "{output}");
    assert!(!output.contains("xcode"), "{output}");
    drop(runner);
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let (code, output) = workspace.run(&["doctor"]).await;
    assert_eq!(code, 1, "{output}");
    assert!(output.contains("cannot connect"), "{output}");
}
