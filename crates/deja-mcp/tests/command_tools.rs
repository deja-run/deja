//! `deja_test`, `deja_shots`, `deja_stats`, `deja_gate` and `deja_net` over the protocol, with a runner
//! that records the commands it gets.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use deja_core::{CassetteEntry, CassetteHeader, NetworkCassette};
use deja_flow::{CancellationToken, DriverError, PlatformDriver};
use deja_mcp::{
    McpApprovedSuite, McpBoxFuture, McpCommand, McpCommandError, McpCommandReport,
    McpCommandRunner, McpDriverContext, McpDriverFactory, McpGateCommand, McpServerConfig,
    McpShotsCommand, McpStatsCommand, McpTestCommand, serve,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};
use tokio::sync::Notify;

const APP: &str = "com.example.notes";
const FLOW: &str = "appId: com.example.notes\n---\n- launchApp\n- assertVisible: Saved\n";
const SECRET: &str = "hunter2hunter2";

/// The tools of this file never create a driver themselves.
struct NoDriver;

impl McpDriverFactory for NoDriver {
    fn resolve_runtime<'a>(
        &'a self,
        _: &'a McpDriverContext,
        _: &'a CancellationToken,
    ) -> McpBoxFuture<'a, Result<Option<String>, DriverError>> {
        panic!("no runtime is needed")
    }
    fn install_app<'a>(
        &'a self,
        _: &'a McpDriverContext,
        _: &'a CancellationToken,
    ) -> McpBoxFuture<'a, Result<(), DriverError>> {
        panic!("no app is installed")
    }
    fn create_driver<'a>(
        &'a self,
        _: &'a McpDriverContext,
    ) -> McpBoxFuture<'a, Result<Box<dyn PlatformDriver>, DriverError>> {
        panic!("no driver is needed")
    }
}

type Answer = Result<McpCommandReport, McpCommandError>;

/// Answers every command with `answer`, or waits for its cancellation if there is none.
#[derive(Debug, Default)]
struct Runner {
    answer: Mutex<Option<Answer>>,
    commands: Mutex<Vec<McpCommand>>,
    started: Notify,
    /// Commands that were cancelled and have cleaned up.
    cleaned_up: AtomicUsize,
    /// Rewritten while the command runs.
    rewrite: Mutex<Option<PathBuf>>,
}

impl Runner {
    fn answers(&self, exit_code: u8, report: Value) {
        *self.answer.lock().unwrap() = Some(Ok(McpCommandReport { exit_code, report }));
    }

    fn take(&self) -> Vec<McpCommand> {
        std::mem::take(&mut self.commands.lock().unwrap())
    }
}

impl McpCommandRunner for Runner {
    fn run<'a>(
        &'a self,
        command: McpCommand,
        cancel: &'a CancellationToken,
    ) -> McpBoxFuture<'a, Answer> {
        self.commands.lock().unwrap().push(command);
        let answer = self.answer.lock().unwrap().clone();
        Box::pin(async move {
            self.started.notify_one();
            if let Some(flow) = self.rewrite.lock().unwrap().take() {
                fs::write(flow, FLOW.replace("Saved", "Lost")).unwrap();
            }
            if let Some(answer) = answer {
                return answer;
            }
            cancel.cancelled().await;
            // Letting go of a device takes a moment.
            tokio::time::sleep(Duration::from_millis(50)).await;
            self.cleaned_up.fetch_add(1, Ordering::SeqCst);
            Err(McpCommandError {
                code: "CANCELLED".to_string(),
                message: "cancelled".to_string(),
            })
        })
    }
}

struct Ws {
    root: PathBuf,
    config: McpServerConfig,
    runner: Arc<Runner>,
}

impl Ws {
    /// What the runner may run if only `flow` was checked.
    fn approved(&self, flow: &str) -> McpApprovedSuite {
        let root = self.root.canonicalize().unwrap();
        let closure = deja_core::collect_flow_closure(&root, &root.join(flow)).unwrap();
        McpApprovedSuite {
            env: BTreeMap::new(),
            hooks_sha256: None,
            flows: BTreeMap::from([(flow.to_string(), closure.sha256)]),
        }
    }

    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("deja-mcp-cmd-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let root = fs::canonicalize(root).unwrap();
        let runner = Arc::new(Runner::default());
        let config = McpServerConfig {
            workspace_root: root.clone(),
            canonical_workspace_root: root.clone(),
            home_dir: None,
            store_id: None,
            platform: "ios".to_string(),
            app_id: APP.to_string(),
            adapter: None,
            browser: None,
            build_path: Some(root.join("app.bin")),
            device: Some("11111111-2222-3333-4444-555555555555".to_string()),
            manifest_path: None,
            flows_dir: None,
            timeout_ms: 15_000,
            verification_timeout_ms: 15_000,
            retries: 0,
            crash_report_grace_ms: 0,
            action_fail_fast_min_wait_ms: None,
            crash_report_dir: None,
            disable_animations: true,
            stale_build: None,
            env: BTreeMap::new(),
            process_env: BTreeMap::new(),
            forbidden_values: vec![SECRET.to_string()],
            mcp_explore: false,
            explore_backend_available: false,
            headless: None,
            screen_size: None,
            script_http: Arc::new(deja_flow::NoScriptHttp),
            commands: Arc::clone(&runner) as Arc<dyn McpCommandRunner>,
        };
        let ws = Self {
            root,
            config,
            runner,
        };
        ws.write("app.bin", "build one");
        ws.write("flows/save.yaml", FLOW);
        ws
    }

    fn write(&self, path: &str, contents: &str) {
        let path = self.root.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }

    /// Calls one tool on a new server: its `structuredContent` and `isError`.
    async fn call(&self, tool: &str, arguments: Value) -> (Value, bool) {
        let mut client = Client::connect(self);
        client.call(1, tool, &arguments).await;
        let response = client.receive().await;
        client.close().await;
        let result = &response["result"];
        let content = result["structuredContent"].clone();
        let text = result["content"][0]["text"].as_str().unwrap();
        assert_eq!(serde_json::from_str::<Value>(text).unwrap(), content);
        (content, result["isError"].as_bool().unwrap())
    }

    async fn refuses(&self, tool: &str, arguments: Value, code: &str) -> String {
        let (error, is_error) = self.call(tool, arguments.clone()).await;
        assert!(is_error, "{tool} {arguments}: {error}");
        assert_eq!(error["code"], code, "{tool} {arguments}: {error}");
        assert_eq!(self.runner.take(), [], "{tool} {arguments}");
        error["message"].as_str().unwrap().to_string()
    }
}

impl Drop for Ws {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct Client {
    root: String,
    to_server: DuplexStream,
    from_server: BufReader<DuplexStream>,
    server: tokio::task::JoinHandle<Result<(), deja_mcp::McpServerError>>,
}

impl Client {
    fn connect(ws: &Ws) -> Self {
        let (to_server, server_in) = tokio::io::duplex(1024 * 1024);
        let (server_out, from_server) = tokio::io::duplex(1024 * 1024);
        let config = ws.config.clone();
        let cancel = CancellationToken::new();
        Self {
            root: ws.root.to_string_lossy().into_owned(),
            to_server,
            from_server: BufReader::new(from_server),
            server: tokio::spawn(async move {
                serve(server_in, server_out, config, Arc::new(NoDriver), cancel).await
            }),
        }
    }

    async fn send(&mut self, message: Value) {
        let line = format!("{message}\n");
        self.to_server.write_all(line.as_bytes()).await.unwrap();
    }

    async fn call(&mut self, id: u64, tool: &str, arguments: &Value) {
        let params = json!({ "name": tool, "arguments": arguments });
        self.send(json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": params}))
            .await;
    }

    async fn cancel(&mut self, id: u64) {
        self.send(json!({"jsonrpc": "2.0", "method": "$/cancelRequest", "params": {"id": id}}))
            .await;
    }

    /// The next message, which must not hold the secret or an absolute path.
    async fn receive(&mut self) -> Value {
        let mut line = String::new();
        let read = self.from_server.read_line(&mut line);
        tokio::time::timeout(Duration::from_secs(20), read)
            .await
            .expect("an answer")
            .unwrap();
        assert!(!line.contains(&self.root), "{line}");
        assert!(!line.contains(SECRET), "{line}");
        serde_json::from_str(&line).unwrap()
    }

    async fn close(self) {
        drop(self.to_server);
        self.server.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn the_tools_are_listed_with_closed_schemas() {
    let ws = Ws::new();
    let mut client = Client::connect(&ws);
    client
        .send(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .await;
    let answer = client.receive().await;
    client.close().await;
    let tools = answer["result"]["tools"].as_array().unwrap();
    for (name, required, properties) in [
        (
            "deja_test",
            json!(["path"]),
            &[
                "audit",
                "env",
                "excludeTags",
                "path",
                "rerunFailed",
                "shards",
                "tags",
                "trace",
            ][..],
        ),
        (
            "deja_shots",
            json!(["flows"]),
            &["baseline", "flows", "themes", "threshold"],
        ),
        (
            "deja_stats",
            Value::Null,
            &["budgetMs", "budgetRegressionPct", "days", "goal", "limit"],
        ),
        (
            "deja_gate",
            Value::Null,
            &["goals", "requiredTags", "runtime", "stores"],
        ),
        (
            "deja_net",
            json!(["action"]),
            &["action", "cassette", "directory", "limit"],
        ),
    ] {
        let tool = tools.iter().find(|tool| tool["name"] == name).unwrap();
        let schema = &tool["inputSchema"];
        assert_eq!(schema["additionalProperties"], false, "{name}");
        assert_eq!(schema["required"], required, "{name}");
        let mut known: Vec<_> = schema["properties"].as_object().unwrap().keys().collect();
        known.sort();
        assert_eq!(known, properties, "{name}");
        assert!(!tool["description"].as_str().unwrap().is_empty());
        for (property, schema) in schema["properties"].as_object().unwrap() {
            assert!(schema["description"].is_string(), "{name}.{property}");
        }
    }
}

#[tokio::test]
async fn test_runs_the_suite_and_shortens_its_report() {
    let ws = Ws::new();
    ws.runner.answers(
        1,
        json!({
            "passed": false, "outcome": "failed", "durationMs": 1200, "buildFingerprint": "abc",
            "devices": ["11111111-2222-3333-4444-555555555555"],
            "suite": {"path": "flows", "selectedFlows": 2},
            "counts": {"total": 2, "passed": 1, "failed": 1},
            "goals": [
                {
                    "goal": "flows/save.yaml", "outcome": "passed", "passed": true, "durationMs": 400,
                    "reportPath": ".deja/reports/test-1.json",
                    "report": {"artifacts": [
                        {"kind": "trace", "path": ".deja/reports/traces/1/index.html"},
                    ]},
                },
                {
                    "goal": "flows/login.yaml", "outcome": "failed", "passed": false, "durationMs": 800,
                    "reportPath": ".deja/reports/test-2.json",
                    "report": {
                        "failure": {"category": "selector"},
                        "failedStep": {"command": "tapOn", "line": 4},
                        "errors": [format!("typed {SECRET} in {}", ws.root.join("flows").display())],
                        "artifacts": [],
                    },
                },
            ],
        }),
    );
    let (report, is_error) = ws
        .call(
            "deja_test",
            json!({
                "path": "./flows/", "tags": ["smoke", " smoke "], "excludeTags": ["wip"],
                "env": {"USER": "qa@example.com"}, "shards": 1, "rerunFailed": true,
                "audit": ["a11y", "perf"], "trace": true,
            }),
        )
        .await;
    // No flow has the tag.
    assert!(is_error, "{report}");
    assert_eq!(report["code"], "NO_MATCHING_FLOWS");
    assert_eq!(ws.runner.take(), []);

    ws.write(
        "flows/save.yaml",
        &FLOW.replace("---", "tags: [smoke]\n---"),
    );
    let (report, is_error) = ws
        .call(
            "deja_test",
            json!({
                "path": "./flows/", "tags": ["smoke", " smoke "], "excludeTags": ["wip"],
                "env": {"USER": "qa@example.com"}, "shards": 1, "rerunFailed": true,
                "audit": ["a11y", "perf"], "trace": true,
            }),
        )
        .await;
    assert!(!is_error, "{report}");
    assert_eq!(
        ws.runner.take(),
        [McpCommand::Test(McpTestCommand {
            path: "flows".to_string(),
            tags: vec!["smoke".to_string()],
            exclude_tags: vec!["wip".to_string()],
            env: BTreeMap::from([("USER".to_string(), "qa@example.com".to_string())]),
            rerun_failed: true,
            audit: Some("a11y,perf".parse().unwrap()),
            trace: true,
            approved: ws.approved("flows/save.yaml"),
        })]
    );
    assert_eq!(report["passed"], false);
    assert_eq!(report["exitCode"], 1);
    assert_eq!(report["counts"]["failed"], 1);
    assert_eq!(report.get("devices"), None);
    let flows = report["flows"].as_array().unwrap();
    assert_eq!(
        flows[0],
        json!({
            "flow": "flows/save.yaml", "outcome": "passed", "passed": true, "durationMs": 400,
            "reportPath": ".deja/reports/test-1.json",
            "tracePath": ".deja/reports/traces/1/index.html",
        })
    );
    assert_eq!(flows[1]["failureClass"], "selector");
    assert_eq!(flows[1]["failedStep"]["command"], "tapOn");
    let error = flows[1]["errors"][0].as_str().unwrap();
    assert!(error.starts_with("typed "), "{error}");
}

#[tokio::test]
async fn test_checks_its_arguments_before_anything_runs() {
    let ws = Ws::new();
    ws.runner.answers(0, json!({}));
    for arguments in [
        json!({}),
        json!({"path": ""}),
        json!({"path": 1}),
        json!({"path": "flows", "device": "other"}),
        json!({"path": "flows", "store": "other"}),
        json!({"path": "flows", "tags": "smoke"}),
        json!({"path": "flows", "tags": []}),
        json!({"path": "flows", "tags": ["a", 1]}),
        json!({"path": "flows", "env": ["A=1"]}),
        json!({"path": "flows", "env": {"A": 1}}),
        json!({"path": "flows", "env": {"A=B": "1"}}),
        json!({"path": "flows", "shards": 0}),
        json!({"path": "flows", "shards": 2}),
        json!({"path": "flows", "rerunFailed": "yes"}),
        json!({"path": "flows", "audit": ["speed"]}),
    ] {
        ws.refuses("deja_test", arguments, "INVALID_INPUT").await;
    }
    let message = ws
        .refuses(
            "deja_test",
            json!({"path": "flows", "shards": 2}),
            "INVALID_INPUT",
        )
        .await;
    assert!(message.contains("one"), "{message}");
    // A value in the place of a name is not repeated.
    let message = ws
        .refuses(
            "deja_test",
            json!({"path": "flows", "env": {"TOKEN=abc-123": ""}}),
            "INVALID_INPUT",
        )
        .await;
    assert!(!message.contains("abc-123"), "{message}");
}

#[tokio::test]
async fn flows_stay_in_the_workspace_and_the_app() {
    let mut ws = Ws::new();
    ws.runner.answers(0, json!({}));
    ws.write(".deja/flow.yaml", FLOW);
    ws.write("other/app.yaml", &FLOW.replace(APP, "com.example.other"));
    ws.write("other/env.yaml", &FLOW.replace(APP, "${TARGET}"));
    ws.write("wide/keychain.yaml", &format!("{FLOW}- clearKeychain\n"));
    ws.write("wide/link.yaml", &format!("{FLOW}- openLink: ${{URL}}\n"));
    ws.write("hooks/flow.yaml", FLOW);
    ws.write(
        "hooks/config.yaml",
        "flows: ['flow.yaml']\nonFlowStart:\n  - clearKeychain\n",
    );
    for (path, code) in [
        ("../flows", "PATH_CONFINEMENT"),
        ("/etc", "PATH_CONFINEMENT"),
        (".deja/flow.yaml", "PATH_CONFINEMENT"),
        ("flows/missing.yaml", "PATH_NOT_FOUND"),
        ("other/app.yaml", "APP_ID_CONFINEMENT"),
        ("wide/keychain.yaml", "DEVICE_WIDE_COMMAND_FORBIDDEN"),
        ("wide/link.yaml", "DEVICE_WIDE_COMMAND_FORBIDDEN"),
        ("hooks", "DEVICE_WIDE_COMMAND_FORBIDDEN"),
    ] {
        ws.refuses("deja_test", json!({"path": path}), code).await;
        ws.refuses("deja_shots", json!({"flows": ["flows", path]}), code)
            .await;
    }
    // Every row is checked, because `deja test` runs each of them.
    let rows = |second: &str| {
        let rows =
            format!("env:\n  TARGET: {APP}\ndata:\n  - TARGET: {APP}\n  - TARGET: {second}\n");
        FLOW.replace(APP, "${TARGET}")
            .replace("---", &format!("{rows}---"))
    };
    ws.write("other/rows.yaml", &rows("com.example.other"));
    ws.refuses(
        "deja_test",
        json!({"path": "other/rows.yaml"}),
        "APP_ID_CONFINEMENT",
    )
    .await;
    ws.write("other/rows.yaml", &rows(APP));
    let arguments = json!({"path": "other/rows.yaml"});
    assert!(!ws.call("deja_test", arguments).await.1);
    ws.runner.take();
    ws.write(
        "wide/failure.yaml",
        &FLOW.replace("---", "onFlowFailure:\n  - clearKeychain\n---"),
    );
    ws.refuses(
        "deja_test",
        json!({"path": "wide/failure.yaml"}),
        "DEVICE_WIDE_COMMAND_FORBIDDEN",
    )
    .await;
    // A variable of the request cannot lead to another app.
    let arguments = json!({"path": "other/env.yaml", "env": {"TARGET": "com.example.other"}});
    ws.refuses("deja_test", arguments, "APP_ID_CONFINEMENT")
        .await;
    let arguments = json!({"path": "other/env.yaml", "env": {"TARGET": APP}});
    assert!(!ws.call("deja_test", arguments).await.1);
    assert_eq!(ws.runner.take().len(), 1);

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(ws.root.join("flows"), ws.root.join("linked")).unwrap();
        ws.refuses("deja_test", json!({"path": "linked"}), "PATH_CONFINEMENT")
            .await;
    }

    ws.config.device = None;
    let arguments = json!({"path": "flows"});
    ws.refuses("deja_test", arguments.clone(), "DEVICE_REQUIRED")
        .await;
    ws.config.build_path = None;
    ws.refuses("deja_test", arguments, "BUILD_PATH_REQUIRED")
        .await;
    ws.refuses("deja_gate", json!({}), "BUILD_PATH_REQUIRED")
        .await;
}

#[tokio::test]
async fn a_flow_that_changes_during_its_run_has_no_result() {
    let ws = Ws::new();
    ws.runner.answers(0, json!({"passed": true}));
    *ws.runner.rewrite.lock().unwrap() = Some(ws.root.join("flows/save.yaml"));
    let (error, is_error) = ws.call("deja_test", json!({"path": "flows"})).await;
    assert!(is_error, "{error}");
    assert_eq!(error["code"], "FLOW_CHANGED", "{error}");
}

#[tokio::test]
async fn secrets_of_the_request_and_the_flows_are_hidden() {
    let ws = Ws::new();
    ws.write(
        "flows/save.yaml",
        &FLOW.replace("---", "env:\n  API_TOKEN: from-the-flow-1\n---"),
    );
    *ws.runner.answer.lock().unwrap() = Some(Err(McpCommandError {
        code: "DRIVER_ERROR".to_string(),
        message: format!("{SECRET} from-the-flow-1 from-the-request-1 com.example"),
    }));
    let arguments = json!({"path": "flows", "env": {"LOGIN_PASSWORD": "from-the-request-1"}});
    let (error, is_error) = ws.call("deja_test", arguments).await;
    assert!(is_error);
    assert_eq!(error["code"], "DRIVER_ERROR");
    let message = error["message"].as_str().unwrap();
    assert!(!message.contains("from-the"), "{message}");
    assert!(message.contains("com.example"), "{message}");
}

#[tokio::test]
async fn shots_report_every_image_against_the_threshold() {
    let ws = Ws::new();
    ws.write("baseline/shots.json", "{}");
    let compared = |pct: f64, passed: bool| {
        json!({
            "theme": "light", "path": "a.png", "sha256": "0", "baselinePassed": passed,
            "baseline": {"status": "compared", "changedPct": pct},
            "diff": {"path": "diff/a.png", "sha256": "0"},
        })
    };
    let mut report = json!({
        "passed": false, "outDir": ".deja/shots", "contactSheet": ".deja/shots/contact-sheet.html",
        "baseline": {"pixelTolerance": 2, "changed": 3, "thresholdPct": 1.0, "failOnDiff": true, "failed": 2},
        "runs": [{"flow": "flows/save.yaml", "theme": "light", "passed": true, "durationMs": 5}],
        "shots": [{"flow": "flows/save.yaml", "name": "home", "images": [
            compared(0.5, true),
            compared(1.5, false),
            {"theme": "light", "path": "b.png", "sha256": "0", "baselinePassed": false,
             "baseline": {"status": "missing"}},
        ]}],
    });
    ws.runner.answers(1, report.clone());
    let arguments = json!({
        "flows": ["flows/save.yaml"], "themes": ["light", "dark"], "baseline": "baseline",
        "threshold": 1,
    });
    let (answer, is_error) = ws.call("deja_shots", arguments).await;
    assert!(!is_error, "{answer}");
    assert_eq!(
        ws.runner.take(),
        [McpCommand::Shots(McpShotsCommand {
            flows: vec!["flows/save.yaml".to_string()],
            themes: vec!["light".to_string(), "dark".to_string()],
            baseline: Some("baseline".to_string()),
            threshold: Some(1.0),
            approved: vec![ws.approved("flows/save.yaml")],
        })]
    );
    assert_eq!(answer["passed"], false);
    assert_eq!(answer["flowsPassed"], true);
    assert_eq!(answer["matchesBaseline"], false);
    assert_eq!(answer["thresholdPct"], 1.0);
    assert_eq!(
        answer["counts"],
        json!({"matched": 1, "changed": 1, "new": 1})
    );
    assert_eq!(answer["shots"][1]["status"], "changed");
    assert_eq!(answer["shots"][1]["diffPct"], 1.5);
    assert_eq!(answer["shots"][1]["diffPath"], "diff/a.png");
    assert_eq!(answer["contactSheet"], ".deja/shots/contact-sheet.html");

    report["passed"] = json!(true);
    report["baseline"] = Value::Null;
    report["shots"][0]["images"] = json!([{"theme": "default", "path": "a.png", "sha256": "0"}]);
    ws.runner.answers(0, report);
    let (answer, _) = ws.call("deja_shots", json!({"flows": ["flows"]})).await;
    assert_eq!(answer["counts"], json!({"captured": 1}));
    assert_eq!(answer.get("matchesBaseline"), None);
    ws.runner.take();

    for arguments in [
        json!({}),
        json!({"flows": []}),
        json!({"flows": "flows"}),
        json!({"flows": ["flows"], "themes": ["blue"]}),
        json!({"flows": ["flows"], "threshold": 1}),
        json!({"flows": ["flows"], "baseline": "baseline", "threshold": 101}),
        json!({"flows": ["flows"], "baseline": "app.bin"}),
        json!({"flows": ["flows"], "out": "elsewhere"}),
    ] {
        ws.refuses("deja_shots", arguments, "INVALID_INPUT").await;
    }
    let arguments = json!({"flows": ["flows"], "baseline": "../baseline"});
    ws.refuses("deja_shots", arguments, "PATH_CONFINEMENT")
        .await;
}

#[tokio::test]
async fn stats_and_gate_need_no_device() {
    let mut ws = Ws::new();
    ws.config.device = None;
    let stats = json!({"goals": [], "budget": {"exceeded": true, "checks": []}});
    ws.runner.answers(10, stats.clone());
    let arguments = json!({
        "goal": "log in", "days": 7, "limit": 3, "budgetMs": 5000, "budgetRegressionPct": 12.5,
    });
    let (answer, is_error) = ws.call("deja_stats", arguments).await;
    // An exceeded budget is an answer, not an error.
    assert!(!is_error, "{answer}");
    assert_eq!(answer, stats);
    assert_eq!(
        ws.runner.take(),
        [McpCommand::Stats(McpStatsCommand {
            goal: Some("log in".to_string()),
            days: Some(7),
            limit: Some(3),
            budget_ms: Some(5000),
            budget_regression_pct: Some(12.5),
        })]
    );
    for arguments in [
        json!({"goal": " "}),
        json!({"days": 0}),
        json!({"limit": 101}),
        json!({"budgetMs": -1}),
        json!({"budgetRegressionPct": "5%"}),
        json!({"store": "other"}),
    ] {
        ws.refuses("deja_stats", arguments, "INVALID_INPUT").await;
    }

    let goal = |goal: &str, outcome: &str| json!({"goal": goal, "outcome": outcome});
    ws.runner.answers(
        10,
        json!({
            "verdict": "closed", "stores": ["a", "b"], "runtime": "ios-27.2",
            "goals": [
                goal("log in", "passed"), goal(SECRET, "not-run"), goal("pay", "failed"),
                goal("share", "flow-changed"),
            ],
        }),
    );
    let arguments = json!({"requiredTags": ["core"], "stores": ["a", "b"], "runtime": "ios-27.2"});
    let (answer, is_error) = ws.call("deja_gate", arguments).await;
    assert!(!is_error, "{answer}");
    assert_eq!(answer["passed"], false);
    assert_eq!(answer["verdict"], "closed");
    assert_eq!(
        answer["counts"],
        json!({"total": 4, "passed": 1, "missing": 1, "failing": 2})
    );
    assert_eq!(answer["missingGoals"].as_array().unwrap().len(), 1);
    assert_eq!(answer["failingGoals"], json!(["pay", "share"]));
    assert_eq!(
        ws.runner.take(),
        [McpCommand::Gate(McpGateCommand {
            goals: None,
            required_tags: vec!["core".to_string()],
            stores: vec!["a".to_string(), "b".to_string()],
            runtime: Some("ios-27.2".to_string()),
        })]
    );
    for arguments in [
        json!({"goals": []}),
        json!({"goals": ["a"], "requiredTags": ["core"]}),
        json!({"stores": ["../a"]}),
        json!({"runtime": ""}),
        json!({"evidence": "out.json"}),
    ] {
        ws.refuses("deja_gate", arguments, "INVALID_INPUT").await;
    }
    ws.runner.answers(
        3,
        json!({"verdict": "error", "error": "no store", "goals": []}),
    );
    let (error, is_error) = ws.call("deja_gate", json!({})).await;
    assert!(is_error);
    assert_eq!(error["code"], "GATE_ERROR");
}

fn cassette(url: &str) -> String {
    let header = |name: &str, value: &str| CassetteHeader {
        name: name.to_string(),
        value: value.to_string(),
    };
    let path = url.split_once("://").map_or(url, |(_, rest)| rest);
    let entry = CassetteEntry {
        method: "GET".to_string(),
        url: url.to_string(),
        path_and_query: path[path.find('/').unwrap()..].to_string(),
        request_headers: vec![header("X-Note", "header-value-1")],
        request_body_sha256: "0".repeat(64),
        status: 200,
        response_headers: vec![header("Content-Type", "text/plain")],
        response_body_base64: "Ym9keS10ZXh0".to_string(),
        duration_ms: 12,
        started_at_ms: None,
    };
    NetworkCassette::new("2026-01-02T03:04:05Z".to_string(), vec![entry])
        .to_json()
        .unwrap()
}

#[tokio::test]
async fn net_describes_cassettes_without_their_contents() {
    let ws = Ws::new();
    let url = format!(
        "https://api.example.com:8443/links/abcdefghijkl0123456789/{SECRET}?page=2&token=query-value-1"
    );
    ws.write("net/checkout.json", &cassette(&url));
    ws.write("net/other.json", r#"{"schemaVersion": "private-text"}"#);
    ws.write(
        "node_modules/x.json",
        &cassette("https://example.com/hidden"),
    );
    ws.write(".deja/net.json", &cassette("https://example.com/hidden"));

    let (list, is_error) = ws.call("deja_net", json!({"action": "list"})).await;
    assert!(!is_error, "{list}");
    assert_eq!(list["truncated"], false);
    let cassettes = list["cassettes"].as_array().unwrap();
    assert_eq!(cassettes.len(), 1, "{list}");
    assert_eq!(cassettes[0]["cassette"], "net/checkout.json");
    assert_eq!(
        cassettes[0]["hosts"],
        json!({"api.example.com:8443": 1}),
        "{list}"
    );
    assert_eq!(cassettes[0]["statuses"], json!({"200": 1}));

    let arguments = json!({"action": "inspect", "cassette": "net/checkout.json"});
    let (report, is_error) = ws.call("deja_net", arguments).await;
    assert!(!is_error, "{report}");
    let entry = &report["entries"][0];
    assert_eq!(entry["method"], "GET");
    assert_eq!(entry["host"], "api.example.com:8443");
    assert_eq!(entry["queryParameters"], json!(["page", "token"]));
    assert_eq!(entry["requestHeaders"], json!(["x-note"]));
    assert_eq!(entry["responseBytes"], 9);
    assert_eq!(entry["status"], 200);
    let text = report.to_string();
    for hidden in [
        "abcdefghijkl",
        "query-value-1",
        "header-value-1",
        "body-text",
        "Ym9keS10ZXh0",
    ] {
        assert!(!text.contains(hidden), "{hidden}: {text}");
    }

    let arguments = json!({"action": "inspect", "cassette": "net/other.json"});
    let message = ws.refuses("deja_net", arguments, "INVALID_CASSETTE").await;
    assert!(!message.contains("private-text"), "{message}");
    for (arguments, code) in [
        (json!({}), "INVALID_INPUT"),
        (json!({"action": "proxy"}), "INVALID_INPUT"),
        (json!({"action": "inspect"}), "INVALID_INPUT"),
        (
            json!({"action": "list", "cassette": "a.json"}),
            "INVALID_INPUT",
        ),
        (json!({"action": "list", "limit": 0}), "INVALID_INPUT"),
        (
            json!({"action": "inspect", "cassette": "app.bin"}),
            "INVALID_INPUT",
        ),
        (
            json!({"action": "inspect", "cassette": "../a.json"}),
            "PATH_CONFINEMENT",
        ),
        (
            json!({"action": "inspect", "cassette": "net/none.json"}),
            "PATH_NOT_FOUND",
        ),
        (
            json!({"action": "list", "directory": "/etc"}),
            "PATH_CONFINEMENT",
        ),
    ] {
        ws.refuses("deja_net", arguments, code).await;
    }
}

#[tokio::test]
async fn net_hides_the_secret_variables_of_the_configuration() {
    const TOKEN: &str = "Proj+tok/en=";
    const ENCODED: &str = "Proj%2Btok%2Fen%3D";
    let mut ws = Ws::new();
    ws.config.env = BTreeMap::from([
        ("API_TOKEN".to_string(), TOKEN.to_string()),
        ("CITY".to_string(), "Springfield".to_string()),
    ]);
    for (name, url) in [
        (
            "plain",
            format!("https://example.com/u/{TOKEN}/Springfield?{TOKEN}"),
        ),
        (
            "encoded",
            format!("https://example.com/u/{ENCODED}/Springfield?{ENCODED}"),
        ),
        (
            "twice",
            format!(
                "https://example.com/Springfield/{}",
                ENCODED.replace('%', "%25")
            ),
        ),
        (
            "mixed",
            "https://example.com/Proj%2Btok/en=?Springfield".to_string(),
        ),
        (
            "host",
            "https://proj-tok-en.example.com/Springfield".to_string(),
        ),
    ] {
        ws.write(&format!("net/{name}.json"), &cassette(&url));
        let arguments = json!({"action": "inspect", "cassette": format!("net/{name}.json")});
        let (report, is_error) = ws.call("deja_net", arguments).await;
        assert!(!is_error, "{report}");
        let text = report.to_string().to_lowercase();
        // Other variables are no secrets.
        assert!(text.contains("springfield"), "{text}");
        for hidden in ["proj+tok", "proj%", "proj-tok"] {
            assert!(!text.contains(hidden), "{name}: {text}");
        }
    }
    let (list, _) = ws.call("deja_net", json!({"action": "list"})).await;
    assert_eq!(list["cassettes"].as_array().unwrap().len(), 5);
    assert!(
        !list.to_string().to_lowercase().contains("proj-tok"),
        "{list}"
    );
}

/// A secret can be a word of the schema. The answer keeps its form, and the secret stays hidden as data.
#[tokio::test]
async fn net_keeps_its_own_keys_when_a_secret_has_the_same_name() {
    let mut ws = Ws::new();
    let words = [
        "cassettes",
        "entries",
        "hosts",
        "statuses",
        "queryParameters",
        "requestHeaders",
        "responseBytes",
        "requests",
    ];
    ws.config.forbidden_values = words.map(ToString::to_string).to_vec();
    ws.write(
        "net/a.json",
        &cassette("https://entries/hosts/x?statuses=1&page=2"),
    );

    let (list, is_error) = ws.call("deja_net", json!({"action": "list"})).await;
    assert!(!is_error, "{list}");
    let summary = &list["cassettes"][0];
    assert_eq!(summary["requests"], 1, "{list}");
    assert_eq!(summary["statuses"], json!({"200": 1}), "{list}");
    let hosts = summary["hosts"].as_object().unwrap();
    assert_eq!(hosts.len(), 1, "{list}");
    assert!(!hosts.contains_key("entries"), "{list}");

    let arguments = json!({"action": "inspect", "cassette": "net/a.json"});
    let (report, is_error) = ws.call("deja_net", arguments).await;
    assert!(!is_error, "{report}");
    let entry = &report["entries"][0];
    assert_eq!(entry["requestHeaders"], json!(["x-note"]), "{report}");
    assert_eq!(entry["responseBytes"], 9, "{report}");
    assert_eq!(entry["queryParameters"].as_array().unwrap().len(), 2);
    for (value, secret) in [
        (&entry["host"], "entries"),
        (&entry["path"], "hosts"),
        (&entry["queryParameters"], "statuses"),
    ] {
        assert!(!value.to_string().contains(secret), "{report}");
    }
}

#[tokio::test]
async fn net_reads_a_plus_in_a_query_as_a_space_or_a_plus() {
    let mut ws = Ws::new();
    ws.config.env = BTreeMap::from([
        ("DB_PASSWORD".to_string(), "my secret key".to_string()),
        ("API_TOKEN".to_string(), "one+two/three four".to_string()),
    ]);
    let query = [
        "my+secret+key=1",
        "x[my+secret%20key]=1",
        // Encoded twice, in the ways that a proxy or a script can do it.
        "my%2Bsecret%2Bkey=1",
        "my%2520secret+key=1",
        "my%252Bsecret%252Bkey=1",
        // This secret has both characters.
        "one%2Btwo%2Fthree+four=1",
        "one+two%2Fthree%20four=1",
        // No secrets.
        "a+b=1",
        "c%2Bd=1",
        "my+secret=1",
    ];
    let paths = ["/my+secret+key", "/my%20secret%20key"];
    let mut found = Vec::new();
    for (index, path) in paths.iter().enumerate() {
        let name = format!("net/{index}.json");
        let url = format!("https://example.com{path}?{}", query.join("&"));
        ws.write(&name, &cassette(&url));
        let arguments = json!({"action": "inspect", "cassette": name});
        let (report, is_error) = ws.call("deja_net", arguments).await;
        assert!(!is_error, "{report}");
        let names = &report["entries"][0]["queryParameters"];
        assert_eq!(
            *names,
            json!(["<redacted>", "a+b", "c%2Bd", "my+secret"]),
            "{report}"
        );
        found.push(report["entries"][0]["path"].clone());
    }
    // In a path, a `+` is only a `+`.
    assert_eq!(found, ["/my+secret+key", "/<redacted>"]);
}

#[tokio::test]
async fn cancel_request_stops_running_and_queued_commands() {
    let ws = Ws::new();
    let is_cancelled = |answer: &Value, id: u64| {
        assert_eq!(answer["id"], id, "{answer}");
        assert_eq!(answer["error"]["code"], -32800, "{answer}");
    };
    for (tool, arguments) in [
        ("deja_test", json!({"path": "flows"})),
        ("deja_shots", json!({"flows": ["flows"]})),
    ] {
        let mut client = Client::connect(&ws);
        client.call(1, tool, &arguments).await;
        ws.runner.started.notified().await;
        // The device is in use, so this one waits, and ends without having started.
        client.call(2, tool, &arguments).await;
        client.cancel(2).await;
        is_cancelled(&client.receive().await, 2);
        assert_eq!(ws.runner.cleaned_up.load(Ordering::SeqCst), 0);
        client.cancel(1).await;
        is_cancelled(&client.receive().await, 1);
        // The answer comes only when the device is free again.
        assert_eq!(ws.runner.cleaned_up.swap(0, Ordering::SeqCst), 1, "{tool}");
        assert_eq!(ws.runner.take().len(), 1, "{tool}");
        client.close().await;
    }
    // Commands that only read run next to each other, and end at once.
    let mut client = Client::connect(&ws);
    for (id, tool) in [(1, "deja_stats"), (2, "deja_gate")] {
        client.call(id, tool, &json!({})).await;
        ws.runner.started.notified().await;
    }
    assert_eq!(ws.runner.take().len(), 2);
    for id in [1, 2] {
        client.cancel(id).await;
        is_cancelled(&client.receive().await, id);
    }
    assert_eq!(ws.runner.cleaned_up.load(Ordering::SeqCst), 0);
    client.close().await;
}

/// `deja test` never runs a flow with rows without a row, and `deja shots` never runs it with one.
#[tokio::test]
async fn only_the_variables_that_a_command_runs_with_are_checked() {
    let ws = Ws::new();
    ws.runner.answers(0, json!({}));
    let flow = |header: &str| {
        FLOW.replace(APP, "${TARGET}")
            .replace("---", &format!("{header}---"))
    };
    // The app is only known in the rows, also for the hooks.
    ws.write(
        "rows/config.yaml",
        "flows: ['flow.yaml']\nonFlowStart:\n  - launchApp: ${TARGET}\n",
    );
    ws.write(
        "rows/flow.yaml",
        &flow(&format!(
            "data:\n  - TARGET: {APP}\n    N: 1\n  - TARGET: {APP}\n    N: 2\n"
        )),
    );
    let (report, is_error) = ws.call("deja_test", json!({"path": "rows"})).await;
    assert!(!is_error, "{report}");
    assert_eq!(ws.runner.take().len(), 1);
    ws.refuses(
        "deja_shots",
        json!({"flows": ["rows"]}),
        "APP_ID_CONFINEMENT",
    )
    .await;
    ws.write(
        "rows/flow.yaml",
        &FLOW.replace(
            "---",
            &format!("data:\n  - TARGET: {APP}\n  - TARGET: com.example.other\n---"),
        ),
    );
    ws.refuses("deja_test", json!({"path": "rows"}), "APP_ID_CONFINEMENT")
        .await;

    // `deja_shots` uses no rows, so neither their number nor their values matter.
    let rows = "  - TARGET: com.example.other\n".repeat(101);
    ws.write(
        "many/flow.yaml",
        &flow(&format!("env:\n  TARGET: {APP}\ndata:\n{rows}")),
    );
    let (report, is_error) = ws.call("deja_shots", json!({"flows": ["many"]})).await;
    assert!(!is_error, "{report}");
    assert_eq!(ws.runner.take().len(), 1);
    let message = ws
        .refuses("deja_test", json!({"path": "many"}), "INVALID_SUITE")
        .await;
    assert!(message.contains("limit of 100"), "{message}");
}
