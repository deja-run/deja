//! `deja_heal`, `deja_fix` and `deja_verify` against a simulated app.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use deja_core::{VerificationReceipt, verify_receipt_digest};
use deja_flow::{CancellationToken, DriverError, PlatformDriver};
use deja_mcp::{McpBoxFuture, McpDriverContext, McpDriverFactory, McpServerConfig, serve};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

#[path = "../../deja-explore/tests/support/mod.rs"]
mod support;

use support::{APP, App};

const FLOW: &str =
    "appId: com.example.notes\n---\n- launchApp\n- tapOn: Save # keep\n- assertVisible: Saved\n";

struct Factory(App);

impl McpDriverFactory for Factory {
    fn resolve_runtime<'a>(
        &'a self,
        _: &'a McpDriverContext,
        _: &'a CancellationToken,
    ) -> McpBoxFuture<'a, Result<Option<String>, DriverError>> {
        Box::pin(async { Ok(Some("iOS 26.0".to_string())) })
    }
    fn install_app<'a>(
        &'a self,
        _: &'a McpDriverContext,
        _: &'a CancellationToken,
    ) -> McpBoxFuture<'a, Result<(), DriverError>> {
        Box::pin(async { Ok(()) })
    }
    fn create_driver<'a>(
        &'a self,
        _: &'a McpDriverContext,
    ) -> McpBoxFuture<'a, Result<Box<dyn PlatformDriver>, DriverError>> {
        Box::pin(async { Ok(Box::new(self.0.clone()) as Box<dyn PlatformDriver>) })
    }
}

struct Ws {
    root: PathBuf,
    manifest: bool,
    store: Option<&'static str>,
    forbidden: &'static [&'static str],
}

impl Ws {
    fn new(manifest: bool) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("deja-mcp-agent-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let root = fs::canonicalize(root).unwrap();
        let ws = Self {
            root,
            manifest,
            store: None,
            forbidden: &[],
        };
        ws.write("app.bin", "build one");
        ws.write("flows/save.yaml", FLOW);
        if manifest {
            let flow = Path::new("flows/save.yaml");
            let closure = deja_core::collect_flow_closure(&ws.root, flow).unwrap();
            let manifest = json!({"manifestVersion": 1, "hashVersion": 1, "walks": [{
                "goal": "save a note", "appId": APP, "platform": "ios", "adapter": "ios-native",
                "flow": "flows/save.yaml", "closureSha256": closure.sha256,
                "assertionsSha256": deja_core::assertions_sha256(&closure).unwrap(),
            }]});
            ws.write("deja.walks.json", &manifest.to_string());
        }
        ws
    }

    fn write(&self, path: &str, contents: &str) {
        let path = self.root.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }

    fn read(&self, path: &str) -> String {
        fs::read_to_string(self.root.join(path)).unwrap()
    }

    fn config(&self) -> McpServerConfig {
        McpServerConfig {
            workspace_root: self.root.clone(),
            canonical_workspace_root: self.root.clone(),
            home_dir: None,
            store_id: self.store.map(str::to_string),
            platform: "ios".to_string(),
            app_id: APP.to_string(),
            adapter: Some("ios-native".to_string()),
            browser: None,
            build_path: Some(self.root.join("app.bin")),
            device: Some("11111111-2222-3333-4444-555555555555".to_string()),
            manifest_path: self.manifest.then(|| "deja.walks.json".to_string()),
            flows_dir: None,
            timeout_ms: 15_000,
            verification_timeout_ms: 15_000,
            retries: 0,
            crash_report_grace_ms: 0,
            action_fail_fast_min_wait_ms: Some(0),
            crash_report_dir: None,
            disable_animations: true,
            stale_build: None,
            env: BTreeMap::from([("LOGIN_PASSWORD".to_string(), "hunter2hunter2".to_string())]),
            process_env: BTreeMap::new(),
            forbidden_values: self.forbidden.iter().map(|v| (*v).to_string()).collect(),
            mcp_explore: false,
            explore_backend_available: false,
            headless: None,
            screen_size: None,
            script_http: Arc::new(deja_flow::NoScriptHttp),
            commands: Arc::new(deja_mcp::NoCommandRunner),
        }
    }

    /// Calls one tool on a new server: its `structuredContent` and `isError`.
    async fn call(&self, app: &App, tool: &str, arguments: Value) -> (Value, bool) {
        let (mut to_server, server_in) = tokio::io::duplex(1024 * 1024);
        let (server_out, from_server) = tokio::io::duplex(1024 * 1024);
        let factory = Arc::new(Factory(app.clone()));
        let config = self.config();
        let server = tokio::spawn(async move {
            serve(
                server_in,
                server_out,
                config,
                factory,
                CancellationToken::new(),
            )
            .await
        });
        let request = json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": tool, "arguments": arguments },
        });
        to_server
            .write_all(format!("{request}\n").as_bytes())
            .await
            .unwrap();
        let mut line = String::new();
        BufReader::new(from_server)
            .read_line(&mut line)
            .await
            .unwrap();
        drop(to_server);
        server.await.unwrap().unwrap();
        assert!(!line.contains(&*self.root.to_string_lossy()), "{line}");
        assert!(!line.contains("hunter2"), "{line}");
        let response: Value = serde_json::from_str(&line).unwrap();
        let result = &response["result"];
        let content = result["structuredContent"].clone();
        (content, result["isError"].as_bool().unwrap())
    }
}

impl Drop for Ws {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// The app for which `FLOW` was written.
fn working() -> App {
    App::new(
        vec![vec![("save_button", "Save")], vec![("done", "Saved")]],
        vec![(0, "Save", 1)],
    )
}

/// "Save" works, but the app no longer says "Saved".
fn broken() -> App {
    App::new(
        vec![vec![("save_button", "Save")], vec![("done", "Error")]],
        vec![(0, "Save", 1)],
    )
}

#[tokio::test]
async fn heal_proposes_applies_and_keeps_assertions() {
    let ws = Ws::new(true);
    let app = App::renamed();
    let healed = FLOW.replace("Save #", "Save note #");

    let (report, is_error) = ws
        .call(&app, "deja_heal", json!({"goal": "save a note"}))
        .await;
    assert!(!is_error, "{report}");
    assert_eq!(report["status"], "healed", "{report}");
    assert_eq!(report["applied"], Value::Null);
    assert_eq!(ws.read("flows/save.yaml"), FLOW);

    let weaker = healed.replace("Saved", "Save note");
    for (app, candidate, status) in [
        (App::renamed(), weaker.as_str(), "rejected"),
        (
            App::renamed(),
            "appId: com.other.app\n---\n- launchApp\n",
            "rejected",
        ),
        (broken(), healed.as_str(), "refused"),
    ] {
        let args = json!({"flow": "flows/save.yaml", "candidateYaml": candidate, "apply": true});
        let (report, is_error) = ws.call(&app, "deja_heal", args).await;
        assert!(!is_error, "{report}");
        assert_eq!(report["status"], status, "{report}");
        assert_eq!(ws.read("flows/save.yaml"), FLOW);
    }

    let args = json!({"goal": "save a note", "apply": true});
    let (report, _) = ws.call(&app, "deja_heal", args).await;
    assert_eq!(
        report["applied"]["writtenFiles"],
        json!(["flows/save.yaml"])
    );
    assert_eq!(ws.read("flows/save.yaml"), healed);
    let (result, _) = ws.call(&app, "deja_verify", json!({})).await;
    assert_eq!(result["receipt"]["allPassed"], true, "{result}");
    assert_eq!(result["receipt"]["healedCount"], 1);
}

#[tokio::test]
async fn heal_checks_its_arguments_and_paths() {
    let ws = Ws::new(false);
    for (args, code) in [
        (json!({}), "INVALID_INPUT"),
        (
            json!({"goal": "a", "flow": "flows/save.yaml"}),
            "INVALID_INPUT",
        ),
        (
            json!({"flow": "flows/save.yaml", "maxChangedSteps": 0}),
            "INVALID_INPUT",
        ),
        (
            json!({"flow": "flows/save.yaml", "device": "x"}),
            "INVALID_INPUT",
        ),
        (json!({"flow": "../save.yaml"}), "PATH_CONFINEMENT"),
        (json!({"flow": ".deja/flows/save.yaml"}), "PATH_CONFINEMENT"),
    ] {
        let (error, is_error) = ws.call(&working(), "deja_heal", args.clone()).await;
        assert!(is_error, "{args}: {error}");
        assert_eq!(error["code"], code, "{args}: {error}");
    }
}

#[tokio::test]
async fn fix_explains_a_failed_run() {
    let ws = Ws::new(true);
    let (error, is_error) = ws.call(&working(), "deja_fix", json!({})).await;
    assert!(is_error);
    assert_eq!(error["code"], "NO_FAILURE_EVIDENCE");

    let run = json!({"goal": "save a note", "verify": true});
    for (app, category, repairable) in [
        (App::renamed(), "selector-drift", true),
        (broken(), "product-assertion", false),
    ] {
        let _ = fs::remove_dir_all(ws.root.join(".deja/reports/failures"));
        let (result, _) = ws.call(&app, "deja_run", run.clone()).await;
        assert_eq!(result["passed"], false, "{result}");
        let (fix, is_error) = ws.call(&app, "deja_fix", json!({})).await;
        assert!(!is_error, "{fix}");
        let packet = &fix["packet"];
        assert_eq!(packet["schemaVersion"], 1);
        assert_eq!(packet["goal"], "save a note");
        assert_eq!(packet["category"], category, "{packet}");
        assert_eq!(packet["repairableFlow"], repairable);
        assert_eq!(
            packet["proposedPatch"].is_object() || packet["proposedPatch"].is_string(),
            repairable,
            "{packet}"
        );
        assert!(fix["markdown"].as_str().unwrap().contains("save a note"));

        let run = fs::read_dir(ws.root.join(".deja/reports/failures")).unwrap();
        let run = run
            .flatten()
            .next()
            .unwrap()
            .file_name()
            .into_string()
            .unwrap();
        let named = json!({"failure": format!(".deja/reports/failures/{run}")});
        assert_eq!(ws.call(&app, "deja_fix", named).await.0, fix);
    }
    for path in [
        "flows/save.yaml",
        ".deja/reports/failures",
        ".deja/reports/failures/../../../flows",
        "/etc/passwd",
    ] {
        let (error, is_error) = ws
            .call(&working(), "deja_fix", json!({"failure": path}))
            .await;
        assert!(
            is_error && error["code"] == "PATH_CONFINEMENT",
            "{path}: {error}"
        );
    }
}

#[tokio::test]
async fn verify_returns_and_saves_a_receipt() {
    let ws = Ws::new(true);
    let (result, is_error) = ws.call(&working(), "deja_verify", json!({})).await;
    assert!(!is_error, "{result}");
    let saved = VerificationReceipt::parse(&ws.read(".deja/receipts/latest.json")).unwrap();
    verify_receipt_digest(&saved).unwrap();
    assert_eq!(serde_json::to_value(&saved).unwrap(), result["receipt"]);
    assert!(saved.all_passed && saved.manifest_sha256.is_some());
    assert_eq!((saved.passed_count, saved.healed_count), (1, 0));
    assert!(result["markdown"].as_str().unwrap().contains("save a note"));

    let goals = json!({"goals": ["save a note", "delete a note"]});
    let (result, _) = ws.call(&working(), "deja_verify", goals).await;
    assert_eq!(result["receipt"]["failedCount"], 1, "{result}");
    let (result, _) = ws.call(&broken(), "deja_verify", json!({})).await;
    assert_eq!(result["receipt"]["allPassed"], false);
    assert_eq!(result["failures"][0]["goal"], "save a note");

    // A changed flow does not run, and the manifest keeps its hash.
    let manifest = ws.read("deja.walks.json");
    ws.write("flows/save.yaml", &FLOW.replace("# keep", "# changed"));
    let (result, _) = ws.call(&working(), "deja_verify", json!({})).await;
    assert_eq!(result["receipt"]["allPassed"], false, "{result}");
    assert_eq!(result["failures"][0]["outcome"], "flow-changed");
    assert_eq!(ws.read("deja.walks.json"), manifest);

    let plain = Ws::new(false);
    for args in [json!({}), json!({"goals": []}), json!({"goals": [1]})] {
        let (error, is_error) = plain.call(&working(), "deja_verify", args).await;
        assert!(is_error && error["code"] == "INVALID_INPUT", "{error}");
    }
}

#[tokio::test]
async fn verify_without_a_manifest_uses_remembered_flows() {
    let ws = Ws::new(false);
    let args = json!({"goal": "save a note", "flow": "flows/save.yaml"});
    let (result, _) = ws.call(&working(), "deja_remember", args).await;
    assert_eq!(result["passed"], true, "{result}");
    let goals = json!({"goals": ["save a note"]});
    let (result, _) = ws.call(&working(), "deja_verify", goals.clone()).await;
    assert_eq!(result["receipt"]["allPassed"], true, "{result}");

    let heal = json!({"goal": "save a note", "apply": true});
    let (report, _) = ws.call(&App::renamed(), "deja_heal", heal).await;
    assert_eq!(report["applied"]["recorded"], true, "{report}");
    let (result, _) = ws.call(&App::renamed(), "deja_verify", goals).await;
    assert_eq!(result["receipt"]["healedCount"], 1, "{result}");
}

#[tokio::test]
async fn verify_of_an_older_build_keeps_a_later_repair() {
    let ws = Ws::new(false);
    let args = json!({"goal": "save a note", "flow": "flows/save.yaml"});
    let (result, _) = ws.call(&working(), "deja_remember", args).await;
    assert_eq!(result["passed"], true, "{result}");
    ws.write("app.bin", "build two");
    let heal = json!({"goal": "save a note", "apply": true});
    let (report, _) = ws.call(&App::renamed(), "deja_heal", heal).await;
    assert_eq!(report["applied"]["recorded"], true, "{report}");

    let remembered = || async {
        let (list, _) = ws.call(&working(), "deja_list", json!({})).await;
        let walk = list["walks"][0].clone();
        let flow = walk["flowPath"].as_str().unwrap().to_string();
        assert!(ws.read(&flow).contains("Save note"), "{walk}");
        [
            walk["flowPath"].clone(),
            walk["flowSha256"].clone(),
            walk["repairHistory"].clone(),
        ]
    };
    let repaired = remembered().await;
    // This build was validated with the flow from before the repair.
    ws.write("app.bin", "build one");
    for (app, passes) in [
        (App::renamed(), true),
        (working(), false),
        (App::renamed(), true),
    ] {
        let goals = json!({"goals": ["save a note"]});
        let (result, _) = ws.call(&app, "deja_verify", goals).await;
        assert_eq!(result["receipt"]["allPassed"], passes, "{result}");
        assert_eq!(result["receipt"]["goals"][0]["healed"], true, "{result}");
        assert_eq!(remembered().await, repaired);
    }
}

#[tokio::test]
async fn evidence_hides_secret_flow_variables_that_the_screen_shows() {
    fn files(dir: &Path, found: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(dir).unwrap().flatten() {
            if entry.file_type().unwrap().is_dir() {
                files(&entry.path(), found);
            } else {
                found.push(entry.path());
            }
        }
    }
    let ws = Ws::new(true);
    let app = App::new(vec![vec![("typed", "hunter2hunter2")]], vec![]);
    let run = json!({"goal": "save a note", "verify": true});
    let (result, _) = ws.call(&app, "deja_run", run).await;
    assert_eq!(result["passed"], false, "{result}");
    let mut saved = Vec::new();
    files(&ws.root.join(".deja/reports"), &mut saved);
    let is_hierarchy = |path: &PathBuf| path.to_string_lossy().ends_with("-hierarchy.json");
    assert!(saved.iter().any(is_hierarchy), "{saved:?}");
    for path in saved {
        let text = fs::read_to_string(&path).unwrap();
        assert!(!text.contains("hunter2"), "{}: {text}", path.display());
    }
}

#[tokio::test]
async fn fix_names_the_goal_of_a_flow_in_a_store_of_its_own() {
    let mut ws = Ws::new(false);
    ws.store = Some("ci");
    let args = json!({"goal": "save a note", "flow": "flows/save.yaml"});
    let (result, _) = ws.call(&working(), "deja_remember", args).await;
    assert_eq!(result["passed"], true, "{result}");
    let run = json!({"goal": "save a note"});
    let (result, _) = ws.call(&App::renamed(), "deja_run", run).await;
    assert_eq!(result["passed"], false, "{result}");
    let report = result["reportPath"].as_str().unwrap();
    assert!(report.starts_with(".deja/reports/stores/ci/"), "{report}");

    let (fix, is_error) = ws.call(&working(), "deja_fix", json!({})).await;
    assert!(!is_error, "{fix}");
    assert_eq!(fix["packet"]["goal"], "save a note");
    let next = fix["packet"]["recommendedCommand"].as_str().unwrap();
    assert!(next.contains("save a note"), "{next}");
    assert!(!next.contains(".deja/"), "{next}");
}

#[tokio::test]
async fn heal_hides_the_secrets_of_the_flow_but_not_the_words_of_the_report() {
    let mut ws = Ws::new(false);
    ws.forbidden = &["healed", "selector"];
    let flow = "appId: com.example.notes
env:
  PIN_PASSWORD: flow-literal
---
- launchApp
- inputText: flow-literal
- tapOn: Save
- assertVisible: Saved
";
    ws.write("flows/save.yaml", flow);
    let args = json!({ "flow": "flows/save.yaml", "apply": true });
    let (report, is_error) = ws.call(&App::renamed(), "deja_heal", args).await;
    assert!(!is_error, "{report}");
    assert_eq!(report["status"], "healed", "{report}");
    assert_eq!(report["category"], "selector", "{report}");
    assert!(!report.to_string().contains("flow-literal"), "{report}");
    let patch = ws.read(report["applied"]["patchPath"].as_str().unwrap());
    assert!(patch.contains("Save note"), "{patch}");
    assert!(!patch.contains("flow-literal"), "{patch}");
}

/// The keys of a JSON value, with the path to each.
fn keys_of(value: &Value, path: &str, keys: &mut BTreeSet<String>) {
    match value {
        Value::Object(map) => {
            for (key, value) in map {
                let path = format!("{path}/{key}");
                keys_of(value, &path, keys);
                keys.insert(path);
            }
        }
        Value::Array(items) => items.iter().for_each(|item| keys_of(item, path, keys)),
        _ => {}
    }
}

#[tokio::test]
async fn heal_keeps_its_keys_if_a_secret_is_equal_to_one() {
    const KEYS: &[&str] = &[
        "schemaVersion",
        "status",
        "category",
        "detail",
        "source",
        "confidence",
        "replacements",
        "changedSteps",
        "assertionsSha256",
        "closureSha256",
        "verification",
        "cleanState",
        "durationMs",
        "assertionsExecuted",
        "modelCalls",
        "flowPath",
        "applied",
        "attemptId",
        "patchPath",
        "writtenFiles",
        "recorded",
        "affectedFiles",
        "contents",
        "autoCommit",
        "uniqueText",
        "before",
        "after",
    ];
    let mut shapes = Vec::new();
    for (secret, forbidden) in [("flow-literal", &[][..]), ("verification", KEYS)] {
        let mut ws = Ws::new(false);
        ws.forbidden = forbidden;
        ws.write(
            "flows/save.yaml",
            &format!(
                "appId: com.example.notes\nenv:\n  PIN_PASSWORD: {secret}\n---\n- launchApp\n\
                 - inputText: {secret}\n- tapOn: Save\n- assertVisible: Saved\n"
            ),
        );
        let args = json!({ "flow": "flows/save.yaml", "apply": true });
        let (report, is_error) = ws.call(&App::renamed(), "deja_heal", args).await;
        assert!(!is_error, "{report}");
        assert_eq!(report["status"], "healed", "{report}");
        assert_eq!(report["verification"]["passed"], true, "{report}");
        assert!(report["verification"]["cleanState"].is_string(), "{report}");
        let diff = report["diff"]["contents"].as_str().unwrap();
        assert!(!diff.contains(secret), "{report}");
        let mut keys = BTreeSet::new();
        keys_of(&report, "", &mut keys);
        for key in KEYS {
            assert!(
                keys.iter().any(|path| path.ends_with(&format!("/{key}"))),
                "{key}: {report}"
            );
        }
        shapes.push(keys);
    }
    assert_eq!(shapes[0], shapes[1]);
}

#[tokio::test]
async fn verify_never_deletes_a_file_that_is_not_a_receipt() {
    let ws = Ws::new(true);
    for text in ["my notes", "{\"kind\": \"something else\"}"] {
        ws.write(".deja/receipts/latest.json", text);
        let (error, is_error) = ws.call(&working(), "deja_verify", json!({})).await;
        assert!(is_error && error["code"] == "OUTPUT_ERROR", "{error}");
        assert_eq!(ws.read(".deja/receipts/latest.json"), text);
    }
    // An old receipt may be replaced, also one that is damaged.
    ws.write(".deja/receipts/latest.json", "{\"receiptSha256\": \"x\"}");
    let (result, is_error) = ws.call(&working(), "deja_verify", json!({})).await;
    assert!(!is_error, "{result}");
    VerificationReceipt::parse(&ws.read(".deja/receipts/latest.json")).unwrap();
}

#[tokio::test]
async fn heal_refuses_only_the_forbidden_values_that_a_candidate_adds() {
    let mut ws = Ws::new(false);
    ws.forbidden = &["first-value", "second-value"];
    let flow = |typed: &str, tap: &str| {
        FLOW.replace("Save #", &format!("{tap} #"))
            .replace("- launchApp", &format!("- launchApp\n- inputText: {typed}"))
    };
    ws.write("flows/save.yaml", &flow("first-value", "Save"));
    let again = "- inputText: first-value\n- assertVisible";
    let twice = flow("first-value", "Save note").replace("- assertVisible", again);
    for (candidate, status) in [
        (flow("second-value", "Save note"), "rejected"),
        (twice, "rejected"),
        (flow("first-value", "Save note"), "healed"),
    ] {
        let args = json!({ "flow": "flows/save.yaml", "candidateYaml": candidate });
        let (report, is_error) = ws.call(&App::renamed(), "deja_heal", args).await;
        assert!(!is_error, "{report}");
        assert_eq!(report["status"], status, "{report}");
        for value in ws.forbidden {
            assert!(!report.to_string().contains(value), "{report}");
        }
    }
}
