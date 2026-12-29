//! `deja heal`, `deja fix`, `deja verify` and `deja test --heal` against a simulated app.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use deja_cli::driver_factory::{
    DoctorCheck, DoctorProbeRequest, DoctorProbes, DriverContext, DriverFactory,
    DriverFactoryError, FactoryFuture,
};
use deja_cli::output::OutputSink;
use deja_cli::{CliDeps, run_cli_from_args};
use deja_core::{CrashSignalSource, VerificationReceipt, verify_receipt_digest};
use deja_flow::{CancellationToken, DriverCrashSignal, PlatformDriver};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[path = "../../deja-explore/tests/support/mod.rs"]
mod support;

use support::{APP, App, SavedStates};

const UDID: &str = "11111111-2222-3333-4444-555555555555";
const FLOW: &str =
    "appId: com.example.notes\n---\n- launchApp\n- tapOn: Save # keep\n- assertVisible: Saved\n";

struct Factory(App);

impl DriverFactory for Factory {
    fn resolve_runtime<'a>(
        &'a self,
        _: &'a DriverContext,
        _: &'a CancellationToken,
    ) -> FactoryFuture<'a, Result<Option<String>, DriverFactoryError>> {
        Box::pin(async { Ok(Some("iOS 26.0".to_string())) })
    }
    fn create<'a>(
        &'a self,
        _: &'a DriverContext,
        _: &'a CancellationToken,
    ) -> FactoryFuture<'a, Result<Box<dyn PlatformDriver>, DriverFactoryError>> {
        Box::pin(async { Ok(Box::new(self.0.clone()) as Box<dyn PlatformDriver>) })
    }
    fn install_app<'a>(
        &'a self,
        _: &'a DriverContext,
        _: &'a CancellationToken,
    ) -> FactoryFuture<'a, Result<(), DriverFactoryError>> {
        Box::pin(async { Ok(()) })
    }
}

struct NoProbes;

impl DoctorProbes for NoProbes {
    fn probe<'a>(&'a self, _: &'a DoctorProbeRequest) -> FactoryFuture<'a, Vec<DoctorCheck>> {
        Box::pin(async { Vec::new() })
    }
}

struct Ws(PathBuf);

impl Ws {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("deja-cli-heal-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let ws = Self(fs::canonicalize(root).unwrap());
        ws.write("app.bin", "build one");
        ws.write("flows/save.yaml", FLOW);
        ws.config(json!({}));
        ws
    }

    /// Also pins `flows/save.yaml` as the goal "save a note".
    fn with_manifest() -> Self {
        let ws = Self::new();
        ws.config(json!({"manifest": "deja.walks.json", "adapter": "ios-native"}));
        ws.pin(&[("save a note", "flows/save.yaml")]);
        ws
    }

    fn config(&self, extra: Value) {
        let mut config = json!({
            "appId": APP, "platform": "ios", "buildPath": "app.bin", "device": UDID,
            "timeoutMs": 20000, "verificationTimeoutMs": 20000,
        });
        for (key, value) in extra.as_object().unwrap() {
            config[key] = value.clone();
        }
        self.write("deja.config.json", &config.to_string());
    }

    fn pin(&self, walks: &[(&str, &str)]) {
        let walks: Vec<Value> = walks
            .iter()
            .map(|(goal, flow)| {
                let closure = deja_core::collect_flow_closure(&self.0, Path::new(flow)).unwrap();
                json!({
                    "goal": goal, "appId": APP, "platform": "ios", "adapter": "ios-native",
                    "flow": flow, "closureSha256": closure.sha256,
                    "assertionsSha256": deja_core::assertions_sha256(&closure).unwrap(),
                })
            })
            .collect();
        let manifest = json!({"manifestVersion": 1, "hashVersion": 1, "walks": walks});
        self.write("deja.walks.json", &manifest.to_string());
    }

    fn write(&self, path: &str, contents: &str) {
        let path = self.0.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }

    fn read(&self, path: &str) -> String {
        fs::read_to_string(self.0.join(path)).unwrap()
    }

    async fn deja(&self, app: &App, args: &[&str]) -> Ran {
        self.deja_with(app, &[], args).await
    }

    async fn deja_with(&self, app: &App, env: &[(&str, &str)], args: &[&str]) -> Ran {
        let (output, captured) = OutputSink::captured();
        // The screen of the simulated app never changes by itself.
        let fail_fast = ("DEJA_ACTION_FAIL_FAST_MIN_WAIT_MS", "0");
        let deps = CliDeps {
            cwd: self.0.clone(),
            env: env
                .iter()
                .chain([&fail_fast])
                .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
                .collect(),
            home_dir: None,
            output,
            driver_factory: Arc::new(Factory(app.clone())),
            doctor_probes: Arc::new(NoProbes),
            cancel: CancellationToken::new(),
            cancel_signal: Arc::new(AtomicU8::new(0)),
            net: None,
        };
        let args = ["deja"].iter().chain(args).map(|arg| (*arg).to_string());
        let code = run_cli_from_args(args.collect::<Vec<_>>(), &deps).await;
        let captured = captured.lock().unwrap();
        let ran = Ran {
            code,
            out: captured.stdout.clone(),
            err: captured.stderr.clone(),
        };
        let root = self.0.to_string_lossy();
        assert!(!ran.out.contains(&*root), "leaked the path: {}", ran.out);
        assert!(!ran.err.contains(&*root), "leaked the path: {}", ran.err);
        ran
    }
}

impl Drop for Ws {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug)]
struct Ran {
    code: u8,
    out: String,
    err: String,
}

impl Ran {
    fn json(&self) -> Value {
        serde_json::from_str(&self.out).unwrap_or_else(|err| panic!("{err}: {self:?}"))
    }
}

/// The app for which `FLOW` was written.
fn working() -> App {
    App::new(
        vec![vec![("save_button", "Save")], vec![("done", "Saved")]],
        vec![(0, "Save", 1)],
    )
}

fn crashing() -> App {
    let mut app = App::renamed();
    app.crash = Some(DriverCrashSignal {
        source: CrashSignalSource::CrashReport,
        report_file: Some("Notes.ips".to_string()),
        process: Some("Notes".to_string()),
        detail: None,
    });
    app
}

/// "Save" works, but the app no longer says "Saved".
fn broken() -> App {
    App::new(
        vec![vec![("save_button", "Save")], vec![("done", "Error")]],
        vec![(0, "Save", 1)],
    )
}

#[tokio::test]
async fn heal_proposes_and_then_applies_a_repair_of_a_file() {
    let ws = Ws::new();
    let app = App::renamed();
    let healed = FLOW.replace("Save #", "Save note #");

    let shown = ws.deja(&app, &["heal", "flows/save.yaml", "--json"]).await;
    assert_eq!(shown.code, 0, "{shown:?}");
    let report = shown.json();
    assert_eq!(report["status"], "healed");
    assert_eq!(report["source"], "heuristic");
    assert_eq!(report["flowPath"], "flows/save.yaml");
    assert_eq!(report["applied"], Value::Null);
    assert_eq!(report["diff"]["autoCommit"], false);
    let diff = report["diff"]["contents"].as_str().unwrap();
    assert!(diff.contains("-- tapOn: Save # keep"), "{diff}");
    assert_eq!(
        ws.read("flows/save.yaml"),
        FLOW,
        "a proposal writes nothing"
    );
    let text = ws.deja(&app, &["heal", "flows/save.yaml"]).await;
    assert!(text.out.contains("Nothing was written"), "{text:?}");
    assert!(text.out.contains("+- tapOn: Save note # keep"), "{text:?}");

    let applied = ws
        .deja(&app, &["heal", "flows/save.yaml", "--apply", "--json"])
        .await;
    assert_eq!(applied.code, 0, "{applied:?}");
    let report = applied.json();
    assert_eq!(
        report["applied"]["writtenFiles"],
        json!(["flows/save.yaml"])
    );
    assert_eq!(ws.read("flows/save.yaml"), healed);
    assert!(
        ws.0.join(report["applied"]["patchPath"].as_str().unwrap())
            .is_file()
    );

    let again = ws.deja(&app, &["heal", "flows/save.yaml", "--json"]).await;
    assert_eq!(
        (again.code, again.json()["status"].clone()),
        (0, json!("not-needed"))
    );
}

#[tokio::test]
async fn heal_of_a_goal_updates_the_flow_and_its_manifest_entry() {
    let ws = Ws::with_manifest();
    let before: Value = serde_json::from_str(&ws.read("deja.walks.json")).unwrap();
    let ran = ws
        .deja(
            &App::renamed(),
            &["heal", "save", "a", "note", "--apply", "--json"],
        )
        .await;
    assert_eq!(ran.code, 0, "{ran:?}");
    assert_eq!(ran.json()["goal"], "save a note");
    let after: Value = serde_json::from_str(&ws.read("deja.walks.json")).unwrap();
    let (before, after) = (&before["walks"][0], &after["walks"][0]);
    assert_ne!(before["closureSha256"], after["closureSha256"]);
    assert_eq!(before["assertionsSha256"], after["assertionsSha256"]);

    let unknown = ws.deja(&App::renamed(), &["heal", "delete a note"]).await;
    assert_ne!(unknown.code, 0, "{unknown:?}");
}

#[tokio::test]
async fn heal_never_shows_or_saves_secret_variables() {
    // Close enough to the repaired step to be in the diff.
    let flow = "appId: com.example.notes
env:
  PIN_PASSWORD: flow-literal
---
- launchApp
- inputText: config-literal
- inputText: flow-literal
- tapOn: Save # cli-literal
- assertVisible: Saved
";
    let ws = Ws::new();
    ws.write("flows/save.yaml", flow);
    ws.config(json!({
        "manifest": "deja.walks.json", "adapter": "ios-native",
        "env": {"PASSWORD": "config-literal"},
    }));
    ws.pin(&[("save a note", "flows/save.yaml")]);

    let secrets = ["config-literal", "flow-literal", "cli-literal"];
    for target in ["save a note", "flows/save.yaml"] {
        for format in [&["--json"][..], &[]] {
            // `-e` replaces the configured value, which the flow still holds.
            let env = ["-e", "PASSWORD=cli-literal"];
            let args = [&["heal", target][..], &env, format].concat();
            let ran = ws.deja(&App::renamed(), &args).await;
            assert_eq!(ran.code, 0, "{ran:?}");
            assert!(ran.out.contains("tapOn: Save note"), "{ran:?}");
            for secret in secrets {
                assert!(
                    !ran.out.contains(secret),
                    "{args:?} shows {secret}: {ran:?}"
                );
                assert!(
                    !ran.err.contains(secret),
                    "{args:?} shows {secret}: {ran:?}"
                );
            }
        }
    }

    // A run with `-e` cannot change a goal, so this one hides only what the files set.
    let args = ["heal", "save a note", "--apply", "--json"];
    let ran = ws.deja(&App::renamed(), &args).await;
    assert_eq!(ran.code, 0, "{ran:?}");
    let applied = ran.json()["applied"].clone();
    let patch = ws.read(applied["patchPath"].as_str().unwrap());
    assert!(patch.contains("tapOn: Save note"), "{patch}");
    for secret in &secrets[..2] {
        assert!(!ran.out.contains(secret), "{ran:?}");
        assert!(!patch.contains(secret), "{patch}");
    }
    let healed = flow.replace("Save #", "Save note #");
    assert_eq!(
        ws.read("flows/save.yaml"),
        healed,
        "the flow keeps its text"
    );
}

#[tokio::test]
async fn heal_refuses_changed_checks_product_failures_and_crashes() {
    let ws = Ws::new();
    ws.write("weaker.yaml", &FLOW.replace("Saved", "Save note"));
    ws.write("good.yaml", &FLOW.replace("Save #", "Save note #"));
    ws.write(
        "script.yaml",
        &FLOW.replace("- launchApp", "- launchApp\n- evalScript: ${1}"),
    );
    let heal = |app: App, candidate: &'static str| {
        let ws = &ws;
        async move {
            let args = [
                "heal",
                "flows/save.yaml",
                "--apply",
                "--json",
                "--candidate",
                candidate,
            ];
            let ran = ws.deja(&app, &args).await;
            assert_eq!(ws.read("flows/save.yaml"), FLOW, "{candidate}");
            (ran.code, ran.json()["status"].as_str().unwrap().to_string())
        }
    };
    let expect = |status: &str| (1, status.to_string());
    assert_eq!(
        heal(App::renamed(), "weaker.yaml").await,
        expect("rejected")
    );
    assert_eq!(
        heal(App::renamed(), "script.yaml").await,
        expect("rejected")
    );
    assert_eq!(heal(broken(), "good.yaml").await, expect("refused"));
    assert_eq!(heal(crashing(), "good.yaml").await, expect("refused"));

    for args in [
        &["heal", "flows/save.yaml", "--candidate", "missing.yaml"][..],
        &["heal", "flows/save.yaml", "--max-changed-steps", "0"],
        &["heal"],
    ] {
        let ran = ws.deja(&App::renamed(), args).await;
        assert_eq!(ran.code, 2, "{args:?}: {ran:?}");
    }
}

#[tokio::test]
async fn fix_explains_the_latest_failure() {
    let ws = Ws::new();
    let none = ws.deja(&App::renamed(), &["fix"]).await;
    assert_eq!(none.code, 2, "{none:?}");

    assert_ne!(
        ws.deja(&App::renamed(), &["test", "flows/save.yaml"])
            .await
            .code,
        0
    );
    let ran = ws.deja(&App::renamed(), &["fix", "--json"]).await;
    assert_eq!(ran.code, 0, "{ran:?}");
    let packet = ran.json();
    assert_eq!(packet["schemaVersion"], 1);
    assert_eq!(packet["category"], "selector-drift");
    assert_eq!(packet["repairableFlow"], true);
    assert_eq!(packet["flowPath"], "flows/save.yaml");
    let patch = packet["proposedPatch"].to_string();
    assert!(patch.contains("Save note"), "{packet}");
    let text = ws.deja(&App::renamed(), &["fix"]).await;
    assert!(
        text.out.contains("deja heal --apply flows/save.yaml"),
        "{text:?}"
    );
    assert_eq!(ws.read("flows/save.yaml"), FLOW);

    for (app, category) in [(broken(), "product-assertion"), (crashing(), "app-crash")] {
        let _ = fs::remove_dir_all(ws.0.join(".deja/reports/failures"));
        assert_ne!(ws.deja(&app, &["test", "flows/save.yaml"]).await.code, 0);
        let packet = ws.deja(&app, &["fix", "--json"]).await.json();
        assert_eq!(packet["category"], category);
        assert_eq!(packet["repairableFlow"], false);
        assert!(
            packet.get("proposedPatch").is_none_or(Value::is_null),
            "{packet}"
        );
    }
}

#[tokio::test]
async fn verify_writes_a_receipt_that_check_accepts_until_something_changes() {
    let ws = Ws::with_manifest();
    let ran = ws
        .deja(
            &working(),
            &["verify", "--markdown", "receipt.md", "--json"],
        )
        .await;
    assert_eq!(ran.code, 0, "{ran:?}");
    let text = ws.read(".deja/receipts/latest.json");
    assert_eq!(ran.out, text);
    let receipt = VerificationReceipt::parse(&text).unwrap();
    verify_receipt_digest(&receipt).unwrap();
    assert!(receipt.all_passed);
    assert_eq!(
        (
            receipt.passed_count,
            receipt.failed_count,
            receipt.healed_count
        ),
        (1, 0, 0)
    );
    assert_eq!(receipt.runtime.as_deref(), Some("iOS 26.0"));
    assert!(receipt.manifest_sha256.is_some());
    assert!(ws.read("receipt.md").contains("save a note"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::metadata(ws.0.join(".deja/receipts/latest.json")).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }

    let check = ["verify", "--check", ".deja/receipts/latest.json", "--json"];
    let ok = ws.deja(&working(), &check).await;
    assert_eq!(
        (ok.code, ok.json()["valid"].clone()),
        (0, json!(true)),
        "{ok:?}"
    );

    ws.write("goals.txt", "save a note\ndelete a note\n");
    let mut with_goals = check.to_vec();
    with_goals.extend(["--goals", "goals.txt"]);
    let missing = ws.deja(&working(), &with_goals).await;
    assert_eq!(missing.code, 10, "{missing:?}");

    ws.write(
        "forged.json",
        &text.replace("\"attempts\": 1", "\"attempts\": 2"),
    );
    let forged = ws
        .deja(&working(), &["verify", "--check", "forged.json"])
        .await;
    assert_eq!(forged.code, 10, "{forged:?}");
    ws.write("forged.json", "{}");
    let malformed = ws
        .deja(&working(), &["verify", "--check", "forged.json"])
        .await;
    assert_eq!(malformed.code, 10, "{malformed:?}");

    ws.write("flows/save.yaml", &FLOW.replace("Saved", "Save"));
    let drifted = ws.deja(&working(), &check).await;
    assert_eq!(drifted.code, 10, "{drifted:?}");
    assert_eq!(drifted.json()["valid"], false);
    // A drifted flow does not run, and leaves a receipt that says so.
    let rerun = ws.deja(&working(), &["verify", "--json"]).await;
    assert_eq!(
        (rerun.code, rerun.json()["allPassed"].clone()),
        (10, json!(false))
    );
}

#[tokio::test]
async fn verify_records_the_browser_on_web() {
    const URL: &str = "http://127.0.0.1:4174";
    let ws = Ws::new();
    ws.write("flows/save.yaml", &FLOW.replace(APP, URL));
    ws.config(json!({
        "appId": URL, "platform": "web", "adapter": "maestro-web@2.12.0",
        "browser": "chromium", "device": "chromium", "manifest": "deja.walks.json",
    }));
    ws.pin(&[("save a note", "flows/save.yaml")]);
    let mut manifest: Value = serde_json::from_str(&ws.read("deja.walks.json")).unwrap();
    for (key, value) in [
        ("appId", URL),
        ("platform", "web"),
        ("adapter", "maestro-web@2.12.0"),
        ("browser", "chromium"),
    ] {
        manifest["walks"][0][key] = value.into();
    }
    ws.write("deja.walks.json", &manifest.to_string());

    let ran = ws.deja(&working(), &["verify", "--json"]).await;
    assert_eq!(ran.code, 0, "{ran:?}");
    assert_eq!(ran.json()["browser"], "chromium");
    let check = ["verify", "--check", ".deja/receipts/latest.json", "--json"];
    assert_eq!(ws.deja(&working(), &check).await.code, 0);

    // Correctly sealed, but for another browser.
    let mut firefox = VerificationReceipt::parse(&ran.out).unwrap();
    firefox.browser = Some("firefox".to_string());
    firefox.receipt_sha256 = deja_core::compute_receipt_sha256(&firefox).unwrap();
    ws.write(
        ".deja/receipts/latest.json",
        &serde_json::to_string(&firefox).unwrap(),
    );
    let refused = ws.deja(&working(), &check).await;
    assert_eq!(refused.code, 10, "{refused:?}");
    assert_eq!(
        refused.json()["problems"],
        json!(["the receipt is for browser firefox, not chromium"])
    );
}

#[tokio::test]
async fn verify_fails_closed() {
    let ws = Ws::with_manifest();
    ws.write("notes.txt", "mine");
    assert_eq!(ws.deja(&working(), &["verify"]).await.code, 0);
    let failed = ws.deja(&broken(), &["verify", "--json"]).await;
    assert_eq!(failed.code, 10, "{failed:?}");
    let receipt = failed.json();
    assert_eq!(
        (receipt["failedCount"].clone(), receipt["allPassed"].clone()),
        (json!(1), json!(false))
    );
    let check = ["verify", "--check", ".deja/receipts/latest.json"];
    assert_eq!(ws.deja(&working(), &check).await.code, 10);

    for args in [
        &["verify", "--installed-app"][..],
        &["verify", "--out", "../receipt.json"],
        &["verify", "--out", "notes.txt"],
        &["verify", "--out", "deja.walks.json"],
        &["verify", "--goals", "missing.txt"],
        &["verify", "--goals", "goals.txt", "--all"],
    ] {
        let ran = ws.deja(&working(), args).await;
        assert_eq!(ran.code, 2, "{args:?}: {ran:?}");
    }
    assert_eq!(ws.read("notes.txt"), "mine");

    // A receipt from before must not survive a run that could not start.
    ws.write("empty.txt", "");
    assert_eq!(ws.deja(&working(), &["verify"]).await.code, 0);
    assert_ne!(
        ws.deja(&working(), &["verify", "--goals", "empty.txt"])
            .await
            .code,
        0
    );
    assert!(!ws.0.join(".deja/receipts/latest.json").exists());

    let plain = Ws::new();
    assert_eq!(plain.deja(&working(), &["verify"]).await.code, 2);
}

#[tokio::test]
async fn verify_without_a_manifest_uses_remembered_flows_and_marks_healed_ones() {
    let ws = Ws::new();
    let remembered = ws
        .deja(
            &working(),
            &["remember", "save", "a", "note", "--flow", "flows/save.yaml"],
        )
        .await;
    assert_eq!(remembered.code, 0, "{remembered:?}");
    ws.write("goals.txt", "save a note\n");
    let verify = ["verify", "--goals", "goals.txt", "--json"];
    let ran = ws.deja(&working(), &verify).await;
    assert_eq!(ran.code, 0, "{ran:?}");
    assert_eq!(ran.json()["healedCount"], 0);

    let healed = ws
        .deja(
            &App::renamed(),
            &["heal", "save a note", "--apply", "--json"],
        )
        .await;
    assert_eq!(healed.code, 0, "{healed:?}");
    let ran = ws.deja(&App::renamed(), &verify).await;
    assert_eq!(ran.code, 0, "{ran:?}");
    assert_eq!(ran.json()["healedCount"], 1);
    assert_eq!(ran.json()["goals"][0]["healed"], true);
    let check = ["verify", "--check", ".deja/receipts/latest.json"];
    assert_eq!(ws.deja(&working(), &check).await.code, 0);

    ws.write("goals.txt", "save a note\nnever seen\n");
    let ran = ws.deja(&App::renamed(), &verify).await;
    assert_eq!(
        (ran.code, ran.json()["failedCount"].clone()),
        (10, json!(1))
    );
}

#[tokio::test]
async fn verify_of_an_older_build_keeps_a_later_repair() {
    let ws = Ws::new();
    let remember = ["remember", "save a note", "--flow", "flows/save.yaml"];
    assert_eq!(ws.deja(&working(), &remember).await.code, 0);
    ws.write("app.bin", "build two");
    let heal = ["heal", "save a note", "--apply", "--json"];
    let healed = ws.deja(&App::renamed(), &heal).await;
    assert_eq!(healed.code, 0, "{healed:?}");

    let remembered = || async {
        let ran = ws.deja(&working(), &["list", "--json"]).await;
        let walk = ran.json()["walks"][0].clone();
        assert!(walk["flowSha256"].is_string(), "{walk}");
        let flow = walk["flowPath"].as_str().unwrap().to_string();
        assert!(ws.read(&flow).contains("Save note"), "{walk}");
        [
            walk["flowPath"].clone(),
            walk["flowSha256"].clone(),
            walk["subflowFiles"].clone(),
            walk["repairHistory"].clone(),
        ]
    };
    let repaired = remembered().await;
    // This build was validated with the flow from before the repair.
    ws.write("app.bin", "build one");
    ws.write("goals.txt", "save a note\n");
    let verify = ["verify", "--goals", "goals.txt", "--json"];
    for (app, passes) in [
        (App::renamed(), true),
        (working(), false),
        (App::renamed(), true),
    ] {
        let ran = ws.deja(&app, &verify).await;
        assert_eq!(ran.code == 0, passes, "{ran:?}");
        assert_eq!(ran.json()["goals"][0]["healed"], true, "{ran:?}");
        assert_eq!(remembered().await, repaired);
    }
    let check = ["verify", "--check", ".deja/receipts/latest.json"];
    let checked = ws.deja(&working(), &check).await;
    assert_eq!(checked.code, 0, "{checked:?}");
}

#[tokio::test]
async fn verify_never_uses_checkpoints() {
    let ws = Ws::new();
    ws.write(
        "flows/start.yaml",
        "appId: com.example.notes\n---\n- launchApp:\n    clearState: true\n    clearKeychain: true\n",
    );
    ws.write(
        "flows/save.yaml",
        &FLOW.replace("- launchApp", "- runFlow: start.yaml"),
    );
    ws.config(json!({"manifest": "deja.walks.json", "adapter": "ios-native"}));
    ws.pin(&[("save a note", "flows/save.yaml")]);
    ws.write("goals.txt", "save a note\n");
    let home = ws.0.join("deja-home");
    let env = [
        ("DEJA_CHECKPOINTS", "1"),
        ("DEJA_HOME", home.to_str().unwrap()),
    ];

    let app = working();
    let verified = ws.deja_with(&app, &env, &["verify"]).await;
    assert_eq!(verified.code, 0, "{verified:?}");
    assert_eq!(app.count("checkpoint"), 0);
    // The same flow and environment would use one anywhere else.
    let run = ws
        .deja_with(&app, &env, &["run", "--goals", "goals.txt"])
        .await;
    assert_eq!(run.code, 0, "{run:?}");
    assert!(app.count("checkpoint") > 0, "{run:?}");
}

/// `flows/save.yaml` starts with a prefix that can be checkpointed, pinned and verified as "save a note".
async fn checkpoint_ws() -> (Ws, String) {
    let ws = Ws::new();
    ws.write(
        "flows/start.yaml",
        "appId: com.example.notes\n---\n- launchApp:\n    clearState: true\n    clearKeychain: true\n",
    );
    ws.write(
        "flows/save.yaml",
        &FLOW.replace("- launchApp", "- runFlow: start.yaml"),
    );
    ws.config(json!({"manifest": "deja.walks.json", "adapter": "ios-native"}));
    ws.pin(&[("save a note", "flows/save.yaml")]);
    let verified = ws
        .deja(&working(), &["run", "save a note", "--verify"])
        .await;
    assert_eq!(verified.code, 0, "{verified:?}");
    let home = ws.0.join("deja-home").to_str().unwrap().to_string();
    (ws, home)
}

fn with_saved_states(saved_states: SavedStates) -> App {
    let mut app = working();
    app.saved_states = Some(saved_states);
    app
}

fn stale() -> App {
    with_saved_states(SavedStates {
        are_stale: true,
        ..SavedStates::default()
    })
}

#[tokio::test]
async fn reports_say_how_a_run_used_checkpoints() {
    let (ws, home) = checkpoint_ws().await;
    let env = [("DEJA_HOME", home.as_str())];
    let app = with_saved_states(SavedStates::default());

    let off = ws
        .deja_with(&app, &env, &["run", "save a note", "--json"])
        .await;
    assert_eq!(off.code, 0, "{off:?}");
    assert!(!off.out.contains("checkpoint"), "{off:?}");

    let on = ["run", "save a note", "--checkpoints", "--json"];
    for status in ["created", "hit"] {
        let ran = ws.deja_with(&app, &env, &on).await;
        assert_eq!(ran.code, 0, "{ran:?}");
        assert_eq!(ran.json()["checkpoint"], json!({"status": status}));
        assert_eq!(ran.json().get("attempts"), None);
    }

    // The steps after a hit run once, and their failure ends the run.
    let app = stale();
    let ran = ws.deja_with(&app, &env, &on).await;
    assert_eq!(ran.code, 1, "{ran:?}");
    assert_eq!(ran.json()["checkpoint"]["status"], "hit");
    assert_eq!(ran.json()["checkpoint"]["invalidated"], true);
    assert_eq!((app.count("launch"), app.count("tap")), (1, 1));

    // A goal whose latest run failed has to be verified again.
    let verify = ["run", "save a note", "--verify"];
    assert_eq!(ws.deja_with(&working(), &env, &verify).await.code, 0);
    let ran = ws
        .deja_with(&app, &env, &["run", "save a note", "--checkpoints"])
        .await;
    assert_eq!(ran.code, 1, "{ran:?}");
    assert!(
        ran.err
            .contains("Checkpoint created (invalidated after failure): "),
        "{ran:?}"
    );
}

#[tokio::test]
async fn a_retry_after_a_checkpoint_failure_runs_cold_and_is_flaky() {
    let unsaved = with_saved_states(SavedStates {
        save_error: Some("no space for shared-secret-value-123"),
        ..SavedStates::default()
    });
    for (app, primed, status, invalidated) in [
        (stale(), true, "hit", json!(true)),
        (stale(), false, "created", json!(true)),
        (unsaved, false, "createFailed", Value::Null),
    ] {
        for flag in [&["--retries", "1"][..], &["--rerun-failed"]] {
            let (ws, home) = checkpoint_ws().await;
            let env = [
                ("DEJA_HOME", home.as_str()),
                ("API_TOKEN", "shared-secret-value-123"),
            ];
            let run = ["run", "save a note", "--checkpoints"];
            if primed {
                let healthy = with_saved_states(SavedStates::default());
                assert_eq!(ws.deja_with(&healthy, &env, &run).await.code, 0);
            }
            let snapshots = app.count("snapshot");
            let args = [&run[..], flag, &["--json", "--junit", "out/run.xml"]].concat();
            let ran = ws.deja_with(&app, &env, &args).await;
            assert_eq!(ran.code, 7, "{status}: {ran:?}");
            let report = ran.json();
            assert_eq!(report["outcome"], "flaky");
            let attempts = report["attempts"].as_array().unwrap();
            assert_eq!(attempts.len(), 2);
            assert_eq!(attempts[0]["checkpoint"]["status"], status);
            assert_eq!(attempts[0]["checkpoint"]["invalidated"], invalidated);
            assert_eq!(report["checkpoint"], attempts[0]["checkpoint"]);
            assert_eq!(attempts[1]["passed"], true);
            assert_eq!(attempts[1].get("checkpoint"), None);
            assert_eq!(
                app.count("snapshot") - snapshots,
                usize::from(!primed),
                "the retry saves nothing"
            );
            let xml = ws.read("out/run.xml");
            assert!(xml.contains("checkpoint: "), "{xml}");
            assert!(!format!("{ran:?}{xml}").contains("shared-secret-value"));
        }
    }
}

/// Attempt 1 fails cold, attempt 2 fails the same way on a stale checkpoint.
#[tokio::test]
async fn a_later_attempt_that_fails_on_a_checkpoint_also_makes_the_next_one_cold() {
    for command in [
        &["run", "save a note", "--checkpoints"][..],
        &["test", "flows/save.yaml", "--checkpoints"],
    ] {
        for json in [true, false] {
            let (ws, home) = checkpoint_ws().await;
            let env = [("DEJA_HOME", home.as_str())];
            let healthy = with_saved_states(SavedStates::default());
            assert_eq!(ws.deja_with(&healthy, &env, command).await.code, 0);

            let app = stale();
            app.hiccup.store(true, Ordering::Relaxed);
            let mut args = [command, &["--retries", "3", "--junit", "out/run.xml"]].concat();
            if json {
                args.push("--json");
            }
            let ran = ws.deja_with(&app, &env, &args).await;
            assert_eq!(ran.code, 7, "{ran:?}");
            assert_eq!(app.count("snapshot"), 0, "attempt 3 must run cold");
            let summary = "restored (prefix skipped; invalidated after failure): ";
            let xml = ws.read("out/run.xml");
            if command[0] == "test" {
                let attempt = xml.split("attempt 2: failed (").nth(1).expect("attempt 2");
                let attempt = attempt.split("attempt 3").next().unwrap();
                assert!(attempt.contains(&format!("checkpoint: {summary}")), "{xml}");
            }
            assert!(xml.contains(&format!("checkpoint: {summary}")), "{xml}");
            if !json {
                assert!(
                    ran.err.contains(&format!("Checkpoint {summary}")),
                    "{ran:?}"
                );
                continue;
            }
            let mut report = ran.json();
            if command[0] == "test" {
                let goal = report["goals"][0].clone();
                assert_eq!(goal["checkpoint"], goal["report"]["checkpoint"]);
                report = goal["report"].clone();
            }
            let attempts = report["attempts"].as_array().unwrap();
            assert_eq!(attempts.len(), 3);
            assert_eq!(attempts[0]["checkpoint"]["status"], "replayed");
            assert_eq!(attempts[0]["checkpoint"].get("invalidated"), None);
            assert_eq!(attempts[1]["checkpoint"]["status"], "hit");
            assert_eq!(attempts[1]["checkpoint"]["invalidated"], true);
            assert_eq!(attempts[2].get("checkpoint"), None);
            assert_eq!(attempts[2]["passed"], true);
            assert_eq!(report["checkpoint"], attempts[1]["checkpoint"]);
        }
    }
}

#[tokio::test]
async fn a_suite_reports_checkpoints_in_json_junit_and_text() {
    let (ws, home) = checkpoint_ws().await;
    let env = [
        ("DEJA_HOME", home.as_str()),
        ("API_TOKEN", "shared-secret-value-123"),
    ];
    let test = ["test", "flows/save.yaml", "--junit", "out/suite.xml"];
    let on = [&test[..], &["--checkpoints"]].concat();
    let app = with_saved_states(SavedStates::default());

    let off = ws.deja_with(&app, &env, &test).await;
    assert_eq!(off.code, 0, "{off:?}");
    assert!(!off.err.contains("Checkpoint"), "{off:?}");
    let created = ws.deja_with(&app, &env, &on).await;
    assert_eq!(created.code, 0, "{created:?}");
    assert!(
        created.err.contains("    Checkpoint created\n"),
        "{created:?}"
    );
    assert!(!ws.read("out/suite.xml").contains("checkpoint"));

    let json = [&on[..], &["--json"]].concat();
    let ran = ws.deja_with(&stale(), &env, &json).await;
    assert_eq!(ran.code, 1, "{ran:?}");
    let goal = &ran.json()["goals"][0];
    assert_eq!(goal["checkpoint"]["status"], "hit");
    assert_eq!(goal["checkpoint"]["invalidated"], true);
    assert_eq!(goal["report"]["checkpoint"], goal["checkpoint"]);
    let xml = ws.read("out/suite.xml");
    let detail = "checkpoint: restored (prefix skipped; invalidated after failure): ";
    assert!(xml.contains(detail), "{xml}");

    let unsaved = with_saved_states(SavedStates {
        save_error: Some("no space for shared-secret-value-123"),
        ..SavedStates::default()
    });
    let ran = ws.deja_with(&unsaved, &env, &on).await;
    assert_eq!(ran.code, 1, "{ran:?}");
    let note = "Checkpoint creation failed (prefix not replayed): ";
    assert!(ran.err.contains(note), "{ran:?}");
    assert_eq!(unsaved.count("launch"), 1, "the prefix is not replayed");
    let xml = ws.read("out/suite.xml");
    assert!(xml.contains("checkpoint: creation failed"), "{xml}");
    assert!(!format!("{ran:?}{xml}").contains("shared-secret-value"));

    let flaky = [&json[..], &["--retries", "1"]].concat();
    let ran = ws.deja_with(&stale(), &env, &flaky).await;
    assert_eq!(ran.code, 7, "{ran:?}");
    let goal = &ran.json()["goals"][0];
    assert_eq!(goal["outcome"], "flaky");
    assert_eq!(goal["checkpoint"]["status"], "created");
    assert_eq!(goal["report"]["attempts"][1].get("checkpoint"), None);
}

#[tokio::test]
async fn heal_never_touches_screenshots_of_the_workspace() {
    let ws = Ws::new();
    ws.write(
        "flows/save.yaml",
        &FLOW.replace("- tapOn", "- takeScreenshot: before\n- tapOn"),
    );
    ws.write("before.png", "mine");
    for args in [
        &["heal", "flows/save.yaml", "--json"][..],
        &["test", "flows", "--heal", "--json"],
    ] {
        let ran = ws.deja(&App::renamed(), args).await;
        assert_eq!(ran.code, 0, "{ran:?}");
        assert!(ran.out.contains("healed"), "{ran:?}");
        assert_eq!(ws.read("before.png"), "mine", "{args:?}");
        let left = fs::read_dir(ws.0.join(".deja/reports/heal-screenshots")).unwrap();
        assert_eq!(left.count(), 0, "{args:?}");
    }
}

#[tokio::test]
async fn the_audit_of_a_healed_flow_does_not_compare_its_time() {
    let ws = Ws::new();
    let test = ["test", "flows", "--heal", "--audit", "all", "--json"];
    let run = |app: App| {
        let (ws, test) = (&ws, &test);
        async move {
            let ran = ws.deja(&app, test).await;
            assert_eq!(ran.code, 0, "{ran:?}");
            let goal = ran.json()["goals"][0].clone();
            let audit = goal["report"]["audit"].clone();
            assert!(audit.is_object(), "{goal}");
            (goal["outcome"].clone(), audit.to_string())
        }
    };
    let (outcome, audit) = run(App::renamed()).await;
    assert_eq!(outcome, "repaired");
    assert!(!audit.contains("perf.regression"), "{audit}");
    // Without earlier runs, a flow that passes on its own says that there is nothing to compare.
    let (outcome, audit) = run(working()).await;
    assert_eq!(outcome, "passed");
    assert!(audit.contains("perf.regression"), "{audit}");
}

#[tokio::test]
async fn a_secret_equal_to_a_word_of_the_report_does_not_change_the_report() {
    let ws = Ws::new();
    ws.config(
        json!({"secrets": ["healed", "heuristic", "cleared", "selector", "edited", "Save note"]}),
    );
    let args = [
        "heal",
        "flows/save.yaml",
        "--json",
        "--candidate",
        "new.yaml",
    ];
    ws.write("new.yaml", &FLOW.replace("Save #", "Save note #"));
    let ran = ws.deja(&App::renamed(), &args[..3]).await;
    let report = ran.json();
    assert_eq!(report["category"], "selector", "{report}");
    assert!(!ran.out.contains("Save note"), "{report}");
    // The matcher does not use secret names, but a flow can.
    assert_eq!(report["status"], "no-candidate", "{report}");

    ws.config(json!({"secrets": ["healed", "candidate", "cleared", "selector", "edited"]}));
    let ran = ws.deja(&App::renamed(), &args).await;
    let report = ran.json();
    assert_eq!(report["status"], "healed", "{report}");
    assert_eq!(report["category"], "selector");
    assert_eq!(report["source"], "candidate");
    assert_eq!(report["changedSteps"][0]["kind"], "edited");
    let clean = &report["verification"]["cleanState"];
    assert!(
        ["cleared", "relaunched"].contains(&clean.as_str().unwrap()),
        "{clean}"
    );
}

#[tokio::test]
async fn goals_with_secrets_are_found_again_but_never_shown() {
    let ws = Ws::new();
    ws.config(json!({
        "manifest": "deja.walks.json", "adapter": "ios-native",
        "secrets": ["jane-secret", "john-secret", "jack-secret"],
    }));
    let goals = ["save as jane-secret", "save as john-secret"];
    ws.pin(&goals.map(|goal| (goal, "flows/save.yaml")));
    let ran = ws.deja(&working(), &["verify", "--json"]).await;
    assert_eq!(ran.code, 0, "{ran:?}");
    let receipt = ran.json();
    assert_eq!(receipt["passedCount"], 2);
    assert!(!ran.out.contains("-secret\""), "{ran:?}");
    assert!(
        !ran.out.contains("jane") && !ran.out.contains("john"),
        "{ran:?}"
    );
    // Nor anything that a secret could be guessed from: every hash is one of these.
    let file = ws.read(".deja/receipts/latest.json");
    let manifest: Value = serde_json::from_str(&ws.read("deja.walks.json")).unwrap();
    let mut hashes = vec![
        receipt["receiptSha256"].clone(),
        receipt["buildFingerprint"].clone(),
        hex::encode(Sha256::digest(ws.read("deja.walks.json"))).into(),
    ];
    for walk in manifest["walks"].as_array().unwrap() {
        hashes.extend([
            walk["closureSha256"].clone(),
            walk["assertionsSha256"].clone(),
        ]);
    }
    for word in file.split(|c: char| !c.is_ascii_hexdigit()) {
        let is_known = hashes.iter().any(|hash| hash == word);
        assert!(word.len() < 16 || is_known, "{word} in {file}");
    }
    for goal in receipt["goals"].as_array().unwrap() {
        let fields: Vec<&String> = goal.as_object().unwrap().keys().collect();
        let known = [
            "assertionsSha256",
            "attempts",
            "closureSha256",
            "durationMs",
            "goal",
            "goalRedacted",
            "healed",
            "manifestIndex",
            "outcome",
        ];
        assert!(
            fields.iter().all(|field| known.contains(&field.as_str())),
            "{goal}"
        );
        assert_eq!(goal["goalRedacted"], true, "{goal}");
    }
    let check = [
        "verify",
        "--check",
        ".deja/receipts/latest.json",
        "--all",
        "--json",
    ];
    let ran = ws.deja(&working(), &check).await;
    assert_eq!(ran.code, 0, "{ran:?}");
    assert!(!ran.out.contains("jane"), "{ran:?}");

    // One of them is replaced by a third goal that looks the same.
    ws.pin(&[
        (goals[0], "flows/save.yaml"),
        ("save as jack-secret", "flows/save.yaml"),
    ]);
    let ran = ws.deja(&working(), &check).await;
    assert_eq!(ran.code, 10, "{ran:?}");
    assert!(ran.out.contains("manifest changed"), "{ran:?}");
    assert!(!ran.out.contains("jack"), "{ran:?}");
}

#[tokio::test]
async fn a_receipt_for_one_goal_never_passes_for_one_that_differs_in_a_secret() {
    let ws = Ws::new();
    let config = |secret: &str| {
        ws.config(json!({
            "manifest": "deja.walks.json", "adapter": "ios-native", "secrets": [secret],
        }));
    };
    let goals = ["save as jane-secret", "save as john-secret"];
    ws.pin(&goals.map(|goal| (goal, "flows/save.yaml")));
    ws.write("jane.txt", goals[0]);
    ws.write("john.txt", goals[1]);
    config("jane-secret");
    let ran = ws
        .deja(&working(), &["verify", "--goals", "jane.txt", "--json"])
        .await;
    assert_eq!(ran.code, 0, "{ran:?}");
    assert_eq!(ran.json()["goals"][0]["manifestIndex"], 0, "{ran:?}");
    assert!(!ran.out.contains("jane"), "{ran:?}");

    // Now only the other goal looks like the one in the receipt.
    config("john-secret");
    for (required, code) in [("jane.txt", 0), ("john.txt", 10)] {
        let receipt = ".deja/receipts/latest.json";
        let args = ["verify", "--check", receipt, "--goals", required, "--json"];
        let ran = ws.deja(&working(), &args).await;
        assert_eq!(ran.code, code, "{ran:?}");
        assert_eq!(ran.out.contains("not in the receipt"), code != 0, "{ran:?}");
        assert!(!ran.out.contains("john"), "{ran:?}");
    }
}

#[tokio::test]
async fn heal_refuses_only_the_fixture_values_that_a_candidate_adds() {
    let ws = Ws::new();
    ws.config(json!({"fixtureCredentials": [{"label": "old", "value": "first-value"}, {"label": "new", "value": "second-value"}]}));
    let flow = |typed: &str, tap: &str| {
        FLOW.replace("Save #", &format!("{tap} #"))
            .replace("- launchApp", &format!("- launchApp\n- inputText: {typed}"))
    };
    let original = flow("first-value", "Save");
    ws.write("flows/save.yaml", &original);
    ws.write("good.yaml", &flow("first-value", "Save note"));
    ws.write("bad.yaml", &flow("second-value", "Save note"));
    let again = "- inputText: first-value\n- assertVisible";
    let twice = flow("first-value", "Save note").replace("- assertVisible", again);
    ws.write("twice.yaml", &twice);
    let heal = |candidate: &'static str| {
        let ws = &ws;
        async move {
            let args = [
                "heal",
                "flows/save.yaml",
                "--json",
                "--candidate",
                candidate,
            ];
            let ran = ws.deja(&App::renamed(), &args).await;
            assert!(!ran.out.contains("first-value"), "{ran:?}");
            assert!(!ran.out.contains("second-value"), "{ran:?}");
            ran.json()
        }
    };
    // Neither another value nor another copy of the one that is there.
    for candidate in ["bad.yaml", "twice.yaml"] {
        let bad = heal(candidate).await;
        assert_eq!(bad["status"], "rejected", "{bad}");
        assert!(bad["detail"].as_str().unwrap().contains("fixture"), "{bad}");
    }
    assert_eq!(heal("good.yaml").await["status"], "healed");
}

#[tokio::test]
async fn test_heal_reports_repairs_and_writes_only_with_apply_heal() {
    let ws = Ws::new();
    let test = [
        "test",
        "flows",
        "--json",
        "--markdown-summary",
        "summary.md",
    ];
    let plain = ws.deja(&App::renamed(), &test).await;
    assert_ne!(plain.code, 0);
    assert_eq!(plain.json()["counts"].get("healed"), None);

    let mut args = test.to_vec();
    args.push("--heal");
    let ran = ws.deja(&App::renamed(), &args).await;
    assert_eq!(ran.code, 0, "{ran:?}");
    let report = ran.json();
    assert_eq!(report["counts"]["healed"], 1);
    assert_eq!(report["goals"][0]["outcome"], "repaired");
    assert!(ws.read("summary.md").contains("### Healed"));
    assert_eq!(ws.read("flows/save.yaml"), FLOW);
    let text = ws.deja(&App::renamed(), &["test", "flows", "--heal"]).await;
    assert!(text.out.to_lowercase().contains("healed"), "{text:?}");

    for app in [broken(), crashing()] {
        let ran = ws
            .deja(&app, &["test", "flows", "--heal", "--apply-heal"])
            .await;
        assert_ne!(ran.code, 0, "{ran:?}");
        assert_eq!(ws.read("flows/save.yaml"), FLOW);
    }
    assert_eq!(
        ws.deja(&working(), &["test", "flows", "--apply-heal"])
            .await
            .code,
        2
    );

    args.push("--apply-heal");
    let ran = ws.deja(&App::renamed(), &args).await;
    assert_eq!(ran.code, 0, "{ran:?}");
    assert_eq!(
        ws.read("flows/save.yaml"),
        FLOW.replace("Save #", "Save note #")
    );
    assert_eq!(ws.deja(&App::renamed(), &["test", "flows"]).await.code, 0);
}

const RECEIPT: &str = ".deja/receipts/latest.json";

/// The contents between the lines of a PEM file.
fn pem_body(pem: &str) -> &str {
    pem.lines().nth(1).unwrap()
}

#[tokio::test]
async fn signed_receipts_need_the_right_key_and_unchanged_contents() {
    let ws = Ws::with_manifest();
    let app = working();
    let keygen = ["verify", "keygen", "--out", "keys/ci", "--json"];
    let made = ws.deja(&app, &keygen).await;
    assert_eq!(made.code, 0, "{made:?}");
    let fingerprint = made.json()["publicKeyFingerprint"].clone();
    let fingerprint = fingerprint.as_str().unwrap();
    assert_eq!(made.json()["privateKey"], "keys/ci.pem");
    let private = ws.read("keys/ci.pem");
    assert!(!made.out.contains(pem_body(&private)), "{made:?}");
    let again = ws.deja(&app, &keygen).await;
    assert_eq!(again.code, 2, "{again:?}");
    assert_eq!(ws.read("keys/ci.pem"), private);
    let other = ["verify", "keygen", "--out", "keys/other"];
    assert_eq!(ws.deja(&app, &other).await.code, 0);

    let sign = [
        "verify",
        "--sign-key",
        "keys/ci.pem",
        "--markdown",
        "receipt.md",
        "--json",
    ];
    let ran = ws.deja(&app, &sign).await;
    assert_eq!(ran.code, 0, "{ran:?}");
    let text = ws.read(RECEIPT);
    assert_eq!(ran.out, text);
    let receipt = ran.json();
    assert_eq!(receipt["signature"]["algorithm"], "ed25519");
    assert_eq!(receipt["signature"]["publicKeyFingerprint"], fingerprint);
    let markdown = ws.read("receipt.md");
    let line = format!("Signed: yes (ed25519, key {fingerprint})");
    assert!(markdown.contains(&line), "{markdown}");
    for shown in [&text, &markdown, &ran.err] {
        assert!(!shown.contains(pem_body(&private)), "{shown}");
        assert!(!shown.contains("keys/ci"), "{shown}");
    }

    let check = |file: &str, extra: &[&str]| {
        let args = [&["verify", "--check", file, "--json"][..], extra].concat();
        args.into_iter().map(str::to_string).collect::<Vec<_>>()
    };
    let key = ["--verify-key", "keys/ci.pub.pem"];
    let run = async |file: &str, extra: &[&str]| {
        let args = check(file, extra);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        ws.deja(&app, &args).await
    };
    let ok = run(RECEIPT, &key).await;
    assert_eq!(ok.code, 0, "{ok:?}");
    assert_eq!(ok.json()["signature"]["verified"], true);
    assert_eq!(ok.json()["signature"]["publicKeyFingerprint"], fingerprint);

    // Without the key, the check says that it did not look, and `--require-signed` does not accept that.
    let unchecked = run(RECEIPT, &[]).await;
    assert_eq!(unchecked.code, 0, "{unchecked:?}");
    assert_eq!(unchecked.json()["signature"]["verified"], false);
    let text_check = ws.deja(&app, &["verify", "--check", RECEIPT]).await;
    assert!(text_check.out.contains("NOT verified"), "{text_check:?}");
    let required = run(RECEIPT, &["--require-signed"]).await;
    assert_eq!(required.code, 10, "{required:?}");
    assert!(required.out.contains("--verify-key"), "{required:?}");

    let wrong = run(RECEIPT, &["--verify-key", "keys/other.pub.pem"]).await;
    assert_eq!(wrong.code, 10, "{wrong:?}");
    assert!(wrong.out.contains("another key"), "{wrong:?}");

    // Whoever changes the receipt can compute a new digest, but no new signature.
    let mut tampered = receipt.clone();
    tampered["goals"][0]["attempts"] = json!(2);
    ws.write("forged.json", &tampered.to_string());
    let forged = run("forged.json", &key).await;
    assert_eq!(forged.code, 10, "{forged:?}");
    let signature = tampered["signature"].take();
    tampered.as_object_mut().unwrap().remove("signature");
    let mut resealed: VerificationReceipt = serde_json::from_value(tampered).unwrap();
    resealed.receipt_sha256 = deja_core::compute_receipt_sha256(&resealed).unwrap();
    let mut resealed = serde_json::to_value(&resealed).unwrap();
    ws.write("unsigned.json", &resealed.to_string());
    resealed["signature"] = signature;
    ws.write("forged.json", &resealed.to_string());
    assert_eq!(run("forged.json", &[]).await.code, 0);
    let forged = run("forged.json", &key).await;
    assert_eq!(forged.code, 10, "{forged:?}");
    assert!(forged.out.contains("does not belong"), "{forged:?}");

    for extra in [&key[..], &["--require-signed"]] {
        let unsigned = run("unsigned.json", extra).await;
        assert_eq!(unsigned.code, 10, "{unsigned:?}");
        assert!(unsigned.out.contains("not signed"), "{unsigned:?}");
        assert_eq!(unsigned.json()["signature"]["signed"], false);
    }
}

#[tokio::test]
async fn unsigned_receipts_stay_as_they_were() {
    let ws = Ws::with_manifest();
    let app = working();
    let ran = ws.deja(&app, &["verify", "--markdown", "receipt.md"]).await;
    assert_eq!(ran.code, 0, "{ran:?}");
    // The strict parser of versions without signatures.
    let text = ws.read(RECEIPT);
    VerificationReceipt::parse(&text).unwrap();
    assert!(!text.contains("signature"), "{text}");
    let line = "Signed: no (integrity digest only)";
    assert!(ws.read("receipt.md").contains(line));
    let checked = ws
        .deja(&app, &["verify", "--check", RECEIPT, "--json"])
        .await;
    assert_eq!(checked.code, 0, "{checked:?}");
    assert!(checked.json().get("signature").is_none(), "{checked:?}");
}

#[tokio::test]
async fn an_unusable_signing_key_stops_the_verification_before_it_starts() {
    let ws = Ws::with_manifest();
    let app = working();
    assert_eq!(ws.deja(&app, &["verify"]).await.code, 0);
    let before = ws.read(RECEIPT);
    let keygen = ["verify", "keygen", "--out", "keys/ci"];
    assert_eq!(ws.deja(&app, &keygen).await.code, 0);
    let private = ws.read("keys/ci.pem");

    let from_env = [("DEJA_VERIFY_SIGNING_KEY", "keys/ci.pem")];
    let ran = ws.deja_with(&app, &from_env, &["verify", "--json"]).await;
    assert_eq!(ran.code, 0, "{ran:?}");
    assert!(ran.json()["signature"].is_object(), "{ran:?}");
    // It says how to sign, so it does not matter for a check.
    let args = [
        "verify",
        "--check",
        RECEIPT,
        "--verify-key",
        "keys/ci.pub.pem",
    ];
    let checked = ws.deja_with(&app, &from_env, &args).await;
    assert_eq!(checked.code, 0, "{checked:?}");
    let empty = [("DEJA_VERIFY_SIGNING_KEY", "")];
    let unsigned = ws.deja_with(&app, &empty, &["verify", "--json"]).await;
    assert!(unsigned.json().get("signature").is_none(), "{unsigned:?}");

    ws.write(RECEIPT, &before);
    // Someone put the key itself into the variable.
    let body = pem_body(&private);
    let leaked = ws
        .deja_with(&app, &[("DEJA_VERIFY_SIGNING_KEY", body)], &["verify"])
        .await;
    assert_eq!(leaked.code, 2, "{leaked:?}");
    assert!(!leaked.err.contains(body), "{leaked:?}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = ws.0.join("keys/ci.pem");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let open = ws
            .deja(&app, &["verify", "--sign-key", "keys/ci.pem"])
            .await;
        assert_eq!(open.code, 2, "{open:?}");
        assert!(open.err.contains("other users"), "{open:?}");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert_eq!(ws.read(RECEIPT), before, "the old receipt is still there");

    // An output never replaces the key.
    let args = [
        "verify",
        "--sign-key",
        "keys/ci.pem",
        "--markdown",
        "keys/ci.pem",
    ];
    let refused = ws.deja(&app, &args).await;
    assert_eq!(refused.code, 2, "{refused:?}");
    assert_eq!(ws.read("keys/ci.pem"), private);

    for args in [
        &["verify", "--verify-key", "keys/ci.pub.pem"][..],
        &["verify", "--require-signed"],
        &["verify", "--check", RECEIPT, "--sign-key", "keys/ci.pem"],
        &["verify", "--check", RECEIPT, "keygen", "--out", "x"],
        &["verify", "--check", RECEIPT, "--verify-key", "keys/ci.pem"],
    ] {
        let ran = ws.deja(&app, args).await;
        assert_eq!(ran.code, 2, "{args:?}: {ran:?}");
        assert!(!ran.err.contains(body), "{ran:?}");
    }
}

#[tokio::test]
async fn nothing_reads_pixels_unless_heal_or_explore_is_told_to() {
    let ws = Ws::new();
    let mut app = App::renamed();
    app.canvas = Some((0, b"not a picture".to_vec()));
    for args in [
        &["heal", "flows/save.yaml", "--json"][..],
        &["explore", "Saved", "--deterministic", "--json"],
    ] {
        let ran = ws.deja(&app, args).await;
        assert_ne!(ran.code, 0, "{ran:?}");
    }
    assert_eq!(app.count("screenshot"), 0);
    // `deja test --heal` stays on the tree, whatever the config allows.
    ws.config(json!({"ocrFallback": true}));
    let ran = ws.deja(&app, &["test", "flows/save.yaml", "--heal"]).await;
    assert_ne!(ran.code, 0, "{ran:?}");
    let said = format!("{ran:?}");
    assert!(!said.contains("OCR") && !said.contains("pixels"), "{said}");

    ws.config(json!({"ocrFallback": "yes"}));
    let ran = ws.deja(&app, &["heal", "flows/save.yaml"]).await;
    assert_eq!(ran.code, 2, "{ran:?}");
    assert!(
        format!("{ran:?}").contains("`ocrFallback` must be a boolean"),
        "{ran:?}"
    );
}

#[cfg(not(target_os = "macos"))]
#[tokio::test]
async fn the_ocr_fallback_is_refused_where_there_is_no_vision() {
    let ws = Ws::new();
    for config in [json!({}), json!({"ocrFallback": true})] {
        ws.config(config.clone());
        for args in [
            &["heal", "flows/save.yaml", "--json"][..],
            &["explore", "Saved", "--deterministic", "--json"],
        ] {
            let app = App::renamed();
            let flag = config.as_object().unwrap().is_empty();
            let args = [args, if flag { &["--ocr-fallback"] } else { &[] }].concat();
            let ran = ws.deja(&app, &args).await;
            assert_eq!(ran.code, 2, "{ran:?}");
            let ran = format!("{ran:?}");
            assert!(ran.contains("OCR_UNSUPPORTED"), "{ran}");
            assert!(ran.contains("only available on macOS"), "{ran}");
            assert_eq!(app.count("session"), 0, "refused before the device is used");
        }
    }
}

/// `SAVE NOTE` in the first row of [`App`], as a screenshot with three pixels per point.
#[cfg(target_os = "macos")]
fn picture_of_a_canvas() -> Vec<u8> {
    const GLYPHS: [(char, [u8; 7]); 7] = [
        (
            'S',
            [
                0b01111, 0b10000, 0b10000, 0b01110, 0b00001, 0b00001, 0b11110,
            ],
        ),
        (
            'A',
            [
                0b01110, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001,
            ],
        ),
        (
            'V',
            [
                0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01010, 0b00100,
            ],
        ),
        (
            'E',
            [
                0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b11111,
            ],
        ),
        (
            'N',
            [
                0b10001, 0b11001, 0b10101, 0b10011, 0b10001, 0b10001, 0b10001,
            ],
        ),
        (
            'O',
            [
                0b01110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110,
            ],
        ),
        (
            'T',
            [
                0b11111, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100,
            ],
        ),
    ];
    const DOT: usize = 9;
    let (width, height) = (1170, 2532);
    let frame = App::frame(0);
    let (left, top) = (frame.x as usize * 3, frame.y as usize * 3 + 30);
    let mut pixels = vec![255_u8; width * height];
    for (nth, ch) in "SAVE NOTE".chars().enumerate() {
        let Some((_, rows)) = GLYPHS.iter().find(|(glyph, _)| *glyph == ch) else {
            continue;
        };
        for (row, bits) in rows.iter().enumerate() {
            for column in (0..5).filter(|column| bits >> (4 - column) & 1 == 1) {
                let (x, y) = (left + (nth * 6 + column) * DOT, top + row * DOT);
                for line in y..y + DOT {
                    pixels[line * width + x..][..DOT].fill(0);
                }
            }
        }
    }
    let mut bytes = Vec::new();
    let mut encoder = png::Encoder::new(&mut bytes, width as u32, height as u32);
    encoder.set_color(png::ColorType::Grayscale);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header().unwrap();
    writer.write_image_data(&pixels).unwrap();
    writer.finish().unwrap();
    bytes
}

/// The whole way with the real recognizer: compile the helper, read a picture, tap what it says, and
/// verify the flow on the tree alone.
#[cfg(target_os = "macos")]
#[tokio::test]
#[ignore = "requires live macOS Vision and swiftc"]
async fn apple_vision_reads_a_canvas() {
    use deja_explore::{OcrProvider, VisionOcr};

    let ws = Ws::new();
    let picture = picture_of_a_canvas();
    let deja_home = ws.0.join("deja-home");
    let cancel = CancellationToken::new();
    let vision = VisionOcr::new(&deja_home).unwrap();
    let frame = vision.recognize(&picture, &cancel).await.unwrap();
    println!("{frame:#?}");
    assert_eq!((frame.width, frame.height), (1170, 2532));
    let [line] = frame.lines.as_slice() else {
        panic!("{frame:?}");
    };
    assert_eq!(line.text.to_uppercase(), "SAVE NOTE");
    // Drawn from x 60 to 537 and from y 330 to 393, measured from the top.
    for (got, drawn) in [
        (line.x, 60.0 / 1170.0),
        (line.x + line.width, 537.0 / 1170.0),
        (line.y, 1.0 - 393.0 / 2532.0),
        (line.y + line.height, 1.0 - 330.0 / 2532.0),
    ] {
        assert!((got - drawn).abs() < 0.02, "{got} is not {drawn}: {line:?}");
    }
    let bad = vision.recognize(b"not a picture", &cancel).await;
    assert!(
        bad.unwrap_err()
            .to_string()
            .contains("not a readable image")
    );

    let mut app = App::new(
        vec![vec![("save", "Save note")], vec![("", "Saved")]],
        vec![(0, "Save note", 1)],
    );
    app.canvas = Some((0, picture));
    let env = [("DEJA_HOME", deja_home.to_str().unwrap())];
    let args = [
        "explore",
        "Saved",
        "--deterministic",
        "--ocr-fallback",
        "--json",
    ];
    let ran = ws.deja_with(&app, &env, &args).await;
    println!("{}", ran.out);
    assert_eq!(ran.code, 0, "{ran:?}");
    let report = ran.json();
    assert_eq!(report["passed"], true);
    assert_eq!(report["steps"][0]["source"], "pixels");
    assert!(report["yaml"].as_str().unwrap().contains("point: "));

    ws.config(json!({"ocrFallback": true}));
    let args = ["heal", "flows/save.yaml", "--json"];
    let ran = ws.deja_with(&app, &env, &args).await;
    assert_eq!(ran.code, 0, "{ran:?}");
    println!("{}", ran.json()["diff"]["contents"].as_str().unwrap());
    assert_eq!(ran.json()["status"], "healed");
}

/// An unchanged flow stays verified if its `assertionsSha256` is from before Déjà knew `data`.
#[tokio::test]
async fn a_manifest_from_before_rows_still_verifies() {
    let ws = Ws::with_manifest();
    ws.write(
        "flows/save.yaml",
        &FLOW.replace("---", "data:\n  - assertVisible: example\n---"),
    );
    ws.pin(&[("save a note", "flows/save.yaml")]);
    let mut manifest: Value = serde_json::from_str(&ws.read("deja.walks.json")).unwrap();
    let lines = "deja-assertions-v1\nsave.yaml||data|assertVisible|\"example\"\nsave.yaml|||assertVisible|\"Saved\"\n";
    let legacy = hex::encode(Sha256::digest(lines));
    assert_ne!(manifest["walks"][0]["assertionsSha256"], legacy);
    manifest["walks"][0]["assertionsSha256"] = legacy.into();
    let manifest = format!("{}\n", serde_json::to_string_pretty(&manifest).unwrap());
    ws.write("deja.walks.json", &manifest);
    ws.write("goals.txt", "save a note\n");

    for args in [
        &["manifest", "check"][..],
        &["verify"],
        &["verify", "--check", ".deja/receipts/latest.json"],
        &["gate", "--goals", "goals.txt"],
        &["run", "save a note"],
        &["run", "save a note", "--verify"],
        &["remember", "save a note", "--flow", "flows/save.yaml"],
    ] {
        let ran = ws.deja(&working(), args).await;
        assert_eq!(ran.code, 0, "{args:?}: {ran:?}");
        assert_eq!(ws.read("deja.walks.json"), manifest, "{args:?}");
    }

    ws.write(
        "flows/save.yaml",
        &ws.read("flows/save.yaml").replace("Saved", "Save"),
    );
    let changed = ws.deja(&working(), &["manifest", "check"]).await;
    assert_ne!(changed.code, 0, "{changed:?}");
}
