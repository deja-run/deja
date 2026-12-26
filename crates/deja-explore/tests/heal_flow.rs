//! Heals flows against a small simulated app, with no device and no network.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use deja_core::{
    DEFAULT_FLOW_SCHEMA_VERSION, FailureCategory, FlowClosure, ManifestWalk, ReceiptGoalEntry,
    ReceiptSubject, SelectorQuery, VerificationReceipt, WalkIdentity, WalkManifest, WalkOrigin,
    assertions_sha256, collect_flow_closure, compute_receipt_sha256, empty_walk_manifest,
};
use deja_explore::{
    AppliedHeal, ApplyContext, ApplyError, CleanState, ElementChoice, ElementChooser,
    ElementChooserFuture, FlowName, FlowOwner, HealLimits, HealReport, HealRequest, HealSource,
    HealStatus, OcrFallback, OcrFrame, OcrFuture, OcrLine, OcrProvider, ReceiptCheckContext,
    ReceiptManifest, ResolvedFlow, apply_heal, check_added_forbidden_values, check_receipt,
    heal_flow, is_healed_closure, manifest_index, manifest_sha256, resolve_flow, stored_closure,
};
use deja_flow::{CancellationToken, DriverCrashSignal, DriverError, FlowExecutionConfig, UiSize};
use deja_store::{
    ConsumerFlows, ConsumerFlowsOptions, ManifestSnapshot, PersistVerifiedCandidateOptions,
    RecordValidationInput, SqliteStoreOptions, SqliteWalkStore,
};
use sha2::{Digest, Sha256};

mod support;

use support::{APP, App};

struct Workspace(PathBuf);

impl Workspace {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("deja-heal-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        Self(fs::canonicalize(root).unwrap())
    }

    fn write(&self, path: &str, contents: &str) {
        let path = self.0.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }

    fn read(&self, path: &str) -> String {
        fs::read_to_string(self.0.join(path)).unwrap()
    }

    fn closure(&self, path: &str) -> FlowClosure {
        collect_flow_closure(&self.0, Path::new(path)).unwrap()
    }

    fn with_flow(name: &str, yaml: &str) -> Self {
        let ws = Self::new(name);
        ws.write("flows/save.yaml", yaml);
        ws
    }

    fn store(&self) -> SqliteWalkStore {
        SqliteWalkStore::open_writable(SqliteStoreOptions::new(&self.0)).unwrap()
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const FLOW: &str = "appId: com.example.notes\n---\n- launchApp\n- tapOn: \"Save\" # keep\n- assertVisible: Saved\n";
const HEALED: &str = "appId: com.example.notes\n---\n- launchApp\n- tapOn: \"Save note\" # keep\n- assertVisible: Saved\n";

#[derive(Default)]
struct Options<'a> {
    candidate: Option<&'a str>,
    keep_state: bool,
    chooser: Option<&'a dyn ElementChooser>,
    limits: HealLimits,
    forbidden: Option<&'a str>,
    ocr: Option<&'a OcrFallback>,
    flow_timeout: Option<Duration>,
}

async fn heal(ws: &Workspace, app: &App, options: Options<'_>) -> HealReport {
    heal_closure(ws, app, &ws.closure("flows/save.yaml"), options).await
}

async fn heal_closure(
    ws: &Workspace,
    app: &App,
    closure: &FlowClosure,
    options: Options<'_>,
) -> HealReport {
    let root = ws.0.clone();
    let config = move |closure: &FlowClosure| {
        let mut config = FlowExecutionConfig::new(root.clone()).with_closure_snapshot(closure);
        config.app_id_override = Some(APP.to_string());
        config.default_step_timeout = Duration::from_millis(60);
        config.tap_settle_timeout = Duration::ZERO;
        if options.flow_timeout.is_some() {
            config.flow_timeout = options.flow_timeout;
        }
        config
    };
    let forbidden = options.forbidden.map(str::to_string);
    let policy = move |closure: &FlowClosure| {
        let text = |f: &deja_core::ClosureFile| String::from_utf8_lossy(&f.bytes).into_owned();
        match &forbidden {
            Some(word) if closure.files.iter().any(|f| text(f).contains(word)) => {
                Err("a forbidden value".to_string())
            }
            _ => Ok(()),
        }
    };
    heal_flow(
        &HealRequest {
            driver: app,
            app_id: APP,
            closure,
            config: &config,
            policy: &policy,
            limits: options.limits,
            candidate_yaml: options.candidate,
            may_clear_state: !options.keep_state,
            chooser: options.chooser,
            ocr: options.ocr,
        },
        &CancellationToken::new(),
    )
    .await
}

fn identity(goal: &str) -> WalkIdentity {
    WalkIdentity {
        goal: goal.to_string(),
        app_id: APP.to_string(),
        platform: "ios".to_string(),
        flow_schema_version: DEFAULT_FLOW_SCHEMA_VERSION.to_string(),
        build_fingerprint: "c".repeat(64),
        adapter: Some("ios-native".to_string()),
        browser: None,
    }
}

fn apply(
    ws: &Workspace,
    flow: &ResolvedFlow,
    report: &HealReport,
    store: Option<&SqliteWalkStore>,
    consumer: Option<&ConsumerFlows>,
) -> Result<AppliedHeal, ApplyError> {
    apply_heal(
        &ApplyContext {
            workspace_root: &ws.0,
            identity: &identity("unused"),
            runtime: Some("iOS 26.0"),
            store,
            consumer,
            duration_ms: 5,
        },
        flow,
        report.patch.as_ref().unwrap(),
        report.diff.as_ref().unwrap(),
    )
}

#[tokio::test]
async fn heals_drift_from_a_clean_state_without_writing() {
    let ws = Workspace::with_flow("drift", FLOW);
    let app = App::renamed();
    let report = heal(&ws, &app, Options::default()).await;
    assert_eq!(report.status, HealStatus::Healed, "{report:?}");
    assert_eq!(report.category, Some(FailureCategory::Selector));
    assert_eq!(report.source, Some(HealSource::Heuristic));
    assert_eq!((report.runs, report.model_calls), (2, 0));
    let verification = report.verification.as_ref().unwrap();
    assert_eq!(verification.clean_state, CleanState::Cleared);
    assert_eq!(verification.assertions_executed, 1);
    assert_eq!((app.count("clear"), app.count("launch")), (2, 2));
    let diff = report.diff.as_ref().unwrap();
    assert!(!diff.auto_commit);
    assert_eq!(diff.affected_files, ["flows/save.yaml"]);
    assert!(
        diff.contents
            .contains("-- tapOn: \"Save\" # keep\n+- tapOn: \"Save note\" # keep\n"),
        "{diff:?}"
    );
    let original = ws.closure("flows/save.yaml");
    assert_eq!(
        report.assertions_sha256,
        Some(assertions_sha256(&original).unwrap())
    );

    assert_eq!(ws.read("flows/save.yaml"), FLOW);
    assert!(!ws.0.join(".deja").exists());
}

#[tokio::test]
async fn never_clears_state_that_is_not_its_own() {
    let ws = Workspace::with_flow("keep-state", FLOW);
    let app = App::renamed();
    let options = Options {
        keep_state: true,
        ..Options::default()
    };
    let report = heal(&ws, &app, options).await;
    assert_eq!(
        report.verification.unwrap().clean_state,
        CleanState::Relaunched
    );
    assert_eq!((app.count("clear"), app.count("kill")), (0, 2));
}

#[tokio::test]
async fn a_passing_flow_needs_no_heal() {
    let ws = Workspace::with_flow("passing", HEALED);
    let report = heal(&ws, &App::renamed(), Options::default()).await;
    assert_eq!((report.status, report.runs), (HealStatus::NotNeeded, 1));
}

#[tokio::test]
async fn refuses_product_failures_and_crashes_even_with_a_candidate() {
    let broken = App::new(
        vec![vec![("save", "Save")], vec![("done", "Error")]],
        vec![(0, "Save", 1)],
    );
    let mut crashed = App::renamed();
    crashed.crash = Some(DriverCrashSignal {
        source: deja_core::CrashSignalSource::CrashReport,
        report_file: Some("Notes.ips".to_string()),
        process: Some("Notes".to_string()),
        detail: None,
    });
    let weaker = FLOW.replace("Saved", "Error");
    for (name, app, category) in [
        ("product", broken, FailureCategory::ProductAssertion),
        ("crash", crashed, FailureCategory::AppCrash),
    ] {
        let ws = Workspace::with_flow(name, FLOW);
        for candidate in [None, Some(weaker.as_str()), Some(HEALED)] {
            let report = heal(
                &ws,
                &app,
                Options {
                    candidate,
                    ..Options::default()
                },
            )
            .await;
            assert_eq!(report.status, HealStatus::Refused, "{name}: {report:?}");
            assert_eq!(report.category, Some(category));
            assert!(report.patch.is_none() && report.diff.is_none());
            assert_eq!(report.runs, 1);
        }
    }
}

#[tokio::test]
async fn checks_and_verifies_a_supplied_candidate() {
    let ws = Workspace::with_flow("candidate", FLOW);
    let app = App::renamed();
    let run = |candidate: String| {
        let (ws, app) = (&ws, &app);
        async move {
            let options = Options {
                candidate: Some(&candidate),
                ..Options::default()
            };
            heal(ws, app, options).await
        }
    };
    let report = run(HEALED.to_string()).await;
    assert_eq!(report.status, HealStatus::Healed, "{report:?}");
    assert_eq!(
        (report.source, report.confidence),
        (Some(HealSource::Candidate), None)
    );

    for bad in [
        HEALED.replace("- assertVisible: Saved\n", ""),
        HEALED.replace("Saved", ".*"),
        HEALED.replace("- assert", "- evalScript: ${1}\n- assert"),
        FLOW.to_string(),
        "nonsense: [".to_string(),
    ] {
        let report = run(bad.clone()).await;
        // It never ran: only the original did.
        assert_eq!(
            (report.status, report.runs),
            (HealStatus::Rejected, 1),
            "{bad}"
        );
    }
    let report = run(FLOW.replace("\"Save\"", "Cancel")).await;
    assert_eq!(
        (report.status, report.runs),
        (HealStatus::VerificationFailed, 2)
    );
    assert!(report.patch.is_none());
}

#[tokio::test]
async fn a_candidate_must_not_move_a_step_across_a_flow_that_asserts() {
    let main =
        "appId: com.example.notes\n---\n- launchApp\n- tapOn: Save\n- runFlow: parts/check.yaml\n";
    let ws = Workspace::with_flow("subflow-order", main);
    ws.write("flows/parts/check.yaml", "- assertVisible: Saved\n");
    let moved =
        "appId: com.example.notes\n---\n- launchApp\n- runFlow: parts/check.yaml\n- tapOn: Save\n";
    let options = Options {
        candidate: Some(moved),
        ..Options::default()
    };
    let report = heal(&ws, &App::renamed(), options).await;
    assert_eq!((report.status, report.runs), (HealStatus::Rejected, 1));
    assert!(report.detail.contains("other side"), "{}", report.detail);
}

#[tokio::test]
async fn a_candidate_that_uses_other_files_is_rejected_before_it_runs() {
    let media = |name: &str| {
        FLOW.replace(
            "- launchApp\n",
            &format!("- launchApp\n- addMedia:\n    - {name}\n"),
        )
    };
    let ws = Workspace::with_flow("candidate-files", &media("old.png"));
    ws.write("flows/old.png", "old");
    ws.write("flows/new.png", "new");
    let renamed = |yaml: String| yaml.replace("\"Save\"", "\"Save note\"");
    for candidate in [renamed(media("new.png")), HEALED.to_string()] {
        let options = Options {
            candidate: Some(&candidate),
            ..Options::default()
        };
        let report = heal(&ws, &App::renamed(), options).await;
        assert_eq!((report.status, report.runs), (HealStatus::Rejected, 1));
        assert!(report.detail.contains("addMedia"), "{}", report.detail);
    }
    // The same files are fine, and then the repair can also be written.
    let same = renamed(media("old.png"));
    let options = Options {
        candidate: Some(&same),
        ..Options::default()
    };
    let report = heal(&ws, &App::renamed(), options).await;
    assert_eq!(report.status, HealStatus::Healed, "{report:?}");
    let name = FlowName::File(Path::new("flows/save.yaml"));
    let flow = resolve_flow(&ws.0, name, &identity("unused"), None, None).unwrap();
    apply(&ws, &flow, &report, Some(&ws.store()), None).unwrap();
    assert_eq!(ws.read("flows/save.yaml"), same);
}

#[test]
fn only_forbidden_values_that_a_repair_adds_are_refused() {
    let ws = Workspace::with_flow("added-values", &FLOW.replace("Saved", "first-value"));
    let original = ws.closure("flows/save.yaml");
    let values = ["first-value".to_string(), "second-value".to_string()];
    let check = |save: &str| {
        let yaml = FLOW.replace("Saved", "first-value").replace("Save", save);
        ws.write("flows/save.yaml", &yaml);
        check_added_forbidden_values(&original, &ws.closure("flows/save.yaml"), &values)
    };
    assert_eq!(check("Save note"), Ok(()));
    let refused = check("second-value").unwrap_err();
    assert!(refused.contains("flows/save.yaml") && !refused.contains("second-value"));
}

#[tokio::test]
async fn heals_several_steps_and_subflows_within_the_budget() {
    let ws = Workspace::with_flow(
        "several",
        "appId: com.example.notes\n---\n- launchApp\n- runFlow: parts/open.yaml\n- tapOn:\n    id: save_button\n- assertVisible: Saved\n",
    );
    ws.write(
        "flows/parts/open.yaml",
        "appId: com.example.notes\n---\n- tapOn: New\n",
    );
    let app = App::new(
        vec![
            vec![("", "New note"), ("", "Help")],
            vec![("save_note_button", "Keep"), ("cancel_button", "Cancel")],
            vec![("done", "Saved")],
        ],
        vec![(0, "New note", 1), (1, "Keep", 2)],
    );
    let report = heal(&ws, &app, Options::default()).await;
    assert_eq!(report.status, HealStatus::Healed, "{report:?}");
    assert_eq!(
        (report.changed_steps.len(), report.replacements.len()),
        (2, 2)
    );
    let mut files = report.diff.as_ref().unwrap().affected_files.clone();
    files.sort();
    assert_eq!(files, ["flows/parts/open.yaml", "flows/save.yaml"]);

    let limits = HealLimits {
        max_changed_steps: 1,
        ..HealLimits::default()
    };
    let report = heal(
        &ws,
        &app,
        Options {
            limits,
            ..Options::default()
        },
    )
    .await;
    assert_eq!(report.status, HealStatus::Rejected, "{report:?}");
}

#[tokio::test]
async fn does_not_guess() {
    let ws = Workspace::with_flow("guess", FLOW);
    let unrelated = App::new(
        vec![vec![("help", "Help"), ("cancel", "Cancel")]],
        Vec::new(),
    );
    let report = heal(&ws, &unrelated, Options::default()).await;
    assert_eq!(
        (report.status, report.runs),
        (HealStatus::NoCandidate, 1),
        "{report:?}"
    );

    // A similar button that leads somewhere else.
    let wrong = App::new(vec![vec![("save_draft", "Save draft")]], Vec::new());
    let report = heal(&ws, &wrong, Options::default()).await;
    assert_eq!(report.status, HealStatus::VerificationFailed, "{report:?}");
    assert!(!report.notes.is_empty());

    // The caller's own rules apply to repairs too.
    let options = Options {
        forbidden: Some("Save note"),
        ..Options::default()
    };
    let report = heal(&ws, &App::renamed(), options).await;
    assert_eq!(
        (report.status, report.runs),
        (HealStatus::Rejected, 1),
        "{report:?}"
    );
}

struct Model {
    answer: Result<Option<usize>, String>,
    seen: Mutex<Vec<String>>,
}

impl ElementChooser for Model {
    fn choose<'a>(
        &'a self,
        command: &'a str,
        missing: &'a SelectorQuery,
        elements: &'a [ElementChoice],
    ) -> ElementChooserFuture<'a> {
        let request = format!("{command} {missing:?} {elements:?}");
        self.seen.lock().unwrap().push(request);
        Box::pin(async { self.answer.clone() })
    }
}

#[tokio::test]
async fn a_model_only_picks_from_the_screen_and_is_verified() {
    let ws = Workspace::with_flow("model", FLOW);
    let app = App::new(
        vec![vec![("", "Keep")], vec![("", "Saved")]],
        vec![(0, "Keep", 1)],
    );
    let ask = |answer| Model {
        answer,
        seen: Mutex::default(),
    };

    let model = ask(Ok(Some(0)));
    let options = Options {
        chooser: Some(&model),
        ..Options::default()
    };
    let report = heal(&ws, &app, options).await;
    assert_eq!(report.status, HealStatus::Healed, "{report:?}");
    assert_eq!(
        (report.source, report.model_calls),
        (Some(HealSource::Model), 1)
    );
    let seen = model.seen.lock().unwrap().join("\n");
    assert!(
        seen.contains("Keep") && !seen.contains(APP) && !seen.contains("flows"),
        "{seen}"
    );

    for answer in [Ok(Some(7)), Ok(None), Err("no answer".to_string())] {
        let model = ask(answer);
        let options = Options {
            chooser: Some(&model),
            ..Options::default()
        };
        let report = heal(&ws, &app, options).await;
        assert_eq!((report.status, report.runs), (HealStatus::NoCandidate, 1));
        assert_eq!(report.notes.len(), 1);
    }

    // A sure match needs no model.
    let model = ask(Ok(Some(0)));
    let options = Options {
        chooser: Some(&model),
        ..Options::default()
    };
    let report = heal(&ws, &App::renamed(), options).await;
    assert_eq!((report.status, report.model_calls), (HealStatus::Healed, 0));
}

#[tokio::test]
async fn applies_to_a_plain_flow_file_and_records_it() {
    let ws = Workspace::with_flow("apply-file", FLOW);
    let store = ws.store();
    let name = FlowName::File(Path::new("flows/save.yaml"));
    let flow = resolve_flow(&ws.0, name, &identity("unused"), Some(&store), None).unwrap();
    assert_eq!(
        (&flow.owner, flow.goal.as_str()),
        (&FlowOwner::File, "flows/save.yaml")
    );
    let report = heal(&ws, &App::renamed(), Options::default()).await;

    let applied = apply(&ws, &flow, &report, Some(&store), None).unwrap();
    assert_eq!(ws.read("flows/save.yaml"), HEALED);
    assert_eq!(applied.written_files, ["flows/save.yaml"]);
    assert!(applied.recorded && applied.warning.is_none(), "{applied:?}");
    assert_eq!(
        ws.read(&applied.patch_path),
        report.diff.as_ref().unwrap().contents
    );
    let walk = store.list_walks().unwrap().remove(0);
    assert_eq!(walk.origin, Some(WalkOrigin::Repair));
    let healed = report.closure_sha256.as_deref().unwrap();
    assert!(is_healed_closure(walk.repair_history.as_deref(), healed));

    // The same repair does not fit the changed file.
    let again = apply(&ws, &flow, &report, Some(&store), None);
    assert!(matches!(again, Err(ApplyError::FlowChanged)), "{again:?}");
}

#[cfg(unix)]
#[tokio::test]
async fn does_not_write_through_a_symbolic_link() {
    let ws = Workspace::with_flow("apply-link", FLOW);
    let name = FlowName::File(Path::new("flows/save.yaml"));
    let flow = resolve_flow(&ws.0, name, &identity("unused"), None, None).unwrap();
    let report = heal(&ws, &App::renamed(), Options::default()).await;
    fs::rename(ws.0.join("flows/save.yaml"), ws.0.join("flows/real.yaml")).unwrap();
    std::os::unix::fs::symlink("real.yaml", ws.0.join("flows/save.yaml")).unwrap();
    assert!(apply(&ws, &flow, &report, None, None).is_err());
    assert_eq!(ws.read("flows/real.yaml"), FLOW);
    // The patch of a heal that failed is not left behind.
    let patches = ws.0.join(".deja/patches");
    assert!(!patches.exists() || fs::read_dir(patches).unwrap().next().is_none());
}

#[tokio::test]
async fn applies_to_a_remembered_goal_without_touching_other_files() {
    let ws = Workspace::with_flow("apply-goal", FLOW);
    let store = ws.store();
    let options = PersistVerifiedCandidateOptions {
        candidate_path: PathBuf::from("flows/save.yaml"),
        validation: RecordValidationInput::new(true, "2026-05-01T10:00:00Z"),
        expected_flow_sha256: None,
        expected_closure_sha256: None,
        exploration: None,
        repair_history: None,
    };
    let old = store
        .persist_verified_candidate(&identity("Save a note"), &options)
        .unwrap();
    let name = FlowName::Goal("save a  NOTE");
    let flow = resolve_flow(&ws.0, name, &identity("unused"), Some(&store), None).unwrap();
    assert!(matches!(flow.owner, FlowOwner::Stored(_)));
    let app = App::renamed();
    let report = heal_closure(&ws, &app, &flow.closure, Options::default()).await;
    let applied = apply(&ws, &flow, &report, Some(&store), None).unwrap();
    assert!(
        applied.written_files.is_empty() && applied.recorded,
        "{applied:?}"
    );
    let walk = store.list_walks().unwrap().remove(0);
    assert_eq!(walk.goal, "Save a note");
    assert_eq!(ws.read(&walk.flow_path), HEALED);
    assert_eq!(walk.repair_history.map(|repairs| repairs.len()), Some(1));
    let staged = fs::read_dir(ws.0.join(".deja/attempts")).unwrap().count();
    assert_eq!(staged, 0);
    assert_eq!(ws.read("flows/save.yaml"), FLOW);
    assert_eq!(ws.read(&old.flow_path), FLOW);
    let own_copy = FlowName::File(Path::new(&old.flow_path));
    assert!(resolve_flow(&ws.0, own_copy, &identity("unused"), None, None).is_err());
}

fn manifest_for(ws: &Workspace) -> WalkManifest {
    let closure = ws.closure("flows/save.yaml");
    let mut manifest = empty_walk_manifest();
    manifest.walks.push(ManifestWalk {
        goal: "save a note".to_string(),
        app_id: APP.to_string(),
        platform: "ios".to_string(),
        adapter: "ios-native".to_string(),
        browser: None,
        flow: "flows/save.yaml".to_string(),
        assertions_sha256: assertions_sha256(&closure).unwrap(),
        closure_sha256: closure.sha256,
        owner_rules: None,
        profile: None,
    });
    manifest
}

#[test]
fn a_manifest_flow_with_other_assertions_is_refused_by_goal_and_by_file() {
    let ws = Workspace::with_flow("manifest-drift", FLOW);
    let options = ConsumerFlowsOptions::new(&ws.0, "deja.walks.json");
    let consumer = ConsumerFlows::new(options).unwrap();
    consumer.write_manifest(&manifest_for(&ws)).unwrap();
    let id = identity("unused");
    let resolve = |name| resolve_flow(&ws.0, name, &id, None, Some(&consumer));
    let names = [
        FlowName::Goal("save a note"),
        FlowName::File(Path::new("flows/save.yaml")),
    ];

    // The healer may start from other steps, but not from other assertions.
    ws.write("flows/save.yaml", &FLOW.replace("# keep", "# kept"));
    for name in names {
        assert!(resolve(name).is_ok(), "{name:?}");
    }
    ws.write("flows/save.yaml", &FLOW.replace("Saved", ".*"));
    for name in names {
        let error = resolve(name).unwrap_err().to_string();
        assert!(error.contains("no longer match"), "{name:?}: {error}");
    }
}

#[tokio::test]
async fn applies_to_the_manifest_and_a_receipt_notices_later_drift() {
    let ws = Workspace::with_flow("apply-manifest", FLOW);
    let store = ws.store();
    let options = ConsumerFlowsOptions::new(&ws.0, "deja.walks.json");
    let consumer = ConsumerFlows::new(options).unwrap();
    consumer.write_manifest(&manifest_for(&ws)).unwrap();
    let before = consumer.load().unwrap().walks.remove(0);

    let id = identity("unused");
    let by_goal = resolve_flow(
        &ws.0,
        FlowName::Goal("Save a note"),
        &id,
        None,
        Some(&consumer),
    );
    let name = FlowName::File(Path::new("flows/save.yaml"));
    let flow = resolve_flow(&ws.0, name, &id, None, Some(&consumer)).unwrap();
    assert_eq!(by_goal.unwrap(), flow);
    let report = heal(&ws, &App::renamed(), Options::default()).await;
    let applied = apply(&ws, &flow, &report, Some(&store), Some(&consumer)).unwrap();
    assert!(applied.recorded, "{applied:?}");
    let after = consumer.load().unwrap().walks.remove(0);
    assert_eq!(after.assertions_sha256, before.assertions_sha256);
    assert_eq!(Some(&after.closure_sha256), report.closure_sha256.as_ref());

    let receipt = |manifest_sha256: Option<String>| {
        let subject = ReceiptSubject {
            app_id: APP.to_string(),
            platform: "ios".to_string(),
            adapter: Some("ios-native".to_string()),
            browser: None,
            runtime: None,
            build_fingerprint: "c".repeat(64),
            manifest_sha256,
            generated_at: "2026-10-01T12:00:00Z".to_string(),
        };
        let goal = ReceiptGoalEntry {
            goal_redacted: false,
            manifest_index: None,
            goal: "save a note".to_string(),
            outcome: "passed".to_string(),
            closure_sha256: Some(after.closure_sha256.clone()),
            assertions_sha256: Some(after.assertions_sha256.clone()),
            duration_ms: 1,
            attempts: 1,
            healed: true,
        };
        VerificationReceipt::seal(subject, vec![goal]).unwrap()
    };
    let check = |receipt: &VerificationReceipt, required: Option<&[String]>| {
        let snapshot = consumer.snapshot();
        let context = ReceiptCheckContext {
            workspace_root: &ws.0,
            identity: &id,
            store: Some(&store),
            manifest: Some(ReceiptManifest {
                consumer: &consumer,
                snapshot: snapshot.as_ref(),
            }),
            required_goals: required,
            redact: &str::to_string,
        };
        check_receipt(receipt, &context)
    };
    let good = receipt(manifest_sha256(&consumer).unwrap());
    assert_eq!(check(&good, None).problems, Vec::<String>::new());
    assert!(check(&good, Some(&["Save a note".to_string()])).valid);
    assert!(!check(&good, Some(&["sign in".to_string()])).valid);
    assert!(!check(&receipt(None), None).valid);
    let mut tampered = good.clone();
    tampered.goals[0].healed = false;
    assert!(!check(&tampered, None).valid);

    ws.write("flows/save.yaml", &HEALED.replace("Saved", "Sav.*"));
    let drifted = check(&good, None);
    assert_eq!(drifted.problems.len(), 1, "{drifted:?}");
    ws.write("flows/save.yaml", HEALED);
    consumer.write_manifest(&empty_walk_manifest()).unwrap();
    assert_eq!(check(&good, None).problems.len(), 2);
}

const JANE: &str = "save as jane-1";
const JOHN: &str = "save as john-2";

/// A receipt of redacted goals that all look the same, with the flow and the manifest entry of each.
fn redacted_receipt(
    manifest_sha256: Option<String>,
    goals: &[(&FlowClosure, Option<usize>)],
) -> VerificationReceipt {
    let subject = ReceiptSubject {
        app_id: APP.to_string(),
        platform: "ios".to_string(),
        adapter: identity("unused").adapter,
        build_fingerprint: "c".repeat(64),
        manifest_sha256,
        generated_at: "2026-10-01T12:00:00Z".to_string(),
        ..ReceiptSubject::default()
    };
    let goals = goals
        .iter()
        .map(|(closure, manifest_index)| ReceiptGoalEntry {
            goal: "save as <redacted-secret>".to_string(),
            goal_redacted: true,
            manifest_index: *manifest_index,
            outcome: "passed".to_string(),
            assertions_sha256: Some(assertions_sha256(closure).unwrap()),
            closure_sha256: Some(closure.sha256.clone()),
            duration_ms: 1,
            attempts: 1,
            healed: false,
        });
    VerificationReceipt::seal(subject, goals.collect()).unwrap()
}

#[test]
fn a_redacted_goal_never_passes_for_another_entry_of_the_manifest() {
    let ws = Workspace::with_flow("redacted-manifest", FLOW);
    let options = ConsumerFlowsOptions::new(&ws.0, "deja.walks.json");
    let consumer = ConsumerFlows::new(options).unwrap();
    let id = identity("unused");
    let mut manifest = manifest_for(&ws);
    let mut template = manifest.walks.remove(0);
    template.adapter = id.adapter.clone().unwrap();
    // The last one is for another target.
    for goal in [JANE, JOHN, "save as jack-3"] {
        let mut walk = template.clone();
        walk.goal = goal.to_string();
        manifest.walks.push(walk);
    }
    manifest.walks[2].adapter = "other".to_string();
    consumer.write_manifest(&manifest).unwrap();
    let manifest = consumer.load().unwrap();
    let index = |goal: &str| manifest_index(&manifest, goal, &id);
    let (jane, john) = (index(JANE), index(" Save as  john-2"));
    assert!(jane.is_some() && john.is_some() && jane != john);
    assert_eq!(index("save as jack-3"), None);
    let jack = (0..3).find(|i| ![jane, john].contains(&Some(*i)));

    let sha = manifest_sha256(&consumer).unwrap();
    let flow = ws.closure("flows/save.yaml");
    let check = |indices: &[Option<usize>], required: &[&str], secret: &str| {
        let goals: Vec<_> = indices.iter().map(|index| (&flow, *index)).collect();
        let required: Vec<String> = required.iter().map(ToString::to_string).collect();
        let snapshot = consumer.snapshot();
        let context = ReceiptCheckContext {
            workspace_root: &ws.0,
            identity: &id,
            store: None,
            manifest: Some(ReceiptManifest {
                consumer: &consumer,
                snapshot: snapshot.as_ref(),
            }),
            required_goals: Some(&required),
            redact: &|goal| goal.replace(secret, "<redacted-secret>"),
        };
        check_receipt(&redacted_receipt(sha.clone(), &goals), &context).problems
    };
    let ok = Vec::<String>::new();
    // Whatever is secret here now, also if only the other goal looks like the entry.
    for secret in ["jane-1", "john-2", "nothing"] {
        assert_eq!(check(&[jane], &[JANE], secret), ok);
        assert_eq!(check(&[jane, john], &[JANE, JOHN], secret), ok);
        for (index, required) in [(jane, JOHN), (john, JANE)] {
            let problems = check(&[index], &[required], secret);
            assert_eq!(problems.len(), 1, "{problems:?}");
            assert!(problems[0].contains("not in the receipt"), "{problems:?}");
        }
        let unbound = check(&[None], &[], secret);
        assert!(
            unbound[0].contains("ambiguous redacted goal"),
            "{unbound:?}"
        );
        for index in [jack, Some(3)] {
            let wrong = check(&[index], &[], secret);
            assert!(wrong[0].contains("not a goal for this target"), "{wrong:?}");
        }
    }
}

#[test]
fn a_receipt_is_checked_against_one_reading_of_the_manifest() {
    let ws = Workspace::with_flow("manifest-snapshot", FLOW);
    ws.write("flows/other.yaml", &FLOW.replace("Saved", "Stored"));
    let options = ConsumerFlowsOptions::new(&ws.0, "deja.walks.json");
    let consumer = ConsumerFlows::new(options).unwrap();
    let id = identity("unused");
    let write = |goals: &[(&str, &str)]| {
        let mut manifest = manifest_for(&ws);
        let mut template = manifest.walks.remove(0);
        template.adapter = id.adapter.clone().unwrap();
        for (goal, flow) in goals {
            let closure = ws.closure(flow);
            let mut walk = template.clone();
            walk.goal = (*goal).to_string();
            walk.flow = (*flow).to_string();
            walk.assertions_sha256 = assertions_sha256(&closure).unwrap();
            walk.closure_sha256 = closure.sha256;
            manifest.walks.push(walk);
        }
        consumer.write_manifest(&manifest).unwrap();
    };
    let check = |receipt: &VerificationReceipt, snapshot: &ManifestSnapshot, required: &str| {
        let required = [required.to_string()];
        let context = ReceiptCheckContext {
            workspace_root: &ws.0,
            identity: &id,
            store: None,
            manifest: Some(ReceiptManifest {
                consumer: &consumer,
                snapshot: Ok(snapshot),
            }),
            required_goals: Some(&required),
            redact: &str::to_string,
        };
        check_receipt(receipt, &context).problems
    };
    let ok = Vec::<String>::new();
    let (save, other) = ("flows/save.yaml", "flows/other.yaml");

    write(&[(JANE, save)]);
    let first = consumer.snapshot().unwrap();
    let bytes = fs::read(ws.0.join("deja.walks.json")).unwrap();
    assert_eq!(first.sha256, Some(hex::encode(Sha256::digest(bytes))));
    let flow = ws.closure(save);
    let mut receipt = redacted_receipt(first.sha256.clone(), &[(&flow, Some(0))]);
    assert_eq!(check(&receipt, &first, JANE), ok);

    // The file changes between reading it and the check. The same position now has another goal, and the
    // goal another flow, but nothing of that is mixed with the digest of the first reading.
    write(&[(JOHN, save), (JANE, other)]);
    let second = consumer.snapshot().unwrap();
    assert_ne!(first.sha256, second.sha256);
    assert_eq!(check(&receipt, &first, JANE), ok);
    let mixed = check(&receipt, &first, JOHN);
    assert_eq!(mixed.len(), 1, "{mixed:?}");
    assert!(mixed[0].contains("not in the receipt"), "{mixed:?}");
    let changed = check(&receipt, &second, JANE);
    assert!(changed[0].contains("manifest changed"), "{changed:?}");

    // Goals that are shown in full use the same reading.
    receipt.goals[0].goal = JANE.to_string();
    receipt.goals[0].goal_redacted = false;
    receipt.goals[0].manifest_index = None;
    receipt.receipt_sha256 = compute_receipt_sha256(&receipt).unwrap();
    assert_eq!(check(&receipt, &first, JANE), ok);
    fs::remove_file(ws.0.join("deja.walks.json")).unwrap();
    assert_eq!(check(&receipt, &first, JANE), ok);
}

#[test]
fn a_redacted_goal_of_the_store_is_refused_unless_it_can_only_be_one() {
    let ws = Workspace::with_flow("redacted-store", FLOW);
    ws.write("flows/other.yaml", &FLOW.replace("Saved", "Stored"));
    let store = ws.store();
    let remember = |goal: &str, flow: &str| {
        let options = PersistVerifiedCandidateOptions {
            candidate_path: PathBuf::from(flow),
            validation: RecordValidationInput::new(true, "2026-05-01T10:00:00Z"),
            expected_flow_sha256: None,
            expected_closure_sha256: None,
            exploration: None,
            repair_history: None,
        };
        let walk = store.persist_verified_candidate(&identity(goal), &options);
        stored_closure(&ws.0, &walk.unwrap()).unwrap()
    };
    let id = identity("unused");
    let check = |goals: &[&FlowClosure], required: &[&str], secrets: &[&str]| {
        let goals: Vec<_> = goals.iter().map(|closure| (*closure, None)).collect();
        let required: Vec<String> = required.iter().map(ToString::to_string).collect();
        let context = ReceiptCheckContext {
            workspace_root: &ws.0,
            identity: &id,
            store: Some(&store),
            manifest: None,
            required_goals: Some(&required),
            redact: &|goal| {
                let hide = |text: String, secret: &&str| text.replace(secret, "<redacted-secret>");
                secrets.iter().fold(goal.to_string(), hide)
            },
        };
        check_receipt(&redacted_receipt(None, &goals), &context).problems
    };
    let ok = Vec::<String>::new();
    let both = ["jane-1", "john-2"];

    let jane = remember(JANE, "flows/save.yaml");
    assert_eq!(check(&[&jane], &[JANE], &both), ok);
    let unknown = check(&[&jane], &[], &["john-2"]);
    assert!(unknown[0].contains("not known here"), "{unknown:?}");

    // The same text with another flow.
    let john = remember(JOHN, "flows/other.yaml");
    assert_eq!(check(&[&jane, &john], &[JANE, JOHN], &both), ok);
    let missing = check(&[&jane], &[JOHN], &both);
    assert!(missing[0].contains("not in the receipt"), "{missing:?}");

    // The same flow: nobody can tell, also if only one of them looks like the entry here.
    let john = remember(JOHN, "flows/save.yaml");
    assert_eq!(john.sha256, jane.sha256);
    for secrets in [&both[..], &["jane-1"], &["john-2"]] {
        for goals in [&[&jane][..], &[&jane, &john]] {
            let problems = check(goals, &[], secrets);
            assert_eq!(problems.len(), goals.len(), "{problems:?}");
            assert!(
                problems[0].contains("ambiguous redacted goal"),
                "{problems:?}"
            );
        }
    }
}

#[test]
fn a_receipt_of_one_browser_never_passes_for_another() {
    let ws = Workspace::with_flow("browser", FLOW);
    let closure = ws.closure("flows/save.yaml");
    let manifest_for = |browser: Option<&str>| {
        let mut manifest = manifest_for(&ws);
        let walk = &mut manifest.walks[0];
        walk.platform = "web".to_string();
        walk.browser = browser.map(str::to_string);
        manifest
    };
    let check = |recorded: Option<&str>, configured: Option<&str>| {
        let options = ConsumerFlowsOptions::new(&ws.0, "deja.walks.json");
        let consumer = ConsumerFlows::new(options).unwrap();
        // The manifest has the goal for the configured browser, so only the receipt can be wrong.
        consumer.write_manifest(&manifest_for(configured)).unwrap();
        let entry = consumer.load().unwrap().walks.remove(0);
        let subject = ReceiptSubject {
            app_id: APP.to_string(),
            platform: "web".to_string(),
            adapter: Some(entry.adapter.clone()),
            browser: recorded.map(str::to_string),
            runtime: None,
            build_fingerprint: "c".repeat(64),
            manifest_sha256: manifest_sha256(&consumer).unwrap(),
            generated_at: "2026-10-01T12:00:00Z".to_string(),
        };
        let goal = ReceiptGoalEntry {
            goal_redacted: false,
            manifest_index: None,
            goal: entry.goal.clone(),
            outcome: "passed".to_string(),
            closure_sha256: Some(closure.sha256.clone()),
            assertions_sha256: Some(entry.assertions_sha256.clone()),
            duration_ms: 1,
            attempts: 1,
            healed: false,
        };
        let id = WalkIdentity {
            platform: "web".to_string(),
            adapter: Some(entry.adapter),
            browser: configured.map(str::to_string),
            ..identity("unused")
        };
        let snapshot = consumer.snapshot();
        let context = ReceiptCheckContext {
            workspace_root: &ws.0,
            identity: &id,
            store: None,
            manifest: Some(ReceiptManifest {
                consumer: &consumer,
                snapshot: snapshot.as_ref(),
            }),
            required_goals: None,
            redact: &str::to_string,
        };
        let receipt = VerificationReceipt::seal(subject, vec![goal]).unwrap();
        check_receipt(&receipt, &context).problems
    };
    let (chromium, firefox) = (Some("chromium"), Some("firefox"));
    for same in [chromium, firefox] {
        assert_eq!(check(same, same), Vec::<String>::new());
    }
    for (recorded, configured, problem) in [
        (
            chromium,
            firefox,
            "the receipt is for browser chromium, not firefox",
        ),
        (
            firefox,
            chromium,
            "the receipt is for browser firefox, not chromium",
        ),
        (
            None,
            chromium,
            "the receipt is for browser none, not chromium",
        ),
    ] {
        assert_eq!(check(recorded, configured), [problem]);
    }
}

#[tokio::test]
async fn stops_when_cancelled() {
    let ws = Workspace::with_flow("cancel", FLOW);
    let closure = ws.closure("flows/save.yaml");
    let root = ws.0.clone();
    let cancel = CancellationToken::new();
    cancel.cancel();
    let app = App::renamed();
    let report = heal_flow(
        &HealRequest {
            driver: &app,
            app_id: APP,
            closure: &closure,
            config: &move |closure: &FlowClosure| {
                FlowExecutionConfig::new(root.clone()).with_closure_snapshot(closure)
            },
            policy: &|_: &FlowClosure| Ok(()),
            limits: HealLimits::default(),
            candidate_yaml: None,
            may_clear_state: true,
            chooser: None,
            ocr: None,
        },
        &cancel,
    )
    .await;
    assert_eq!(report.status, HealStatus::Cancelled);
    assert!(report.patch.is_none());
}

/// Finds `Save note` where the first row of [`App`] is.
#[derive(Debug)]
struct FakeOcr;

impl OcrProvider for FakeOcr {
    fn name(&self) -> &str {
        "fake"
    }

    fn recognize<'a>(&'a self, _: &'a [u8], _: &'a CancellationToken) -> OcrFuture<'a> {
        let frame = App::frame(0);
        Box::pin(std::future::ready(Ok(OcrFrame {
            width: 1170,
            height: 2532,
            lines: vec![OcrLine {
                text: "Save note".to_string(),
                confidence: 1.0,
                x: frame.x / 390.0,
                y: 1.0 - frame.bottom() / 844.0,
                width: frame.width / 390.0,
                height: frame.height / 844.0,
            }],
        })))
    }
}

#[tokio::test]
async fn heals_a_step_on_a_canvas_with_a_point_only_after_opting_in() {
    let ws = Workspace::with_flow("canvas", FLOW);
    let mut app = App::renamed();
    app.canvas = Some((0, Vec::new()));

    let report = heal(&ws, &app, Options::default()).await;
    assert_ne!(report.status, HealStatus::Healed, "{report:?}");
    assert_eq!(app.count("screenshot"), 0);

    let ocr = OcrFallback::new(Arc::new(FakeOcr), [""; 0]);
    let options = Options {
        ocr: Some(&ocr),
        ..Options::default()
    };
    let report = heal(&ws, &app, options).await;
    assert_eq!(report.status, HealStatus::Healed, "{report:?}");
    assert_eq!(app.count("screenshot"), 1, "the runs only use the tree");
    let diff = &report.diff.as_ref().unwrap().contents;
    assert!(diff.contains("point: \"31%,14%\""), "{diff}");
    assert!(!diff.contains("Save note"), "{diff}");
    assert!(
        report.notes.iter().any(|note| note.contains("pixels")),
        "{:?}",
        report.notes
    );
}

#[tokio::test]
async fn ocr_is_not_used_where_the_tree_has_names() {
    let ws = Workspace::with_flow("canvas-unused", FLOW);
    let app = App::renamed();
    let ocr = OcrFallback::new(Arc::new(FakeOcr), [""; 0]);
    let options = Options {
        ocr: Some(&ocr),
        ..Options::default()
    };
    let report = heal(&ws, &app, options).await;
    assert_eq!(report.status, HealStatus::Healed, "{report:?}");
    assert_eq!(app.count("screenshot"), 0);
}

fn timed_out(operation: &str) -> DriverError {
    DriverError::Timeout {
        operation: operation.to_string(),
        elapsed_ms: 5,
        detail: "no answer".to_string(),
    }
}

/// The tree of the first screen after the launch cannot be read, so only the launch knows its size.
#[tokio::test]
async fn heals_the_first_step_of_an_ios_flow_on_a_screen_with_an_unreadable_tree() {
    let ws = Workspace::with_flow("unreadable", FLOW);
    let ocr = OcrFallback::new(Arc::new(FakeOcr), [""; 0]);
    let app = |error: fn() -> DriverError| {
        let mut app = App::renamed();
        app.canvas = Some((0, Vec::new()));
        app.canvas_error = Some(error);
        app.launch_viewport = Some(UiSize::new(390.0, 844.0));
        app
    };
    let with_ocr = || Options {
        ocr: Some(&ocr),
        ..Options::default()
    };
    let busy: fn() -> DriverError = || DriverError::TreeBusy {
        operation: "hierarchy".to_string(),
        consecutive: 5,
        retry_after_ms: 5000,
        detail: "never idle".to_string(),
    };
    let overrun: fn() -> DriverError = || DriverError::Transport {
        operation: "wait_for_selector".to_string(),
        detail: "exceeded local deadline".to_string(),
        transient: true,
    };
    for error in [busy, || timed_out("hierarchy"), overrun] {
        let report = heal(&ws, &app(error), with_ocr()).await;
        assert_eq!(report.status, HealStatus::Healed, "{report:?}");
        let diff = &report.diff.as_ref().unwrap().contents;
        assert!(diff.contains("point: \"120,122\""), "{diff}");

        // Without the opt-in, nothing changes.
        let report = heal(&ws, &app(error), Options::default()).await;
        assert_eq!(report.status, HealStatus::Refused, "{report:?}");
    }

    // A crashed app has no tree either.
    for error in [busy, || timed_out("hierarchy"), overrun] {
        let mut crashed = app(error);
        crashed.crash = Some(DriverCrashSignal {
            source: deja_core::CrashSignalSource::CrashReport,
            report_file: Some("Notes.ips".to_string()),
            process: Some("Notes".to_string()),
            detail: None,
        });
        let report = heal(&ws, &crashed, with_ocr()).await;
        assert_eq!(report.status, HealStatus::Refused, "{report:?}");
        assert!(report.detail.contains("crashed"), "{}", report.detail);
        assert_eq!(crashed.count("screenshot"), 0);
    }

    let mut unknown_size = app(busy);
    unknown_size.launch_viewport = None;
    let report = heal(&ws, &unknown_size, with_ocr()).await;
    assert_eq!(report.status, HealStatus::NoCandidate, "{report:?}");
    let notes = report.notes.join("\n");
    assert!(notes.contains("size of its screen"), "{notes}");

    // Only the tree of the screen has a second source.
    let not_the_tree = app(|| timed_out("ensure_booted"));
    let report = heal(&ws, &not_the_tree, with_ocr()).await;
    assert_eq!(report.status, HealStatus::Refused, "{report:?}");
    assert_eq!(not_the_tree.count("screenshot"), 0);

    // The flow ran out of time while the tree could not be read.
    let slow = app(overrun);
    let options = Options {
        flow_timeout: Some(Duration::from_millis(20)),
        ..with_ocr()
    };
    let report = heal(&ws, &slow, options).await;
    assert_eq!(report.status, HealStatus::Refused, "{report:?}");
    assert_eq!(report.category, Some(FailureCategory::Timeout));
    assert_eq!(slow.count("screenshot"), 0);
}

/// The second screen can only fail after the first step is repaired.
#[tokio::test]
async fn heals_two_steps_on_screens_with_an_unreadable_tree() {
    let flow = "appId: com.example.notes\n---\n- launchApp\n- tapOn: \"Save\"\n- tapOn: \"Save it\"\n- assertVisible: Saved\n";
    let ws = Workspace::with_flow("two-unreadable", flow);
    let ocr = OcrFallback::new(Arc::new(FakeOcr), [""; 0]);
    for hangs in [false, true] {
        let row = || vec![("save", "Save note")];
        let mut app = App::new(
            vec![row(), row(), vec![("done", "Saved")]],
            vec![(0, "Save note", 1), (1, "Save note", 2)],
        );
        app.canvas = Some((0, Vec::new()));
        app.second_canvas = Some(1);
        app.canvas_hangs = hangs;
        app.canvas_error = Some(|| timed_out("hierarchy"));
        app.launch_viewport = Some(UiSize::new(390.0, 844.0));
        let options = Options {
            ocr: Some(&ocr),
            ..Options::default()
        };
        let report = heal(&ws, &app, options).await;
        assert_eq!(report.status, HealStatus::Healed, "{hangs}: {report:?}");
        let diff = &report.diff.as_ref().unwrap().contents;
        assert_eq!(diff.matches("point: \"120,122\"").count(), 2, "{diff}");
    }
}

#[tokio::test]
async fn heals_a_canvas_with_an_unnamed_control() {
    let ws = Workspace::with_flow("unnamed-control", FLOW);
    let mut app = App::new(
        vec![vec![("save", "Save note")], vec![("done", "Saved")]],
        vec![(0, "Save note", 1)],
    );
    app.canvas = Some((0, Vec::new()));
    app.canvas_has_unnamed_control = true;
    let ocr = OcrFallback::new(Arc::new(FakeOcr), [""; 0]);
    let options = Options {
        ocr: Some(&ocr),
        ..Options::default()
    };
    let report = heal(&ws, &app, options).await;
    assert_eq!(report.status, HealStatus::Healed, "{report:?}");
    assert!(report.diff.unwrap().contents.contains("point: "));
}
