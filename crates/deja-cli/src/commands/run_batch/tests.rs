use deja_core::assertions_sha256;
use deja_store::{
    RecordValidationInput, SqliteStoreOptions, UpsertWalkInput, now_iso8601, validate_store_id,
};
use tokio_util::sync::CancellationToken;

use super::orchestrator::{close_all_stores, scan_duration_medians_cancellable};
use super::worker::{acquire_manifest_lock_cancellable, apply_with_manifest_lock};
use super::*;
use crate::driver_factory::{DriverContext, DriverFactoryError};

#[test]
fn device_to_store_id_preserves_valid_and_sanitizes_complex_ids() {
    assert_eq!(device_to_store_id("d1"), "d1");
    assert_eq!(
        device_to_store_id("11111111-2222-3333-4444-555555555555"),
        "11111111-2222-3333-4444-555555555555"
    );

    let a = device_to_store_id("127.0.0.1:5555");
    let b = device_to_store_id("127.0.0.1/5555");
    assert_ne!(a, b);
    assert!(validate_store_id(&a).is_ok());
    assert!(validate_store_id(&b).is_ok());
    assert!(a.len() <= 128 && b.len() <= 128);

    let leading_punct = device_to_store_id(":::weird/device:::");
    assert!(validate_store_id(&leading_punct).is_ok());

    let very_long = "a".repeat(200) + ":port";
    let shortened = device_to_store_id(&very_long);
    assert!(shortened.len() <= 128);
    assert!(validate_store_id(&shortened).is_ok());
}

#[test]
fn compute_batch_exit_code_enforces_exact_priority() {
    assert_eq!(compute_batch_exit_code(true, 15, true, &[4, 5, 1]), 143);
    assert_eq!(compute_batch_exit_code(true, 2, true, &[4, 5, 1]), 130);
    assert_eq!(compute_batch_exit_code(true, 0, true, &[4, 5, 1]), 1);
    assert_eq!(compute_batch_exit_code(false, 0, true, &[4, 5, 1, 0]), 2);
    assert_eq!(
        compute_batch_exit_code(false, 0, false, &[7, 6, 3, 1, 2, 5, 4]),
        4
    );
    assert_eq!(
        compute_batch_exit_code(false, 0, false, &[7, 6, 3, 1, 2, 5]),
        5
    );
    assert_eq!(
        compute_batch_exit_code(false, 0, false, &[7, 6, 3, 1, 2]),
        2
    );
    assert_eq!(compute_batch_exit_code(false, 0, false, &[7, 6, 3, 1]), 1);
    assert_eq!(compute_batch_exit_code(false, 0, false, &[7, 6, 3]), 3);
    assert_eq!(compute_batch_exit_code(false, 0, false, &[7, 6]), 6);
    assert_eq!(compute_batch_exit_code(false, 0, false, &[7, 0]), 7);
    assert_eq!(compute_batch_exit_code(false, 0, false, &[0, 0]), 0);
}

#[tokio::test]
async fn acquire_manifest_lock_cancellable_aborts_on_pre_cancel_and_while_waiting() {
    // 1. Pre-cancelled token on an UNCONTENDED mutex must immediately return `None` (testing
    //    both biased select and the post-acquire cancellation recheck).
    let uncontended = Arc::new(AsyncMutex::new(()));
    let pre_cancel = CancellationToken::new();
    pre_cancel.cancel();
    assert!(
        acquire_manifest_lock_cancellable(&uncontended, &pre_cancel)
            .await
            .is_none()
    );

    // 2. Contended mutex held by another task: cancelling unblocks immediately WITHOUT waiting
    //    for the holder to release the lock.
    let contended = Arc::new(AsyncMutex::new(()));
    let held = contended.lock().await;
    let cancel = CancellationToken::new();
    let cancel_bg = cancel.clone();
    let waiter_mutex = Arc::clone(&contended);
    let waiter = tokio::spawn(async move {
        acquire_manifest_lock_cancellable(&waiter_mutex, &cancel_bg)
            .await
            .is_some()
    });
    tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    cancel.cancel();
    let acquired = tokio::time::timeout(std::time::Duration::from_secs(2), waiter)
        .await
        .expect("waiting on manifest_mutex must unblock promptly on cancel")
        .unwrap();
    assert!(!acquired);
    drop(held);
}

#[tokio::test]
async fn a_suite_repair_that_waits_for_the_manifest_stops_when_cancelled() {
    let mutex = AsyncMutex::new(());
    let cancel = CancellationToken::new();
    let written = apply_with_manifest_lock(&mutex, &cancel, || Ok("written")).await;
    assert_eq!(written, Ok("written"));

    let _held = mutex.lock().await;
    let waiting = apply_with_manifest_lock(&mutex, &cancel, || -> Result<(), String> {
        panic!("nothing may be written")
    });
    let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(waiting, async { cancel.cancel() })
    })
    .await
    .expect("must not wait for the lock");
    assert!(result.unwrap_err().contains("cancelled"));
}

#[tokio::test]
async fn regression_deja66_r2_f3_held_manifest_mutex_cancel_writes_no_sqlite_or_manifest() {
    use std::collections::BTreeMap;
    use std::fs;
    use std::sync::Mutex as StdMutex;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use deja_core::{
        DEFAULT_FLOW_SCHEMA_VERSION, MANIFEST_HASH_VERSION, ManifestWalk, WALK_MANIFEST_VERSION,
        WalkIdentity, WalkManifest, collect_flow_closure, fingerprint_file,
        serialize_walk_manifest,
    };
    use deja_flow::{
        DriverCapabilities, DriverCapability, DriverCrashSignal, DriverFuture, KeyPress,
        LaunchOptions, OpenLinkOptions, PlatformDriver, SwipeParams, UiHierarchy, UiNode, UiPoint,
        UiRect, UiSize,
    };
    use tokio::sync::oneshot;

    use crate::driver_factory::{
        DoctorCheck, DoctorProbeRequest, DoctorProbes, DriverFactory, FactoryFuture,
    };
    use crate::output::OutputSink;

    struct NoopProbes;
    impl DoctorProbes for NoopProbes {
        fn probe<'a>(
            &'a self,
            _req: &'a DoctorProbeRequest,
        ) -> FactoryFuture<'a, Vec<DoctorCheck>> {
            Box::pin(async { Vec::new() })
        }
    }

    struct NotifyPassDriver {
        caps: DriverCapabilities,
        on_first_observe: Arc<StdMutex<Option<oneshot::Sender<()>>>>,
    }
    impl PlatformDriver for NotifyPassDriver {
        fn platform(&self) -> &'static str {
            "ios"
        }
        fn capabilities(&self) -> &DriverCapabilities {
            &self.caps
        }
        fn ensure_session<'a>(&'a self, _cancel: &'a CancellationToken) -> DriverFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }
        fn launch_app<'a>(
            &'a self,
            _app_id: &'a str,
            _opts: &'a LaunchOptions,
            _cancel: &'a CancellationToken,
        ) -> DriverFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }
        fn stop_app<'a>(
            &'a self,
            _app_id: &'a str,
            _cancel: &'a CancellationToken,
        ) -> DriverFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }
        fn kill_app<'a>(
            &'a self,
            _app_id: &'a str,
            _cancel: &'a CancellationToken,
        ) -> DriverFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }
        fn clear_state<'a>(
            &'a self,
            _app_id: &'a str,
            _cancel: &'a CancellationToken,
        ) -> DriverFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }
        fn clear_keychain<'a>(&'a self, _cancel: &'a CancellationToken) -> DriverFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }
        fn open_link<'a>(
            &'a self,
            _app_id: Option<&'a str>,
            _url: &'a str,
            _opts: &'a OpenLinkOptions,
            _cancel: &'a CancellationToken,
        ) -> DriverFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }
        fn add_media<'a>(
            &'a self,
            _paths: &'a [PathBuf],
            _cancel: &'a CancellationToken,
        ) -> DriverFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }
        fn hierarchy<'a>(
            &'a self,
            app_id: &'a str,
            _include_system_ui: bool,
            _known_hash: Option<&'a str>,
            _cancel: &'a CancellationToken,
        ) -> DriverFuture<'a, UiHierarchy> {
            let tx = self.on_first_observe.lock().unwrap().take();
            let app = app_id.to_string();
            Box::pin(async move {
                if let Some(tx) = tx {
                    let _ = tx.send(());
                }
                let node = UiNode {
                    identifier: "ok".to_string(),
                    label: "Done".to_string(),
                    title: "Done".to_string(),
                    hittable: true,
                    frame: UiRect::new(10.0, 10.0, 100.0, 44.0),
                    ..UiNode::default()
                };
                Ok(UiHierarchy {
                    app_id: app,
                    state: "foreground".to_string(),
                    viewport: Some(UiSize::new(390.0, 844.0)),
                    density: None,
                    truncated: false,
                    hierarchy_hash: String::new(),
                    unchanged: false,
                    nodes: vec![node],
                })
            })
        }
        fn tap_point<'a>(
            &'a self,
            _app_id: &'a str,
            _point: UiPoint,
            _cancel: &'a CancellationToken,
        ) -> DriverFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }
        fn long_press_point<'a>(
            &'a self,
            _app_id: &'a str,
            _point: UiPoint,
            _duration_ms: Option<u64>,
            _cancel: &'a CancellationToken,
        ) -> DriverFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }
        fn double_tap_point<'a>(
            &'a self,
            _app_id: &'a str,
            _point: UiPoint,
            _cancel: &'a CancellationToken,
        ) -> DriverFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }
        fn swipe<'a>(
            &'a self,
            _params: &'a SwipeParams,
            _cancel: &'a CancellationToken,
        ) -> DriverFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }
        fn input_text<'a>(
            &'a self,
            _app_id: &'a str,
            _text: &'a str,
            _cancel: &'a CancellationToken,
        ) -> DriverFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }
        fn erase_text<'a>(
            &'a self,
            _app_id: &'a str,
            _count: u32,
            _cancel: &'a CancellationToken,
        ) -> DriverFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }
        fn press_key<'a>(
            &'a self,
            _app_id: &'a str,
            _key: &'a KeyPress,
            _cancel: &'a CancellationToken,
        ) -> DriverFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }
        fn hide_keyboard<'a>(
            &'a self,
            _app_id: &'a str,
            _cancel: &'a CancellationToken,
        ) -> DriverFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }
        fn back<'a>(
            &'a self,
            _app_id: &'a str,
            _cancel: &'a CancellationToken,
        ) -> DriverFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }
        fn take_screenshot<'a>(
            &'a self,
            _app_id: &'a str,
            _cancel: &'a CancellationToken,
        ) -> DriverFuture<'a, Vec<u8>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn check_app_crash<'a>(
            &'a self,
            _app_id: &'a str,
            _since_epoch_ms: u64,
            _cancel: &'a CancellationToken,
        ) -> DriverFuture<'a, Option<DriverCrashSignal>> {
            Box::pin(async { Ok(None) })
        }
        fn shutdown<'a>(&'a self) -> DriverFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }
    }

    struct NotifyFactory {
        on_first_observe: Arc<StdMutex<Option<oneshot::Sender<()>>>>,
    }
    impl DriverFactory for NotifyFactory {
        fn resolve_runtime<'a>(
            &'a self,
            _ctx: &'a DriverContext,
            _cancel: &'a CancellationToken,
        ) -> FactoryFuture<'a, Result<Option<String>, DriverFactoryError>> {
            Box::pin(async { Ok(Some("ios-27.2".to_string())) })
        }
        fn create<'a>(
            &'a self,
            _ctx: &'a DriverContext,
            _cancel: &'a CancellationToken,
        ) -> FactoryFuture<'a, Result<Box<dyn PlatformDriver>, DriverFactoryError>> {
            let slot = Arc::clone(&self.on_first_observe);
            Box::pin(async move {
                Ok(Box::new(NotifyPassDriver {
                    caps: DriverCapabilities::with([
                        DriverCapability::AccessibilityTree,
                        DriverCapability::AppCrashReports,
                    ]),
                    on_first_observe: slot,
                }) as Box<dyn PlatformDriver>)
            })
        }
        fn install_app<'a>(
            &'a self,
            _ctx: &'a DriverContext,
            _cancel: &'a CancellationToken,
        ) -> FactoryFuture<'a, Result<(), DriverFactoryError>> {
            Box::pin(async { Ok(()) })
        }
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let root = std::env::temp_dir().join(format!(
        "deja-r2f3-manifest-mutex-{}-{nanos:x}",
        std::process::id()
    ));
    fs::create_dir_all(root.join("flows")).unwrap();
    fs::create_dir_all(root.join("build")).unwrap();
    fs::write(root.join("build/App.bin"), b"build-v1").unwrap();
    fs::write(
        root.join("flows/g1.yaml"),
        "appId: com.example.r2f3\n---\n- assertVisible: Done\n",
    )
    .unwrap();
    let cl = collect_flow_closure(&root, &root.join("flows/g1.yaml")).unwrap();
    let orig_assertions = assertions_sha256(&cl).unwrap();
    // Put a DIFFERENT closure hash in `deja.walks.json` (same assertions) so `--verify` would
    // rewrite `deja.walks.json` if `save_verified_manifest_walk` were ever called!
    let stale_manifest = WalkManifest {
        manifest_version: WALK_MANIFEST_VERSION,
        hash_version: MANIFEST_HASH_VERSION,
        walks: vec![ManifestWalk {
            goal: "g1".to_string(),
            app_id: "com.example.r2f3".to_string(),
            platform: "ios".to_string(),
            adapter: "maestro-ios/v1".to_string(),
            browser: None,
            flow: "flows/g1.yaml".to_string(),
            closure_sha256: "0".repeat(64),
            assertions_sha256: orig_assertions,
            owner_rules: None,
            profile: None,
        }],
    };
    let manifest_before = serialize_walk_manifest(&stale_manifest).unwrap();
    fs::write(root.join("deja.walks.json"), &manifest_before).unwrap();
    fs::write(
        root.join("deja.config.json"),
        serde_json::json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": "com.example.r2f3",
            "adapter": "maestro-ios/v1",
            "device": "00000000-0000-4000-8000-000000000001",
            "buildPath": "build/App.bin",
            "manifest": "deja.walks.json"
        })
        .to_string(),
    )
    .unwrap();

    let (obs_tx, obs_rx) = oneshot::channel();
    let factory = Arc::new(NotifyFactory {
        on_first_observe: Arc::new(StdMutex::new(Some(obs_tx))),
    });
    let (sink, captured) = OutputSink::captured();
    let cancel = CancellationToken::new();
    let deps = CliDeps {
        cwd: root.clone(),
        home_dir: Some(root.join(".home")),
        env: BTreeMap::new(),
        output: sink,
        driver_factory: factory,
        doctor_probes: Arc::new(NoopProbes),
        cancel: cancel.clone(),
        cancel_signal: Arc::new(std::sync::atomic::AtomicU8::new(0)),
        net: None,
    };
    let args = RunArgs {
        goal: Vec::new(),
        goals: None,
        all: true,
        devices: Vec::new(),
        changed_from: None,
        always_include: Vec::new(),
        fallback_all_on: Vec::new(),
        verify: true,
        checkpoints: false,
        net: crate::cli::NetFlags::default(),
        include_tags: Vec::new(),
        exclude_tags: Vec::new(),
        env: Vec::new(),
        trace: None,
        flow: None,
        device: None,
        store: None,
        junit: None,
        report: None,
        summary: false,
        rerun_failed: false,
        retries: None,
        audit: Default::default(),
    };

    // Hold `manifest_mutex` BEFORE starting `run_batch_inner` so the worker blocks right at
    // `acquire_manifest_lock_cancellable` after executing `g1`!
    let manifest_mutex = Arc::new(AsyncMutex::new(()));
    let held_guard = manifest_mutex.lock().await;

    let batch_fut = run_batch_inner(
        &args,
        None,
        true,
        &deps,
        None,
        None,
        None,
        Arc::clone(&manifest_mutex),
        None,
        None,
    );
    let cancel_trigger = cancel.clone();
    let canceller = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(3), obs_rx)
            .await
            .expect("driver hierarchy observe timed out")
            .expect("driver observe must run");
        // Brief settle so worker reaches `manifest_mutex.lock()` before cancel fires.
        tokio::time::sleep(Duration::from_millis(30)).await;
        cancel_trigger.cancel();
    });

    let code = tokio::time::timeout(Duration::from_secs(5), batch_fut)
        .await
        .expect("worker waiting on manifest_mutex must cancel without waiting for guard release");
    canceller.await.unwrap();
    drop(held_guard);

    assert_eq!(code, 1, "cancelled verify batch must exit 1");
    let stdout = captured.lock().unwrap().stdout.clone();
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["cancelled"], true);
    assert_eq!(parsed["goals"][0]["outcome"], "cancelled");

    // Manifest MUST be untouched (`"0" * 64` still intact)!
    assert_eq!(
        fs::read_to_string(root.join("deja.walks.json")).unwrap(),
        manifest_before,
        "cancelled worker waiting on manifest mutex must NOT update deja.walks.json"
    );
    // SQLite MUST contain zero validation runs for `g1`!
    let fp = fingerprint_file(&root, &root.join("build/App.bin")).unwrap();
    let ro = SqliteWalkStore::open_readonly(SqliteStoreOptions::new(&root)).unwrap();
    let runs = ro
        .list_validation_runs(&WalkIdentity {
            goal: "g1".to_string(),
            app_id: "com.example.r2f3".to_string(),
            platform: "ios".to_string(),
            flow_schema_version: DEFAULT_FLOW_SCHEMA_VERSION.to_string(),
            build_fingerprint: fp,
            adapter: Some("maestro-ios/v1".to_string()),
            browser: None,
        })
        .unwrap();
    assert!(
        runs.is_empty(),
        "cancelled worker waiting on manifest mutex must NOT write validation_runs to SQLite"
    );
    assert!(
        !root.join(".deja/memory/walks.sqlite.lock").exists(),
        "store lock must be cleaned up"
    );

    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn regression_deja66_r3_f4_duration_scan_cancellable_aborts_and_releases_locks() {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use deja_core::{DEFAULT_FLOW_SCHEMA_VERSION, WalkIdentity, collect_flow_closure};

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let root = std::env::temp_dir().join(format!(
        "deja-r3f4-dur-scan-{}-{nanos:x}",
        std::process::id()
    ));
    fs::create_dir_all(root.join("flows")).unwrap();
    let flow = root.join("flows/g.yaml");
    fs::write(&flow, "appId: com.example.r3f4\n---\n- assertVisible: Ok\n").unwrap();
    let cl = collect_flow_closure(&root, &flow).unwrap();
    let main_sha = cl
        .files
        .iter()
        .find(|f| f.path == cl.main)
        .unwrap()
        .sha256
        .clone();

    let s1 = Arc::new(
        SqliteWalkStore::open_writable(SqliteStoreOptions::new(&root).with_store_id("d1")).unwrap(),
    );
    for i in 0..20u64 {
        s1.upsert_walk(&UpsertWalkInput {
            identity: WalkIdentity {
                goal: format!("goal {i}"),
                app_id: "com.example.r3f4".to_string(),
                platform: "ios".to_string(),
                flow_schema_version: DEFAULT_FLOW_SCHEMA_VERSION.to_string(),
                build_fingerprint: format!("{i:064x}"),
                adapter: Some("maestro-ios/v1".to_string()),
                browser: None,
            },
            flow_path: "flows/g.yaml".to_string(),
            flow_sha256: main_sha.clone(),
            subflow_files: None,
            legacy_closure: false,
            closure_sha256: Some(cl.sha256.clone()),
            validation: RecordValidationInput::new(true, now_iso8601()).with_duration_ms(100 + i),
            exploration: None,
            repair_history: None,
        })
        .unwrap();
    }
    let stores = vec![Arc::clone(&s1)];

    // 1. Pre-cancelled scan returns `Err(None)` promptly.
    let pre_cancel = CancellationToken::new();
    pre_cancel.cancel();
    let res = scan_duration_medians_cancellable(&stores, &pre_cancel).await;
    assert!(matches!(res, Err(None)));

    // 2. Uncancelled scan succeeds with exact medians.
    let ok_cancel = CancellationToken::new();
    let medians = scan_duration_medians_cancellable(&stores, &ok_cancel)
        .await
        .expect("uncancelled scan succeeds");
    assert_eq!(medians.get("goal 0"), Some(&100));
    assert_eq!(medians.get("goal 19"), Some(&119));

    close_all_stores(&stores);
    assert!(
        !root
            .join(".deja/memory/stores/d1/walks.sqlite.lock")
            .exists(),
        "closing stores after cancelled duration scan must leave zero lock files"
    );
    let _ = fs::remove_dir_all(&root);
}
