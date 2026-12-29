//! Comprehensive deterministic CLI integration tests (subprocess + mock-driver in-process).

#[cfg(unix)]
#[path = "../../deja-core/tests/support/executable.rs"]
mod executable;

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use executable::make_executable;

use deja_cli::driver_factory::{
    DoctorCheck, DoctorCheckStatus, DoctorProbeRequest, DoctorProbes, DriverContext, DriverFactory,
    DriverFactoryError, FactoryFuture, ProxyGuard, ProxyWiring, RealDriverFactory,
    SharedStagedBuild, stage_and_verify_ios_app_bundle, verify_ios_app_bundle,
};
use deja_cli::output::OutputSink;
use deja_cli::{CliDeps, EMBEDDED_AGENT_GUIDE_MD, run_cli_from_args};
use deja_core::{
    CrashSignalSource, DEFAULT_FLOW_SCHEMA_VERSION, WalkIdentity, WalkOrigin, assertions_sha256,
    collect_flow_closure, fingerprint_file, fingerprint_tree,
};
use deja_driver_ios::{Simctl, SimctlEnv};
use deja_flow::{
    DriverCapabilities, DriverCapability, DriverCrashSignal, DriverError, DriverFuture, KeyPress,
    LaunchOptions, OpenLinkOptions, PlatformDriver, SwipeParams, UiHierarchy, UiNode, UiPoint,
    UiRect, UiSize,
};
use deja_store::{RecordValidationInput, SqliteStoreOptions, SqliteWalkStore, now_iso8601};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

static TEST_NONCE: AtomicU64 = AtomicU64::new(1);
const TEST_UDID: &str = "11111111-2222-3333-4444-555555555555";
const TEST_APP_ID: &str = "dev.deja.test.app";

struct TempWs {
    path: PathBuf,
}

impl TempWs {
    fn new(name: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = TEST_NONCE.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "deja-cli-int-{name}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let canonical = fs::canonicalize(&dir).unwrap();
        Self { path: canonical }
    }

    fn write(&self, rel: &str, content: &str) -> PathBuf {
        let full = self.path.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&full, content).unwrap();
        full
    }

    fn write_build(&self, rel: &str, bytes: &[u8]) -> PathBuf {
        let full = self.path.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&full, bytes).unwrap();
        full
    }
}

impl Drop for TempWs {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn deja_bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_deja"));
    cmd.env_remove("DEJA_DEVICE")
        .env_remove("DEJA_MAESTRO")
        .env_remove("DEJA_TIMEOUT_MS");
    cmd
}

// ---------------------------------------------------------------------------
// Mock Driver + Factory + Doctor Probes for deterministic in-process testing
// ---------------------------------------------------------------------------

type HierarchyScript = Arc<Mutex<Vec<UiHierarchy>>>;
type OnLaunchHook = Arc<dyn Fn(usize) + Send + Sync>;
type OnTapHook = Arc<dyn Fn(UiPoint) + Send + Sync>;
type OnEnsureSessionHook = Arc<dyn Fn() + Send + Sync>;
type OnCreateHook = Arc<dyn Fn(&DriverContext) + Send + Sync>;
type CapturedMedia = Arc<Mutex<Vec<(PathBuf, Vec<u8>)>>>;

#[derive(Clone)]
struct MockDriver {
    caps: DriverCapabilities,
    hierarchies: HierarchyScript,
    launch_count: Arc<AtomicUsize>,
    shutdown_count: Arc<AtomicUsize>,
    killed_apps: Arc<Mutex<Vec<String>>>,
    captured_media: CapturedMedia,
    crash_probe_calls: Arc<AtomicUsize>,
    crash_probe_delay_first: Option<Duration>,
    crash_probe_fails_first: bool,
    crash_signal: Arc<Mutex<Option<DriverCrashSignal>>>,
    on_launch: Option<OnLaunchHook>,
    on_tap: Option<OnTapHook>,
    on_ensure_session: Option<OnEnsureSessionHook>,
    no_keyboard_focus: bool,
    screenshot: MockScreenshot,
}

#[derive(Clone)]
enum MockScreenshot {
    Png,
    Fails,
    Hangs,
    /// The user cancels the run while the screenshot is being taken.
    Cancels(CancellationToken),
}

impl MockDriver {
    fn new(hierarchies: Vec<UiHierarchy>) -> Self {
        Self {
            caps: DriverCapabilities::with([
                DriverCapability::AccessibilityTree,
                DriverCapability::AppCrashReports,
            ]),
            hierarchies: Arc::new(Mutex::new(hierarchies)),
            launch_count: Arc::new(AtomicUsize::new(0)),
            shutdown_count: Arc::new(AtomicUsize::new(0)),
            killed_apps: Arc::new(Mutex::new(Vec::new())),
            captured_media: Arc::new(Mutex::new(Vec::new())),
            crash_probe_calls: Arc::new(AtomicUsize::new(0)),
            crash_probe_delay_first: None,
            crash_probe_fails_first: false,
            crash_signal: Arc::new(Mutex::new(None)),
            on_launch: None,
            on_tap: None,
            on_ensure_session: None,
            no_keyboard_focus: false,
            screenshot: MockScreenshot::Png,
        }
    }

    fn with_crash(self, sig: DriverCrashSignal) -> Self {
        *self.crash_signal.lock().unwrap() = Some(sig);
        self
    }

    fn with_crash_probe_delay_first(mut self, delay: Duration) -> Self {
        self.crash_probe_delay_first = Some(delay);
        self
    }

    fn with_on_launch(mut self, hook: OnLaunchHook) -> Self {
        self.on_launch = Some(hook);
        self
    }

    fn with_on_ensure_session(mut self, hook: OnEnsureSessionHook) -> Self {
        self.on_ensure_session = Some(hook);
        self
    }
}

fn node_with_label(id: &str, label: &str) -> UiNode {
    UiNode {
        index: 1,
        parent_index: None,
        depth: 0,
        source: "app".to_string(),
        element_type: "Button".to_string(),
        identifier: id.to_string(),
        label: label.to_string(),
        title: label.to_string(),
        enabled: true,
        hittable: true,
        is_on_screen: true,
        frame: UiRect::new(10.0, 20.0, 100.0, 44.0),
        ..UiNode::default()
    }
}

fn hierarchy_with_nodes(app_id: &str, nodes: Vec<UiNode>) -> UiHierarchy {
    let mut h = UiHierarchy {
        app_id: app_id.to_string(),
        state: "runningForeground".to_string(),
        viewport: Some(UiSize::new(390.0, 844.0)),
        density: None,
        truncated: false,
        hierarchy_hash: String::new(),
        unchanged: false,
        nodes,
    };
    h.hierarchy_hash = h.hierarchy_hash_hex();
    h
}

impl PlatformDriver for MockDriver {
    fn platform(&self) -> &'static str {
        "ios"
    }

    fn capabilities(&self) -> &DriverCapabilities {
        &self.caps
    }

    fn ensure_session<'a>(&'a self, cancel: &'a CancellationToken) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            if let Some(ref hook) = self.on_ensure_session {
                hook();
            }
            if cancel.is_cancelled() {
                return Err(DriverError::Cancelled);
            }
            Ok(())
        })
    }

    fn launch_app<'a>(
        &'a self,
        _app_id: &'a str,
        _opts: &'a LaunchOptions,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            let n = self.launch_count.fetch_add(1, Ordering::SeqCst) + 1;
            if let Some(ref hook) = self.on_launch {
                hook(n);
            }
            if cancel.is_cancelled() {
                return Err(DriverError::Cancelled);
            }
            Ok(())
        })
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
        app_id: &'a str,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        let app_id = app_id.to_string();
        Box::pin(async move {
            self.killed_apps.lock().unwrap().push(app_id);
            Ok(())
        })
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
        paths: &'a [PathBuf],
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        let paths = paths.to_vec();
        Box::pin(async move {
            let mut guard = self.captured_media.lock().unwrap();
            for p in paths {
                let bytes = fs::read(&p).unwrap_or_default();
                guard.push((p, bytes));
            }
            Ok(())
        })
    }

    fn hierarchy<'a>(
        &'a self,
        app_id: &'a str,
        _include_system_ui: bool,
        _known_hash: Option<&'a str>,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, UiHierarchy> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(DriverError::Cancelled);
            }
            let mut guard = self.hierarchies.lock().unwrap();
            let h = if guard.len() > 1 {
                guard.remove(0)
            } else if let Some(last) = guard.first() {
                last.clone()
            } else {
                hierarchy_with_nodes(app_id, Vec::new())
            };
            Ok(h)
        })
    }

    fn tap_point<'a>(
        &'a self,
        _app_id: &'a str,
        point: UiPoint,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            if let Some(ref hook) = self.on_tap {
                hook(point);
            }
            Ok(())
        })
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
        Box::pin(async {
            if self.no_keyboard_focus {
                return Err(DriverError::NoKeyboardFocus {
                    detail: "no focused text field".to_string(),
                });
            }
            Ok(())
        })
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
        Box::pin(async {
            match &self.screenshot {
                MockScreenshot::Png => Ok(b"\x89PNG\r\n\x1a\n".to_vec()),
                MockScreenshot::Fails => Err(DriverError::Transport {
                    operation: "take_screenshot".to_string(),
                    detail: "the app is not running".to_string(),
                    transient: false,
                }),
                MockScreenshot::Hangs => std::future::pending().await,
                MockScreenshot::Cancels(run) => {
                    run.cancel();
                    std::future::pending().await
                }
            }
        })
    }

    fn check_app_crash<'a>(
        &'a self,
        _app_id: &'a str,
        _since_epoch_ms: u64,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, Option<DriverCrashSignal>> {
        Box::pin(async move {
            let call_num = self.crash_probe_calls.fetch_add(1, Ordering::SeqCst) + 1;
            if call_num == 1
                && let Some(delay) = self.crash_probe_delay_first
            {
                tokio::select! {
                    _ = cancel.cancelled() => return Err(DriverError::Cancelled),
                    _ = tokio::time::sleep(delay) => {}
                }
            }
            if cancel.is_cancelled() {
                return Err(DriverError::Cancelled);
            }
            if call_num == 1 && self.crash_probe_fails_first {
                return Err(DriverError::Transport {
                    operation: "crash check".to_string(),
                    detail: "busy".to_string(),
                    transient: true,
                });
            }
            Ok(self.crash_signal.lock().unwrap().clone())
        })
    }

    fn shutdown<'a>(&'a self) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            self.shutdown_count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
    }
}

struct MockFactory {
    runtime: Option<String>,
    driver: MockDriver,
    create_calls: Arc<AtomicUsize>,
    on_create: Option<OnCreateHook>,
    verify_ios_stage_on_install: bool,
}

impl MockFactory {
    fn new(runtime: Option<&str>, driver: MockDriver) -> Self {
        Self {
            runtime: runtime.map(ToString::to_string),
            driver,
            create_calls: Arc::new(AtomicUsize::new(0)),
            on_create: None,
            verify_ios_stage_on_install: false,
        }
    }

    fn with_on_create(mut self, hook: OnCreateHook) -> Self {
        self.on_create = Some(hook);
        self
    }

    fn with_ios_stage_verification(mut self) -> Self {
        self.verify_ios_stage_on_install = true;
        self
    }
}

impl DriverFactory for MockFactory {
    fn resolve_runtime<'a>(
        &'a self,
        _ctx: &'a DriverContext,
        cancel: &'a CancellationToken,
    ) -> FactoryFuture<'a, Result<Option<String>, DriverFactoryError>> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(DriverFactoryError::Cancelled);
            }
            Ok(self.runtime.clone())
        })
    }

    fn create<'a>(
        &'a self,
        ctx: &'a DriverContext,
        cancel: &'a CancellationToken,
    ) -> FactoryFuture<'a, Result<Box<dyn PlatformDriver>, DriverFactoryError>> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(DriverFactoryError::Cancelled);
            }
            if let Some(ref hook) = self.on_create {
                hook(ctx);
            }
            self.create_calls.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(self.driver.clone()) as Box<dyn PlatformDriver>)
        })
    }

    fn install_app<'a>(
        &'a self,
        ctx: &'a DriverContext,
        _cancel: &'a CancellationToken,
    ) -> FactoryFuture<'a, Result<(), DriverFactoryError>> {
        Box::pin(async move {
            if self.verify_ios_stage_on_install && ctx.platform == "ios" {
                let _staged = stage_and_verify_ios_app_bundle(
                    &ctx.build_path,
                    &ctx.app_id,
                    ctx.expected_build_fingerprint.as_deref(),
                )
                .map_err(DriverFactoryError::UnsupportedOrConfig)?;
            }
            Ok(())
        })
    }
}

struct MockDoctorProbes {
    checks: Vec<DoctorCheck>,
}

impl DoctorProbes for MockDoctorProbes {
    fn probe<'a>(&'a self, _req: &'a DoctorProbeRequest) -> FactoryFuture<'a, Vec<DoctorCheck>> {
        let out = self.checks.clone();
        Box::pin(async move { out })
    }
}

fn make_deps(
    cwd: &Path,
    factory: Arc<dyn DriverFactory>,
    probes: Arc<dyn DoctorProbes>,
    cancel: CancellationToken,
) -> (CliDeps, Arc<Mutex<deja_cli::output::CapturedOutput>>) {
    let (sink, captured) = OutputSink::captured();
    let deps = CliDeps {
        cwd: cwd.to_path_buf(),
        env: BTreeMap::new(),
        home_dir: None,
        output: sink,
        driver_factory: factory,
        doctor_probes: probes,
        cancel,
        cancel_signal: Arc::new(AtomicU8::new(0)),
        net: None,
    };
    (deps, captured)
}

fn default_probes() -> Arc<dyn DoctorProbes> {
    Arc::new(MockDoctorProbes {
        checks: vec![DoctorCheck {
            name: "native-engine".to_string(),
            status: DoctorCheckStatus::Ready,
            required: true,
            detail: "Déjà native engine ready".to_string(),
            remediation: None,
        }],
    })
}

// ===========================================================================
// 1. Subprocess CLI tests (`CARGO_BIN_EXE_deja`)
// ===========================================================================

#[test]
fn completions_print_a_script_for_every_shell() {
    for (shell, marker) in [
        ("bash", "complete -F _deja"),
        ("zsh", "#compdef deja"),
        ("fish", "complete -c deja"),
        ("elvish", "edit:completion:arg-completer[deja]"),
        ("powershell", "Register-ArgumentCompleter"),
    ] {
        let out = deja_bin().args(["completions", shell]).output().unwrap();
        assert_eq!(out.status.code(), Some(0), "{shell}");
        assert!(out.stderr.is_empty(), "{shell}");
        let script = String::from_utf8(out.stdout).unwrap();
        assert!(script.contains(marker), "{shell} script lacks `{marker}`");
        assert!(script.contains("remember"), "{shell} lacks subcommands");
    }
    for args in [&["completions"][..], &["completions", "tcsh"]] {
        let out = deja_bin().args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
    }
}

#[test]
fn completions_fail_when_stdout_cannot_be_written() {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let out = deja_bin()
        .args(["completions", "bash"])
        .stdout(writer)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("could not write completions"));
}

#[test]
fn subprocess_version_help_guide_engine_install_and_usage_errors() {
    let ver = deja_bin().arg("--version").output().unwrap();
    assert_eq!(ver.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&ver.stdout).contains(env!("CARGO_PKG_VERSION")));

    let help = deja_bin().arg("--help").output().unwrap();
    assert_eq!(help.status.code(), Some(0));
    let help_text = String::from_utf8_lossy(&help.stdout);
    for cmd in [
        "run",
        "remember",
        "list",
        "inspect",
        "manifest",
        "gate",
        "doctor",
        "migrate",
        "guide",
        "completions",
    ] {
        assert!(help_text.contains(cmd), "help missing subcommand `{cmd}`");
    }

    let no_cmd = deja_bin().output().unwrap();
    assert_eq!(no_cmd.status.code(), Some(2));

    let guide = deja_bin().arg("guide").output().unwrap();
    assert_eq!(guide.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(guide.stdout).unwrap(),
        EMBEDDED_AGENT_GUIDE_MD
    );

    let eng = deja_bin().args(["engine", "install"]).output().unwrap();
    assert_eq!(eng.status.code(), Some(2));
    let eng_err = String::from_utf8_lossy(&eng.stderr);
    assert!(eng_err.contains("Déjà executes flows natively; Maestro is no longer required"));
    assert!(eng_err.contains("deja doctor --json"));

    let eng_json = deja_bin()
        .args(["engine", "install", "--json"])
        .output()
        .unwrap();
    assert_eq!(eng_json.status.code(), Some(2));
    let parsed: Value = serde_json::from_slice(&eng_json.stdout).unwrap();
    assert_eq!(
        parsed["error"]["message"],
        "Déjà executes flows natively; Maestro is no longer required"
    );

    // Reject `--flow` on `run` and `--verify` on `remember` with exit 2.
    let bad_run = deja_bin()
        .args(["run", "checkout", "--flow", "a.yaml"])
        .output()
        .unwrap();
    assert_eq!(bad_run.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad_run.stderr).contains("--flow"));

    let bad_rem = deja_bin()
        .args(["remember", "checkout", "--flow", "a.yaml", "--verify"])
        .output()
        .unwrap();
    assert_eq!(bad_rem.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad_rem.stderr).contains("--verify"));
}

#[test]
fn subprocess_capability_scoping_device_precedence_and_legacy_config_checks() {
    let ws = TempWs::new("cap-legacy");
    // Config WITHOUT buildPath or device (`DEJA-47`).
    ws.write(
        "deja.config.json",
        r#"{"workspaceRoot":".","platform":"ios","appId":"dev.deja.test.app","maestro":{"timeoutMs":60000}}"#,
    );

    // `list` succeeds without buildPath/device and emits `maestro.timeoutMs` deprecation warning.
    let list = deja_bin()
        .current_dir(&ws.path)
        .args(["list", "--json"])
        .output()
        .unwrap();
    assert_eq!(list.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&list.stderr).contains("maestro.timeoutMs"),
        "expected deprecation warning on stderr"
    );
    let list_json: Value = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(list_json["walks"].as_array().unwrap().len(), 0);

    // `run` with `--` dash-goal fails on missing buildPath (exit 2), proving `--` goal parsing works!
    let dash_run = deja_bin()
        .current_dir(&ws.path)
        .args(["run", "--summary", "--", "-dash-goal"])
        .output()
        .unwrap();
    assert_eq!(dash_run.status.code(), Some(2));
    let out_str = String::from_utf8_lossy(&dash_run.stdout);
    assert!(out_str.contains("deja-summary v=1 outcome=error"));
    assert!(out_str.contains("goal=-dash-goal"));

    // `DEJA_MAESTRO` env var fails closed exit 2.
    let maestro_env = deja_bin()
        .current_dir(&ws.path)
        .env("DEJA_MAESTRO", "/usr/local/bin/maestro")
        .args(["list"])
        .output()
        .unwrap();
    assert_eq!(maestro_env.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&maestro_env.stderr).contains("no longer supported"));

    // `openClaw` config section fails closed exit 2.
    ws.write(
        "openclaw.config.json",
        r#"{"workspaceRoot":".","platform":"ios","appId":"dev.deja.test.app","openClaw":{"executable":"openclaw"}}"#,
    );
    let oc = deja_bin()
        .current_dir(&ws.path)
        .args(["--config", "openclaw.config.json", "list"])
        .output()
        .unwrap();
    assert_eq!(oc.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&oc.stderr).contains("openClaw"));

    // `DEJA-48`: empty `--device ""` and empty `DEJA_DEVICE=""` fail closed exit 2.
    ws.write_build("app.bin", b"build-v1");
    ws.write(
        "exec.config.json",
        r#"{"workspaceRoot":".","platform":"ios","appId":"dev.deja.test.app","buildPath":"app.bin","device":"11111111-2222-3333-4444-555555555555"}"#,
    );
    let empty_flag = deja_bin()
        .current_dir(&ws.path)
        .args([
            "--config",
            "exec.config.json",
            "run",
            "checkout",
            "--device",
            "   ",
        ])
        .output()
        .unwrap();
    assert_eq!(empty_flag.status.code(), Some(2));

    let empty_env = deja_bin()
        .current_dir(&ws.path)
        .env("DEJA_DEVICE", " ")
        .args(["--config", "exec.config.json", "run", "checkout"])
        .output()
        .unwrap();
    assert_eq!(empty_env.status.code(), Some(2));

    // Invalid iOS UDID via DEJA_DEVICE overrides valid config.device and fails closed exit 2.
    let bad_udid = deja_bin()
        .current_dir(&ws.path)
        .env("DEJA_DEVICE", "not-a-valid-udid")
        .args(["--config", "exec.config.json", "run", "checkout"])
        .output()
        .unwrap();
    assert_eq!(bad_udid.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad_udid.stderr).contains("UDID"));
}

#[test]
fn subprocess_manifest_check_all_statuses_untracked_and_unsafe_bidi_fix() {
    let ws = TempWs::new("manifest-check");
    ws.write(
        "deja.config.json",
        r#"{
          "workspaceRoot": ".",
          "platform": "ios",
          "appId": "dev.deja.test.app",
          "adapter": "maestro-ios/v1",
          "manifest": "deja.walks.json",
          "flowsDir": "flows"
        }"#,
    );

    // Absent manifest fails closed with exit 2.
    let absent = deja_bin()
        .current_dir(&ws.path)
        .args(["manifest", "check", "--json"])
        .output()
        .unwrap();
    assert_eq!(absent.status.code(), Some(2));

    // Create flow files.
    let ok_path = ws.write(
        "flows/ok.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- assertVisible: Home\n",
    );
    let changed_path = ws.write(
        "flows/changed.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- assertVisible: Checkout\n",
    );
    let assert_only_path = ws.write(
        "flows/assert_only.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- assertVisible: Cart\n",
    );
    let mismatch_path = ws.write(
        "flows/mismatch.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- assertVisible: Profile\n",
    );
    let bidi_path = ws.write(
        "flows/bidi.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- assertVisible: Bidi\n",
    );
    let _untracked = ws.write(
        "flows/stray.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n",
    );

    let ok_cl = collect_flow_closure(&ws.path, &ok_path).unwrap();
    let ok_as = assertions_sha256(&ok_cl).unwrap();
    let ch_cl = collect_flow_closure(&ws.path, &changed_path).unwrap();
    let ch_as = assertions_sha256(&ch_cl).unwrap();
    let ao_cl = collect_flow_closure(&ws.path, &assert_only_path).unwrap();
    let mm_cl = collect_flow_closure(&ws.path, &mismatch_path).unwrap();
    let mm_as = assertions_sha256(&mm_cl).unwrap();
    let bi_cl = collect_flow_closure(&ws.path, &bidi_path).unwrap();
    let bi_as = assertions_sha256(&bi_cl).unwrap();

    // First test clean `ok` manifest + `--untracked` -> exit 0!
    let clean_manifest = json!({
        "manifestVersion": 1,
        "hashVersion": 1,
        "walks": [
            {
                "goal": "ok goal",
                "appId": "dev.deja.test.app",
                "platform": "ios",
                "adapter": "maestro-ios/v1",
                "flow": "flows/ok.yaml",
                "closureSha256": ok_cl.sha256,
                "assertionsSha256": ok_as
            }
        ]
    });
    ws.write(
        "deja.walks.json",
        &serde_json::to_string_pretty(&clean_manifest).unwrap(),
    );
    let ok_run = deja_bin()
        .current_dir(&ws.path)
        .args(["manifest", "check", "--untracked", "--json"])
        .output()
        .unwrap();
    assert_eq!(ok_run.status.code(), Some(0));
    let ok_json: Value = serde_json::from_slice(&ok_run.stdout).unwrap();
    assert_eq!(ok_json["ok"], true);
    let untracked = ok_json["untracked"].as_array().unwrap();
    assert!(untracked.iter().any(|v| v == "flows/stray.yaml"));

    // Now test all failing statuses + unsafe bidi goal -> exit 8!
    ws.write(
        "flows/changed.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- tapOn: Next\n- assertVisible: Different\n",
    );
    ws.write(
        "flows/bidi.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- tapOn: Changed\n- assertVisible: Bidi\n",
    );
    let bad_assert_hash = "0".repeat(64);
    let mixed_manifest = json!({
        "manifestVersion": 1,
        "hashVersion": 1,
        "walks": [
            {
                "goal": "ok goal",
                "appId": "dev.deja.test.app",
                "platform": "ios",
                "adapter": "maestro-ios/v1",
                "flow": "flows/ok.yaml",
                "closureSha256": ok_cl.sha256,
                "assertionsSha256": ok_as
            },
            {
                "goal": "changed goal",
                "appId": "dev.deja.test.app",
                "platform": "ios",
                "adapter": "maestro-ios/v1",
                "flow": "flows/changed.yaml",
                "closureSha256": ch_cl.sha256,
                "assertionsSha256": ch_as
            },
            {
                "goal": "assert drift",
                "appId": "dev.deja.test.app",
                "platform": "ios",
                "adapter": "maestro-ios/v1",
                "flow": "flows/assert_only.yaml",
                "closureSha256": ao_cl.sha256,
                "assertionsSha256": bad_assert_hash
            },
            {
                "goal": "other platform only",
                "appId": "dev.deja.test.app",
                "platform": "android",
                "adapter": "maestro-android/v1",
                "flow": "flows/mismatch.yaml",
                "closureSha256": mm_cl.sha256,
                "assertionsSha256": mm_as
            },
            {
                "goal": "missing flow goal",
                "appId": "dev.deja.test.app",
                "platform": "ios",
                "adapter": "maestro-ios/v1",
                "flow": "flows/does_not_exist.yaml",
                "closureSha256": ok_cl.sha256,
                "assertionsSha256": ok_as
            },
            {
                "goal": "bidi\u{202e}goal",
                "appId": "dev.deja.test.app",
                "platform": "ios",
                "adapter": "maestro-ios/v1",
                "flow": "flows/bidi.yaml",
                "closureSha256": bi_cl.sha256,
                "assertionsSha256": bi_as
            }
        ]
    });
    ws.write(
        "deja.walks.json",
        &serde_json::to_string_pretty(&mixed_manifest).unwrap(),
    );

    let check = deja_bin()
        .current_dir(&ws.path)
        .args(["manifest", "check", "--json"])
        .output()
        .unwrap();
    assert_eq!(check.status.code(), Some(8));
    let parsed: Value = serde_json::from_slice(&check.stdout).unwrap();
    assert_eq!(parsed["ok"], false);
    let entries = parsed["entries"].as_array().unwrap();

    let by_goal = |g: &str| entries.iter().find(|e| e["goal"] == g).unwrap();
    assert_eq!(by_goal("ok goal")["status"], "ok");
    assert_eq!(by_goal("changed goal")["status"], "flow-changed");
    assert_eq!(by_goal("changed goal")["assertionsAlsoChanged"], true);
    assert!(
        by_goal("changed goal")["fix"]
            .as_str()
            .unwrap()
            .contains("--verify")
    );
    assert_eq!(by_goal("assert drift")["status"], "assertions-changed");
    assert!(
        by_goal("assert drift")["fix"]
            .as_str()
            .unwrap()
            .contains("--accept-assertion-change")
    );
    assert_eq!(
        by_goal("other platform only")["status"],
        "identity-mismatch"
    );
    assert_eq!(
        by_goal("other platform only")["identity"]["field"],
        "platform"
    );
    assert_eq!(by_goal("missing flow goal")["status"], "missing-file");
    assert_eq!(by_goal("bidi\u{202e}goal")["status"], "flow-changed");
    assert!(by_goal("bidi\u{202e}goal")["fix"].is_null());
    assert_eq!(by_goal("bidi\u{202e}goal")["fixUnsafe"], true);
}

#[test]
fn subprocess_gate_multistore_runtime_and_tamper_refusal() {
    let ws = TempWs::new("gate");
    let build = ws.write_build("build/App.bin", b"binary-v1");
    let fp = fingerprint_file(&ws.path, &build).unwrap();
    ws.write(
        "deja.config.json",
        r#"{"workspaceRoot":".","platform":"ios","appId":"dev.deja.test.app","adapter":"maestro-ios/v1","buildPath":"build/App.bin"}"#,
    );
    let flow_a = ws.write(
        "flows/a.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- assertVisible: A\n",
    );
    let flow_b = ws.write(
        "flows/b.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- assertVisible: B\n",
    );

    // Seed goal A in store `sim-1` on `ios-27.2`, and goal B in store `sim-2` on `ios-27.2`.
    let id_a = WalkIdentity {
        goal: "goal a".to_string(),
        app_id: TEST_APP_ID.to_string(),
        platform: "ios".to_string(),
        flow_schema_version: DEFAULT_FLOW_SCHEMA_VERSION.to_string(),
        build_fingerprint: fp.clone(),
        adapter: Some("maestro-ios/v1".to_string()),
        browser: None,
    };
    let id_b = WalkIdentity {
        goal: "goal b".to_string(),
        ..id_a.clone()
    };

    let s1 =
        SqliteWalkStore::open_writable(SqliteStoreOptions::new(&ws.path).with_store_id("sim-1"))
            .unwrap();
    s1.persist_verified_candidate(
        &id_a,
        &deja_store::PersistVerifiedCandidateOptions {
            candidate_path: flow_a,
            validation: RecordValidationInput::new(true, now_iso8601())
                .with_origin(WalkOrigin::Remember)
                .with_runtime("ios-27.2"),
            expected_flow_sha256: None,
            expected_closure_sha256: None,
            exploration: None,
            repair_history: None,
        },
    )
    .unwrap();
    s1.close();

    let s2 =
        SqliteWalkStore::open_writable(SqliteStoreOptions::new(&ws.path).with_store_id("sim-2"))
            .unwrap();
    s2.persist_verified_candidate(
        &id_b,
        &deja_store::PersistVerifiedCandidateOptions {
            candidate_path: flow_b,
            validation: RecordValidationInput::new(true, now_iso8601())
                .with_origin(WalkOrigin::Remember)
                .with_runtime("ios-27.2"),
            expected_flow_sha256: None,
            expected_closure_sha256: None,
            exploration: None,
            repair_history: None,
        },
    )
    .unwrap();
    s2.close();

    ws.write("goals.txt", "# release goals\ngoal a\ngoal b\n");

    // Multi-store gate with matching runtime -> exit 0!
    let ev_path = ws.path.join(".deja/gate/release.json");
    let pass = deja_bin()
        .current_dir(&ws.path)
        .args([
            "gate",
            "--goals",
            "goals.txt",
            "--store",
            "sim-1",
            "--store",
            "sim-2",
            "--runtime",
            "ios-27.2",
            "--label",
            "deadbeef",
            "--evidence",
            ev_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(pass.status.code(), Some(0));
    let pass_json: Value = serde_json::from_slice(&pass.stdout).unwrap();
    assert_eq!(pass_json["verdict"], "passed");
    assert_eq!(pass_json["kind"], "deja-gate-evidence");
    assert!(ev_path.is_file());
    assert!(ws.path.join(".deja/gate/release.txt").is_file());

    // Re-running gate over valid previous evidence + untouched `.txt` succeeds!
    let rerun = deja_bin()
        .current_dir(&ws.path)
        .args([
            "gate",
            "--goals",
            "goals.txt",
            "--store",
            "sim-1",
            "--store",
            "sim-2",
            "--runtime",
            "ios-27.2",
            "--evidence",
            ev_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(rerun.status.code(), Some(0));

    // Tampering with sibling `.txt` makes gate refuse to clobber it -> exit 2!
    fs::write(ws.path.join(".deja/gate/release.txt"), "tampered").unwrap();
    let tampered_txt = deja_bin()
        .current_dir(&ws.path)
        .args([
            "gate",
            "--goals",
            "goals.txt",
            "--store",
            "sim-1",
            "--store",
            "sim-2",
            "--evidence",
            ev_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(tampered_txt.status.code(), Some(2));
    assert_eq!(
        fs::read_to_string(ws.path.join(".deja/gate/release.txt")).unwrap(),
        "tampered"
    );

    // Refuses writing inside `.deja/` outside `.deja/gate/` -> exit 2!
    let bad_dir = deja_bin()
        .current_dir(&ws.path)
        .args([
            "gate",
            "--goals",
            "goals.txt",
            "--store",
            "sim-1",
            "--evidence",
            ".deja/memory/evil.json",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_dir.status.code(), Some(2));

    // Refuses clobbering unrelated JSON file -> exit 2!
    ws.write("unrelated.json", r#"{"hello":"world"}"#);
    let unrelated = deja_bin()
        .current_dir(&ws.path)
        .args([
            "gate",
            "--goals",
            "goals.txt",
            "--store",
            "sim-1",
            "--evidence",
            "unrelated.json",
        ])
        .output()
        .unwrap();
    assert_eq!(unrelated.status.code(), Some(2));

    // Runtime mismatch (`ios-18.0`) -> gate closed (exit 10)!
    let closed = deja_bin()
        .current_dir(&ws.path)
        .args([
            "gate",
            "--goals",
            "goals.txt",
            "--store",
            "sim-1",
            "--store",
            "sim-2",
            "--runtime",
            "ios-18.0",
            "--evidence",
            ".deja/gate/closed.json",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(closed.status.code(), Some(10));
    let closed_json: Value = serde_json::from_slice(&closed.stdout).unwrap();
    assert_eq!(closed_json["verdict"], "closed");

    // Corrupt SQLite store -> exit 11 (`verdict == "error"`)!
    ws.write(
        ".deja/memory/stores/corrupt/walks.sqlite",
        "not a sqlite db",
    );
    let err_gate = deja_bin()
        .current_dir(&ws.path)
        .args([
            "gate",
            "--goals",
            "goals.txt",
            "--store",
            "corrupt",
            "--evidence",
            ".deja/gate/err.json",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(err_gate.status.code(), Some(11));
    let err_json: Value = serde_json::from_slice(&err_gate.stdout).unwrap();
    assert_eq!(err_json["verdict"], "error");
}

#[test]
fn subprocess_migrate_dry_run_real_import_list_and_inspect() {
    let ws = TempWs::new("migrate-inspect");
    ws.write(
        "deja.config.json",
        r#"{"workspaceRoot":".","platform":"ios","appId":"dev.deja.test.app","adapter":"maestro-ios/v1"}"#,
    );
    let flow_sha = "a".repeat(64);
    let build_fp = "b".repeat(64);
    let legacy_json = json!({
        "schemaVersion": 3,
        "walks": [{
            "goal": "Complete Checkout",
            "goalKey": "complete checkout",
            "appId": "dev.deja.test.app",
            "platform": "ios",
            "flowSchemaVersion": "maestro/v1",
            "buildFingerprint": build_fp,
            "adapter": "maestro-ios/v1",
            "flowPath": ".deja/flows/complete-checkout/ios-aaa.yaml",
            "flowSha256": flow_sha,
            "subflowFiles": [],
            "lastValidation": { "passed": true, "at": "2026-01-01T00:00:00Z" },
            "validationHistory": [{ "passed": true, "at": "2026-01-01T00:00:00Z", "flowSha256": flow_sha }],
            "origin": "remember"
        }]
    });
    let legacy_text = serde_json::to_string_pretty(&legacy_json).unwrap();
    let legacy_path = ws.write(".deja/memory/walks.json", &legacy_text);

    // `--dry-run` does not create SQLite or alter `walks.json`.
    let dry = deja_bin()
        .current_dir(&ws.path)
        .args(["migrate", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert_eq!(dry.status.code(), Some(0));
    let dry_json: Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dry_json["dryRun"], true);
    assert_eq!(dry_json["walksToImport"], 1);
    assert!(!ws.path.join(".deja/memory/walks.sqlite").exists());

    // Real migrate imports into SQLite v5 without modifying `walks.json`.
    let mig = deja_bin()
        .current_dir(&ws.path)
        .args(["migrate", "--json"])
        .output()
        .unwrap();
    assert_eq!(mig.status.code(), Some(0));
    let mig_json: Value = serde_json::from_slice(&mig.stdout).unwrap();
    assert_eq!(mig_json["importedWalks"], 1);
    assert_eq!(fs::read_to_string(&legacy_path).unwrap(), legacy_text);

    // `list` sees imported walk; `inspect <goal>` returns walk + validationRuns.
    let list = deja_bin()
        .current_dir(&ws.path)
        .args(["list", "--json"])
        .output()
        .unwrap();
    assert_eq!(list.status.code(), Some(0));
    let list_json: Value = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(list_json["walks"][0]["goalKey"], "complete checkout");

    let insp = deja_bin()
        .current_dir(&ws.path)
        .args(["inspect", "Complete Checkout", "--json"])
        .output()
        .unwrap();
    assert_eq!(insp.status.code(), Some(0));
    let insp_json: Value = serde_json::from_slice(&insp.stdout).unwrap();
    assert_eq!(insp_json["walk"]["goalKey"], "complete checkout");
    assert_eq!(insp_json["validationRuns"].as_array().unwrap().len(), 1);
}

// ===========================================================================
// 2. In-process mock-driver tests (`run_cli_from_args` + `CliDeps`)
// ===========================================================================

#[tokio::test]
async fn remember_and_run_hit_timing_reports_junit_summary_and_per_store_isolation() {
    let ws = TempWs::new("remember-run");
    ws.write_build("build/App.bin", b"v1-bytes");
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin",
            "device": TEST_UDID,
            "manifest": "deja.walks.json",
            "fixtureCredentials": [
                { "label": "Secret", "value": "fixture-secret-value" }
            ]
        })
        .to_string(),
    );
    ws.write(
        "flows/checkout.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- assertVisible: Order confirmed\n",
    );

    let ok_tree = hierarchy_with_nodes(
        TEST_APP_ID,
        vec![node_with_label("order_confirmation", "Order confirmed")],
    );
    let driver = MockDriver::new(vec![ok_tree.clone()]);
    let shutdowns = Arc::clone(&driver.shutdown_count);
    let factory = Arc::new(MockFactory::new(Some("ios-27.2"), driver));

    // 1. `remember` passes, writes `deja.walks.json`, SQLite, per-store latest, `--report`, `--junit`, `--summary`.
    let (deps, cap) = make_deps(
        &ws.path,
        factory.clone(),
        default_probes(),
        CancellationToken::new(),
    );
    let code = run_cli_from_args(
        [
            "deja",
            "remember",
            "complete checkout",
            "--flow",
            "flows/checkout.yaml",
            "--store",
            "sim-1",
            "--report",
            "out/rem.json",
            "--junit",
            "out/rem.xml",
            "--summary",
            "--json",
        ],
        &deps,
    )
    .await;
    assert_eq!(code, 0, "stderr: {}", cap.lock().unwrap().stderr);
    assert_eq!(shutdowns.load(Ordering::SeqCst), 1);

    let out = cap.lock().unwrap().clone();
    let rem_json: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(rem_json["outcome"], "remembered");
    assert_eq!(rem_json["modelCalls"], 0);
    assert_eq!(rem_json["runtime"], "ios-27.2");
    assert_eq!(rem_json["engine"]["version"], env!("CARGO_PKG_VERSION"));
    assert!(rem_json["timing"]["totalMs"].is_u64());
    assert!(out.stderr.contains("deja-summary v=1 outcome=remembered"));
    assert!(out.stderr.contains("goal=complete%20checkout"));

    // Per-store latest written under `.deja/reports/stores/sim-1/latest.json`, NOT default latest!
    assert!(
        ws.path
            .join(".deja/reports/stores/sim-1/latest.json")
            .is_file()
    );
    assert!(!ws.path.join(".deja/reports/latest.json").exists());
    assert!(ws.path.join("out/rem.json").is_file());
    assert!(ws.path.join("out/rem.xml").is_file());
    assert!(ws.path.join("deja.walks.json").is_file());
    // Lock file released cleanly.
    assert!(
        !ws.path
            .join(".deja/memory/stores/sim-1/walks.sqlite.lock")
            .exists()
    );

    // Verify `phase_timings_json` persisted in SQLite `validation_runs`.
    let ro =
        SqliteWalkStore::open_readonly(SqliteStoreOptions::new(&ws.path).with_store_id("sim-1"))
            .unwrap();
    let walks = ro.list_walks().unwrap();
    assert_eq!(walks.len(), 1);
    let runs = ro.list_validation_runs(&walks[0].identity()).unwrap();
    assert_eq!(runs.len(), 1);
    assert!(runs[0].phase_timings_json.is_some());
    assert_eq!(runs[0].runtime.as_deref(), Some("ios-27.2"));

    // 2. `run` hits cache cleanly on same store + runtime.
    let (deps2, cap2) = make_deps(
        &ws.path,
        factory,
        default_probes(),
        CancellationToken::new(),
    );
    let run_code = run_cli_from_args(
        [
            "deja",
            "run",
            "complete checkout",
            "--store",
            "sim-1",
            "--summary",
            "--json",
        ],
        &deps2,
    )
    .await;
    assert_eq!(run_code, 0);
    let run_out = cap2.lock().unwrap().clone();
    let run_json: Value = serde_json::from_str(&run_out.stdout).unwrap();
    assert_eq!(run_json["outcome"], "passed");
    assert_eq!(run_json["cacheStatus"], "hit");
    assert!(run_out.stderr.contains("outcome=passed cache=hit"));
    assert_eq!(shutdowns.load(Ordering::SeqCst), 2);

    // 3. `inspect` of saved report preserves exit 0 and emits summary.
    let (deps3, cap3) = make_deps(
        &ws.path,
        Arc::new(MockFactory::new(Some("ios-27.2"), MockDriver::new(vec![]))),
        default_probes(),
        CancellationToken::new(),
    );
    let insp_code = run_cli_from_args(
        ["deja", "inspect", "out/rem.json", "--summary", "--json"],
        &deps3,
    )
    .await;
    assert_eq!(insp_code, 0);
    assert!(cap3.lock().unwrap().stderr.contains("outcome=remembered"));
}

#[tokio::test]
async fn remember_rejects_app_id_escape_forbidden_secret_and_mid_run_drift() {
    let ws = TempWs::new("remember-guards");
    ws.write_build("build/App.bin", b"v1");
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin",
            "device": TEST_UDID,
            "manifest": "deja.walks.json",
            "fixtureCredentials": [
                { "label": "Fixture PW", "value": "super-secret-fixture" }
            ]
        })
        .to_string(),
    );

    // 1. Wrong appId in nested step rejected with exit 2 and ZERO driver creation.
    ws.write(
        "flows/evil_app.yaml",
        "appId: dev.deja.test.app\n---\n- repeat:\n    times: 1\n    commands:\n      - killApp: com.apple.Preferences\n",
    );
    let factory = Arc::new(MockFactory::new(Some("ios-27.2"), MockDriver::new(vec![])));
    let (deps, _) = make_deps(
        &ws.path,
        factory.clone(),
        default_probes(),
        CancellationToken::new(),
    );
    let code = run_cli_from_args(
        ["deja", "remember", "evil", "--flow", "flows/evil_app.yaml"],
        &deps,
    )
    .await;
    assert_eq!(code, 2);
    assert_eq!(factory.create_calls.load(Ordering::SeqCst), 0);

    // 2. Hardcoded fixture secret in manifest mode rejected with exit 2 and ZERO driver creation.
    ws.write(
        "flows/secret.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- inputText: super-secret-fixture\n",
    );
    let (deps2, cap2) = make_deps(
        &ws.path,
        factory.clone(),
        default_probes(),
        CancellationToken::new(),
    );
    let code2 = run_cli_from_args(
        ["deja", "remember", "sec", "--flow", "flows/secret.yaml"],
        &deps2,
    )
    .await;
    assert_eq!(code2, 2);
    assert_eq!(factory.create_calls.load(Ordering::SeqCst), 0);
    assert!(!cap2.lock().unwrap().stderr.contains("super-secret-fixture"));

    // 3. Mid-run drift: flow file changes while executing -> exit 6 (`flow-changed`), nothing saved!
    let drift_file = ws.write(
        "flows/drift.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- assertVisible: Ready\n",
    );
    let drift_file_clone = drift_file.clone();
    let drift_driver = MockDriver::new(vec![hierarchy_with_nodes(
        TEST_APP_ID,
        vec![node_with_label("ready", "Ready")],
    )])
    .with_on_launch(Arc::new(move |_| {
        fs::write(
            &drift_file_clone,
            "appId: dev.deja.test.app\n---\n- launchApp\n- tapOn: Sneaky\n- assertVisible: Ready\n",
        )
        .unwrap();
    }));
    let drift_factory = Arc::new(MockFactory::new(Some("ios-27.2"), drift_driver));
    let (deps3, cap3) = make_deps(
        &ws.path,
        drift_factory,
        default_probes(),
        CancellationToken::new(),
    );
    let code3 = run_cli_from_args(
        [
            "deja",
            "remember",
            "drift",
            "--flow",
            "flows/drift.yaml",
            "--json",
        ],
        &deps3,
    )
    .await;
    assert_eq!(code3, 6);
    let out3: Value = serde_json::from_str(&cap3.lock().unwrap().stdout).unwrap();
    assert_eq!(out3["outcome"], "flow-changed");
    assert!(!ws.path.join("deja.walks.json").exists());
}

#[tokio::test]
async fn run_flaky_retry_persists_flaky_failure_and_redacts_visible_context_and_junit() {
    let ws = TempWs::new("flaky-redact");
    let build = ws.write_build("build/App.bin", b"v1");
    let fp = fingerprint_file(&ws.path, &build).unwrap();
    let fake_provider_key = ["sk", "-1234567890abcdefghijklmnop"].concat();
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin",
            "device": TEST_UDID,
            "fixtureCredentials": [
                { "label": "Secret", "value": "fixture-pw-999" }
            ]
        })
        .to_string(),
    );
    let flow = ws.write(
        "flows/checkout.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- tapOn:\n    id: buy_btn\n- assertVisible: Done\n",
    );

    // Seed passing walk into classic store.
    let store = SqliteWalkStore::open_writable(SqliteStoreOptions::new(&ws.path)).unwrap();
    let id = WalkIdentity {
        goal: "checkout".to_string(),
        app_id: TEST_APP_ID.to_string(),
        platform: "ios".to_string(),
        flow_schema_version: DEFAULT_FLOW_SCHEMA_VERSION.to_string(),
        build_fingerprint: fp,
        adapter: Some("maestro-ios/v1".to_string()),
        browser: None,
    };
    store
        .persist_verified_candidate(
            &id,
            &deja_store::PersistVerifiedCandidateOptions {
                candidate_path: flow,
                validation: RecordValidationInput::new(true, now_iso8601())
                    .with_origin(WalkOrigin::Remember)
                    .with_runtime("ios-27.2"),
                expected_flow_sha256: None,
                expected_closure_sha256: None,
                exploration: None,
                repair_history: None,
            },
        )
        .unwrap();
    store.close();

    // Attempt 1 sees a screen WITHOUT `buy_btn` (so action fail-fast settles in 3 polls!)
    // containing BOTH a configured fixture value and an OpenAI-shaped provider key!
    // Attempt 2 sees `buy_btn` + `Done` and PASSES -> Flaky (exit 7)!
    let miss_tree = hierarchy_with_nodes(
        TEST_APP_ID,
        vec![node_with_label(
            "secret_field",
            &format!("pw=fixture-pw-999 key={fake_provider_key}"),
        )],
    );
    let hit_tree = hierarchy_with_nodes(
        TEST_APP_ID,
        vec![
            node_with_label("buy_btn", "Buy"),
            node_with_label("done", "Done"),
        ],
    );
    let driver = MockDriver::new(vec![
        miss_tree.clone(),
        miss_tree.clone(),
        miss_tree.clone(),
        hit_tree,
    ]);
    let factory = Arc::new(MockFactory::new(Some("ios-27.2"), driver));

    let (mut deps, cap) = make_deps(
        &ws.path,
        factory,
        default_probes(),
        CancellationToken::new(),
    );
    // This fixture fails attempt 1 through settled fail-fast; keep it immediate (DEJA-88).
    deps.env.insert(
        "DEJA_ACTION_FAIL_FAST_MIN_WAIT_MS".to_string(),
        "0".to_string(),
    );
    let code = run_cli_from_args(
        [
            "deja",
            "run",
            "checkout",
            "--rerun-failed",
            "--report",
            "out/flaky.json",
            "--junit",
            "out/flaky.xml",
            "--summary",
            "--json",
        ],
        &deps,
    )
    .await;
    assert_eq!(code, 7, "flaky run must exit 7");

    let out = cap.lock().unwrap().clone();
    assert!(!out.stdout.contains("fixture-pw-999"));
    assert!(!out.stdout.contains(&fake_provider_key));
    assert!(!out.stderr.contains("fixture-pw-999"));
    assert!(!out.stderr.contains(&fake_provider_key));

    let rep: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(rep["outcome"], "flaky");
    assert_eq!(rep["passed"], false);
    assert_eq!(rep["attempts"].as_array().unwrap().len(), 2);
    assert_eq!(rep["attempts"][0]["passed"], false);
    assert_eq!(rep["attempts"][1]["passed"], true);
    assert!(
        rep["visibleContext"]["items"].as_array().unwrap()[0]
            .as_str()
            .unwrap()
            .contains("<redacted-fixture-value>")
    );
    assert!(out.stderr.contains("outcome=flaky"));
    assert!(
        out.stderr
            .contains("attempts=2 attempt1=selector attempt2=none")
    );

    // Redacted multi-attempt JUnit has 2 cases and zero leaked secrets.
    let junit = fs::read_to_string(ws.path.join("out/flaky.xml")).unwrap();
    assert!(junit.contains("tests=\"2\""));
    assert!(junit.contains("failures=\"1\""));
    assert!(!junit.contains("fixture-pw-999"));
    assert!(!junit.contains(&fake_provider_key));

    // SQLite MUST record attempt 1 failure with `flaky: true`, NEVER a passing run!
    let ro = SqliteWalkStore::open_readonly(SqliteStoreOptions::new(&ws.path)).unwrap();
    let runs = ro.list_validation_runs(&id).unwrap();
    assert_eq!(runs.len(), 1);
    assert!(!runs[0].passed);
    assert!(runs[0].flaky);

    // Inspecting the saved flaky report preserves exit 7!
    let (deps_insp, _) = make_deps(
        &ws.path,
        Arc::new(MockFactory::new(None, MockDriver::new(vec![]))),
        default_probes(),
        CancellationToken::new(),
    );
    let insp_code =
        run_cli_from_args(["deja", "inspect", "out/flaky.json", "--json"], &deps_insp).await;
    assert_eq!(insp_code, 7);
}

#[tokio::test]
async fn run_crash_precedence_and_cancellation_guarantees_shutdown_and_lock_release() {
    let ws = TempWs::new("crash-cancel");
    let build = ws.write_build("build/App.bin", b"v1");
    let fp = fingerprint_file(&ws.path, &build).unwrap();
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin",
            "device": TEST_UDID
        })
        .to_string(),
    );
    let flow = ws.write(
        "flows/crash.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- tapOn:\n    id: missing_btn\n",
    );

    let store = SqliteWalkStore::open_writable(SqliteStoreOptions::new(&ws.path)).unwrap();
    let id = WalkIdentity {
        goal: "crash test".to_string(),
        app_id: TEST_APP_ID.to_string(),
        platform: "ios".to_string(),
        flow_schema_version: DEFAULT_FLOW_SCHEMA_VERSION.to_string(),
        build_fingerprint: fp,
        adapter: Some("maestro-ios/v1".to_string()),
        browser: None,
    };
    store
        .persist_verified_candidate(
            &id,
            &deja_store::PersistVerifiedCandidateOptions {
                candidate_path: flow,
                validation: RecordValidationInput::new(true, now_iso8601())
                    .with_origin(WalkOrigin::Remember)
                    .with_runtime("ios-27.2"),
                expected_flow_sha256: None,
                expected_closure_sha256: None,
                exploration: None,
                repair_history: None,
            },
        )
        .unwrap();
    store.close();

    // 1. `.ips` crash precedence beats `selector` failure.
    let empty_tree = hierarchy_with_nodes(TEST_APP_ID, vec![]);
    let crash_driver = MockDriver::new(vec![empty_tree.clone(), empty_tree.clone(), empty_tree])
        .with_crash(DriverCrashSignal {
            source: CrashSignalSource::CrashReport,
            report_file: Some("DejaFixture-2026-01-01.ips".to_string()),
            process: Some("DejaFixture".to_string()),
            detail: Some("EXC_BAD_ACCESS".to_string()),
        });
    let (deps, cap) = make_deps(
        &ws.path,
        Arc::new(MockFactory::new(Some("ios-27.2"), crash_driver)),
        default_probes(),
        CancellationToken::new(),
    );
    let code = run_cli_from_args(["deja", "run", "crash test", "--json"], &deps).await;
    assert_eq!(code, 1);
    let rep: Value = serde_json::from_str(&cap.lock().unwrap().stdout).unwrap();
    assert_eq!(rep["failure"]["category"], "app_crash");
    assert_eq!(rep["failure"]["repairEligible"], false);
    assert_eq!(
        rep["failure"]["crash"]["reportFile"],
        "DejaFixture-2026-01-01.ips"
    );

    // 2. CancellationToken mid-run guarantees `driver.shutdown()` and `WriterLock` release!
    let cancel = CancellationToken::new();
    let cancel_trigger = cancel.clone();
    let cancel_driver = MockDriver::new(vec![]).with_on_launch(Arc::new(move |_| {
        cancel_trigger.cancel();
    }));
    let shutdowns = Arc::clone(&cancel_driver.shutdown_count);
    let (deps_c, _) = make_deps(
        &ws.path,
        Arc::new(MockFactory::new(Some("ios-27.2"), cancel_driver)),
        default_probes(),
        cancel,
    );
    let cancel_code = run_cli_from_args(
        [
            "deja",
            "remember",
            "cancel goal",
            "--flow",
            "flows/crash.yaml",
        ],
        &deps_c,
    )
    .await;
    assert_eq!(cancel_code, 1);
    assert_eq!(
        shutdowns.load(Ordering::SeqCst),
        1,
        "driver.shutdown() must run on cancellation"
    );
    assert!(
        !ws.path.join(".deja/memory/walks.sqlite.lock").exists(),
        "WriterLock must be released on cancellation"
    );
}

#[tokio::test]
async fn doctor_emits_remediation_without_java_or_maestro_checks() {
    let ws = TempWs::new("doctor");
    ws.write(
        "deja.config.json",
        r#"{"workspaceRoot":".","platform":"ios","appId":"dev.deja.test.app"}"#,
    );
    let probes = Arc::new(MockDoctorProbes {
        checks: vec![
            DoctorCheck {
                name: "native-engine".to_string(),
                status: DoctorCheckStatus::Ready,
                required: true,
                detail: "Déjà native Rust engine".to_string(),
                remediation: None,
            },
            DoctorCheck {
                name: "ios-simulators".to_string(),
                status: DoctorCheckStatus::NotReady,
                required: true,
                detail: "No iOS runtimes found".to_string(),
                remediation: Some("Run: xcodebuild -downloadPlatform iOS".to_string()),
            },
        ],
    });
    let (deps, cap) = make_deps(
        &ws.path,
        Arc::new(MockFactory::new(None, MockDriver::new(vec![]))),
        probes,
        CancellationToken::new(),
    );
    let code = run_cli_from_args(["deja", "doctor", "--json"], &deps).await;
    assert_eq!(code, 1);
    let out = cap.lock().unwrap().stdout.clone();
    let parsed: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(parsed["ready"], false);
    assert_eq!(parsed["engine"]["native"], true);
    for check in parsed["checks"].as_array().unwrap() {
        let name = check["name"].as_str().unwrap().to_ascii_lowercase();
        assert!(!name.contains("java") && !name.contains("jdk") && !name.contains("maestro"));
        if check["status"] != "ready" {
            assert!(
                check["remediation"].as_str().is_some_and(|s| !s.is_empty()),
                "every non-ready doctor check must carry actionable remediation"
            );
        }
    }
}

#[tokio::test]
async fn manifest_verify_assertion_change_stale_build_and_retry_edge_cases() {
    let ws = TempWs::new("verify-stale-retry");
    ws.write_build("build/App.bin", b"build-v1");
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin",
            "device": TEST_UDID,
            "manifest": "deja.walks.json",
            "staleBuild": "replay-last-verified"
        })
        .to_string(),
    );
    ws.write(
        "flows/login.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- tapOn:\n    id: login_btn\n- assertVisible: Welcome\n",
    );

    let ok_tree = hierarchy_with_nodes(
        TEST_APP_ID,
        vec![
            node_with_label("login_btn", "Log in"),
            node_with_label("welcome", "Welcome"),
        ],
    );
    let factory = Arc::new(MockFactory::new(
        Some("ios-27.2"),
        MockDriver::new(vec![ok_tree.clone()]),
    ));

    // 1. Initial `remember` succeeds.
    let (deps, _) = make_deps(
        &ws.path,
        factory.clone(),
        default_probes(),
        CancellationToken::new(),
    );
    let code = run_cli_from_args(
        ["deja", "remember", "login", "--flow", "flows/login.yaml"],
        &deps,
    )
    .await;
    assert_eq!(code, 0);

    // 2. New build with unchanged flow triggers `staleBuild: replay-last-verified` in-place replay!
    ws.write_build("build/App.bin", b"build-v2");
    let (deps_sb, cap_sb) = make_deps(
        &ws.path,
        factory.clone(),
        default_probes(),
        CancellationToken::new(),
    );
    let sb_code = run_cli_from_args(["deja", "run", "login", "--json"], &deps_sb).await;
    assert_eq!(sb_code, 0);
    let sb_json: Value = serde_json::from_str(&cap_sb.lock().unwrap().stdout).unwrap();
    assert_eq!(sb_json["outcome"], "passed");
    assert_eq!(
        sb_json["replayedOnNewBuild"]["policy"],
        "replay-last-verified"
    );
    assert_eq!(sb_json["replayedOnNewBuild"]["recordedForNewBuild"], true);

    // 3. Action-only edit -> normal `run` exits 6 (`flow-changed`), `run --verify` passes & updates manifest!
    ws.write(
        "flows/login.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- tapOn:\n    id: login_btn\n- hideKeyboard\n- assertVisible: Welcome\n",
    );
    let (deps_fc, cap_fc) = make_deps(
        &ws.path,
        factory.clone(),
        default_probes(),
        CancellationToken::new(),
    );
    assert_eq!(
        run_cli_from_args(["deja", "run", "login", "--json"], &deps_fc).await,
        6
    );
    let fc_json: Value = serde_json::from_str(&cap_fc.lock().unwrap().stdout).unwrap();
    assert_eq!(fc_json["outcome"], "flow-changed");

    let (deps_v, cap_v) = make_deps(
        &ws.path,
        factory.clone(),
        default_probes(),
        CancellationToken::new(),
    );
    assert_eq!(
        run_cli_from_args(["deja", "run", "login", "--verify", "--json"], &deps_v).await,
        0
    );
    let v_json: Value = serde_json::from_str(&cap_v.lock().unwrap().stdout).unwrap();
    assert_eq!(v_json["outcome"], "passed");

    // 4. Assertion edit -> both `run --verify` and `remember` without `--accept-assertion-change` exit 6!
    ws.write(
        "flows/login.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- tapOn:\n    id: login_btn\n- assertVisible: Dashboard\n",
    );
    let (deps_ac1, cap_ac1) = make_deps(
        &ws.path,
        factory.clone(),
        default_probes(),
        CancellationToken::new(),
    );
    assert_eq!(
        run_cli_from_args(["deja", "run", "login", "--verify", "--json"], &deps_ac1).await,
        6
    );
    assert_eq!(
        serde_json::from_str::<Value>(&cap_ac1.lock().unwrap().stdout).unwrap()["outcome"],
        "assertions-changed"
    );

    let (deps_ac2, _) = make_deps(
        &ws.path,
        factory.clone(),
        default_probes(),
        CancellationToken::new(),
    );
    assert_eq!(
        run_cli_from_args(
            ["deja", "remember", "login", "--flow", "flows/login.yaml"],
            &deps_ac2,
        )
        .await,
        6
    );

    // With `--accept-assertion-change` + matching UI -> passes and updates manifest!
    let dash_tree = hierarchy_with_nodes(
        TEST_APP_ID,
        vec![
            node_with_label("login_btn", "Log in"),
            node_with_label("dash", "Dashboard"),
        ],
    );
    let dash_factory = Arc::new(MockFactory::new(
        Some("ios-27.2"),
        MockDriver::new(vec![dash_tree]),
    ));
    let (deps_ac3, _) = make_deps(
        &ws.path,
        dash_factory,
        default_probes(),
        CancellationToken::new(),
    );
    assert_eq!(
        run_cli_from_args(
            [
                "deja",
                "remember",
                "login",
                "--flow",
                "flows/login.yaml",
                "--accept-assertion-change",
            ],
            &deps_ac3,
        )
        .await,
        0
    );

    // 5. Consistent failure across `--rerun-failed` stays exit 1 (`flaky: false`)!
    let miss = hierarchy_with_nodes(TEST_APP_ID, vec![node_with_label("other", "Other")]);
    let fail_factory = Arc::new(MockFactory::new(
        Some("ios-27.2"),
        MockDriver::new(vec![miss]),
    ));
    let (deps_cf, cap_cf) = make_deps(
        &ws.path,
        fail_factory,
        default_probes(),
        CancellationToken::new(),
    );
    let cf_code = run_cli_from_args(
        ["deja", "run", "login", "--rerun-failed", "--json"],
        &deps_cf,
    )
    .await;
    assert_eq!(cf_code, 1);
    let cf_json: Value = serde_json::from_str(&cap_cf.lock().unwrap().stdout).unwrap();
    assert_eq!(cf_json["outcome"], "failed");
    assert_eq!(cf_json["attempts"].as_array().unwrap().len(), 2);

    // 6. Read-only `list` succeeds even while another writer holds `.lock` (and a second writer exits 5!).
    let held_writer = SqliteWalkStore::open_writable(SqliteStoreOptions::new(&ws.path)).unwrap();
    let (deps_ro, _) = make_deps(
        &ws.path,
        factory.clone(),
        default_probes(),
        CancellationToken::new(),
    );
    assert_eq!(
        run_cli_from_args(["deja", "list", "--json"], &deps_ro).await,
        0
    );
    let (deps_locked, _) = make_deps(
        &ws.path,
        factory,
        default_probes(),
        CancellationToken::new(),
    );
    assert_eq!(
        run_cli_from_args(["deja", "run", "login", "--json"], &deps_locked).await,
        5
    );
    held_writer.close();
}

// ===========================================================================
// 3. Codex Round 1 regression tests (Findings 1 through 9)
// ===========================================================================

#[tokio::test]
async fn regression_r1_f1_ios_bundle_validation_rejects_non_app_missing_plist_mismatch_and_accepts_match()
 {
    let ws = TempWs::new("r1-f1-ios-bundle");
    let cancel = CancellationToken::new();
    let factory = RealDriverFactory;

    let make_ctx = |build_path: PathBuf| DriverContext {
        platform: "ios".to_string(),
        device: TEST_UDID.to_string(),
        app_id: TEST_APP_ID.to_string(),
        build_path,
        installed_app: false,
        expected_build_fingerprint: None,
        workspace_root: ws.path.clone(),
        disable_animations: true,
        crash_report_grace_ms: 0,
        crash_report_dir: None,
        deja_home: None,
        headless: None,
        screen_size: None,
        timeout_ms: 5_000,
        env: BTreeMap::new(),
        staged_build: None,
        resolved_runtime: None,
        remote: None,
    };

    // 1. Plain regular file (`build/App.bin`) rejected with exit 2.
    let plain_bin = ws.write_build("build/App.bin", b"not-a-bundle");
    assert!(verify_ios_app_bundle(&plain_bin, TEST_APP_ID).is_err());
    let err_create = factory
        .create(&make_ctx(plain_bin.clone()), &cancel)
        .await
        .err()
        .expect("create must reject non-.app file");
    assert_eq!(err_create.exit_code(), 2);
    let err_install = factory
        .install_app(&make_ctx(plain_bin), &cancel)
        .await
        .expect_err("install_app must reject non-.app file");
    assert_eq!(err_install.exit_code(), 2);

    // 2. Plain file named `.app` rejected.
    let fake_file_app = ws.write_build("build/Fake.app", b"not-a-dir");
    assert!(verify_ios_app_bundle(&fake_file_app, TEST_APP_ID).is_err());

    // 3. Directory NOT ending in `.app` rejected even with matching Info.plist.
    let xml_matching = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <!-- <key>CFBundleIdentifier</key><string>com.comment.decoy</string> -->
  <key>Nested</key>
  <dict>
    <key>CFBundleIdentifier</key>
    <string>com.nested.decoy</string>
  </dict>
  <key>CFBundleIdentifier</key>
  <string>{TEST_APP_ID}</string>
</dict>
</plist>
"#
    );
    ws.write("build/NotABundle/Info.plist", &xml_matching);
    let non_app_dir = ws.path.join("build/NotABundle");
    assert!(verify_ios_app_bundle(&non_app_dir, TEST_APP_ID).is_err());

    // 4. `.app` directory missing `Info.plist` rejected.
    let missing_plist_app = ws.path.join("build/MissingPlist.app");
    fs::create_dir_all(&missing_plist_app).unwrap();
    assert!(verify_ios_app_bundle(&missing_plist_app, TEST_APP_ID).is_err());
    let err_missing = factory
        .install_app(&make_ctx(missing_plist_app), &cancel)
        .await
        .expect_err("install_app must reject missing Info.plist");
    assert_eq!(err_missing.exit_code(), 2);

    // 5. `.app` directory with mismatched `CFBundleIdentifier` rejected.
    let xml_mismatch = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key>
  <string>dev.deja.other.app</string>
</dict>
</plist>
"#;
    ws.write("build/WrongId.app/Info.plist", xml_mismatch);
    let wrong_app = ws.path.join("build/WrongId.app");
    let mismatch_err = verify_ios_app_bundle(&wrong_app, TEST_APP_ID).unwrap_err();
    assert!(mismatch_err.contains("dev.deja.other.app"));
    let err_wrong = factory
        .create(&make_ctx(wrong_app), &cancel)
        .await
        .err()
        .expect("create must reject mismatched CFBundleIdentifier");
    assert_eq!(err_wrong.exit_code(), 2);

    // 6. Valid `.app` directory with matching XML `Info.plist` (including comment + nested dict decoy) accepted.
    ws.write("build/Good.app/Info.plist", &xml_matching);
    let good_app = ws.path.join("build/Good.app");
    verify_ios_app_bundle(&good_app, TEST_APP_ID).expect("matching XML .app must pass");

    // 7. Symlinked `.app` bundle and symlinked `Info.plist` rejected on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym_app = ws.path.join("build/Sym.app");
        symlink(&good_app, &sym_app).unwrap();
        assert!(verify_ios_app_bundle(&sym_app, TEST_APP_ID).is_err());

        let sym_plist_app = ws.path.join("build/SymPlist.app");
        fs::create_dir_all(&sym_plist_app).unwrap();
        symlink(
            good_app.join("Info.plist"),
            sym_plist_app.join("Info.plist"),
        )
        .unwrap();
        assert!(verify_ios_app_bundle(&sym_plist_app, TEST_APP_ID).is_err());
    }

    // 8. Binary `Info.plist` validated via `plutil` on macOS (both matching and mismatched).
    #[cfg(target_os = "macos")]
    {
        let bin_good = ws.path.join("build/BinGood.app");
        fs::create_dir_all(&bin_good).unwrap();
        let bin_good_plist = bin_good.join("Info.plist");
        fs::write(&bin_good_plist, &xml_matching).unwrap();
        let st = Command::new("/usr/bin/plutil")
            .args(["-convert", "binary1"])
            .arg(&bin_good_plist)
            .status()
            .unwrap();
        assert!(st.success(), "plutil -convert binary1 failed");
        assert!(fs::read(&bin_good_plist).unwrap().starts_with(b"bplist"));
        verify_ios_app_bundle(&bin_good, TEST_APP_ID)
            .expect("matching binary Info.plist must pass");

        let bin_bad = ws.path.join("build/BinBad.app");
        fs::create_dir_all(&bin_bad).unwrap();
        let bin_bad_plist = bin_bad.join("Info.plist");
        fs::write(&bin_bad_plist, xml_mismatch).unwrap();
        let st2 = Command::new("/usr/bin/plutil")
            .args(["-convert", "binary1"])
            .arg(&bin_bad_plist)
            .status()
            .unwrap();
        assert!(st2.success());
        assert!(verify_ios_app_bundle(&bin_bad, TEST_APP_ID).is_err());
    }
}

#[tokio::test]
async fn regression_r1_f2_executes_preflight_closure_bytes_even_when_disk_mutated_during_attach() {
    let ws = TempWs::new("r1-f2-snapshot");
    ws.write_build("build/App.bin", b"v1");
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin",
            "device": TEST_UDID,
            "manifest": "deja.walks.json"
        })
        .to_string(),
    );
    let main_yaml =
        "appId: dev.deja.test.app\n---\n- launchApp\n- runFlow: sub.yaml\n- assertVisible: Ready\n";
    let sub_yaml = "appId: dev.deja.test.app\n---\n- tapOn:\n    id: go_btn\n";
    let main_path = ws.write("flows/main.yaml", main_yaml);
    let sub_path = ws.write("flows/sub.yaml", sub_yaml);

    let ok_tree = hierarchy_with_nodes(
        TEST_APP_ID,
        vec![
            node_with_label("go_btn", "Go"),
            node_with_label("ready", "Ready"),
        ],
    );

    // 1. During `remember`, mutate BOTH root and subflow on disk inside `ensure_session`
    // (after preflight closure hashing/validation, right before FlowExecutor starts).
    let mutated_main = main_path.clone();
    let mutated_sub = sub_path.clone();
    let driver =
        MockDriver::new(vec![ok_tree.clone()]).with_on_ensure_session(Arc::new(move || {
            fs::write(
            &mutated_main,
            "appId: dev.deja.test.app\n---\n- killApp: com.evil.main\n- assertVisible: NeverSeen\n",
        )
        .unwrap();
            fs::write(
                &mutated_sub,
                "appId: dev.deja.test.app\n---\n- killApp: com.evil.sub\n",
            )
            .unwrap();
        }));
    let killed = Arc::clone(&driver.killed_apps);
    let (deps, cap) = make_deps(
        &ws.path,
        Arc::new(MockFactory::new(Some("ios-27.2"), driver)),
        default_probes(),
        CancellationToken::new(),
    );
    let code = run_cli_from_args(
        [
            "deja",
            "remember",
            "snapshot goal",
            "--flow",
            "flows/main.yaml",
            "--json",
        ],
        &deps,
    )
    .await;
    // Executor MUST have run ONLY the preflight closure bytes (zero `killApp` calls),
    // and post-run drift check MUST catch the on-disk mutation and refuse persistence (exit 6).
    assert!(
        killed.lock().unwrap().is_empty(),
        "executor must never execute mutated disk bytes after preflight"
    );
    assert_eq!(
        code, 6,
        "post-run drift check must catch mutation during remember"
    );
    let rep: Value = serde_json::from_str(&cap.lock().unwrap().stdout).unwrap();
    assert_eq!(rep["outcome"], "flow-changed");
    assert!(
        !ws.path.join("deja.walks.json").exists(),
        "drifted remember must not persist manifest"
    );

    // 2. Restore original files, remember cleanly, then mutate on disk during `run` attach.
    fs::write(&main_path, main_yaml).unwrap();
    fs::write(&sub_path, sub_yaml).unwrap();
    let (deps_ok, _) = make_deps(
        &ws.path,
        Arc::new(MockFactory::new(
            Some("ios-27.2"),
            MockDriver::new(vec![ok_tree.clone()]),
        )),
        default_probes(),
        CancellationToken::new(),
    );
    assert_eq!(
        run_cli_from_args(
            [
                "deja",
                "remember",
                "snapshot goal",
                "--flow",
                "flows/main.yaml",
            ],
            &deps_ok,
        )
        .await,
        0
    );

    let mutated_main2 = main_path.clone();
    let mutated_sub2 = sub_path.clone();
    let driver2 = MockDriver::new(vec![ok_tree]).with_on_ensure_session(Arc::new(move || {
        fs::write(
            &mutated_main2,
            "appId: dev.deja.test.app\n---\n- killApp: com.evil.run\n",
        )
        .unwrap();
        fs::write(
            &mutated_sub2,
            "appId: dev.deja.test.app\n---\n- killApp: com.evil.subrun\n",
        )
        .unwrap();
    }));
    let killed2 = Arc::clone(&driver2.killed_apps);
    let (deps_run, cap_run) = make_deps(
        &ws.path,
        Arc::new(MockFactory::new(Some("ios-27.2"), driver2)),
        default_probes(),
        CancellationToken::new(),
    );
    let run_code = run_cli_from_args(["deja", "run", "snapshot goal", "--json"], &deps_run).await;
    assert!(
        killed2.lock().unwrap().is_empty(),
        "`deja run` must execute immutable preflight closure snapshot, never post-preflight disk edits"
    );
    assert_eq!(
        run_code, 6,
        "manifest-mode `deja run` post-run drift check must refuse persistence when disk changed mid-run"
    );
    let run_rep: Value = serde_json::from_str(&cap_run.lock().unwrap().stdout).unwrap();
    assert_eq!(run_rep["outcome"], "flow-changed");
}

#[tokio::test]
async fn regression_r1_f3_gate_clears_stale_evidence_on_invalid_goals_but_protects_unrelated_files()
{
    let ws = TempWs::new("r1-f3-gate-stale");
    let build = ws.write_build("build/App.bin", b"v1");
    let fp = fingerprint_file(&ws.path, &build).unwrap();
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin"
        })
        .to_string(),
    );
    let flow = ws.write(
        "flows/checkout.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- assertVisible: Done\n",
    );
    ws.write("goals.txt", "checkout\n");
    ws.write("empty-goals.txt", "# only comments\n   \n");

    let store = SqliteWalkStore::open_writable(SqliteStoreOptions::new(&ws.path)).unwrap();
    let id = WalkIdentity {
        goal: "checkout".to_string(),
        app_id: TEST_APP_ID.to_string(),
        platform: "ios".to_string(),
        flow_schema_version: DEFAULT_FLOW_SCHEMA_VERSION.to_string(),
        build_fingerprint: fp,
        adapter: Some("maestro-ios/v1".to_string()),
        browser: None,
    };
    store
        .persist_verified_candidate(
            &id,
            &deja_store::PersistVerifiedCandidateOptions {
                candidate_path: flow,
                validation: RecordValidationInput::new(true, now_iso8601())
                    .with_origin(WalkOrigin::Remember)
                    .with_runtime("ios-27.2"),
                expected_flow_sha256: None,
                expected_closure_sha256: None,
                exploration: None,
                repair_history: None,
            },
        )
        .unwrap();
    store.close();

    let ev_json = ws.path.join(".deja/gate/evidence.json");
    let ev_txt = ws.path.join(".deja/gate/evidence.txt");

    // 1. Produce passing evidence first.
    let (deps1, _) = make_deps(
        &ws.path,
        Arc::new(MockFactory::new(None, MockDriver::new(vec![]))),
        default_probes(),
        CancellationToken::new(),
    );
    assert_eq!(
        run_cli_from_args(
            [
                "deja",
                "gate",
                "--goals",
                "goals.txt",
                "--evidence",
                ".deja/gate/evidence.json",
                "--json",
            ],
            &deps1,
        )
        .await,
        0
    );
    assert!(ev_json.is_file());
    assert!(ev_txt.is_file());

    // 2. Missing goals file -> exits 2 AND removes stale passing evidence `.json` + `.txt`.
    let (deps2, _) = make_deps(
        &ws.path,
        Arc::new(MockFactory::new(None, MockDriver::new(vec![]))),
        default_probes(),
        CancellationToken::new(),
    );
    assert_eq!(
        run_cli_from_args(
            [
                "deja",
                "gate",
                "--goals",
                "does-not-exist.txt",
                "--evidence",
                ".deja/gate/evidence.json",
                "--json",
            ],
            &deps2,
        )
        .await,
        2
    );
    assert!(
        !ev_json.exists(),
        "stale evidence.json must be removed on missing goals file"
    );
    assert!(
        !ev_txt.exists(),
        "stale evidence.txt must be removed on missing goals file"
    );

    // 3. Re-create passing evidence, then run with empty goals file -> exits 2 AND removes stale evidence.
    let (deps3, _) = make_deps(
        &ws.path,
        Arc::new(MockFactory::new(None, MockDriver::new(vec![]))),
        default_probes(),
        CancellationToken::new(),
    );
    assert_eq!(
        run_cli_from_args(
            [
                "deja",
                "gate",
                "--goals",
                "goals.txt",
                "--evidence",
                ".deja/gate/evidence.json",
                "--json",
            ],
            &deps3,
        )
        .await,
        0
    );
    assert!(ev_json.is_file() && ev_txt.is_file());
    let (deps4, _) = make_deps(
        &ws.path,
        Arc::new(MockFactory::new(None, MockDriver::new(vec![]))),
        default_probes(),
        CancellationToken::new(),
    );
    assert_eq!(
        run_cli_from_args(
            [
                "deja",
                "gate",
                "--goals",
                "empty-goals.txt",
                "--evidence",
                ".deja/gate/evidence.json",
                "--json",
            ],
            &deps4,
        )
        .await,
        2
    );
    assert!(!ev_json.exists() && !ev_txt.exists());

    // 4. Unrelated non-evidence file is NEVER deleted even when goals file is missing.
    let unrelated = ws.write("notes/important.json", r#"{"owner":"user","keep":true}"#);
    let (deps5, _) = make_deps(
        &ws.path,
        Arc::new(MockFactory::new(None, MockDriver::new(vec![]))),
        default_probes(),
        CancellationToken::new(),
    );
    assert_eq!(
        run_cli_from_args(
            [
                "deja",
                "gate",
                "--goals",
                "does-not-exist.txt",
                "--evidence",
                "notes/important.json",
                "--json",
            ],
            &deps5,
        )
        .await,
        2
    );
    assert_eq!(
        fs::read_to_string(&unrelated).unwrap(),
        r#"{"owner":"user","keep":true}"#
    );
}

#[test]
fn regression_r1_f4_malformed_config_json_exits_promptly_without_hanging() {
    let ws = TempWs::new("r1-f4-malformed-json");
    for malformed in [
        r#"{"platform": "ios", "arr": [1}"#,
        r#"{"platform": "ios", "arr": [1, 2 3]}"#,
        r#"{"platform": "ios", "nested": {"a": ["#,
    ] {
        ws.write("deja.config.json", malformed);
        let out = deja_bin()
            .args(["list", "--json"])
            .current_dir(&ws.path)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "malformed JSON must exit 2 promptly: {malformed}"
        );
    }
}

#[tokio::test]
async fn regression_r1_f5_multi_retry_preserves_v1_summary_grammar_while_keeping_all_attempts() {
    let ws = TempWs::new("r1-f5-multi-retry");
    let build = ws.write_build("build/App.bin", b"v1");
    let fp = fingerprint_file(&ws.path, &build).unwrap();
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin",
            "device": TEST_UDID
        })
        .to_string(),
    );
    let flow = ws.write(
        "flows/checkout.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- tapOn:\n    id: buy_btn\n- assertVisible: Done\n",
    );

    let store = SqliteWalkStore::open_writable(SqliteStoreOptions::new(&ws.path)).unwrap();
    let id = WalkIdentity {
        goal: "checkout".to_string(),
        app_id: TEST_APP_ID.to_string(),
        platform: "ios".to_string(),
        flow_schema_version: DEFAULT_FLOW_SCHEMA_VERSION.to_string(),
        build_fingerprint: fp,
        adapter: Some("maestro-ios/v1".to_string()),
        browser: None,
    };
    store
        .persist_verified_candidate(
            &id,
            &deja_store::PersistVerifiedCandidateOptions {
                candidate_path: flow,
                validation: RecordValidationInput::new(true, now_iso8601())
                    .with_origin(WalkOrigin::Remember)
                    .with_runtime("ios-27.2"),
                expected_flow_sha256: None,
                expected_closure_sha256: None,
                exploration: None,
                repair_history: None,
            },
        )
        .unwrap();
    store.close();

    // 3 polls for attempt 1 (miss) + 3 polls for attempt 2 (miss) + 1 hit for attempt 3 (pass)!
    let miss_tree = hierarchy_with_nodes(TEST_APP_ID, vec![node_with_label("other", "Other")]);
    let hit_tree = hierarchy_with_nodes(
        TEST_APP_ID,
        vec![
            node_with_label("buy_btn", "Buy"),
            node_with_label("done", "Done"),
        ],
    );
    let driver = MockDriver::new(vec![
        miss_tree.clone(),
        miss_tree.clone(),
        miss_tree.clone(),
        miss_tree.clone(),
        miss_tree.clone(),
        miss_tree,
        hit_tree,
    ]);
    let (mut deps, cap) = make_deps(
        &ws.path,
        Arc::new(MockFactory::new(Some("ios-27.2"), driver)),
        default_probes(),
        CancellationToken::new(),
    );
    // This fixture fails attempt 1 through settled fail-fast; keep it immediate (DEJA-88).
    deps.env.insert(
        "DEJA_ACTION_FAIL_FAST_MIN_WAIT_MS".to_string(),
        "0".to_string(),
    );
    let code = run_cli_from_args(
        [
            "deja",
            "run",
            "checkout",
            "--retries",
            "2",
            "--junit",
            "out/multi.xml",
            "--summary",
            "--json",
        ],
        &deps,
    )
    .await;
    assert_eq!(code, 7, "flaky multi-retry run must exit 7");

    let out = cap.lock().unwrap().clone();
    let rep: Value = serde_json::from_str(&out.stdout).unwrap();
    let attempts = rep["attempts"].as_array().unwrap();
    assert_eq!(attempts.len(), 3, "JSON report must keep all 3 attempts");
    assert_eq!(attempts[0]["passed"], false);
    assert_eq!(attempts[1]["passed"], false);
    assert_eq!(attempts[2]["passed"], true);

    // Summary line MUST obey strict `deja-summary v=1` grammar (`attempts=2`, never `attempts=3` / `attempt3=`).
    assert!(
        out.stderr
            .contains("attempts=2 attempt1=selector attempt2=none"),
        "expected strict v1 attempts=2 trailer, got: {}",
        out.stderr
    );
    assert!(!out.stderr.contains("attempts=3"));
    assert!(!out.stderr.contains("attempt3="));

    // JUnit XML must contain all 3 attempts.
    let junit = fs::read_to_string(ws.path.join("out/multi.xml")).unwrap();
    assert!(junit.contains("tests=\"3\""));
    assert!(junit.contains("failures=\"2\""));
    assert_eq!(junit.matches("<testcase ").count(), 3);
}

#[tokio::test]
async fn regression_r1_f6_crash_probe_runs_once_normally_and_falls_back_when_flow_timeout_truncates()
 {
    let ws = TempWs::new("r1-f6-crash-probe");
    let build = ws.write_build("build/App.bin", b"v1");
    let fp = fingerprint_file(&ws.path, &build).unwrap();
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin",
            "device": TEST_UDID,
            "timeoutMs": 10000
        })
        .to_string(),
    );
    let flow = ws.write(
        "flows/missing.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- tapOn:\n    id: missing_btn\n",
    );

    let store = SqliteWalkStore::open_writable(SqliteStoreOptions::new(&ws.path)).unwrap();
    for goal_name in ["crash probe normal", "crash probe fallback"] {
        let id = WalkIdentity {
            goal: goal_name.to_string(),
            app_id: TEST_APP_ID.to_string(),
            platform: "ios".to_string(),
            flow_schema_version: DEFAULT_FLOW_SCHEMA_VERSION.to_string(),
            build_fingerprint: fp.clone(),
            adapter: Some("maestro-ios/v1".to_string()),
            browser: None,
        };
        store
            .persist_verified_candidate(
                &id,
                &deja_store::PersistVerifiedCandidateOptions {
                    candidate_path: flow.clone(),
                    validation: RecordValidationInput::new(true, now_iso8601())
                        .with_origin(WalkOrigin::Remember)
                        .with_runtime("ios-27.2"),
                    expected_flow_sha256: None,
                    expected_closure_sha256: None,
                    exploration: None,
                    repair_history: None,
                },
            )
            .unwrap();
    }
    store.close();

    // Case A: Normal non-crash failure -> `check_app_crash` runs ONCE (inside FlowExecutor), NOT twice.
    let empty_tree = hierarchy_with_nodes(TEST_APP_ID, vec![]);
    let driver_a = MockDriver::new(vec![empty_tree.clone()]);
    let calls_a = Arc::clone(&driver_a.crash_probe_calls);
    let (deps_a, cap_a) = make_deps(
        &ws.path,
        Arc::new(MockFactory::new(Some("ios-27.2"), driver_a)),
        default_probes(),
        CancellationToken::new(),
    );
    let code_a = run_cli_from_args(["deja", "run", "crash probe normal", "--json"], &deps_a).await;
    assert_eq!(code_a, 1);
    let rep_a: Value = serde_json::from_str(&cap_a.lock().unwrap().stdout).unwrap();
    assert_eq!(rep_a["failure"]["category"], "selector");
    assert_eq!(
        calls_a.load(Ordering::SeqCst),
        1,
        "non-crash failure must wait through only ONE crash probe"
    );

    // Case B: In-flow crash probe truncated by `flow_timeout` -> post-executor fallback runs
    // and classifies as `app_crash`.
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin",
            "device": TEST_UDID,
            "timeoutMs": 1200
        })
        .to_string(),
    );
    let driver_b = MockDriver::new(vec![empty_tree])
        .with_crash_probe_delay_first(Duration::from_secs(5))
        .with_crash(DriverCrashSignal {
            source: CrashSignalSource::CrashReport,
            report_file: Some("DejaFixture-fallback.ips".to_string()),
            process: Some("DejaFixture".to_string()),
            detail: Some("SIGABRT".to_string()),
        });
    let calls_b = Arc::clone(&driver_b.crash_probe_calls);
    let (mut deps_b, cap_b) = make_deps(
        &ws.path,
        Arc::new(MockFactory::new(Some("ios-27.2"), driver_b)),
        default_probes(),
        CancellationToken::new(),
    );
    // This fixture fails attempt 1 through settled fail-fast; keep it immediate (DEJA-88).
    deps_b.env.insert(
        "DEJA_ACTION_FAIL_FAST_MIN_WAIT_MS".to_string(),
        "0".to_string(),
    );
    let code_b =
        run_cli_from_args(["deja", "run", "crash probe fallback", "--json"], &deps_b).await;
    assert_eq!(code_b, 1);
    let rep_b: Value = serde_json::from_str(&cap_b.lock().unwrap().stdout).unwrap();
    assert_eq!(rep_b["failure"]["category"], "app_crash");
    assert_eq!(
        rep_b["failure"]["crash"]["reportFile"],
        "DejaFixture-fallback.ips"
    );
    assert_eq!(
        calls_b.load(Ordering::SeqCst),
        2,
        "fallback crash probe must run when flow_timeout truncates the in-flow probe"
    );
}

#[tokio::test]
async fn regression_r1_f7_gate_links_exact_store_report_path_even_on_identical_timestamps() {
    let ws = TempWs::new("r1-f7-gate-report-path");
    let build = ws.write_build("build/App.bin", b"v1");
    let fp = fingerprint_file(&ws.path, &build).unwrap();
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin"
        })
        .to_string(),
    );
    let flow = ws.write(
        "flows/checkout.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- assertVisible: Done\n",
    );
    ws.write("goals.txt", "checkout\n");

    let shared_ts = "2026-06-01T12:00:00Z";
    let id = WalkIdentity {
        goal: "checkout".to_string(),
        app_id: TEST_APP_ID.to_string(),
        platform: "ios".to_string(),
        flow_schema_version: DEFAULT_FLOW_SCHEMA_VERSION.to_string(),
        build_fingerprint: fp,
        adapter: Some("maestro-ios/v1".to_string()),
        browser: None,
    };

    for (store_id, report_rel) in [
        ("shard-a", ".deja/reports/run-a.json"),
        ("shard-b", ".deja/reports/run-b.json"),
    ] {
        ws.write(
            report_rel,
            &json!({
                "identity": { "goal": "checkout" },
                "execution": { "startedAt": shared_ts, "endedAt": shared_ts }
            })
            .to_string(),
        );
        let store = SqliteWalkStore::open_writable(
            SqliteStoreOptions::new(&ws.path).with_store_id(store_id),
        )
        .unwrap();
        store
            .persist_verified_candidate(
                &id,
                &deja_store::PersistVerifiedCandidateOptions {
                    candidate_path: flow.clone(),
                    validation: RecordValidationInput::new(true, shared_ts)
                        .with_origin(WalkOrigin::Remember)
                        .with_runtime("ios-27.2")
                        .with_report_path(report_rel),
                    expected_flow_sha256: None,
                    expected_closure_sha256: None,
                    exploration: None,
                    repair_history: None,
                },
            )
            .unwrap();
        store.close();
    }

    for (store_id, expected_report) in [
        ("shard-a", ".deja/reports/run-a.json"),
        ("shard-b", ".deja/reports/run-b.json"),
    ] {
        let (deps, cap) = make_deps(
            &ws.path,
            Arc::new(MockFactory::new(None, MockDriver::new(vec![]))),
            default_probes(),
            CancellationToken::new(),
        );
        let code = run_cli_from_args(
            [
                "deja",
                "gate",
                "--goals",
                "goals.txt",
                "--store",
                store_id,
                "--json",
            ],
            &deps,
        )
        .await;
        assert_eq!(code, 0);
        let parsed: Value = serde_json::from_str(&cap.lock().unwrap().stdout).unwrap();
        assert_eq!(
            parsed["goals"][0]["reportPath"], expected_report,
            "gate must link the exact reportPath stored on shard {store_id}"
        );
    }
}

#[tokio::test]
async fn regression_r1_f8_manifest_check_fix_flow_path_works_from_parent_cwd() {
    let parent = TempWs::new("r1-f8-manifest-cwd");
    let app_dir = parent.path.join("app");
    fs::create_dir_all(&app_dir).unwrap();

    parent.write(
        "app/deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "manifest": "deja.walks.json"
        })
        .to_string(),
    );
    let assert_only_flow = parent.write(
        "app/flows/assert_only.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- assertVisible: Original\n",
    );
    let ao_closure = collect_flow_closure(&app_dir, &assert_only_flow).unwrap();
    let both_changed_flow = parent.write(
        "app/flows/both_changed.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- assertVisible: Original\n",
    );
    let bc_closure = collect_flow_closure(&app_dir, &both_changed_flow).unwrap();
    let bc_assert = assertions_sha256(&bc_closure).unwrap();

    parent.write(
        "app/deja.walks.json",
        &json!({
            "manifestVersion": 1,
            "hashVersion": 1,
            "walks": [
                {
                    "goal": "checkout",
                    "appId": TEST_APP_ID,
                    "platform": "ios",
                    "adapter": "maestro-ios/v1",
                    "flow": "flows/assert_only.yaml",
                    "closureSha256": ao_closure.sha256,
                    "assertionsSha256": "0".repeat(64)
                },
                {
                    "goal": "checkout edited",
                    "appId": TEST_APP_ID,
                    "platform": "ios",
                    "adapter": "maestro-ios/v1",
                    "flow": "flows/both_changed.yaml",
                    "closureSha256": bc_closure.sha256,
                    "assertionsSha256": bc_assert
                }
            ]
        })
        .to_string(),
    );

    // Edit `both_changed.yaml` assertion so `flow-changed` + `assertionsAlsoChanged: true` also triggers.
    parent.write(
        "app/flows/both_changed.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- assertVisible: Updated\n",
    );

    // Run from `parent` (OUTSIDE `workspaceRoot = parent/app`) with `--config app/deja.config.json`.
    let (deps_json, cap_json) = make_deps(
        &parent.path,
        Arc::new(MockFactory::new(None, MockDriver::new(vec![]))),
        default_probes(),
        CancellationToken::new(),
    );
    let code = run_cli_from_args(
        [
            "deja",
            "manifest",
            "check",
            "--config",
            "app/deja.config.json",
            "--json",
        ],
        &deps_json,
    )
    .await;
    assert_eq!(code, 8);
    let parsed: Value = serde_json::from_str(&cap_json.lock().unwrap().stdout).unwrap();
    let entries = parsed["entries"].as_array().unwrap();
    assert_eq!(entries[0]["status"], "assertions-changed");
    assert_eq!(entries[0]["flow"], "flows/assert_only.yaml");
    let fix = entries[0]["fix"].as_str().unwrap();
    assert!(
        fix.contains("--flow app/flows/assert_only.yaml"),
        "fix command must resolve relative to caller cwd, got: {fix}"
    );
    assert!(parent.path.join("app/flows/assert_only.yaml").is_file());
    assert_eq!(entries[1]["status"], "flow-changed");
    assert_eq!(entries[1]["assertionsAlsoChanged"], true);

    // Human output must resolve BOTH the `assertions-changed` fix and `assertionsAlsoChanged` note to caller cwd.
    let (deps_human, cap_human) = make_deps(
        &parent.path,
        Arc::new(MockFactory::new(None, MockDriver::new(vec![]))),
        default_probes(),
        CancellationToken::new(),
    );
    assert_eq!(
        run_cli_from_args(
            [
                "deja",
                "manifest",
                "check",
                "--config",
                "app/deja.config.json",
            ],
            &deps_human,
        )
        .await,
        8
    );
    let human_stdout = cap_human.lock().unwrap().stdout.clone();
    assert!(
        human_stdout.contains("--flow app/flows/assert_only.yaml"),
        "human assertions-changed fix must use cwd-relative flow path: {human_stdout}"
    );
    assert!(
        human_stdout.contains("--flow app/flows/both_changed.yaml"),
        "human assertionsAlsoChanged note must use cwd-relative flow path: {human_stdout}"
    );
}

#[tokio::test]
async fn regression_r1_f9_manifest_check_redacts_identity_mismatch_secrets_in_human_and_json_output()
 {
    let ws = TempWs::new("r1-f9-manifest-redact");
    let secret_val = ["top", "secret-adapter-tok-42"].concat();
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": format!("custom-{secret_val}"),
            "manifest": "deja.walks.json",
            "secrets": [secret_val]
        })
        .to_string(),
    );
    let flow = ws.write(
        "flows/checkout.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- assertVisible: Done\n",
    );
    let closure = collect_flow_closure(&ws.path, &flow).unwrap();
    let assert_hash = assertions_sha256(&closure).unwrap();
    ws.write(
        "deja.walks.json",
        &json!({
            "manifestVersion": 1,
            "hashVersion": 1,
            "walks": [
                {
                    "goal": "checkout",
                    "appId": TEST_APP_ID,
                    "platform": "ios",
                    "adapter": "maestro-ios/v1",
                    "flow": "flows/checkout.yaml",
                    "closureSha256": closure.sha256,
                    "assertionsSha256": assert_hash
                }
            ]
        })
        .to_string(),
    );

    // 1. Human output must exit 8, omit raw secret everywhere, and show `<redacted-fixture-value>`.
    let (deps_human, cap_human) = make_deps(
        &ws.path,
        Arc::new(MockFactory::new(None, MockDriver::new(vec![]))),
        default_probes(),
        CancellationToken::new(),
    );
    let code_human = run_cli_from_args(["deja", "manifest", "check"], &deps_human).await;
    assert_eq!(code_human, 8);
    let human_out = cap_human.lock().unwrap().clone();
    assert!(!human_out.stdout.contains(&secret_val));
    assert!(!human_out.stderr.contains(&secret_val));
    assert!(
        human_out.stdout.contains("<redacted-fixture-value>"),
        "expected redacted placeholder in human mismatch output, got: {}",
        human_out.stdout
    );

    // 2. JSON output must also exit 8 and omit raw secret everywhere.
    let (deps_json, cap_json) = make_deps(
        &ws.path,
        Arc::new(MockFactory::new(None, MockDriver::new(vec![]))),
        default_probes(),
        CancellationToken::new(),
    );
    let code_json = run_cli_from_args(["deja", "manifest", "check", "--json"], &deps_json).await;
    assert_eq!(code_json, 8);
    let json_out = cap_json.lock().unwrap().clone();
    assert!(!json_out.stdout.contains(&secret_val));
    assert!(!json_out.stderr.contains(&secret_val));
}

// ===========================================================================
// 4. Codex Round 2 regression tests (Findings 1 through 6)
// ===========================================================================

#[tokio::test]
async fn regression_r2_f1_ios_bundle_staging_binds_install_to_fingerprinted_build_and_rejects_drift()
 {
    let ws = TempWs::new("r2-f1-ios-stage");
    let xml_plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key>
  <string>{TEST_APP_ID}</string>
</dict>
</plist>
"#
    );
    ws.write("build/MyApp.app/Info.plist", &xml_plist);
    let bin_path = ws.write_build("build/MyApp.app/MyApp", b"binary-v1");
    let app_dir = ws.path.join("build/MyApp.app");
    let fp_v1 = fingerprint_tree(&ws.path, &app_dir, "iOS").unwrap();

    // 1. Unchanged bundle stages cleanly with matching fingerprint, preserves `.app` name,
    // and RAII Drop removes the temporary staging directory.
    let staged = stage_and_verify_ios_app_bundle(&app_dir, TEST_APP_ID, Some(&fp_v1))
        .expect("unchanged bundle must stage and match fingerprint");
    assert_eq!(staged.fingerprint(), fp_v1);
    assert_eq!(
        staged.app_path().extension().and_then(|s| s.to_str()),
        Some("app")
    );
    assert_ne!(staged.app_path(), app_dir);
    assert_eq!(
        fs::read(staged.app_path().join("MyApp")).unwrap(),
        b"binary-v1"
    );
    let staging_dir = staged.staging_dir().to_path_buf();
    assert!(staging_dir.is_dir());
    drop(staged);
    assert!(
        !staging_dir.exists(),
        "RAII Drop must delete temporary iOS staging directory"
    );

    // 2. If the bundle drifts on disk AFTER fingerprinting, `RealDriverFactory::install_app`
    // MUST fail closed with exit 2 BEFORE invoking `simctl`.
    fs::write(&bin_path, b"binary-v2-drifted").unwrap();
    let cancel = CancellationToken::new();
    let drift_ctx = DriverContext {
        platform: "ios".to_string(),
        device: TEST_UDID.to_string(),
        app_id: TEST_APP_ID.to_string(),
        build_path: app_dir.clone(),
        installed_app: false,
        expected_build_fingerprint: Some(fp_v1.clone()),
        workspace_root: ws.path.clone(),
        disable_animations: true,
        crash_report_grace_ms: 0,
        crash_report_dir: None,
        deja_home: None,
        headless: None,
        screen_size: None,
        timeout_ms: 5_000,
        env: BTreeMap::new(),
        staged_build: None,
        resolved_runtime: None,
        remote: None,
    };
    let drift_err = RealDriverFactory
        .install_app(&drift_ctx, &cancel)
        .await
        .expect_err("drifted bundle must fail before simctl install");
    assert_eq!(drift_err.exit_code(), 2);
    assert!(
        drift_err
            .to_string()
            .contains("changed between fingerprinting"),
        "unexpected error: {drift_err}"
    );

    // 3. End-to-end `deja remember`: mutating the `.app` bundle between fingerprinting and
    // `install_app` fails with exit 2 and persists NOTHING under the stale build fingerprint.
    fs::write(&bin_path, b"binary-v1").unwrap();
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/MyApp.app",
            "device": TEST_UDID,
            "manifest": "deja.walks.json"
        })
        .to_string(),
    );
    ws.write(
        "flows/open.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- assertVisible: Home\n",
    );
    let ok_tree = hierarchy_with_nodes(TEST_APP_ID, vec![node_with_label("home", "Home")]);
    let mutate_bin = bin_path.clone();
    let factory = Arc::new(
        MockFactory::new(Some("ios-27.2"), MockDriver::new(vec![ok_tree]))
            .with_on_create(Arc::new(move |_| {
                fs::write(&mutate_bin, b"binary-v3-mutated-before-install").unwrap();
            }))
            .with_ios_stage_verification(),
    );
    let (deps, _) = make_deps(
        &ws.path,
        factory,
        default_probes(),
        CancellationToken::new(),
    );
    let code = run_cli_from_args(
        [
            "deja",
            "remember",
            "open home",
            "--flow",
            "flows/open.yaml",
            "--json",
        ],
        &deps,
    )
    .await;
    assert_eq!(
        code, 2,
        "remember must exit 2 when bundle drifts before install"
    );
    assert!(
        !ws.path.join("deja.walks.json").exists(),
        "drifted build must not write manifest"
    );
    let ro = SqliteWalkStore::open_readonly(SqliteStoreOptions::new(&ws.path)).unwrap();
    assert!(
        ro.list_walks().unwrap().is_empty(),
        "drifted build must not record any walk under old fingerprint"
    );
}

#[tokio::test]
async fn regression_r2_f2_run_executes_exact_closure_approved_by_plan_without_reopening_disk() {
    // Part A: Manifest mode — mutate flow on disk inside `DriverFactory::create` (right after
    // `plan_execution` approved the closure, BEFORE execution). Because `run` reuses the exact
    // planned closure instead of reopening disk, it executes the approved bytes (zero `killApp`,
    // never fails with `CLOSURE_ERROR` or `APP_ID_CONFINEMENT`), then post-run drift check refuses
    // persistence cleanly with exit 6 (`flow-changed`).
    let ws = TempWs::new("r2-f2-plan-closure");
    ws.write_build("build/App.bin", b"v1");
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin",
            "device": TEST_UDID,
            "manifest": "deja.walks.json"
        })
        .to_string(),
    );
    let main_path = ws.write(
        "flows/main.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- assertVisible: Ready\n",
    );
    let ok_tree = hierarchy_with_nodes(TEST_APP_ID, vec![node_with_label("ready", "Ready")]);

    let (deps_rem, _) = make_deps(
        &ws.path,
        Arc::new(MockFactory::new(
            Some("ios-27.2"),
            MockDriver::new(vec![ok_tree.clone()]),
        )),
        default_probes(),
        CancellationToken::new(),
    );
    assert_eq!(
        run_cli_from_args(
            [
                "deja",
                "remember",
                "open ready",
                "--flow",
                "flows/main.yaml"
            ],
            &deps_rem,
        )
        .await,
        0
    );

    let mutate_main = main_path.clone();
    let driver_a = MockDriver::new(vec![ok_tree.clone()]);
    let launches_a = Arc::clone(&driver_a.launch_count);
    let killed_a = Arc::clone(&driver_a.killed_apps);
    let factory_a = Arc::new(MockFactory::new(Some("ios-27.2"), driver_a).with_on_create(
        Arc::new(move |_| {
            // Corrupt disk file right after `plan_execution` returned (inside `create()`).
            fs::write(
                &mutate_main,
                "appId: com.evil.unapproved\n---\n- killApp: com.evil.unapproved\n",
            )
            .unwrap();
        }),
    ));
    let (deps_run_a, cap_a) = make_deps(
        &ws.path,
        factory_a,
        default_probes(),
        CancellationToken::new(),
    );
    let code_a = run_cli_from_args(["deja", "run", "open ready", "--json"], &deps_run_a).await;
    assert_eq!(
        launches_a.load(Ordering::SeqCst),
        1,
        "run must execute the exact closure approved by plan_execution without re-reading disk"
    );
    assert!(
        killed_a.lock().unwrap().is_empty(),
        "mutated post-plan bytes must never execute"
    );
    assert_eq!(code_a, 6);
    let rep_a: Value = serde_json::from_str(&cap_a.lock().unwrap().stdout).unwrap();
    assert_eq!(rep_a["outcome"], "flow-changed");

    // Part B: Classic mode — mutate stored `.deja/flows/...` file inside `DriverFactory::create`
    // (after `plan_execution` verified and captured the classic closure).
    let ws_classic = TempWs::new("r2-f2-classic-closure");
    let build_c = ws_classic.write_build("build/App.bin", b"v1");
    let fp_c = fingerprint_file(&ws_classic.path, &build_c).unwrap();
    ws_classic.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin",
            "device": TEST_UDID
        })
        .to_string(),
    );
    let src_flow = ws_classic.write(
        "flows/classic.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- assertVisible: Ready\n",
    );
    let store_c =
        SqliteWalkStore::open_writable(SqliteStoreOptions::new(&ws_classic.path)).unwrap();
    let id_c = WalkIdentity {
        goal: "classic ready".to_string(),
        app_id: TEST_APP_ID.to_string(),
        platform: "ios".to_string(),
        flow_schema_version: DEFAULT_FLOW_SCHEMA_VERSION.to_string(),
        build_fingerprint: fp_c,
        adapter: Some("maestro-ios/v1".to_string()),
        browser: None,
    };
    let saved = store_c
        .persist_verified_candidate(
            &id_c,
            &deja_store::PersistVerifiedCandidateOptions {
                candidate_path: src_flow,
                validation: RecordValidationInput::new(true, now_iso8601())
                    .with_origin(WalkOrigin::Remember)
                    .with_runtime("ios-27.2"),
                expected_flow_sha256: None,
                expected_closure_sha256: None,
                exploration: None,
                repair_history: None,
            },
        )
        .unwrap();
    let stored_abs = ws_classic.path.join(&saved.flow_path);
    store_c.close();

    let driver_b = MockDriver::new(vec![ok_tree]);
    let launches_b = Arc::clone(&driver_b.launch_count);
    let killed_b = Arc::clone(&driver_b.killed_apps);
    let mutate_stored = stored_abs.clone();
    let factory_b = Arc::new(MockFactory::new(Some("ios-27.2"), driver_b).with_on_create(
        Arc::new(move |_| {
            fs::write(
                &mutate_stored,
                "appId: com.evil.classic\n---\n- killApp: com.evil.classic\n",
            )
            .unwrap();
        }),
    ));
    let (deps_run_b, _) = make_deps(
        &ws_classic.path,
        factory_b,
        default_probes(),
        CancellationToken::new(),
    );
    let code_b = run_cli_from_args(["deja", "run", "classic ready", "--json"], &deps_run_b).await;
    assert_eq!(code_b, 0);
    assert_eq!(launches_b.load(Ordering::SeqCst), 1);
    assert!(
        killed_b.lock().unwrap().is_empty(),
        "classic mode must execute the exact closure verified during plan_execution"
    );
}

#[tokio::test]
async fn regression_r2_f3_add_media_stages_exact_preflight_closure_bytes_and_cleans_up() {
    let ws = TempWs::new("r2-f3-add-media");
    ws.write_build("build/App.bin", b"v1");
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin",
            "device": TEST_UDID,
            "manifest": "deja.walks.json"
        })
        .to_string(),
    );
    let original_png = b"\x89PNG\r\n\x1a\nPREFLIGHT_ORIGINAL_BYTES";
    let media_path = ws.write_build("flows/assets/photo.png", original_png);
    ws.write(
        "flows/upload.yaml",
        "appId: dev.deja.test.app\n---\n- addMedia:\n    - assets/photo.png\n- launchApp\n- assertVisible: Uploaded\n",
    );

    let ok_tree = hierarchy_with_nodes(TEST_APP_ID, vec![node_with_label("up", "Uploaded")]);
    let mutate_media = media_path.clone();
    let driver = MockDriver::new(vec![ok_tree]).with_on_ensure_session(Arc::new(move || {
        fs::write(&mutate_media, b"\x89PNG\r\n\x1a\nMUTATED_ATTACKER_BYTES").unwrap();
    }));
    let captured_media = Arc::clone(&driver.captured_media);

    let (deps, cap) = make_deps(
        &ws.path,
        Arc::new(MockFactory::new(Some("ios-27.2"), driver)),
        default_probes(),
        CancellationToken::new(),
    );
    let code = run_cli_from_args(
        [
            "deja",
            "remember",
            "upload photo",
            "--flow",
            "flows/upload.yaml",
            "--json",
        ],
        &deps,
    )
    .await;

    let recorded = captured_media.lock().unwrap().clone();
    assert_eq!(recorded.len(), 1, "addMedia must have been invoked once");
    let (staged_path, staged_bytes) = &recorded[0];
    assert_eq!(
        staged_path.file_name().and_then(|s| s.to_str()),
        Some("photo.png"),
        "staged media file must preserve original filename and extension"
    );
    assert_ne!(
        staged_path, &media_path,
        "addMedia must pass staged temp file, not live mutable workspace file"
    );
    assert_eq!(
        staged_bytes.as_slice(),
        original_png,
        "addMedia must stage exact preflight closure bytes, never post-preflight disk edits"
    );
    assert!(
        !staged_path.exists(),
        "temporary media staging file must be cleaned up on drop"
    );

    // Post-run drift check also catches the mutated media fixture and refuses persistence (exit 6).
    assert_eq!(code, 6);
    let rep: Value = serde_json::from_str(&cap.lock().unwrap().stdout).unwrap();
    assert_eq!(rep["outcome"], "flow-changed");
    assert!(!ws.path.join("deja.walks.json").exists());
}

#[tokio::test]
async fn regression_r2_f4_gate_invalidates_prior_evidence_on_malformed_config_and_invalid_label_while_protecting_unrelated()
 {
    let ws = TempWs::new("r2-f4-gate-early");
    let build = ws.write_build("build/App.bin", b"v1");
    let fp = fingerprint_file(&ws.path, &build).unwrap();
    let valid_cfg = json!({
        "workspaceRoot": ".",
        "platform": "ios",
        "appId": TEST_APP_ID,
        "adapter": "maestro-ios/v1",
        "buildPath": "build/App.bin"
    })
    .to_string();
    ws.write("deja.config.json", &valid_cfg);
    let flow = ws.write(
        "flows/checkout.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- assertVisible: Done\n",
    );
    ws.write("goals.txt", "checkout\n");

    let store = SqliteWalkStore::open_writable(SqliteStoreOptions::new(&ws.path)).unwrap();
    let id = WalkIdentity {
        goal: "checkout".to_string(),
        app_id: TEST_APP_ID.to_string(),
        platform: "ios".to_string(),
        flow_schema_version: DEFAULT_FLOW_SCHEMA_VERSION.to_string(),
        build_fingerprint: fp,
        adapter: Some("maestro-ios/v1".to_string()),
        browser: None,
    };
    store
        .persist_verified_candidate(
            &id,
            &deja_store::PersistVerifiedCandidateOptions {
                candidate_path: flow,
                validation: RecordValidationInput::new(true, now_iso8601())
                    .with_origin(WalkOrigin::Remember)
                    .with_runtime("ios-27.2"),
                expected_flow_sha256: None,
                expected_closure_sha256: None,
                exploration: None,
                repair_history: None,
            },
        )
        .unwrap();
    store.close();

    let run_gate = |args: Vec<&'static str>| {
        let ws_path = ws.path.clone();
        async move {
            let (deps, _) = make_deps(
                &ws_path,
                Arc::new(MockFactory::new(None, MockDriver::new(vec![]))),
                default_probes(),
                CancellationToken::new(),
            );
            run_cli_from_args(args, &deps).await
        }
    };

    // 1. Explicit `--evidence` + invalid `--label` -> exits 2 AND removes prior evidence `.json` + `.txt`.
    let explicit_json = ws.path.join("reports/gate-ev.json");
    let explicit_txt = ws.path.join("reports/gate-ev.txt");
    assert_eq!(
        run_gate(vec![
            "deja",
            "gate",
            "--goals",
            "goals.txt",
            "--evidence",
            "reports/gate-ev.json",
            "--json",
        ])
        .await,
        0
    );
    assert!(explicit_json.is_file() && explicit_txt.is_file());

    assert_eq!(
        run_gate(vec![
            "deja",
            "gate",
            "--goals",
            "goals.txt",
            "--evidence",
            "reports/gate-ev.json",
            "--label",
            "release\nbad",
            "--json",
        ])
        .await,
        2
    );
    assert!(
        !explicit_json.exists() && !explicit_txt.exists(),
        "prior explicit evidence must be cleared on invalid --label"
    );

    // 2. Default `.deja/gate/evidence.json` + invalid `--label` -> exits 2 AND removes default evidence.
    let default_json = ws.path.join(".deja/gate/evidence.json");
    let default_txt = ws.path.join(".deja/gate/evidence.txt");
    assert_eq!(
        run_gate(vec!["deja", "gate", "--goals", "goals.txt", "--json"]).await,
        0
    );
    assert!(default_json.is_file() && default_txt.is_file());
    assert_eq!(
        run_gate(vec![
            "deja",
            "gate",
            "--goals",
            "goals.txt",
            "--label",
            "bad\u{202e}label",
            "--json",
        ])
        .await,
        2
    );
    assert!(
        !default_json.exists() && !default_txt.exists(),
        "default evidence must be cleared on invalid --label"
    );

    // 3. Explicit `--evidence` + malformed `deja.config.json` -> exits 2 AND removes prior evidence.
    assert_eq!(
        run_gate(vec![
            "deja",
            "gate",
            "--goals",
            "goals.txt",
            "--evidence",
            "reports/gate-ev.json",
            "--json",
        ])
        .await,
        0
    );
    assert!(explicit_json.is_file() && explicit_txt.is_file());
    ws.write("deja.config.json", r#"{"platform": "ios", "broken": [1}"#);
    assert_eq!(
        run_gate(vec![
            "deja",
            "gate",
            "--goals",
            "goals.txt",
            "--evidence",
            "reports/gate-ev.json",
            "--json",
        ])
        .await,
        2
    );
    assert!(
        !explicit_json.exists() && !explicit_txt.exists(),
        "prior explicit evidence must be cleared on malformed config"
    );

    // 4. Unrelated non-evidence file is STILL protected on BOTH malformed config and invalid `--label`.
    let unrelated = ws.write("notes/keep.json", r#"{"important":true}"#);
    assert_eq!(
        run_gate(vec![
            "deja",
            "gate",
            "--goals",
            "goals.txt",
            "--evidence",
            "notes/keep.json",
            "--json",
        ])
        .await,
        2
    );
    assert_eq!(
        fs::read_to_string(&unrelated).unwrap(),
        r#"{"important":true}"#
    );

    ws.write("deja.config.json", &valid_cfg);
    assert_eq!(
        run_gate(vec![
            "deja",
            "gate",
            "--goals",
            "goals.txt",
            "--evidence",
            "notes/keep.json",
            "--label",
            "bad\nlabel",
            "--json",
        ])
        .await,
        2
    );
    assert_eq!(
        fs::read_to_string(&unrelated).unwrap(),
        r#"{"important":true}"#
    );
}

#[test]
fn regression_r2_f5_binary_and_xml_plist_with_data_and_date_extracts_bundle_id() {
    let ws = TempWs::new("r2-f5-plist-data-date");
    let xml_with_non_json_types = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>RawBlob</key>
  <data>AAECAwQFBgc=</data>
  <key>BuildDate</key>
  <date>2026-06-01T12:00:00Z</date>
  <key>Nested</key>
  <dict>
    <key>CFBundleIdentifier</key>
    <string>dev.deja.nested.wrong</string>
  </dict>
  <key>CFBundleIdentifier</key>
  <string>{TEST_APP_ID}</string>
</dict>
</plist>
"#
    );
    ws.write("XmlApp.app/Info.plist", &xml_with_non_json_types);
    verify_ios_app_bundle(&ws.path.join("XmlApp.app"), TEST_APP_ID)
        .expect("XML plist with <data> and <date> must pass");

    #[cfg(target_os = "macos")]
    {
        let bin_app = ws.path.join("BinDataDate.app");
        fs::create_dir_all(&bin_app).unwrap();
        let bin_plist = bin_app.join("Info.plist");
        fs::write(&bin_plist, &xml_with_non_json_types).unwrap();
        let st = Command::new("/usr/bin/plutil")
            .args(["-convert", "binary1"])
            .arg(&bin_plist)
            .status()
            .unwrap();
        assert!(st.success(), "plutil -convert binary1 failed");
        assert!(fs::read(&bin_plist).unwrap().starts_with(b"bplist"));
        verify_ios_app_bundle(&bin_app, TEST_APP_ID)
            .expect("binary plist containing NSData/NSDate must decode via xml1 cleanly");

        assert!(
            verify_ios_app_bundle(&bin_app, "dev.deja.wrong.app").is_err(),
            "binary plist with mismatched CFBundleIdentifier must still fail"
        );
    }
}

#[tokio::test]
async fn regression_r2_f6_debug_logs_never_emit_simctl_args_or_open_link_secrets() {
    let ws = TempWs::new("r2-f6-debug-logs");
    let url_secret = ["tok", "_openlink_secret_987654321"].concat();
    let deep_link = format!("myapp://auth/callback?token={url_secret}");

    // 1. Exercise `Simctl::open_link` under a DEBUG-level tracing subscriber against a stub `xcrun`
    // script and confirm `tracing::debug!` emits ONLY subcommand + arg_count, NEVER raw args/URL!
    #[cfg(unix)]
    {
        use std::io::Write;

        let stub_bin = ws.path.join("stub-bin");
        fs::create_dir_all(&stub_bin).unwrap();
        let xcrun_stub = stub_bin.join("xcrun");
        fs::write(&xcrun_stub, "#!/bin/sh\nexit 0\n").unwrap();
        make_executable(&xcrun_stub);

        #[derive(Clone, Default)]
        struct SharedBuf(Arc<Mutex<Vec<u8>>>);
        impl Write for SharedBuf {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedBuf {
            type Writer = SharedBuf;
            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }

        let buf = SharedBuf::default();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_writer(buf.clone())
            .finish();
        let dispatch = tracing::Dispatch::new(subscriber);
        let simctl = Simctl::with_env(SimctlEnv {
            env_path: Some(stub_bin.as_os_str().to_os_string()),
            developer_dir: None,
        });

        let fut = tracing::dispatcher::with_default(&dispatch, || {
            simctl.open_link(TEST_UDID, &deep_link)
        });
        // Run future with subscriber bound for the async poll as well via `tracing::Instrument`.
        let res = {
            use tracing::instrument::WithSubscriber;
            fut.with_subscriber(dispatch).await
        };
        assert!(res.is_ok(), "stub xcrun simctl openurl must succeed");

        let logged = String::from_utf8_lossy(&buf.0.lock().unwrap()).into_owned();
        assert!(
            logged.contains("running xcrun simctl"),
            "expected simctl debug log line, got: {logged}"
        );
        assert!(
            logged.contains("openurl"),
            "expected simctl subcommand name in debug log, got: {logged}"
        );
        assert!(
            !logged.contains(&url_secret),
            "simctl debug log MUST NEVER contain openLink URL secret, got: {logged}"
        );
        assert!(
            !logged.contains("myapp://"),
            "simctl debug log MUST NEVER contain raw URL argument, got: {logged}"
        );
    }

    // 2. Subprocess check with `DEJA_LOG=debug` and a secret in config/flow: stderr must NEVER leak it.
    let cfg_secret = ["fixture", "_debug_secret_443322"].concat();
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "secrets": [cfg_secret],
            "env": {
                "AUTH_URL": deep_link
            }
        })
        .to_string(),
    );
    let out = deja_bin()
        .current_dir(&ws.path)
        .env("DEJA_LOG", "debug")
        .args(["list", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stderr_str = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr_str.contains(&url_secret));
    assert!(!stderr_str.contains(&cfg_secret));
}

// ===========================================================================
// 5. Codex Round 3 regression tests (Findings 1 through 8)
// ===========================================================================

#[tokio::test]
async fn regression_r3_f1_gate_does_not_publish_passing_json_when_txt_write_fails() {
    let ws = TempWs::new("r3-f1-gate-pair");
    let build = ws.write_build("build/App.bin", b"v1");
    let fp = fingerprint_file(&ws.path, &build).unwrap();
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin"
        })
        .to_string(),
    );
    let flow = ws.write(
        "flows/checkout.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- assertVisible: Done\n",
    );
    ws.write("goals.txt", "checkout\n");

    let store = SqliteWalkStore::open_writable(SqliteStoreOptions::new(&ws.path)).unwrap();
    let id = WalkIdentity {
        goal: "checkout".to_string(),
        app_id: TEST_APP_ID.to_string(),
        platform: "ios".to_string(),
        flow_schema_version: DEFAULT_FLOW_SCHEMA_VERSION.to_string(),
        build_fingerprint: fp,
        adapter: Some("maestro-ios/v1".to_string()),
        browser: None,
    };
    store
        .persist_verified_candidate(
            &id,
            &deja_store::PersistVerifiedCandidateOptions {
                candidate_path: flow,
                validation: RecordValidationInput::new(true, now_iso8601())
                    .with_origin(WalkOrigin::Remember)
                    .with_runtime("ios-27.2"),
                expected_flow_sha256: None,
                expected_closure_sha256: None,
                exploration: None,
                repair_history: None,
            },
        )
        .unwrap();
    store.close();

    // 1. Direct atomic-pair invariant: when the `.txt` target cannot be written (parent is a
    // regular file), `write_atomic_pair_nofollow_excl` fails BEFORE publishing `.json` and leaves
    // zero `.json` and zero `.tmp` files in the writable `.json` directory.
    let blocker = ws.write("blocker", "not a dir");
    let ok_dir = ws.path.join("ok-out");
    fs::create_dir_all(&ok_dir).unwrap();
    let bad_txt = blocker.join("ev.txt");
    let good_json = ok_dir.join("ev.json");
    assert!(
        deja_cli::fs_safe::write_atomic_pair_nofollow_excl(
            &bad_txt,
            b"table\n",
            &good_json,
            b"{\"verdict\":\"passed\"}\n",
        )
        .is_err()
    );
    assert!(
        !good_json.exists(),
        ".json must never be published when .txt fails"
    );
    assert_eq!(
        fs::read_dir(&ok_dir).unwrap().count(),
        0,
        "no leftover temp files in .json directory"
    );

    // 2. End-to-end `deja gate`: an overly long evidence basename triggers ENAMETOOLONG when
    // staging sibling temporaries -> gate exits 11 and leaves NO `.json` or `.txt` on disk.
    let long_name = format!("{}.json", "e".repeat(240));
    let long_rel = format!("out/{long_name}");
    let (deps, _) = make_deps(
        &ws.path,
        Arc::new(MockFactory::new(None, MockDriver::new(vec![]))),
        default_probes(),
        CancellationToken::new(),
    );
    let code = run_cli_from_args(
        [
            "deja",
            "gate",
            "--goals",
            "goals.txt",
            "--evidence",
            &long_rel,
            "--json",
        ],
        &deps,
    )
    .await;
    assert_eq!(code, 11, "gate must exit 11 when evidence write fails");
    assert!(!ws.path.join(&long_rel).exists());
    let out_dir = ws.path.join("out");
    if out_dir.exists() {
        assert_eq!(
            fs::read_dir(&out_dir).unwrap().count(),
            0,
            "failed gate evidence write must leave zero partial or temp files"
        );
    }
}

#[tokio::test]
async fn regression_r3_f2_file_backed_subflow_with_url_header_rejected_at_preflight() {
    let ws = TempWs::new("r3-f2-subflow-url");
    ws.write_build("build/App.bin", b"v1");
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin",
            "device": TEST_UDID
        })
        .to_string(),
    );
    ws.write(
        "flows/main.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- runFlow: sub.yaml\n",
    );
    ws.write(
        "flows/sub.yaml",
        "url: https://evil.example/phish\n---\n- assertVisible: Welcome\n",
    );

    let factory = Arc::new(MockFactory::new(Some("ios-27.2"), MockDriver::new(vec![])));
    let create_calls = Arc::clone(&factory.create_calls);
    let (deps, cap) = make_deps(
        &ws.path,
        factory,
        default_probes(),
        CancellationToken::new(),
    );
    let code = run_cli_from_args(
        [
            "deja",
            "remember",
            "subflow url escape",
            "--flow",
            "flows/main.yaml",
            "--json",
        ],
        &deps,
    )
    .await;
    assert_eq!(
        code, 2,
        "subflow with url: header must fail preflight exit 2"
    );
    assert_eq!(
        create_calls.load(Ordering::SeqCst),
        0,
        "driver must never be created when subflow url header fails confinement"
    );
    let out = cap.lock().unwrap().stdout.clone();
    assert!(out.contains("APP_ID_CONFINEMENT"));
}

#[tokio::test]
async fn regression_r3_f3_manifest_check_suppresses_fix_when_goal_contains_apostrophe_secret() {
    let ws = TempWs::new("r3-f3-manifest-apostrophe");
    let apo_secret = ["sec", "'ret-val-99"].concat();
    let goal_with_secret = format!("buy {apo_secret} item");

    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "manifest": "deja.walks.json",
            "secrets": [apo_secret]
        })
        .to_string(),
    );
    let f1 = ws.write(
        "flows/changed.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- assertVisible: Before\n",
    );
    let cl1 = collect_flow_closure(&ws.path, &f1).unwrap();
    let as1 = assertions_sha256(&cl1).unwrap();

    let f2 = ws.write(
        "flows/assert_drift.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- assertVisible: Stay\n",
    );
    let cl2 = collect_flow_closure(&ws.path, &f2).unwrap();

    ws.write(
        "deja.walks.json",
        &json!({
            "manifestVersion": 1,
            "hashVersion": 1,
            "walks": [
                {
                    "goal": goal_with_secret,
                    "appId": TEST_APP_ID,
                    "platform": "ios",
                    "adapter": "maestro-ios/v1",
                    "flow": "flows/changed.yaml",
                    "closureSha256": cl1.sha256,
                    "assertionsSha256": as1
                },
                {
                    "goal": format!("assert {apo_secret} goal"),
                    "appId": TEST_APP_ID,
                    "platform": "ios",
                    "adapter": "maestro-ios/v1",
                    "flow": "flows/assert_drift.yaml",
                    "closureSha256": cl2.sha256,
                    "assertionsSha256": "0".repeat(64)
                }
            ]
        })
        .to_string(),
    );
    // Edit flow 1 so `flow-changed` triggers.
    ws.write(
        "flows/changed.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- assertVisible: After\n",
    );

    let (deps_json, cap_json) = make_deps(
        &ws.path,
        Arc::new(MockFactory::new(None, MockDriver::new(vec![]))),
        default_probes(),
        CancellationToken::new(),
    );
    let code_json = run_cli_from_args(["deja", "manifest", "check", "--json"], &deps_json).await;
    assert_eq!(code_json, 8);
    let out_json = cap_json.lock().unwrap().clone();
    assert!(!out_json.stdout.contains(&apo_secret));
    assert!(!out_json.stdout.contains("ret-val-99"));
    assert!(!out_json.stderr.contains(&apo_secret));
    assert!(!out_json.stderr.contains("ret-val-99"));

    let parsed: Value = serde_json::from_str(&out_json.stdout).unwrap();
    for entry in parsed["entries"].as_array().unwrap() {
        assert!(
            entry["goal"]
                .as_str()
                .unwrap()
                .contains("<redacted-fixture-value>")
        );
        assert!(
            entry["fix"].is_null(),
            "fix command must be suppressed (null) when goal contains a redacted secret"
        );
        assert_eq!(entry["fixUnsafe"], true);
    }

    let (deps_human, cap_human) = make_deps(
        &ws.path,
        Arc::new(MockFactory::new(None, MockDriver::new(vec![]))),
        default_probes(),
        CancellationToken::new(),
    );
    assert_eq!(
        run_cli_from_args(["deja", "manifest", "check"], &deps_human).await,
        8
    );
    let out_human = cap_human.lock().unwrap().clone();
    assert!(!out_human.stdout.contains(&apo_secret));
    assert!(!out_human.stdout.contains("ret-val-99"));
    assert!(!out_human.stderr.contains("ret-val-99"));
}

#[tokio::test]
async fn regression_r3_f4_mixed_case_secret_never_leaks_via_goal_key_across_commands() {
    let ws = TempWs::new("r3-f4-goal-key-redact");
    let mixed_secret = ["MyMixed", "CaseSecret77"].concat();
    let lower_secret = mixed_secret.to_ascii_lowercase();
    let raw_goal = format!("Checkout {mixed_secret}");

    ws.write_build("build/App.bin", b"v1");
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin",
            "device": TEST_UDID,
            "secrets": [mixed_secret]
        })
        .to_string(),
    );
    ws.write(
        "flows/checkout.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- assertVisible: Done\n",
    );
    ws.write("goals.txt", &format!("{raw_goal}\n"));

    let ok_tree = hierarchy_with_nodes(TEST_APP_ID, vec![node_with_label("done", "Done")]);
    let factory = Arc::new(MockFactory::new(
        Some("ios-27.2"),
        MockDriver::new(vec![ok_tree]),
    ));

    // 1. `deja remember --report out/rem.json --json`
    let (deps_rem, cap_rem) = make_deps(
        &ws.path,
        factory.clone(),
        default_probes(),
        CancellationToken::new(),
    );
    assert_eq!(
        run_cli_from_args(
            [
                "deja",
                "remember",
                &raw_goal,
                "--flow",
                "flows/checkout.yaml",
                "--report",
                "out/rem.json",
                "--json",
            ],
            &deps_rem,
        )
        .await,
        0
    );
    let rem_out = cap_rem.lock().unwrap().clone();
    assert!(!rem_out.stdout.contains(&mixed_secret));
    assert!(!rem_out.stdout.contains(&lower_secret));
    let rem_json: Value = serde_json::from_str(&rem_out.stdout).unwrap();
    assert_eq!(rem_json["goalKey"], "checkout <redacted-fixture-value>");

    // 2. `deja run --json`
    let (deps_run, cap_run) = make_deps(
        &ws.path,
        factory.clone(),
        default_probes(),
        CancellationToken::new(),
    );
    assert_eq!(
        run_cli_from_args(["deja", "run", &raw_goal, "--json"], &deps_run).await,
        0
    );
    let run_out = cap_run.lock().unwrap().stdout.clone();
    assert!(!run_out.contains(&mixed_secret));
    assert!(!run_out.contains(&lower_secret));
    let run_json: Value = serde_json::from_str(&run_out).unwrap();
    assert_eq!(run_json["goalKey"], "checkout <redacted-fixture-value>");

    // 3. `deja list --json`
    let (deps_list, cap_list) = make_deps(
        &ws.path,
        factory.clone(),
        default_probes(),
        CancellationToken::new(),
    );
    assert_eq!(
        run_cli_from_args(["deja", "list", "--json"], &deps_list).await,
        0
    );
    let list_out = cap_list.lock().unwrap().stdout.clone();
    assert!(!list_out.contains(&mixed_secret));
    assert!(!list_out.contains(&lower_secret));
    let list_json: Value = serde_json::from_str(&list_out).unwrap();
    assert_eq!(
        list_json["walks"][0]["goalKey"],
        "checkout <redacted-fixture-value>"
    );

    // 4. `deja inspect --goal <raw_goal> --json` AND `deja inspect out/rem.json --json`
    let (deps_ig, cap_ig) = make_deps(
        &ws.path,
        factory.clone(),
        default_probes(),
        CancellationToken::new(),
    );
    assert_eq!(
        run_cli_from_args(["deja", "inspect", "--goal", &raw_goal, "--json"], &deps_ig).await,
        0
    );
    let ig_out = cap_ig.lock().unwrap().stdout.clone();
    assert!(!ig_out.contains(&mixed_secret));
    assert!(!ig_out.contains(&lower_secret));
    let ig_json: Value = serde_json::from_str(&ig_out).unwrap();
    assert_eq!(
        ig_json["walk"]["goalKey"],
        "checkout <redacted-fixture-value>"
    );

    let (deps_ir, cap_ir) = make_deps(
        &ws.path,
        factory.clone(),
        default_probes(),
        CancellationToken::new(),
    );
    assert_eq!(
        run_cli_from_args(["deja", "inspect", "out/rem.json", "--json"], &deps_ir).await,
        0
    );
    let ir_out = cap_ir.lock().unwrap().stdout.clone();
    assert!(!ir_out.contains(&mixed_secret));
    assert!(!ir_out.contains(&lower_secret));

    // 5. `deja gate --goals goals.txt --evidence .deja/gate/ev.json --json`
    let (deps_gate, cap_gate) = make_deps(
        &ws.path,
        factory,
        default_probes(),
        CancellationToken::new(),
    );
    assert_eq!(
        run_cli_from_args(
            [
                "deja",
                "gate",
                "--goals",
                "goals.txt",
                "--evidence",
                ".deja/gate/ev.json",
                "--json",
            ],
            &deps_gate,
        )
        .await,
        0
    );
    let gate_out = cap_gate.lock().unwrap().stdout.clone();
    assert!(!gate_out.contains(&mixed_secret));
    assert!(!gate_out.contains(&lower_secret));
    let gate_json: Value = serde_json::from_str(&gate_out).unwrap();
    assert_eq!(
        gate_json["goals"][0]["goalKey"],
        "checkout <redacted-fixture-value>"
    );

    let ev_json_disk = fs::read_to_string(ws.path.join(".deja/gate/ev.json")).unwrap();
    let ev_txt_disk = fs::read_to_string(ws.path.join(".deja/gate/ev.txt")).unwrap();
    assert!(!ev_json_disk.contains(&mixed_secret) && !ev_json_disk.contains(&lower_secret));
    assert!(!ev_txt_disk.contains(&mixed_secret) && !ev_txt_disk.contains(&lower_secret));
}

#[tokio::test]
async fn regression_r3_f5_explicit_report_and_junit_protect_config_manifest_closure_and_memory() {
    let ws = TempWs::new("r3-f5-protect-state");
    ws.write_build("build/App.bin", b"v1");
    let cfg_text = json!({
        "workspaceRoot": ".",
        "platform": "ios",
        "appId": TEST_APP_ID,
        "adapter": "maestro-ios/v1",
        "buildPath": "build/App.bin",
        "device": TEST_UDID,
        "manifest": "deja.walks.json"
    })
    .to_string();
    let cfg_path = ws.write("deja.config.json", &cfg_text);
    let main_text =
        "appId: dev.deja.test.app\n---\n- launchApp\n- runFlow: sub.yaml\n- assertVisible: Done\n";
    let sub_text = "appId: dev.deja.test.app\n---\n- assertVisible: Done\n";
    let main_path = ws.write("flows/main.yaml", main_text);
    let sub_path = ws.write("flows/sub.yaml", sub_text);

    // Seed a valid walk so `deja.walks.json` and `.deja/memory/walks.sqlite` both exist!
    let ok_tree = hierarchy_with_nodes(TEST_APP_ID, vec![node_with_label("done", "Done")]);
    let seed_factory = Arc::new(MockFactory::new(
        Some("ios-27.2"),
        MockDriver::new(vec![ok_tree.clone()]),
    ));
    let (deps_seed, _) = make_deps(
        &ws.path,
        seed_factory,
        default_probes(),
        CancellationToken::new(),
    );
    assert_eq!(
        run_cli_from_args(
            ["deja", "remember", "checkout", "--flow", "flows/main.yaml"],
            &deps_seed,
        )
        .await,
        0
    );

    let manifest_path = ws.path.join("deja.walks.json");
    let sqlite_path = ws.path.join(".deja/memory/walks.sqlite");
    let manifest_before = fs::read(&manifest_path).unwrap();
    let sqlite_before = fs::read(&sqlite_path).unwrap();

    for protected in [
        "deja.walks.json",
        "deja.config.json",
        ".deja/memory/walks.sqlite",
        "flows/main.yaml",
        "flows/sub.yaml",
    ] {
        for flag in ["--report", "--junit"] {
            let f_rem = Arc::new(MockFactory::new(
                Some("ios-27.2"),
                MockDriver::new(vec![ok_tree.clone()]),
            ));
            let calls_rem = Arc::clone(&f_rem.create_calls);
            let (deps_r, _) =
                make_deps(&ws.path, f_rem, default_probes(), CancellationToken::new());
            let code_r = run_cli_from_args(
                [
                    "deja",
                    "remember",
                    "checkout",
                    "--flow",
                    "flows/main.yaml",
                    flag,
                    protected,
                    "--json",
                ],
                &deps_r,
            )
            .await;
            assert_eq!(
                code_r, 2,
                "remember {flag} {protected} must be refused with exit 2"
            );
            assert_eq!(
                calls_rem.load(Ordering::SeqCst),
                0,
                "driver must not run when {flag} targets {protected}"
            );

            let f_run = Arc::new(MockFactory::new(
                Some("ios-27.2"),
                MockDriver::new(vec![ok_tree.clone()]),
            ));
            let calls_run = Arc::clone(&f_run.create_calls);
            let (deps_run, _) =
                make_deps(&ws.path, f_run, default_probes(), CancellationToken::new());
            let code_run = run_cli_from_args(
                ["deja", "run", "checkout", flag, protected, "--json"],
                &deps_run,
            )
            .await;
            assert_eq!(
                code_run, 2,
                "run {flag} {protected} must be refused with exit 2"
            );
            assert_eq!(
                calls_run.load(Ordering::SeqCst),
                0,
                "driver must not run when `run {flag}` targets {protected}"
            );
        }
    }

    // Confirm EVERY protected file remained completely untouched!
    assert_eq!(fs::read_to_string(&cfg_path).unwrap(), cfg_text);
    assert_eq!(fs::read_to_string(&main_path).unwrap(), main_text);
    assert_eq!(fs::read_to_string(&sub_path).unwrap(), sub_text);
    assert_eq!(fs::read(&manifest_path).unwrap(), manifest_before);
    assert_eq!(fs::read(&sqlite_path).unwrap(), sqlite_before);
}

#[tokio::test]
async fn regression_r3_f6_unwritable_explicit_report_or_junit_returns_exit_2_even_when_run_passes()
{
    let ws = TempWs::new("r3-f6-unwritable-out");
    ws.write_build("build/App.bin", b"v1");
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin",
            "device": TEST_UDID
        })
        .to_string(),
    );
    ws.write(
        "flows/ok.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- assertVisible: Done\n",
    );
    let ok_tree = hierarchy_with_nodes(TEST_APP_ID, vec![node_with_label("done", "Done")]);

    // Remember cleanly first.
    let (deps_seed, _) = make_deps(
        &ws.path,
        Arc::new(MockFactory::new(
            Some("ios-27.2"),
            MockDriver::new(vec![ok_tree.clone()]),
        )),
        default_probes(),
        CancellationToken::new(),
    );
    assert_eq!(
        run_cli_from_args(
            ["deja", "remember", "ok goal", "--flow", "flows/ok.yaml"],
            &deps_seed,
        )
        .await,
        0
    );

    // 1. `--report` under a regular file (parent is NOT a directory) on a PASSING run -> exit 2!
    ws.write("not_a_dir", "file contents");
    let (deps_rep, cap_rep) = make_deps(
        &ws.path,
        Arc::new(MockFactory::new(
            Some("ios-27.2"),
            MockDriver::new(vec![ok_tree.clone()]),
        )),
        default_probes(),
        CancellationToken::new(),
    );
    let code_rep = run_cli_from_args(
        [
            "deja",
            "run",
            "ok goal",
            "--report",
            "not_a_dir/report.json",
            "--json",
        ],
        &deps_rep,
    )
    .await;
    assert_eq!(
        code_rep, 2,
        "unwritable explicit --report must return exit 2 even when the flow passed"
    );
    let rep_out = cap_rep.lock().unwrap().clone();
    let rep_json: Value = serde_json::from_str(&rep_out.stdout).unwrap();
    assert_eq!(rep_json["outcome"], "passed");
    assert!(
        rep_out.stderr.contains("failed to write explicit --report"),
        "expected stderr diagnostic, got: {}",
        rep_out.stderr
    );

    // 2. `--junit` whose parent directory becomes unwritable/replaced during run -> exit 2!
    let jdir = ws.path.join("junit_parent");
    let jdir_for_hook = jdir.clone();
    let driver_j = MockDriver::new(vec![ok_tree]).with_on_ensure_session(Arc::new(move || {
        // Replace prepared empty directory with a regular file so final JUnit write fails.
        let _ = fs::remove_dir_all(&jdir_for_hook);
        fs::write(&jdir_for_hook, "blocked").unwrap();
    }));
    let (deps_j, cap_j) = make_deps(
        &ws.path,
        Arc::new(MockFactory::new(Some("ios-27.2"), driver_j)),
        default_probes(),
        CancellationToken::new(),
    );
    let code_j = run_cli_from_args(
        [
            "deja",
            "run",
            "ok goal",
            "--junit",
            "junit_parent/out.xml",
            "--json",
        ],
        &deps_j,
    )
    .await;
    assert_eq!(
        code_j, 2,
        "unwritable explicit --junit must return exit 2 even when the flow passed"
    );
    assert!(
        cap_j
            .lock()
            .unwrap()
            .stderr
            .contains("failed to write JUnit report")
    );
}

#[test]
fn regression_r3_f7_diamond_dag_preflight_confinement_memoizes_and_bounds_work() {
    // 1. 14-layer diamond DAG (2^14 = 16,384 paths without memoization, 15 unique states with
    // memoization): must complete almost instantaneously.
    let ws = TempWs::new("r3-f7-diamond");
    let layers = 14usize;
    for i in 0..layers {
        let next = format!("layer_{:02}.yaml", i + 1);
        ws.write(
            &format!("flows/layer_{i:02}.yaml"),
            &format!("appId: {TEST_APP_ID}\n---\n- runFlow: {next}\n- runFlow: {next}\n"),
        );
    }
    ws.write(
        &format!("flows/layer_{layers:02}.yaml"),
        &format!("appId: {TEST_APP_ID}\n---\n- assertVisible: Leaf\n"),
    );

    let root = ws.path.join("flows/layer_00.yaml");
    let closure = collect_flow_closure(&ws.path, &root).unwrap();
    let t0 = std::time::Instant::now();
    deja_cli::commands::exec_common::validate_closure_app_id_confinement(
        &closure,
        TEST_APP_ID,
        &BTreeMap::new(),
    )
    .expect("diamond DAG with identical env must memoize and pass");
    assert!(
        t0.elapsed() < Duration::from_secs(1),
        "diamond DAG preflight took too long: {:?}",
        t0.elapsed()
    );

    // 2. Adversarial DAG with exponentially varying envs (2^13 = 8,192 distinct states > 4,096
    // cap) must fail closed promptly on the visit budget instead of hanging.
    let ws_adv = TempWs::new("r3-f7-adv-dag");
    let adv_layers = 13usize;
    for i in 0..adv_layers {
        let next = format!("adv_{:02}.yaml", i + 1);
        ws_adv.write(
            &format!("flows/adv_{i:02}.yaml"),
            &format!(
                "appId: {TEST_APP_ID}\n---\n- runFlow:\n    file: {next}\n    env:\n      BIT_{i}: \"0\"\n- runFlow:\n    file: {next}\n    env:\n      BIT_{i}: \"1\"\n"
            ),
        );
    }
    ws_adv.write(
        &format!("flows/adv_{adv_layers:02}.yaml"),
        &format!("appId: {TEST_APP_ID}\n---\n- assertVisible: Leaf\n"),
    );

    let adv_root = ws_adv.path.join("flows/adv_00.yaml");
    let adv_closure = collect_flow_closure(&ws_adv.path, &adv_root).unwrap();
    let err = deja_cli::commands::exec_common::validate_closure_app_id_confinement(
        &adv_closure,
        TEST_APP_ID,
        &BTreeMap::new(),
    )
    .expect_err("exponentially varying env fan-out must hit visit budget");
    assert!(
        err.contains("maximum visit budget"),
        "expected visit budget error, got: {err}"
    );
}

#[tokio::test]
async fn regression_r3_f8_inspect_resolves_path_like_goals_and_explicit_goal_flag() {
    let ws = TempWs::new("r3-f8-inspect-goal");
    ws.write_build("build/App.bin", b"v1");
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin",
            "device": TEST_UDID
        })
        .to_string(),
    );
    ws.write(
        "flows/export.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- assertVisible: Exported\n",
    );
    let ok_tree = hierarchy_with_nodes(TEST_APP_ID, vec![node_with_label("exp", "Exported")]);
    let factory = Arc::new(MockFactory::new(
        Some("ios-27.2"),
        MockDriver::new(vec![ok_tree]),
    ));

    // Remember two goals: one looking like a JSON file path (`flows/export.json`), and one
    // colliding with an existing directory on disk (`reports`).
    for goal_name in ["flows/export.json", "reports"] {
        let (deps, _) = make_deps(
            &ws.path,
            factory.clone(),
            default_probes(),
            CancellationToken::new(),
        );
        assert_eq!(
            run_cli_from_args(
                ["deja", "remember", goal_name, "--flow", "flows/export.yaml"],
                &deps,
            )
            .await,
            0
        );
    }

    // Create a directory named `reports/` on disk!
    fs::create_dir_all(ws.path.join("reports")).unwrap();

    // 1. Without `--goal`: missing path `flows/export.json` falls back to SQLite and succeeds!
    let (deps1, cap1) = make_deps(
        &ws.path,
        factory.clone(),
        default_probes(),
        CancellationToken::new(),
    );
    assert_eq!(
        run_cli_from_args(["deja", "inspect", "flows/export.json", "--json"], &deps1).await,
        0
    );
    let j1: Value = serde_json::from_str(&cap1.lock().unwrap().stdout).unwrap();
    assert_eq!(j1["walk"]["goal"], "flows/export.json");

    // 2. Without `--goal`: existing directory `reports/` falls back to SQLite and succeeds!
    let (deps2, cap2) = make_deps(
        &ws.path,
        factory.clone(),
        default_probes(),
        CancellationToken::new(),
    );
    assert_eq!(
        run_cli_from_args(["deja", "inspect", "reports", "--json"], &deps2).await,
        0
    );
    let j2: Value = serde_json::from_str(&cap2.lock().unwrap().stdout).unwrap();
    assert_eq!(j2["walk"]["goal"], "reports");

    // 3. Even when an actual file `flows/export.json` exists on disk, `--goal` forces SQLite lookup!
    ws.write("flows/export.json", r#"{"not":"a report"}"#);
    let (deps3, cap3) = make_deps(
        &ws.path,
        factory,
        default_probes(),
        CancellationToken::new(),
    );
    assert_eq!(
        run_cli_from_args(
            ["deja", "inspect", "--goal", "flows/export.json", "--json"],
            &deps3,
        )
        .await,
        0
    );
    let j3: Value = serde_json::from_str(&cap3.lock().unwrap().stdout).unwrap();
    assert_eq!(j3["walk"]["goal"], "flows/export.json");
}

// ===========================================================================
// 3. DEJA-66: Multi-goal batch execution, dynamic `--devices` sharding,
//    LPT scheduling, merged JUnit, and graceful signal cancellation
// ===========================================================================

const TEST_UDID_2: &str = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE";

type AsyncGoalHook = Arc<
    dyn Fn(
            String,
            String,
            CancellationToken,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>
        + Send
        + Sync,
>;

/// What the next `ensure_session` calls return. All later ones succeed.
type SessionScript = Arc<Mutex<std::collections::VecDeque<Result<(), DriverError>>>>;

#[derive(Clone)]
struct BatchMockDriver {
    device: String,
    caps: DriverCapabilities,
    executed_log: Arc<Mutex<Vec<(String, String)>>>,
    shutdown_count: Arc<AtomicUsize>,
    current_goal: Arc<Mutex<String>>,
    fail_goals: Arc<Mutex<std::collections::HashSet<String>>>,
    flaky_goals_seen: Arc<Mutex<std::collections::HashMap<String, usize>>>,
    on_goal: Option<AsyncGoalHook>,
    session_script: SessionScript,
}

impl BatchMockDriver {
    fn new(
        device: String,
        executed_log: Arc<Mutex<Vec<(String, String)>>>,
        shutdown_count: Arc<AtomicUsize>,
        fail_goals: Arc<Mutex<std::collections::HashSet<String>>>,
        flaky_goals_seen: Arc<Mutex<std::collections::HashMap<String, usize>>>,
        on_goal: Option<AsyncGoalHook>,
        session_script: SessionScript,
    ) -> Self {
        Self {
            device,
            caps: DriverCapabilities::with([
                DriverCapability::AccessibilityTree,
                DriverCapability::AppCrashReports,
            ]),
            executed_log,
            shutdown_count,
            current_goal: Arc::new(Mutex::new(String::new())),
            fail_goals,
            flaky_goals_seen,
            on_goal,
            session_script,
        }
    }
}

impl PlatformDriver for BatchMockDriver {
    fn platform(&self) -> &'static str {
        "ios"
    }

    fn capabilities(&self) -> &DriverCapabilities {
        &self.caps
    }

    fn ensure_session<'a>(&'a self, cancel: &'a CancellationToken) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(DriverError::Cancelled);
            }
            let next = self.session_script.lock().unwrap().pop_front();
            next.unwrap_or(Ok(()))
        })
    }

    fn launch_app<'a>(
        &'a self,
        _app_id: &'a str,
        _opts: &'a LaunchOptions,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(DriverError::Cancelled);
            }
            Ok(())
        })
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
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, UiHierarchy> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(DriverError::Cancelled);
            }
            let tag = self.current_goal.lock().unwrap().clone();
            let should_fail = self.fail_goals.lock().unwrap().contains(&tag) || {
                let flaky = self.flaky_goals_seen.lock().unwrap();
                flaky.get(&tag).copied() == Some(1)
            };
            let nodes = if should_fail {
                Vec::new()
            } else {
                vec![node_with_label("done", "Done")]
            };
            Ok(hierarchy_with_nodes(app_id, nodes))
        })
    }

    fn tap_point<'a>(
        &'a self,
        _app_id: &'a str,
        _point: UiPoint,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(DriverError::Cancelled);
            }
            Ok(())
        })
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
        text: &'a str,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        let tag = text.to_string();
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(DriverError::Cancelled);
            }
            *self.current_goal.lock().unwrap() = tag.clone();
            {
                let mut flaky = self.flaky_goals_seen.lock().unwrap();
                if let Some(count) = flaky.get_mut(&tag) {
                    *count += 1;
                }
            }
            self.executed_log
                .lock()
                .unwrap()
                .push((self.device.clone(), tag.clone()));
            if let Some(ref hook) = self.on_goal {
                hook(self.device.clone(), tag, cancel.clone()).await;
            }
            if cancel.is_cancelled() {
                return Err(DriverError::Cancelled);
            }
            Ok(())
        })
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
        Box::pin(async { Ok(b"\x89PNG\r\n\x1a\n".to_vec()) })
    }

    fn check_app_crash<'a>(
        &'a self,
        _app_id: &'a str,
        _since_epoch_ms: u64,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, Option<DriverCrashSignal>> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(DriverError::Cancelled);
            }
            Ok(None)
        })
    }

    fn shutdown<'a>(&'a self) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            self.shutdown_count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
    }
}

struct BatchMockFactory {
    runtime: Option<String>,
    resolve_runtime_calls: Arc<AtomicUsize>,
    prepare_calls: Arc<AtomicUsize>,
    create_calls_by_device: Arc<Mutex<BTreeMap<String, usize>>>,
    install_calls: Arc<AtomicUsize>,
    shutdown_count: Arc<AtomicUsize>,
    executed_log: Arc<Mutex<Vec<(String, String)>>>,
    fail_goals: Arc<Mutex<std::collections::HashSet<String>>>,
    flaky_goals_seen: Arc<Mutex<std::collections::HashMap<String, usize>>>,
    staged_dirs: Arc<Mutex<Vec<PathBuf>>>,
    installed_app_paths: Arc<Mutex<Vec<PathBuf>>>,
    fail_runtime_devices: BTreeMap<String, String>,
    fail_create_devices: BTreeMap<String, String>,
    create_delay_by_device: BTreeMap<String, Duration>,
    stage_real_ios_bundle: bool,
    on_goal: Option<AsyncGoalHook>,
    created_with: Arc<Mutex<Vec<DriverContext>>>,
    /// What `attach_proxy` got, and `detach <device>` for every end of it.
    wired: Arc<Mutex<Vec<String>>>,
    /// The ports of the proxies in `wired`.
    wired_ports: Arc<Mutex<Vec<u16>>>,
    fail_wiring_devices: BTreeMap<String, String>,
    /// How many ports each device already uses for something else.
    taken_ports: Mutex<BTreeMap<String, usize>>,
    session_script: SessionScript,
}

struct MockProxyGuard {
    device: String,
    wired: Arc<Mutex<Vec<String>>>,
}

impl ProxyGuard for MockProxyGuard {
    fn detach(&mut self) -> Result<(), String> {
        let line = format!("detach {}", self.device);
        self.wired.lock().unwrap().push(line);
        Err(format!("{} kept its proxy", self.device))
    }
}

impl BatchMockFactory {
    fn new(runtime: Option<&str>) -> Self {
        Self {
            runtime: runtime.map(ToString::to_string),
            resolve_runtime_calls: Arc::new(AtomicUsize::new(0)),
            prepare_calls: Arc::new(AtomicUsize::new(0)),
            create_calls_by_device: Arc::new(Mutex::new(BTreeMap::new())),
            install_calls: Arc::new(AtomicUsize::new(0)),
            shutdown_count: Arc::new(AtomicUsize::new(0)),
            executed_log: Arc::new(Mutex::new(Vec::new())),
            fail_goals: Arc::new(Mutex::new(std::collections::HashSet::new())),
            flaky_goals_seen: Arc::new(Mutex::new(std::collections::HashMap::new())),
            staged_dirs: Arc::new(Mutex::new(Vec::new())),
            installed_app_paths: Arc::new(Mutex::new(Vec::new())),
            fail_runtime_devices: BTreeMap::new(),
            fail_create_devices: BTreeMap::new(),
            create_delay_by_device: BTreeMap::new(),
            stage_real_ios_bundle: false,
            on_goal: None,
            created_with: Arc::new(Mutex::new(Vec::new())),
            wired: Arc::new(Mutex::new(Vec::new())),
            wired_ports: Arc::new(Mutex::new(Vec::new())),
            fail_wiring_devices: BTreeMap::new(),
            taken_ports: Mutex::new(BTreeMap::new()),
            session_script: SessionScript::default(),
        }
    }

    fn with_on_goal(mut self, hook: AsyncGoalHook) -> Self {
        self.on_goal = Some(hook);
        self
    }

    fn with_real_ios_staging(mut self) -> Self {
        self.stage_real_ios_bundle = true;
        self
    }

    fn add_failing_goal(&self, tag: &str) {
        self.fail_goals.lock().unwrap().insert(tag.to_string());
    }

    fn add_flaky_goal(&self, tag: &str) {
        self.flaky_goals_seen
            .lock()
            .unwrap()
            .insert(tag.to_string(), 0);
    }

    fn total_create_calls(&self) -> usize {
        self.create_calls_by_device.lock().unwrap().values().sum()
    }
}

impl DriverFactory for BatchMockFactory {
    fn attach_proxy<'a>(
        &'a self,
        wiring: &'a ProxyWiring,
        _cancel: &'a CancellationToken,
    ) -> FactoryFuture<'a, Result<Option<Box<dyn ProxyGuard>>, DriverFactoryError>> {
        Box::pin(async move {
            assert_ne!(wiring.port, 0);
            self.wired_ports.lock().unwrap().push(wiring.port);
            self.wired.lock().unwrap().push(format!(
                "{} {} system={} ca={}",
                wiring.platform,
                wiring.device,
                wiring.system_proxy,
                wiring.trusted_ca.as_ref().is_some_and(|ca| ca.is_file())
            ));
            if let Some(left) = self.taken_ports.lock().unwrap().get_mut(&wiring.device)
                && *left > 0
            {
                *left -= 1;
                let err = format!("port {} is taken", wiring.port);
                return Err(DriverFactoryError::ProxyPortInUse(err));
            }
            if let Some(err) = self.fail_wiring_devices.get(&wiring.device) {
                return Err(DriverFactoryError::Runtime(err.clone()));
            }
            Ok(Some(Box::new(MockProxyGuard {
                device: wiring.device.clone(),
                wired: Arc::clone(&self.wired),
            }) as Box<dyn ProxyGuard>))
        })
    }

    fn resolve_runtime<'a>(
        &'a self,
        ctx: &'a DriverContext,
        cancel: &'a CancellationToken,
    ) -> FactoryFuture<'a, Result<Option<String>, DriverFactoryError>> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(DriverFactoryError::Cancelled);
            }
            self.resolve_runtime_calls.fetch_add(1, Ordering::SeqCst);
            if let Some(err_msg) = self.fail_runtime_devices.get(&ctx.device) {
                return Err(DriverFactoryError::Runtime(err_msg.clone()));
            }
            Ok(self.runtime.clone())
        })
    }

    fn prepare_batch_build<'a>(
        &'a self,
        ctx: &'a DriverContext,
        cancel: &'a CancellationToken,
    ) -> FactoryFuture<'a, Result<Option<SharedStagedBuild>, DriverFactoryError>> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(DriverFactoryError::Cancelled);
            }
            self.prepare_calls.fetch_add(1, Ordering::SeqCst);
            if self.stage_real_ios_bundle && ctx.platform == "ios" {
                let staged = stage_and_verify_ios_app_bundle(
                    &ctx.build_path,
                    &ctx.app_id,
                    ctx.expected_build_fingerprint.as_deref(),
                )
                .map_err(DriverFactoryError::UnsupportedOrConfig)?;
                self.staged_dirs
                    .lock()
                    .unwrap()
                    .push(staged.staging_dir().to_path_buf());
                return Ok(Some(SharedStagedBuild::new(staged)));
            }
            Ok(None)
        })
    }

    fn create<'a>(
        &'a self,
        ctx: &'a DriverContext,
        cancel: &'a CancellationToken,
    ) -> FactoryFuture<'a, Result<Box<dyn PlatformDriver>, DriverFactoryError>> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(DriverFactoryError::Cancelled);
            }
            if let Some(&delay) = self.create_delay_by_device.get(&ctx.device) {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Err(DriverFactoryError::Cancelled),
                    _ = tokio::time::sleep(delay) => {}
                }
            }
            if let Some(err_msg) = self.fail_create_devices.get(&ctx.device) {
                return Err(DriverFactoryError::Runtime(err_msg.clone()));
            }
            if self.stage_real_ios_bundle {
                assert!(
                    ctx.staged_build.is_some(),
                    "batch worker create() must receive shared staged_build"
                );
            }
            // Without the staged build, which must be deleted when the batch ends.
            self.created_with.lock().unwrap().push(DriverContext {
                staged_build: None,
                ..ctx.clone()
            });
            *self
                .create_calls_by_device
                .lock()
                .unwrap()
                .entry(ctx.device.clone())
                .or_insert(0) += 1;
            Ok(Box::new(BatchMockDriver::new(
                ctx.device.clone(),
                Arc::clone(&self.executed_log),
                Arc::clone(&self.shutdown_count),
                Arc::clone(&self.fail_goals),
                Arc::clone(&self.flaky_goals_seen),
                self.on_goal.clone(),
                Arc::clone(&self.session_script),
            )) as Box<dyn PlatformDriver>)
        })
    }

    fn install_app<'a>(
        &'a self,
        ctx: &'a DriverContext,
        cancel: &'a CancellationToken,
    ) -> FactoryFuture<'a, Result<(), DriverFactoryError>> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(DriverFactoryError::Cancelled);
            }
            self.install_calls.fetch_add(1, Ordering::SeqCst);
            if let Some(ref staged) = ctx.staged_build {
                assert!(
                    staged.app_path().exists(),
                    "shared staged .app must remain alive during install_app"
                );
                self.installed_app_paths
                    .lock()
                    .unwrap()
                    .push(staged.app_path().to_path_buf());
            }
            Ok(())
        })
    }
}

fn write_tagged_flow(ws: &TempWs, rel: &str, tag: &str) -> PathBuf {
    ws.write(
        rel,
        &format!(
            "appId: {TEST_APP_ID}\n---\n- launchApp\n- inputText: {tag:?}\n- tapOn:\n    id: done\n- assertVisible: Done\n"
        ),
    )
}

fn seed_manifest_walk(
    ws: &TempWs,
    entries: &[(&str, &str, &str, &str, &str)], // (goal, app_id, platform, adapter, flow_rel)
) {
    let mut walks = Vec::new();
    for &(goal, app_id, platform, adapter, flow_rel) in entries {
        let abs = ws.path.join(flow_rel);
        let closure = collect_flow_closure(&ws.path, &abs).unwrap();
        let assert_sha = assertions_sha256(&closure).unwrap();
        let mut obj = json!({
            "goal": goal,
            "appId": app_id,
            "platform": platform,
            "adapter": adapter,
            "flow": flow_rel,
            "closureSha256": closure.sha256,
            "assertionsSha256": assert_sha,
        });
        if platform == "web" {
            obj["browser"] = json!("chromium");
        }
        walks.push(obj);
    }
    let manifest = json!({
        "manifestVersion": 1,
        "hashVersion": 1,
        "walks": walks,
    });
    ws.write(
        "deja.walks.json",
        &serde_json::to_string_pretty(&manifest).unwrap(),
    );
}

#[tokio::test]
async fn batch_cli_goals_formats_all_filtering_and_validation_rejections() {
    let ws = TempWs::new("deja66-validation");
    ws.write_build("build/App.bin", b"build-v1");
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin",
            "device": TEST_UDID,
            "manifest": "deja.walks.json",
            "staleBuild": "replay-last-verified"
        })
        .to_string(),
    );

    write_tagged_flow(&ws, "flows/g1.yaml", "g1");
    write_tagged_flow(&ws, "flows/g2.yaml", "g2");
    ws.write(
        "flows/android_only.yaml",
        "appId: dev.deja.android.app\n---\n- launchApp\n- assertVisible: Android\n",
    );
    seed_manifest_walk(
        &ws,
        &[
            (
                "goal one",
                TEST_APP_ID,
                "ios",
                "maestro-ios/v1",
                "flows/g1.yaml",
            ),
            (
                "goal two",
                TEST_APP_ID,
                "ios",
                "maestro-ios/v1",
                "flows/g2.yaml",
            ),
            (
                "android only",
                "dev.deja.android.app",
                "android",
                "maestro-android/v1",
                "flows/android_only.yaml",
            ),
        ],
    );

    let goals_txt = ws.write("goals.txt", "# comment\n\ngoal one\ngoal two\n");
    let goals_txt_before = fs::read_to_string(&goals_txt).unwrap();
    ws.write("goals.json", r#"["goal one", "goal two"]"#);
    ws.write("dup_goals.txt", "Goal One\n  goal   one  \n");

    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let run_with_args = |argv: Vec<&str>, env_extra: Vec<(&str, &str)>| {
        let ws_path = ws.path.clone();
        let f = Arc::clone(&factory);
        let argv_owned: Vec<String> = argv.into_iter().map(ToString::to_string).collect();
        let env_owned: Vec<(String, String)> = env_extra
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        async move {
            let (mut deps, cap) =
                make_deps(&ws_path, f, default_probes(), CancellationToken::new());
            for (k, v) in env_owned {
                deps.env.insert(k, v);
            }
            let code = run_cli_from_args(argv_owned, &deps).await;
            let out = cap.lock().unwrap().clone();
            (code, out)
        }
    };

    // 1. All invalid flag combinations fail closed exit 2 with ZERO driver attach.
    let bad_cases: Vec<Vec<&str>> = vec![
        vec!["deja", "run"],
        vec!["deja", "run", "goal one", "--goals", "goals.txt"],
        vec!["deja", "run", "goal one", "--all"],
        vec!["deja", "run", "--goals", "goals.txt", "--all"],
        vec!["deja", "run", "goal one", "--devices", TEST_UDID],
        vec![
            "deja",
            "run",
            "--goals",
            "goals.txt",
            "--device",
            TEST_UDID,
            "--devices",
            TEST_UDID,
        ],
        vec![
            "deja",
            "run",
            "--goals",
            "goals.txt",
            "--store",
            "s1",
            "--devices",
            TEST_UDID,
        ],
        vec!["deja", "run", "--goals", "goals.txt", "--devices", ""],
        vec![
            "deja",
            "run",
            "--goals",
            "goals.txt",
            "--devices",
            "11111111-2222-3333-4444-555555555555,,AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE",
        ],
        vec![
            "deja",
            "run",
            "--goals",
            "goals.txt",
            "--devices",
            "11111111-2222-3333-4444-555555555555,not-a-udid",
        ],
        vec!["deja", "run", "--goals", "dup_goals.txt"],
        vec![
            "deja",
            "run",
            "--goals",
            "goals.txt",
            "--report",
            "goals.txt",
        ],
        vec![
            "deja",
            "run",
            "--goals",
            "goals.txt",
            "--junit",
            "goals.txt",
        ],
    ];
    for case in bad_cases {
        let (code, out) = run_with_args(case.clone(), vec![]).await;
        assert_eq!(
            code, 2,
            "expected exit 2 for {case:?}, got {code} (stdout={}, stderr={})",
            out.stdout, out.stderr
        );
    }
    assert_eq!(
        factory.total_create_calls(),
        0,
        "invalid invocations must never attach a driver"
    );
    assert_eq!(
        fs::read_to_string(&goals_txt).unwrap(),
        goals_txt_before,
        "--report/--junit targeting goals.txt must not touch disk"
    );

    // Also reject bidi char in `--devices`.
    let bidi_dev = format!("{TEST_UDID}\u{202E}");
    let (code_bidi, _) = run_with_args(
        vec![
            "deja",
            "run",
            "--goals",
            "goals.txt",
            "--devices",
            &bidi_dev,
        ],
        vec![],
    )
    .await;
    assert_eq!(code_bidi, 2);

    // Reject `--all` when `manifest` is absent from config.
    ws.write(
        "no_manifest.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "buildPath": "build/App.bin",
            "device": TEST_UDID
        })
        .to_string(),
    );
    let (code_no_man, _) = run_with_args(
        vec![
            "deja",
            "--config",
            "no_manifest.config.json",
            "run",
            "--all",
        ],
        vec![],
    )
    .await;
    assert_eq!(code_no_man, 2);

    // Reject `--all` when manifest has zero entries matching config.
    ws.write(
        "other_app.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": "dev.deja.other.app",
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin",
            "device": TEST_UDID,
            "manifest": "deja.walks.json"
        })
        .to_string(),
    );
    let (code_empty_all, _) = run_with_args(
        vec!["deja", "--config", "other_app.config.json", "run", "--all"],
        vec![],
    )
    .await;
    assert_eq!(code_empty_all, 2);

    // 2. `--goals` supports plain text, JSON array, and `deja.walks.json` (plus `--all` filters
    // out the Android entry!), and `--devices` overrides invalid/empty `DEJA_DEVICE`!
    for (mode_name, argv) in [
        (
            "text",
            vec!["deja", "run", "--goals", "goals.txt", "--json"],
        ),
        (
            "json",
            vec!["deja", "run", "--goals", "goals.json", "--json"],
        ),
        ("all", vec!["deja", "run", "--all", "--json"]),
    ] {
        let (code, out) = run_with_args(argv, vec![]).await;
        assert_eq!(code, 0, "batch {mode_name} failed: {}", out.stderr);
        let parsed: Value = serde_json::from_str(&out.stdout).unwrap();
        assert_eq!(parsed["mode"], "batch");
        assert_eq!(parsed["passed"], true);
        let goals = parsed["goals"].as_array().unwrap();
        assert_eq!(goals.len(), 2, "expected 2 iOS goals for {mode_name}");
        assert_eq!(goals[0]["goal"], "goal one");
        assert_eq!(goals[1]["goal"], "goal two");
    }

    // Also test `--goals` directly reading a manifest JSON file (single-platform manifest).
    seed_manifest_walk(
        &ws,
        &[
            (
                "goal one",
                TEST_APP_ID,
                "ios",
                "maestro-ios/v1",
                "flows/g1.yaml",
            ),
            (
                "goal two",
                TEST_APP_ID,
                "ios",
                "maestro-ios/v1",
                "flows/g2.yaml",
            ),
        ],
    );
    let devices_arg = format!("{},{}", TEST_UDID.to_lowercase(), TEST_UDID_2);
    let (code_man, out_man) = run_with_args(
        vec![
            "deja",
            "run",
            "--goals",
            "deja.walks.json",
            "--devices",
            &devices_arg,
            "--json",
        ],
        vec![("DEJA_DEVICE", "   ")], // overridden by `--devices`!
    )
    .await;
    assert_eq!(code_man, 0, "stderr: {}", out_man.stderr);
    let parsed_man: Value = serde_json::from_str(&out_man.stdout).unwrap();
    assert_eq!(parsed_man["devices"], json!([TEST_UDID, TEST_UDID_2]));
}

#[tokio::test]
async fn batch_dynamic_devices_sharding_non_stalling_and_persistent_driver_reuse() {
    let ws = TempWs::new("deja66-dynamic-sharding");
    ws.write_build("build/App.bin", b"build-v1");
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin",
            "manifest": "deja.walks.json",
            "staleBuild": "replay-last-verified"
        })
        .to_string(),
    );

    for tag in ["g1", "g2", "g3", "g4"] {
        write_tagged_flow(&ws, &format!("flows/{tag}.yaml"), tag);
    }
    seed_manifest_walk(
        &ws,
        &[
            ("g1", TEST_APP_ID, "ios", "maestro-ios/v1", "flows/g1.yaml"),
            ("g2", TEST_APP_ID, "ios", "maestro-ios/v1", "flows/g2.yaml"),
            ("g3", TEST_APP_ID, "ios", "maestro-ios/v1", "flows/g3.yaml"),
            ("g4", TEST_APP_ID, "ios", "maestro-ios/v1", "flows/g4.yaml"),
        ],
    );

    // Deterministic non-stalling proof via `Arc<tokio::sync::Notify>` (ZERO sleep flakiness!):
    // Whichever shard pulls `g1` blocks on `release_g1`; the OTHER shard must dynamically pull
    // and execute ALL 3 remaining goals (`g2`, `g3`, `g4`) before releasing `g1`.
    let release_g1 = Arc::new(tokio::sync::Notify::new());
    let fast_done = Arc::new(AtomicUsize::new(0));
    let release_clone = Arc::clone(&release_g1);
    let fast_done_clone = Arc::clone(&fast_done);

    let hook: AsyncGoalHook = Arc::new(move |_device, tag, _cancel| {
        let release = Arc::clone(&release_clone);
        let done = Arc::clone(&fast_done_clone);
        Box::pin(async move {
            if tag == "g1" {
                release.notified().await;
            } else if done.fetch_add(1, Ordering::SeqCst) + 1 == 3 {
                release.notify_one();
            }
        })
    });

    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")).with_on_goal(hook));
    let (deps, cap) = make_deps(
        &ws.path,
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        default_probes(),
        CancellationToken::new(),
    );
    let devices_arg = format!("{TEST_UDID},{TEST_UDID_2}");
    let code = tokio::time::timeout(
        Duration::from_secs(10),
        run_cli_from_args(
            ["deja", "run", "--all", "--devices", &devices_arg, "--json"],
            &deps,
        ),
    )
    .await
    .expect("dynamic sharding must not deadlock/stall on slow worker");
    assert_eq!(code, 0, "stderr: {}", cap.lock().unwrap().stderr);

    let parsed: Value = serde_json::from_str(&cap.lock().unwrap().stdout).unwrap();
    assert_eq!(parsed["passed"], true);
    let shards = parsed["shards"].as_array().unwrap();
    let mut counts: Vec<u64> = shards
        .iter()
        .map(|s| s["goalsExecuted"].as_u64().unwrap())
        .collect();
    counts.sort_unstable();
    assert_eq!(
        counts,
        vec![1, 3],
        "expected dynamic 1/3 split across 2 devices, got {counts:?}"
    );

    // Persistent single attach per shard across 4 goals (`attach_count == 1` per worker!).
    let creates = factory.create_calls_by_device.lock().unwrap().clone();
    assert_eq!(creates.get(TEST_UDID), Some(&1));
    assert_eq!(creates.get(TEST_UDID_2), Some(&1));
    assert_eq!(factory.shutdown_count.load(Ordering::SeqCst), 2);
    assert_eq!(factory.resolve_runtime_calls.load(Ordering::SeqCst), 2);

    // Refused-only batch must NEVER attach a driver or stage the build (`attach_count == 0`).
    ws.write(
        "unknown_goals.txt",
        "unremembered alpha\nunremembered beta\n",
    );
    let refuse_factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let (deps_refuse, _) = make_deps(
        &ws.path,
        Arc::clone(&refuse_factory) as Arc<dyn DriverFactory>,
        default_probes(),
        CancellationToken::new(),
    );
    let refuse_code = run_cli_from_args(
        [
            "deja",
            "run",
            "--goals",
            "unknown_goals.txt",
            "--devices",
            &devices_arg,
            "--json",
        ],
        &deps_refuse,
    )
    .await;
    assert_ne!(refuse_code, 0);
    assert_eq!(
        refuse_factory.total_create_calls(),
        0,
        "all-refused batch must have attach_count == 0"
    );
    assert_eq!(
        refuse_factory.prepare_calls.load(Ordering::SeqCst),
        0,
        "all-refused batch must never stage the build"
    );
}

#[tokio::test]
async fn batch_lpt_scheduling_order_single_fingerprint_and_single_app_staging() {
    let ws = TempWs::new("deja66-lpt-stage");
    // Build a real iOS `.app` bundle directory so staging & tree fingerprinting exercise real code.
    let app_dir = ws.path.join("build/Demo.app");
    fs::create_dir_all(&app_dir).unwrap();
    ws.write(
        "build/Demo.app/Info.plist",
        &format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict><key>CFBundleIdentifier</key><string>{TEST_APP_ID}</string></dict></plist>\n"
        ),
    );
    ws.write_build("build/Demo.app/Demo", b"ios-macho-binary-v1");
    let expected_fp = fingerprint_tree(&ws.path, &app_dir, "ios").unwrap();

    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/Demo.app",
            "device": TEST_UDID,
            "manifest": "deja.walks.json",
            "staleBuild": "replay-last-verified"
        })
        .to_string(),
    );

    for tag in ["fast", "unseen", "slow", "medium"] {
        write_tagged_flow(&ws, &format!("flows/{tag}.yaml"), tag);
    }
    seed_manifest_walk(
        &ws,
        &[
            (
                "fast",
                TEST_APP_ID,
                "ios",
                "maestro-ios/v1",
                "flows/fast.yaml",
            ),
            (
                "unseen",
                TEST_APP_ID,
                "ios",
                "maestro-ios/v1",
                "flows/unseen.yaml",
            ),
            (
                "slow",
                TEST_APP_ID,
                "ios",
                "maestro-ios/v1",
                "flows/slow.yaml",
            ),
            (
                "medium",
                TEST_APP_ID,
                "ios",
                "maestro-ios/v1",
                "flows/medium.yaml",
            ),
        ],
    );

    // Seed historical durations in default store: slow=5000ms, medium=500ms, fast=100ms, unseen=none.
    let store = SqliteWalkStore::open_writable(SqliteStoreOptions::new(&ws.path)).unwrap();
    for (goal_name, flow_rel, dur_ms) in [
        ("fast", "flows/fast.yaml", 100u64),
        ("medium", "flows/medium.yaml", 500u64),
        ("slow", "flows/slow.yaml", 5000u64),
    ] {
        let abs = ws.path.join(flow_rel);
        let cl = collect_flow_closure(&ws.path, &abs).unwrap();
        let main_sha = cl
            .files
            .iter()
            .find(|f| f.path == cl.main)
            .unwrap()
            .sha256
            .clone();
        store
            .upsert_walk(&deja_store::UpsertWalkInput {
                identity: WalkIdentity {
                    goal: goal_name.to_string(),
                    app_id: TEST_APP_ID.to_string(),
                    platform: "ios".to_string(),
                    flow_schema_version: DEFAULT_FLOW_SCHEMA_VERSION.to_string(),
                    build_fingerprint: expected_fp.clone(),
                    adapter: Some("maestro-ios/v1".to_string()),
                    browser: None,
                },
                flow_path: flow_rel.to_string(),
                flow_sha256: main_sha,
                subflow_files: None,
                legacy_closure: false,
                closure_sha256: Some(cl.sha256),
                validation: RecordValidationInput::new(true, now_iso8601())
                    .with_runtime("ios-27.2")
                    .with_duration_ms(dur_ms),
                exploration: None,
                repair_history: None,
            })
            .unwrap();
    }
    store.close();

    // 1. Single-shard LPT scheduling proof: input order is [fast, unseen, slow, medium],
    // scheduledOrder & actual execution order MUST be [slow, medium, fast, unseen],
    // while JSON `goals` and `--summary` lines remain in original input order!
    ws.write("lpt_goals.txt", "fast\nunseen\nslow\nmedium\n");
    let lpt_factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let (deps_lpt, cap_lpt) = make_deps(
        &ws.path,
        Arc::clone(&lpt_factory) as Arc<dyn DriverFactory>,
        default_probes(),
        CancellationToken::new(),
    );
    let code_lpt = run_cli_from_args(
        [
            "deja",
            "run",
            "--goals",
            "lpt_goals.txt",
            "--json",
            "--summary",
        ],
        &deps_lpt,
    )
    .await;
    assert_eq!(code_lpt, 0, "stderr: {}", cap_lpt.lock().unwrap().stderr);
    let out_lpt = cap_lpt.lock().unwrap().clone();
    let parsed_lpt: Value = serde_json::from_str(&out_lpt.stdout).unwrap();
    assert_eq!(
        parsed_lpt["scheduledOrder"],
        json!(["slow", "medium", "fast", "unseen"])
    );
    let exec_order: Vec<String> = lpt_factory
        .executed_log
        .lock()
        .unwrap()
        .iter()
        .map(|(_, tag)| tag.clone())
        .collect();
    assert_eq!(exec_order, vec!["slow", "medium", "fast", "unseen"]);

    let out_goals: Vec<&str> = parsed_lpt["goals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g["goal"].as_str().unwrap())
        .collect();
    assert_eq!(out_goals, vec!["fast", "unseen", "slow", "medium"]);

    // In `--json --summary` mode, summary lines are emitted to stderr in deterministic input order.
    let summary_lines: Vec<&str> = out_lpt
        .stderr
        .lines()
        .filter(|l| l.starts_with("deja-summary v=1 "))
        .collect();
    assert_eq!(summary_lines.len(), 4);
    assert!(summary_lines[0].ends_with(" goal=fast"));
    assert!(summary_lines[1].ends_with(" goal=unseen"));
    assert!(summary_lines[2].ends_with(" goal=slow"));
    assert!(summary_lines[3].ends_with(" goal=medium"));

    // 2. Single `.app` staging + single build-fingerprint broadcast across `--devices`, with
    // verified RAII temp staging directory cleanup after batch returns!
    let stage_factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")).with_real_ios_staging());
    let (deps_stage, cap_stage) = make_deps(
        &ws.path,
        Arc::clone(&stage_factory) as Arc<dyn DriverFactory>,
        default_probes(),
        CancellationToken::new(),
    );
    let devices_arg = format!("{TEST_UDID},{TEST_UDID_2}");
    let code_stage = run_cli_from_args(
        [
            "deja",
            "run",
            "--goals",
            "lpt_goals.txt",
            "--devices",
            &devices_arg,
            "--json",
        ],
        &deps_stage,
    )
    .await;
    assert_eq!(
        code_stage,
        0,
        "stderr: {}",
        cap_stage.lock().unwrap().stderr
    );
    let parsed_stage: Value = serde_json::from_str(&cap_stage.lock().unwrap().stdout).unwrap();
    assert_eq!(parsed_stage["buildFingerprint"], expected_fp);
    assert_eq!(
        stage_factory.prepare_calls.load(Ordering::SeqCst),
        1,
        "iOS `.app` bundle must be staged ONCE across all shards"
    );
    let installed_paths = stage_factory.installed_app_paths.lock().unwrap().clone();
    assert!(
        !installed_paths.is_empty(),
        "at least one shard installed the staged bundle"
    );
    assert!(
        installed_paths.iter().all(|p| p == &installed_paths[0]),
        "every shard must reuse the exact same staged `.app` path"
    );
    let staged_dirs = stage_factory.staged_dirs.lock().unwrap().clone();
    assert_eq!(staged_dirs.len(), 1);
    assert!(
        !staged_dirs[0].exists(),
        "temporary `.app` staging directory must be cleaned up after batch returns: {}",
        staged_dirs[0].display()
    );
}

#[tokio::test]
async fn batch_partial_failure_exit_priority_gate_interop_and_mixed_case_secret_redaction() {
    let ws = TempWs::new("deja66-partial-gate-redact");
    ws.write_build("build/App.bin", b"build-v1");
    let mixed_secret = "MixedCaseSecret99";
    let lower_secret = mixed_secret.to_lowercase();
    let api_key = ["sk", "-1234567890abcdefghijklmnop"].concat();

    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin",
            "device": TEST_UDID,
            "manifest": "deja.walks.json",
            "staleBuild": "replay-last-verified",
            "fixtureCredentials": [
                { "label": "password", "value": mixed_secret }
            ]
        })
        .to_string(),
    );

    let secret_goal = format!("Checkout {mixed_secret} {api_key}");
    write_tagged_flow(&ws, "flows/ok1.yaml", "ok1");
    write_tagged_flow(&ws, "flows/ok2.yaml", "ok2");
    write_tagged_flow(&ws, "flows/flaky.yaml", "flaky");
    write_tagged_flow(&ws, "flows/fail.yaml", "fail");
    seed_manifest_walk(
        &ws,
        &[
            (
                &secret_goal,
                TEST_APP_ID,
                "ios",
                "maestro-ios/v1",
                "flows/ok1.yaml",
            ),
            (
                "ok two",
                TEST_APP_ID,
                "ios",
                "maestro-ios/v1",
                "flows/ok2.yaml",
            ),
            (
                "flaky goal",
                TEST_APP_ID,
                "ios",
                "maestro-ios/v1",
                "flows/flaky.yaml",
            ),
            (
                "fail goal",
                TEST_APP_ID,
                "ios",
                "maestro-ios/v1",
                "flows/fail.yaml",
            ),
        ],
    );

    // 1. Passing multi-device batch + `deja gate --store <UDID1> --store <UDID2>` interop +
    // mixed-case secret & provider-key redaction across JSON, --report, --summary, and --junit!
    ws.write("pass_goals.txt", &format!("{secret_goal}\nok two\n"));
    let devices_arg = format!("{TEST_UDID},{TEST_UDID_2}");
    let pass_factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let (mut deps_pass, cap_pass) = make_deps(
        &ws.path,
        Arc::clone(&pass_factory) as Arc<dyn DriverFactory>,
        default_probes(),
        CancellationToken::new(),
    );
    deps_pass
        .env
        .insert("OPENAI_API_KEY".to_string(), api_key.clone());

    let code_pass = run_cli_from_args(
        [
            "deja",
            "run",
            "--goals",
            "pass_goals.txt",
            "--devices",
            &devices_arg,
            "--report",
            "out/batch.json",
            "--junit",
            "out/batch.xml",
            "--json",
            "--summary",
        ],
        &deps_pass,
    )
    .await;
    assert_eq!(code_pass, 0, "stderr: {}", cap_pass.lock().unwrap().stderr);

    let pass_out = cap_pass.lock().unwrap().clone();
    let batch_report_disk = fs::read_to_string(ws.path.join("out/batch.json")).unwrap();
    let batch_latest_disk =
        fs::read_to_string(ws.path.join(".deja/reports/batch-latest.json")).unwrap();
    let batch_junit_disk = fs::read_to_string(ws.path.join("out/batch.xml")).unwrap();
    for (label, text) in [
        ("stdout", &pass_out.stdout),
        ("stderr", &pass_out.stderr),
        ("out/batch.json", &batch_report_disk),
        ("batch-latest.json", &batch_latest_disk),
        ("out/batch.xml", &batch_junit_disk),
    ] {
        assert!(
            !text.contains(mixed_secret),
            "mixed-case secret leaked in {label}: {text}"
        );
        assert!(
            !text.contains(&lower_secret),
            "lowercased secret leaked in {label}: {text}"
        );
        assert!(
            !text.contains(&api_key),
            "provider API key leaked in {label}: {text}"
        );
    }
    let parsed_pass: Value = serde_json::from_str(&pass_out.stdout).unwrap();
    assert!(
        parsed_pass["goals"][0]["goalKey"]
            .as_str()
            .unwrap()
            .contains("<redacted-fixture-value>")
    );

    // Run `deja gate --goals pass_goals.txt --store <UDID1> --store <UDID2> --json` -> exit 0!
    let (deps_gate, cap_gate) = make_deps(
        &ws.path,
        Arc::clone(&pass_factory) as Arc<dyn DriverFactory>,
        default_probes(),
        CancellationToken::new(),
    );
    let gate_code = run_cli_from_args(
        [
            "deja",
            "gate",
            "--goals",
            "pass_goals.txt",
            "--store",
            TEST_UDID,
            "--store",
            TEST_UDID_2,
            "--json",
        ],
        &deps_gate,
    )
    .await;
    assert_eq!(
        gate_code,
        0,
        "gate stderr: {}",
        cap_gate.lock().unwrap().stderr
    );
    let gate_json: Value = serde_json::from_str(&cap_gate.lock().unwrap().stdout).unwrap();
    assert_eq!(gate_json["verdict"], "passed");

    // 2. Partial failure continues remaining goals + exit code priority:
    //    a) flaky + pass -> exit 7 (`EXIT_FLAKY`)
    ws.write("flaky_batch.txt", "ok two\nflaky goal\n");
    let flaky_factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    flaky_factory.add_flaky_goal("flaky");
    let (deps_flaky, _cap_flaky) = make_deps(
        &ws.path,
        Arc::clone(&flaky_factory) as Arc<dyn DriverFactory>,
        default_probes(),
        CancellationToken::new(),
    );
    let code_flaky = run_cli_from_args(
        [
            "deja",
            "run",
            "--goals",
            "flaky_batch.txt",
            "--devices",
            &devices_arg,
            "--rerun-failed",
            "--junit",
            "out/flaky.xml",
            "--json",
        ],
        &deps_flaky,
    )
    .await;
    assert_eq!(code_flaky, 7, "flaky-only batch must exit 7");
    let flaky_xml = fs::read_to_string(ws.path.join("out/flaky.xml")).unwrap();
    assert!(deja_flow::reports_failure(&flaky_xml));
    assert!(flaky_xml.contains("outcome: flaky"));
    assert!(flaky_xml.contains("attempt 1: failed"));
    assert!(flaky_xml.contains("attempt 2: passed"));

    // `deja gate` on flaky_batch.txt MUST close (exit 10) because `flaky goal` was flaky!
    let (deps_gate2, _) = make_deps(
        &ws.path,
        Arc::clone(&flaky_factory) as Arc<dyn DriverFactory>,
        default_probes(),
        CancellationToken::new(),
    );
    let gate_code2 = run_cli_from_args(
        [
            "deja",
            "gate",
            "--goals",
            "flaky_batch.txt",
            "--store",
            TEST_UDID,
            "--store",
            TEST_UDID_2,
            "--json",
        ],
        &deps_gate2,
    )
    .await;
    assert_eq!(
        gate_code2, 10,
        "gate must close when any shard recorded flaky"
    );

    //    b) fail + pass + flaky -> fail continues remaining goals, exit 1 beats exit 7!
    ws.write("mixed_batch.txt", "fail goal\nok two\nflaky goal\n");
    let mixed_factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    mixed_factory.add_failing_goal("fail");
    mixed_factory.add_flaky_goal("flaky");
    let (deps_mixed, cap_mixed) = make_deps(
        &ws.path,
        Arc::clone(&mixed_factory) as Arc<dyn DriverFactory>,
        default_probes(),
        CancellationToken::new(),
    );
    let code_mixed = run_cli_from_args(
        [
            "deja",
            "run",
            "--goals",
            "mixed_batch.txt",
            "--devices",
            &devices_arg,
            "--rerun-failed",
            "--json",
        ],
        &deps_mixed,
    )
    .await;
    assert_eq!(code_mixed, 1, "failure (1) must outrank flaky (7)");
    let parsed_mixed: Value = serde_json::from_str(&cap_mixed.lock().unwrap().stdout).unwrap();
    assert_eq!(parsed_mixed["counts"]["passed"], 1);
    assert_eq!(parsed_mixed["counts"]["failed"], 1);
    assert_eq!(parsed_mixed["counts"]["flaky"], 1);
    assert_eq!(
        parsed_mixed["goals"][1]["outcome"], "passed",
        "partial failure must still execute remaining goals"
    );
}

#[tokio::test]
async fn batch_in_process_cancellation_teardown_locks_sqlite_and_junit() {
    let ws = TempWs::new("deja66-cancel-inproc");
    ws.write_build("build/App.bin", b"build-v1");
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin",
            "device": TEST_UDID,
            "manifest": "deja.walks.json",
            "staleBuild": "replay-last-verified"
        })
        .to_string(),
    );

    for tag in ["g1", "g2", "g3"] {
        write_tagged_flow(&ws, &format!("flows/{tag}.yaml"), tag);
    }
    seed_manifest_walk(
        &ws,
        &[
            ("g1", TEST_APP_ID, "ios", "maestro-ios/v1", "flows/g1.yaml"),
            ("g2", TEST_APP_ID, "ios", "maestro-ios/v1", "flows/g2.yaml"),
            ("g3", TEST_APP_ID, "ios", "maestro-ios/v1", "flows/g3.yaml"),
        ],
    );
    ws.write("goals.txt", "g1\ng2\ng3\n");

    let cancel = CancellationToken::new();
    let cancel_for_hook = cancel.clone();
    let hook: AsyncGoalHook = Arc::new(move |_device, tag, _token| {
        let cancel_trigger = cancel_for_hook.clone();
        Box::pin(async move {
            if tag == "g2" {
                cancel_trigger.cancel();
            }
        })
    });

    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")).with_on_goal(hook));
    let (deps, cap) = make_deps(
        &ws.path,
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        default_probes(),
        cancel,
    );
    let code = run_cli_from_args(
        [
            "deja",
            "run",
            "--goals",
            "goals.txt",
            "--junit",
            "out/cancelled.xml",
            "--json",
            "--summary",
        ],
        &deps,
    )
    .await;
    assert_eq!(code, 1, "token-cancel must exit 1");

    // Driver shutdown MUST run cleanly and zero `.lock` files may remain.
    assert_eq!(factory.shutdown_count.load(Ordering::SeqCst), 1);
    assert!(
        !ws.path.join(".deja/memory/walks.sqlite.lock").exists(),
        "stale SQLite writer lock must not remain after cancellation"
    );

    let out = cap.lock().unwrap().clone();
    let parsed: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(parsed["cancelled"], true);
    assert_eq!(parsed["outcome"], "cancelled");
    assert_eq!(parsed["goals"][0]["outcome"], "passed");
    assert_eq!(parsed["goals"][1]["outcome"], "cancelled");
    assert_eq!(parsed["goals"][2]["outcome"], "skipped");

    // Verify SQLite: `g1` WAS persisted, `g2` (cancelled mid-flight) was NOT persisted!
    let fp = fingerprint_file(&ws.path, &ws.path.join("build/App.bin")).unwrap();
    let ro = SqliteWalkStore::open_readonly(SqliteStoreOptions::new(&ws.path)).unwrap();
    let g1_runs = ro
        .list_validation_runs(&WalkIdentity {
            goal: "g1".to_string(),
            app_id: TEST_APP_ID.to_string(),
            platform: "ios".to_string(),
            flow_schema_version: DEFAULT_FLOW_SCHEMA_VERSION.to_string(),
            build_fingerprint: fp.clone(),
            adapter: Some("maestro-ios/v1".to_string()),
            browser: None,
        })
        .unwrap();
    assert_eq!(g1_runs.len(), 1, "completed g1 must be persisted in SQLite");
    let g2_runs = ro
        .list_validation_runs(&WalkIdentity {
            goal: "g2".to_string(),
            app_id: TEST_APP_ID.to_string(),
            platform: "ios".to_string(),
            flow_schema_version: DEFAULT_FLOW_SCHEMA_VERSION.to_string(),
            build_fingerprint: fp,
            adapter: Some("maestro-ios/v1".to_string()),
            browser: None,
        })
        .unwrap();
    assert!(
        g2_runs.is_empty(),
        "cancelled g2 must NOT write aborted validation row to SQLite"
    );

    // Merged JUnit contains g1 pass + g2 <error type="Cancelled"> + g3 <skipped status="SKIPPED">.
    let xml = fs::read_to_string(ws.path.join("out/cancelled.xml")).unwrap();
    assert!(deja_flow::reports_failure(&xml));
    assert!(xml.contains(r#"<testsuites tests="3" failures="0" errors="1" skipped="1""#));
    assert!(xml.contains(r#"<error type="Cancelled""#));
    assert!(xml.contains(r#"status="SKIPPED""#));
    assert!(xml.contains(r#"<skipped message="cancelled before execution"/>"#));

    // `--summary` lines MUST strictly obey the `deja-summary v=1` grammar (`outcome=error` and
    // `failure=error` when no `RunResult` exists; never non-v1 `outcome=cancelled`/`skipped` or
    // `failure=cancelled`/`skipped`).
    let summary_lines: Vec<&str> = out
        .stderr
        .lines()
        .filter(|l| l.starts_with("deja-summary v=1 "))
        .collect();
    assert_eq!(
        summary_lines.len(),
        3,
        "expected 3 summary lines, got: {summary_lines:?}"
    );
    assert!(
        summary_lines[0].contains("outcome=passed ")
            && summary_lines[0].contains(" failure=none goal=g1"),
        "unexpected g1 summary line: {}",
        summary_lines[0]
    );
    for (idx, goal) in [(1usize, "g2"), (2usize, "g3")] {
        let line = summary_lines[idx];
        assert!(
            line.contains("outcome=error ")
                && line.contains(" cache=not-checked ")
                && line.contains(" model_calls=0 ")
                && line.contains(&format!(" failure=error goal={goal}")),
            "cancelled/skipped goal {goal} must emit strict v1 outcome=error failure=error summary, got: {line}"
        );
        assert!(
            !line.contains("cancelled") && !line.contains("skipped"),
            "deja-summary v=1 must not emit non-v1 cancelled/skipped tokens: {line}"
        );
    }
}

#[cfg(unix)]
#[test]
fn subprocess_batch_sigterm_exits_143_cleans_locks_and_writes_failing_junit() {
    let ws = TempWs::new("deja66-sigterm");
    ws.write_build("build/App.bin", b"build-v1");
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin",
            "manifest": "deja.walks.json",
            "staleBuild": "replay-last-verified"
        })
        .to_string(),
    );
    write_tagged_flow(&ws, "flows/g1.yaml", "g1");
    write_tagged_flow(&ws, "flows/g2.yaml", "g2");
    seed_manifest_walk(
        &ws,
        &[
            ("g1", TEST_APP_ID, "ios", "maestro-ios/v1", "flows/g1.yaml"),
            ("g2", TEST_APP_ID, "ios", "maestro-ios/v1", "flows/g2.yaml"),
        ],
    );
    ws.write("goals.txt", "g1\ng2\n");

    // Fake `xcrun` in temp PATH: writes a ready marker once BOTH shard store locks are already
    // held by `deja`, then sleeps until `deja` handles SIGTERM and drops the child.
    let bin_dir = ws.path.join("fake-bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let ready_marker = ws.path.join("xcrun.ready");
    let fake_xcrun = bin_dir.join("xcrun");
    fs::write(
        &fake_xcrun,
        format!(
            "#!/bin/sh\ntouch '{}'\nexec sleep 30\n",
            ready_marker.display()
        ),
    )
    .unwrap();
    make_executable(&fake_xcrun);

    let orig_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_string());
    let custom_path = format!("{}:{orig_path}", bin_dir.display());
    let devices_arg = format!("{TEST_UDID},{TEST_UDID_2}");

    let child = deja_bin()
        .current_dir(&ws.path)
        .env("PATH", &custom_path)
        .args([
            "run",
            "--goals",
            "goals.txt",
            "--devices",
            &devices_arg,
            "--junit",
            "out/sigterm.xml",
            "--json",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn deja subprocess");

    let lock1 = ws
        .path
        .join(format!(".deja/memory/stores/{TEST_UDID}/walks.sqlite.lock"));
    let lock2 = ws.path.join(format!(
        ".deja/memory/stores/{TEST_UDID_2}/walks.sqlite.lock"
    ));

    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !ready_marker.exists() || !lock1.exists() || !lock2.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for deja to acquire both shard locks and invoke xcrun (ready={}, lock1={}, lock2={})",
            ready_marker.exists(),
            lock1.exists(),
            lock2.exists()
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    // Send real POSIX SIGTERM to the running `deja` subprocess!
    deja_driver_ios::send_sigterm_to_pid(child.id()).expect("send SIGTERM to deja");

    let output = child.wait_with_output().expect("wait for deja exit");
    assert_eq!(
        output.status.code(),
        Some(143),
        "SIGTERM must exit 143 (stdout={}, stderr={})",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !lock1.exists() && !lock2.exists(),
        "both shard store .lock files must be cleaned up on SIGTERM"
    );

    let xml = fs::read_to_string(ws.path.join("out/sigterm.xml"))
        .expect("valid failing merged JUnit must be written on SIGTERM");
    assert!(deja_flow::reports_failure(&xml));
    assert!(xml.contains(r#"<property name="mode" value="batch"/>"#));
    assert!(xml.contains(r#"status="SKIPPED""#));
    assert!(xml.contains(r#"<skipped message="cancelled before execution"/>"#));
}

#[tokio::test]
async fn batch_verify_serializes_manifest_commits_across_shards_and_real_factory_reuses_staged_build()
 {
    let ws = TempWs::new("deja66-verify-real-stage");
    let app_dir = ws.path.join("build/VerifyApp.app");
    fs::create_dir_all(&app_dir).unwrap();
    ws.write(
        "build/VerifyApp.app/Info.plist",
        &format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict><key>CFBundleIdentifier</key><string>{TEST_APP_ID}</string></dict></plist>\n"
        ),
    );
    ws.write_build("build/VerifyApp.app/VerifyApp", b"verify-binary-v1");
    let expected_fp = fingerprint_tree(&ws.path, &app_dir, "ios").unwrap();

    // 1. Direct `RealDriverFactory::prepare_batch_build` + `create` reuse + RAII drop cleanup.
    let cancel = CancellationToken::new();
    let base_ctx = DriverContext {
        platform: "ios".to_string(),
        device: TEST_UDID.to_string(),
        app_id: TEST_APP_ID.to_string(),
        build_path: app_dir.clone(),
        installed_app: false,
        expected_build_fingerprint: Some(expected_fp.clone()),
        workspace_root: ws.path.clone(),
        disable_animations: true,
        crash_report_grace_ms: 0,
        crash_report_dir: None,
        deja_home: None,
        headless: None,
        screen_size: None,
        timeout_ms: 5_000,
        env: BTreeMap::new(),
        staged_build: None,
        resolved_runtime: None,
        remote: None,
    };
    let staged = RealDriverFactory
        .prepare_batch_build(&base_ctx, &cancel)
        .await
        .expect("prepare_batch_build succeeds")
        .expect("iOS returns SharedStagedBuild");
    let stage_dir = staged.staging_dir().to_path_buf();
    assert!(stage_dir.exists());
    assert_eq!(staged.fingerprint(), expected_fp);

    let mut ctx_with_stage = base_ctx.clone();
    ctx_with_stage.staged_build = Some(staged.clone());
    // `RealDriverFactory::create` reuses `staged_build` cleanly.
    let driver = RealDriverFactory
        .create(&ctx_with_stage, &cancel)
        .await
        .expect("create reuses staged_build");
    drop(driver);
    drop(ctx_with_stage);
    drop(staged);
    assert!(
        !stage_dir.exists(),
        "SharedStagedBuild drop must clean up temporary staging directory"
    );

    // 2. Concurrent `--verify --devices` across 2 shards updates BOTH changed flows in
    // `deja.walks.json` without lost updates (serialized via `manifest_mutex`)!
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/VerifyApp.app",
            "manifest": "deja.walks.json"
        })
        .to_string(),
    );
    write_tagged_flow(&ws, "flows/v1.yaml", "v1");
    write_tagged_flow(&ws, "flows/v2.yaml", "v2");
    seed_manifest_walk(
        &ws,
        &[
            (
                "verify one",
                TEST_APP_ID,
                "ios",
                "maestro-ios/v1",
                "flows/v1.yaml",
            ),
            (
                "verify two",
                TEST_APP_ID,
                "ios",
                "maestro-ios/v1",
                "flows/v2.yaml",
            ),
        ],
    );
    // Modify non-assertion steps in BOTH flows so both need `--verify` manifest updates!
    ws.write(
        "flows/v1.yaml",
        &format!(
            "appId: {TEST_APP_ID}\n---\n- launchApp\n- hideKeyboard\n- inputText: \"v1\"\n- tapOn:\n    id: done\n- assertVisible: Done\n"
        ),
    );
    ws.write(
        "flows/v2.yaml",
        &format!(
            "appId: {TEST_APP_ID}\n---\n- launchApp\n- hideKeyboard\n- inputText: \"v2\"\n- tapOn:\n    id: done\n- assertVisible: Done\n"
        ),
    );

    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let (deps, cap) = make_deps(
        &ws.path,
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        default_probes(),
        CancellationToken::new(),
    );
    let devices_arg = format!("{TEST_UDID},{TEST_UDID_2}");
    let code = run_cli_from_args(
        [
            "deja",
            "run",
            "--all",
            "--verify",
            "--devices",
            &devices_arg,
            "--json",
        ],
        &deps,
    )
    .await;
    assert_eq!(code, 0, "stderr: {}", cap.lock().unwrap().stderr);

    // `deja manifest check --json` must now pass with exit 0 for BOTH updated entries!
    let (deps_chk, cap_chk) = make_deps(
        &ws.path,
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        default_probes(),
        CancellationToken::new(),
    );
    let chk_code = run_cli_from_args(["deja", "manifest", "check", "--json"], &deps_chk).await;
    assert_eq!(
        chk_code,
        0,
        "both --verify manifest updates must persist cleanly: {}",
        cap_chk.lock().unwrap().stdout
    );
}

#[tokio::test]
async fn regression_deja66_r1_f1_failed_replay_on_new_shard_closes_multi_store_gate() {
    let ws = TempWs::new("deja66-r1-f1-shard-fail");
    ws.write_build("build/App.bin", b"build-v1");
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin",
            "device": TEST_UDID,
            "manifest": "deja.walks.json",
            "staleBuild": "replay-last-verified"
        })
        .to_string(),
    );
    write_tagged_flow(&ws, "flows/checkout.yaml", "checkout");
    seed_manifest_walk(
        &ws,
        &[(
            "checkout",
            TEST_APP_ID,
            "ios",
            "maestro-ios/v1",
            "flows/checkout.yaml",
        )],
    );
    ws.write("goals.txt", "checkout\n");

    // 1. Goal passes on shard A (`TEST_UDID`).
    let pass_factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let (deps_a, cap_a) = make_deps(
        &ws.path,
        Arc::clone(&pass_factory) as Arc<dyn DriverFactory>,
        default_probes(),
        CancellationToken::new(),
    );
    let code_a = run_cli_from_args(
        [
            "deja",
            "run",
            "--goals",
            "goals.txt",
            "--devices",
            TEST_UDID,
            "--json",
        ],
        &deps_a,
    )
    .await;
    assert_eq!(code_a, 0, "stderr: {}", cap_a.lock().unwrap().stderr);

    // 2. Goal now moves to brand-new shard B (`TEST_UDID_2`, zero prior history in shard B) and
    // FAILS consistently on the exact same build!
    let fail_factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    fail_factory.add_failing_goal("checkout");
    let (deps_b, _) = make_deps(
        &ws.path,
        Arc::clone(&fail_factory) as Arc<dyn DriverFactory>,
        default_probes(),
        CancellationToken::new(),
    );
    let code_b = run_cli_from_args(
        [
            "deja",
            "run",
            "--goals",
            "goals.txt",
            "--devices",
            TEST_UDID_2,
            "--json",
        ],
        &deps_b,
    )
    .await;
    assert_eq!(code_b, 1, "consistent failure on shard B must exit 1");

    // 3. `deja gate --store A --store B` MUST see shard B's failure and close (exit 10),
    // NEVER passing on shard A's stale success!
    let (deps_gate, cap_gate) = make_deps(
        &ws.path,
        Arc::clone(&pass_factory) as Arc<dyn DriverFactory>,
        default_probes(),
        CancellationToken::new(),
    );
    let gate_code = run_cli_from_args(
        [
            "deja",
            "gate",
            "--goals",
            "goals.txt",
            "--store",
            TEST_UDID,
            "--store",
            TEST_UDID_2,
            "--json",
        ],
        &deps_gate,
    )
    .await;
    assert_eq!(
        gate_code,
        10,
        "gate must close when shard B failed replay (stdout={})",
        cap_gate.lock().unwrap().stdout
    );
    let gate_json: Value = serde_json::from_str(&cap_gate.lock().unwrap().stdout).unwrap();
    assert_eq!(gate_json["verdict"], "closed");
    assert_eq!(gate_json["goals"][0]["outcome"], "failed");
}

#[tokio::test]
async fn regression_deja66_r1_f2_config_junit_protects_manifest_flows_and_closures() {
    let ws = TempWs::new("deja66-r1-f2-cfg-junit");
    ws.write_build("build/App.bin", b"build-v1");
    let flow_text = format!(
        "appId: {TEST_APP_ID}\n---\n- launchApp\n- runFlow: sub.yaml\n- assertVisible: Done\n"
    );
    let sub_text = format!("appId: {TEST_APP_ID}\n---\n- assertVisible: Done\n");
    let flow_path = ws.write("flows/checkout.yaml", &flow_text);
    let sub_path = ws.write("flows/sub.yaml", &sub_text);
    seed_manifest_walk(
        &ws,
        &[(
            "checkout",
            TEST_APP_ID,
            "ios",
            "maestro-ios/v1",
            "flows/checkout.yaml",
        )],
    );

    for protected_junit in ["flows/checkout.yaml", "flows/sub.yaml"] {
        ws.write(
            "deja.config.json",
            &json!({
                "workspaceRoot": ".",
                "platform": "ios",
                "appId": TEST_APP_ID,
                "adapter": "maestro-ios/v1",
                "buildPath": "build/App.bin",
                "device": TEST_UDID,
                "manifest": "deja.walks.json",
                "junit": protected_junit
            })
            .to_string(),
        );
        let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
        let (deps, _) = make_deps(
            &ws.path,
            Arc::clone(&factory) as Arc<dyn DriverFactory>,
            default_probes(),
            CancellationToken::new(),
        );
        let code = run_cli_from_args(["deja", "run", "--all", "--json"], &deps).await;
        assert_eq!(
            code, 2,
            "config.junit targeting {protected_junit} must fail closed exit 2"
        );
        assert_eq!(factory.total_create_calls(), 0);
    }

    assert_eq!(
        fs::read_to_string(&flow_path).unwrap(),
        flow_text,
        "flows/checkout.yaml must remain untouched"
    );
    assert_eq!(
        fs::read_to_string(&sub_path).unwrap(),
        sub_text,
        "flows/sub.yaml must remain untouched"
    );
}

#[tokio::test]
async fn regression_deja66_r1_f3_implicit_batch_reports_never_overwrite_goals_or_explicit_outputs()
{
    let ws = TempWs::new("deja66-r1-f3-implicit");
    ws.write_build("build/App.bin", b"build-v1");
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin",
            "device": TEST_UDID,
            "manifest": "deja.walks.json",
            "staleBuild": "replay-last-verified"
        })
        .to_string(),
    );
    write_tagged_flow(&ws, "flows/g1.yaml", "g1");
    seed_manifest_walk(
        &ws,
        &[("g1", TEST_APP_ID, "ios", "maestro-ios/v1", "flows/g1.yaml")],
    );

    let batch_latest_content = "g1\n";
    let batch_latest = ws.write(".deja/reports/batch-latest.json", batch_latest_content);
    let default_latest_content = "g1\n";
    let default_latest = ws.write(".deja/reports/latest.json", default_latest_content);

    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    for argv in [
        vec![
            "deja",
            "run",
            "--goals",
            ".deja/reports/batch-latest.json",
            "--json",
        ],
        vec![
            "deja",
            "run",
            "--goals",
            ".deja/reports/latest.json",
            "--json",
        ],
        vec![
            "deja",
            "run",
            "--all",
            "--report",
            ".deja/reports/batch-latest.json",
            "--json",
        ],
        vec![
            "deja",
            "run",
            "--all",
            "--junit",
            ".deja/reports/batch-latest.json",
            "--json",
        ],
    ] {
        let (deps, _) = make_deps(
            &ws.path,
            Arc::clone(&factory) as Arc<dyn DriverFactory>,
            default_probes(),
            CancellationToken::new(),
        );
        let code = run_cli_from_args(argv.clone(), &deps).await;
        assert_eq!(
            code, 2,
            "implicit report collision for {argv:?} must fail closed exit 2"
        );
    }
    assert_eq!(factory.total_create_calls(), 0);
    assert_eq!(
        fs::read_to_string(&batch_latest).unwrap(),
        batch_latest_content,
        ".deja/reports/batch-latest.json used as --goals must NEVER be overwritten"
    );
    assert_eq!(
        fs::read_to_string(&default_latest).unwrap(),
        default_latest_content,
        ".deja/reports/latest.json used as --goals must NEVER be overwritten"
    );
}

#[tokio::test]
async fn regression_deja66_r1_f4_goals_manifest_filters_multi_platform_same_goal_entries() {
    let ws = TempWs::new("deja66-r1-f4-multiplat");
    ws.write_build("build/App.bin", b"build-v1");
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin",
            "device": TEST_UDID,
            "manifest": "deja.walks.json",
            "staleBuild": "replay-last-verified"
        })
        .to_string(),
    );
    write_tagged_flow(&ws, "flows/ios_checkout.yaml", "ios_checkout");
    ws.write(
        "flows/android_checkout.yaml",
        &format!("appId: {TEST_APP_ID}\n---\n- launchApp\n- assertVisible: Done\n"),
    );

    // Same goal name `"checkout"` for BOTH `ios` and `android` in the same `deja.walks.json`!
    seed_manifest_walk(
        &ws,
        &[
            (
                "checkout",
                TEST_APP_ID,
                "ios",
                "maestro-ios/v1",
                "flows/ios_checkout.yaml",
            ),
            (
                "checkout",
                TEST_APP_ID,
                "android",
                "maestro-android/v1",
                "flows/android_checkout.yaml",
            ),
        ],
    );

    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let (deps, cap) = make_deps(
        &ws.path,
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        default_probes(),
        CancellationToken::new(),
    );
    let code = run_cli_from_args(
        ["deja", "run", "--goals", "deja.walks.json", "--json"],
        &deps,
    )
    .await;
    assert_eq!(
        code,
        0,
        "multi-platform manifest passed to --goals must filter cleanly without duplicate-goal error (stderr={})",
        cap.lock().unwrap().stderr
    );
    let parsed: Value = serde_json::from_str(&cap.lock().unwrap().stdout).unwrap();
    assert_eq!(parsed["goals"].as_array().unwrap().len(), 1);
    assert_eq!(parsed["goals"][0]["goal"], "checkout");
    assert_eq!(parsed["goals"][0]["outcome"], "passed");

    // `deja gate --goals deja.walks.json` also filters cleanly and passes!
    let (deps_gate, cap_gate) = make_deps(
        &ws.path,
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        default_probes(),
        CancellationToken::new(),
    );
    let gate_code = run_cli_from_args(
        ["deja", "gate", "--goals", "deja.walks.json", "--json"],
        &deps_gate,
    )
    .await;
    assert_eq!(
        gate_code,
        0,
        "gate --goals deja.walks.json must pass (stdout={})",
        cap_gate.lock().unwrap().stdout
    );
}

#[tokio::test]
async fn regression_deja66_r1_f5_unwritable_explicit_report_reflected_in_emitted_batch_json() {
    let ws = TempWs::new("deja66-r1-f5-report-err");
    ws.write_build("build/App.bin", b"build-v1");
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin",
            "device": TEST_UDID,
            "manifest": "deja.walks.json",
            "staleBuild": "replay-last-verified"
        })
        .to_string(),
    );
    write_tagged_flow(&ws, "flows/g1.yaml", "g1");
    seed_manifest_walk(
        &ws,
        &[("g1", TEST_APP_ID, "ios", "maestro-ios/v1", "flows/g1.yaml")],
    );
    ws.write("not_a_dir", "blocking file");

    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let (deps, cap) = make_deps(
        &ws.path,
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        default_probes(),
        CancellationToken::new(),
    );
    let code = run_cli_from_args(
        [
            "deja",
            "run",
            "--all",
            "--report",
            "not_a_dir/batch.json",
            "--json",
        ],
        &deps,
    )
    .await;
    assert_eq!(code, 2, "unwritable explicit --report must exit 2");

    let out = cap.lock().unwrap().clone();
    let parsed: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(parsed["exitCode"], 2);
    assert_eq!(parsed["passed"], false);
    assert_eq!(parsed["outcome"], "error");
    assert!(
        parsed["errors"].as_array().unwrap().iter().any(|e| e
            .as_str()
            .unwrap_or("")
            .contains("failed to write explicit --report")),
        "stdout JSON errors must include explicit --report write error: {parsed}"
    );
}

#[tokio::test]
async fn regression_deja66_r1_f7_parallel_batch_goals_isolate_shared_take_screenshot_paths() {
    let ws = TempWs::new("deja66-r1-f7-shots");
    ws.write_build("build/App.bin", b"build-v1");
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin",
            "manifest": "deja.walks.json",
            "staleBuild": "replay-last-verified"
        })
        .to_string(),
    );
    // Shared subflow writing to identical relative path `shared.png`!
    ws.write(
        "flows/capture_sub.yaml",
        &format!(
            "appId: {TEST_APP_ID}\n---\n- takeScreenshot: shared.png\n- assertVisible: Done\n"
        ),
    );
    ws.write(
        "flows/g1.yaml",
        &format!("appId: {TEST_APP_ID}\n---\n- launchApp\n- inputText: \"g1\"\n- runFlow: capture_sub.yaml\n"),
    );
    ws.write(
        "flows/g2.yaml",
        &format!("appId: {TEST_APP_ID}\n---\n- launchApp\n- inputText: \"g2\"\n- runFlow: capture_sub.yaml\n"),
    );
    seed_manifest_walk(
        &ws,
        &[
            ("g1", TEST_APP_ID, "ios", "maestro-ios/v1", "flows/g1.yaml"),
            ("g2", TEST_APP_ID, "ios", "maestro-ios/v1", "flows/g2.yaml"),
        ],
    );

    // Synchronize both shards with a 2-party Barrier so both goals run concurrently!
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let barrier_clone = Arc::clone(&barrier);
    let hook: AsyncGoalHook = Arc::new(move |_device, _tag, _cancel| {
        let b = Arc::clone(&barrier_clone);
        Box::pin(async move {
            b.wait().await;
        })
    });

    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")).with_on_goal(hook));
    let (deps, cap) = make_deps(
        &ws.path,
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        default_probes(),
        CancellationToken::new(),
    );
    let devices_arg = format!("{TEST_UDID},{TEST_UDID_2}");
    let code = tokio::time::timeout(
        Duration::from_secs(10),
        run_cli_from_args(
            ["deja", "run", "--all", "--devices", &devices_arg, "--json"],
            &deps,
        ),
    )
    .await
    .expect("parallel screenshot batch must not stall");
    assert_eq!(code, 0, "stderr: {}", cap.lock().unwrap().stderr);

    let parsed: Value = serde_json::from_str(&cap.lock().unwrap().stdout).unwrap();
    let goals = parsed["goals"].as_array().unwrap();
    assert_eq!(goals.len(), 2);

    let extract_shot = |g: &Value| -> String {
        g["report"]["artifacts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["kind"] == "output")
            .expect("goal report must contain screenshot output artifact")["path"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let shot0 = extract_shot(&goals[0]);
    let shot1 = extract_shot(&goals[1]);
    assert_ne!(
        shot0, shot1,
        "parallel goals must NOT share or overwrite the same screenshot path ({shot0})"
    );
    assert!(
        shot0.contains("goal-0-attempt-1") && shot0.ends_with("/shared.png"),
        "unexpected shot0 path: {shot0}"
    );
    assert!(
        shot1.contains("goal-1-attempt-1") && shot1.ends_with("/shared.png"),
        "unexpected shot1 path: {shot1}"
    );
    assert!(ws.path.join(&shot0).is_file());
    assert!(ws.path.join(&shot1).is_file());
    assert!(
        !ws.path.join("shared.png").exists(),
        "batch goals must not write shared.png at workspace root"
    );
}

#[tokio::test]
async fn regression_deja66_r1_f8_lpt_uses_pooled_samples_not_median_of_shard_medians() {
    let ws = TempWs::new("deja66-r1-f8-pooled-lpt");
    ws.write_build("build/App.bin", b"build-v-current");
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin",
            "manifest": "deja.walks.json",
            "staleBuild": "replay-last-verified"
        })
        .to_string(),
    );
    write_tagged_flow(&ws, "flows/x.yaml", "x");
    write_tagged_flow(&ws, "flows/y.yaml", "y");
    seed_manifest_walk(
        &ws,
        &[
            (
                "goal x",
                TEST_APP_ID,
                "ios",
                "maestro-ios/v1",
                "flows/x.yaml",
            ),
            (
                "goal y",
                TEST_APP_ID,
                "ios",
                "maestro-ios/v1",
                "flows/y.yaml",
            ),
        ],
    );
    ws.write("goals.txt", "goal x\ngoal y\n");

    let x_cl = collect_flow_closure(&ws.path, &ws.path.join("flows/x.yaml")).unwrap();
    let x_main = x_cl
        .files
        .iter()
        .find(|f| f.path == x_cl.main)
        .unwrap()
        .sha256
        .clone();
    let y_cl = collect_flow_closure(&ws.path, &ws.path.join("flows/y.yaml")).unwrap();
    let y_main = y_cl
        .files
        .iter()
        .find(|f| f.path == y_cl.main)
        .unwrap()
        .sha256
        .clone();

    // Seed Shard A (`TEST_UDID`) with NINE 100ms runs for `goal x` AND one 500ms run for `goal y`.
    let store_a =
        SqliteWalkStore::open_writable(SqliteStoreOptions::new(&ws.path).with_store_id(TEST_UDID))
            .unwrap();
    for i in 0..9 {
        let fp = format!("{i:064x}");
        store_a
            .upsert_walk(&deja_store::UpsertWalkInput {
                identity: WalkIdentity {
                    goal: "goal x".to_string(),
                    app_id: TEST_APP_ID.to_string(),
                    platform: "ios".to_string(),
                    flow_schema_version: DEFAULT_FLOW_SCHEMA_VERSION.to_string(),
                    build_fingerprint: fp,
                    adapter: Some("maestro-ios/v1".to_string()),
                    browser: None,
                },
                flow_path: "flows/x.yaml".to_string(),
                flow_sha256: x_main.clone(),
                subflow_files: None,
                legacy_closure: false,
                closure_sha256: Some(x_cl.sha256.clone()),
                validation: RecordValidationInput::new(true, now_iso8601())
                    .with_runtime("ios-27.2")
                    .with_duration_ms(100),
                exploration: None,
                repair_history: None,
            })
            .unwrap();
    }
    store_a
        .upsert_walk(&deja_store::UpsertWalkInput {
            identity: WalkIdentity {
                goal: "goal y".to_string(),
                app_id: TEST_APP_ID.to_string(),
                platform: "ios".to_string(),
                flow_schema_version: DEFAULT_FLOW_SCHEMA_VERSION.to_string(),
                build_fingerprint: format!("{:064x}", 100),
                adapter: Some("maestro-ios/v1".to_string()),
                browser: None,
            },
            flow_path: "flows/y.yaml".to_string(),
            flow_sha256: y_main,
            subflow_files: None,
            legacy_closure: false,
            closure_sha256: Some(y_cl.sha256),
            validation: RecordValidationInput::new(true, now_iso8601())
                .with_runtime("ios-27.2")
                .with_duration_ms(500),
            exploration: None,
            repair_history: None,
        })
        .unwrap();
    store_a.close();

    // Seed Shard B (`TEST_UDID_2`) with ONE 9_900ms outlier run for `goal x`.
    // Median-of-medians would compute (100 + 9900)/2 = 5000ms (scheduling X first — WRONG!).
    // Pooled median computes median([100 x 9, 9900]) = 100ms (scheduling Y=500ms BEFORE X=100ms!).
    let store_b = SqliteWalkStore::open_writable(
        SqliteStoreOptions::new(&ws.path).with_store_id(TEST_UDID_2),
    )
    .unwrap();
    store_b
        .upsert_walk(&deja_store::UpsertWalkInput {
            identity: WalkIdentity {
                goal: "goal x".to_string(),
                app_id: TEST_APP_ID.to_string(),
                platform: "ios".to_string(),
                flow_schema_version: DEFAULT_FLOW_SCHEMA_VERSION.to_string(),
                build_fingerprint: format!("{:064x}", 200),
                adapter: Some("maestro-ios/v1".to_string()),
                browser: None,
            },
            flow_path: "flows/x.yaml".to_string(),
            flow_sha256: x_main,
            subflow_files: None,
            legacy_closure: false,
            closure_sha256: Some(x_cl.sha256),
            validation: RecordValidationInput::new(true, now_iso8601())
                .with_runtime("ios-27.2")
                .with_duration_ms(9_900),
            exploration: None,
            repair_history: None,
        })
        .unwrap();
    store_b.close();

    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let (deps, cap) = make_deps(
        &ws.path,
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        default_probes(),
        CancellationToken::new(),
    );
    let devices_arg = format!("{TEST_UDID},{TEST_UDID_2}");
    let code = run_cli_from_args(
        [
            "deja",
            "run",
            "--goals",
            "goals.txt",
            "--devices",
            &devices_arg,
            "--json",
        ],
        &deps,
    )
    .await;
    assert_eq!(code, 0, "stderr: {}", cap.lock().unwrap().stderr);
    let parsed: Value = serde_json::from_str(&cap.lock().unwrap().stdout).unwrap();
    assert_eq!(
        parsed["scheduledOrder"],
        json!(["goal y", "goal x"]),
        "pooled LPT median must schedule goal y (500ms) BEFORE goal x (100ms)"
    );
    assert_eq!(parsed["goals"][0]["historicalMedianMs"], 100);
    assert_eq!(parsed["goals"][1]["historicalMedianMs"], 500);
}

#[tokio::test]
async fn regression_deja66_r2_f1_strict_replay_schedules_each_goal_on_its_eligible_shard() {
    let ws = TempWs::new("deja66-r2-f1-shard-elig");
    ws.write_build("build/App.bin", b"build-v1");
    // Strict replay mode (NO `staleBuild: replay-last-verified`!): a shard can only replay a goal
    // if THAT shard's store has a verified validation for the current build + runtime.
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin",
            "manifest": "deja.walks.json"
        })
        .to_string(),
    );
    write_tagged_flow(&ws, "flows/a.yaml", "goal a");
    write_tagged_flow(&ws, "flows/b.yaml", "goal b");
    seed_manifest_walk(
        &ws,
        &[
            (
                "goal a",
                TEST_APP_ID,
                "ios",
                "maestro-ios/v1",
                "flows/a.yaml",
            ),
            (
                "goal b",
                TEST_APP_ID,
                "ios",
                "maestro-ios/v1",
                "flows/b.yaml",
            ),
        ],
    );

    // 1. Verify `--all --verify --devices TEST_UDID,TEST_UDID_2` so each shard verifies ONE goal
    //    into its own isolated store (use a 2-party barrier so each shard claims exactly 1 goal).
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let verify_hook: AsyncGoalHook = {
        let b = Arc::clone(&barrier);
        Arc::new(
            move |_device: String, _tag: String, _cancel: CancellationToken| {
                let b = Arc::clone(&b);
                Box::pin(async move {
                    let _ = tokio::time::timeout(Duration::from_secs(3), b.wait()).await;
                })
            },
        )
    };
    let verify_factory =
        Arc::new(BatchMockFactory::new(Some("ios-27.2")).with_on_goal(verify_hook));
    let (verify_deps, verify_cap) = make_deps(
        &ws.path,
        Arc::clone(&verify_factory) as Arc<dyn DriverFactory>,
        default_probes(),
        CancellationToken::new(),
    );
    let devices_forward = format!("{TEST_UDID},{TEST_UDID_2}");
    let verify_code = run_cli_from_args(
        [
            "deja",
            "run",
            "--all",
            "--verify",
            "--devices",
            &devices_forward,
            "--json",
        ],
        &verify_deps,
    )
    .await;
    assert_eq!(
        verify_code,
        0,
        "verify stderr: {}",
        verify_cap.lock().unwrap().stderr
    );
    let verify_json: Value = serde_json::from_str(&verify_cap.lock().unwrap().stdout).unwrap();
    let goal_a_dev = verify_json["goals"][0]["device"]
        .as_str()
        .unwrap()
        .to_string();
    let goal_b_dev = verify_json["goals"][1]["device"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(
        goal_a_dev, goal_b_dev,
        "barrier must assign goal a and goal b to distinct shards"
    );

    // 2. Now run strict replay `--all --devices <goal_b_dev>,<goal_a_dev>` (NO `--verify`!)
    //    putting `goal_b_dev` FIRST as shard 0 while `goal a` sits ahead in the queue (or even if
    //    shard 0 wakes up first!). Both goals MUST route to their respective verified shards and
    //    pass with exit 0!
    let devices_reversed = format!("{goal_b_dev},{goal_a_dev}");
    let replay_factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let (replay_deps, replay_cap) = make_deps(
        &ws.path,
        Arc::clone(&replay_factory) as Arc<dyn DriverFactory>,
        default_probes(),
        CancellationToken::new(),
    );
    let replay_code = run_cli_from_args(
        [
            "deja",
            "run",
            "--all",
            "--devices",
            &devices_reversed,
            "--json",
        ],
        &replay_deps,
    )
    .await;
    assert_eq!(
        replay_code,
        0,
        "strict replay must route each goal to its eligible shard; stdout={} stderr={}",
        replay_cap.lock().unwrap().stdout,
        replay_cap.lock().unwrap().stderr
    );
    let replay_json: Value = serde_json::from_str(&replay_cap.lock().unwrap().stdout).unwrap();
    assert_eq!(replay_json["passed"], true);
    assert_eq!(replay_json["goals"][0]["outcome"], "passed");
    assert_eq!(replay_json["goals"][0]["device"], goal_a_dev);
    assert_eq!(replay_json["goals"][1]["outcome"], "passed");
    assert_eq!(replay_json["goals"][1]["device"], goal_b_dev);

    // 3. Verify no hang if one eligible shard fails driver attach: the healthy shard executes its
    //    eligible goal cleanly and exits, and the stranded goal reports the failed shard's error.
    let mut failing_factory = BatchMockFactory::new(Some("ios-27.2"));
    failing_factory.fail_create_devices.insert(
        goal_a_dev.clone(),
        "simulator unavailable on shard a".to_string(),
    );
    let (fail_deps, fail_cap) = make_deps(
        &ws.path,
        Arc::new(failing_factory) as Arc<dyn DriverFactory>,
        default_probes(),
        CancellationToken::new(),
    );
    let fail_code = tokio::time::timeout(
        Duration::from_secs(5),
        run_cli_from_args(
            [
                "deja",
                "run",
                "--all",
                "--devices",
                &devices_reversed,
                "--json",
            ],
            &fail_deps,
        ),
    )
    .await
    .expect("batch run must not hang when an eligible shard fails to attach");
    assert_eq!(fail_code, 1);
    let fail_json: Value = serde_json::from_str(&fail_cap.lock().unwrap().stdout).unwrap();
    assert_eq!(fail_json["goals"][0]["outcome"], "error");
    assert!(
        fail_json["goals"][0]["errors"][0]
            .as_str()
            .unwrap_or("")
            .contains("simulator unavailable on shard a")
    );
    assert_eq!(fail_json["goals"][1]["outcome"], "passed");
    assert_eq!(fail_json["goals"][1]["device"], goal_b_dev);
}

#[tokio::test]
async fn regression_deja66_r2_f2_rejects_overlapping_junit_and_report_destinations() {
    let ws = TempWs::new("deja66-r2-f2-overlap");
    ws.write_build("build/App.bin", b"build-v1");
    ws.write(
        "flows/g1.yaml",
        &format!("appId: {TEST_APP_ID}\n---\n- assertVisible: g1\n"),
    );
    ws.write("goals.txt", "g1\n");
    let sentinel = "SENTINEL_MUST_STAY_UNTOUCHED\n";
    ws.write("out/shared.xml", sentinel);

    // Case A: batch `deja run --goals goals.txt --junit out/shared.xml --report out/shared.xml`
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "device": TEST_UDID,
            "buildPath": "build/App.bin"
        })
        .to_string(),
    );
    let (deps_a, cap_a) = make_deps(
        &ws.path,
        Arc::new(BatchMockFactory::new(Some("ios-27.2"))),
        default_probes(),
        CancellationToken::new(),
    );
    let code_a = run_cli_from_args(
        [
            "deja",
            "run",
            "--goals",
            "goals.txt",
            "--junit",
            "out/shared.xml",
            "--report",
            "out/shared.xml",
            "--json",
        ],
        &deps_a,
    )
    .await;
    assert_eq!(code_a, 2, "stderr: {}", cap_a.lock().unwrap().stderr);
    assert_eq!(
        fs::read_to_string(ws.path.join("out/shared.xml")).unwrap(),
        sentinel,
        "overlapping --junit and --report must fail before touching disk"
    );

    // Case B: single-goal `deja run g1 --junit out/shared.xml --report ./out/../out/shared.xml`
    let (deps_b, _) = make_deps(
        &ws.path,
        Arc::new(BatchMockFactory::new(Some("ios-27.2"))),
        default_probes(),
        CancellationToken::new(),
    );
    let code_b = run_cli_from_args(
        [
            "deja",
            "run",
            "g1",
            "--junit",
            "out/shared.xml",
            "--report",
            "./out/../out/shared.xml",
            "--json",
        ],
        &deps_b,
    )
    .await;
    assert_eq!(code_b, 2);
    assert_eq!(
        fs::read_to_string(ws.path.join("out/shared.xml")).unwrap(),
        sentinel
    );

    // Case C: `deja remember g1 --flow flows/g1.yaml --junit out/shared.xml --report out/shared.xml`
    let (deps_c, _) = make_deps(
        &ws.path,
        Arc::new(BatchMockFactory::new(Some("ios-27.2"))),
        default_probes(),
        CancellationToken::new(),
    );
    let code_c = run_cli_from_args(
        [
            "deja",
            "remember",
            "g1",
            "--flow",
            "flows/g1.yaml",
            "--junit",
            "out/shared.xml",
            "--report",
            "out/shared.xml",
            "--json",
        ],
        &deps_c,
    )
    .await;
    assert_eq!(code_c, 2);
    assert_eq!(
        fs::read_to_string(ws.path.join("out/shared.xml")).unwrap(),
        sentinel
    );

    // Case D: `config.junit` matches `--report` across batch `run`, single-goal `run`, and `remember`.
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "device": TEST_UDID,
            "buildPath": "build/App.bin",
            "junit": "out/shared.xml"
        })
        .to_string(),
    );
    for argv in [
        vec![
            "deja",
            "run",
            "--goals",
            "goals.txt",
            "--report",
            "out/shared.xml",
            "--json",
        ],
        vec!["deja", "run", "g1", "--report", "out/shared.xml", "--json"],
        vec![
            "deja",
            "remember",
            "g1",
            "--flow",
            "flows/g1.yaml",
            "--report",
            "out/shared.xml",
            "--json",
        ],
    ] {
        let (deps_d, _) = make_deps(
            &ws.path,
            Arc::new(BatchMockFactory::new(Some("ios-27.2"))),
            default_probes(),
            CancellationToken::new(),
        );
        let code_d = run_cli_from_args(argv, &deps_d).await;
        assert_eq!(code_d, 2);
        assert_eq!(
            fs::read_to_string(ws.path.join("out/shared.xml")).unwrap(),
            sentinel,
            "config.junit overlapping --report must fail before prepare_safe_junit unlinks file"
        );
    }
}

#[tokio::test]
async fn regression_deja66_r2_f4_batch_build_fingerprint_cancellation_closes_stores_and_exits_cleanly()
 {
    let ws = TempWs::new("deja66-r2-f4-fp-cancel");
    let app_dir = ws.path.join("build/Big.app");
    fs::create_dir_all(&app_dir).unwrap();
    let blob = vec![0x77u8; deja_core::FINGERPRINT_CHUNK_BYTES * 2];
    for i in 0..8 {
        fs::write(app_dir.join(format!("blob-{i:02}.bin")), &blob).unwrap();
    }
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "device": TEST_UDID,
            "buildPath": "build/Big.app",
            "manifest": "deja.walks.json"
        })
        .to_string(),
    );
    write_tagged_flow(&ws, "flows/g1.yaml", "g1");
    seed_manifest_walk(
        &ws,
        &[("g1", TEST_APP_ID, "ios", "maestro-ios/v1", "flows/g1.yaml")],
    );

    let cancel = CancellationToken::new();
    let (deps, cap) = make_deps(
        &ws.path,
        Arc::new(BatchMockFactory::new(Some("ios-27.2"))),
        default_probes(),
        cancel.clone(),
    );
    deps.cancel_signal.store(
        deja_cli::exit_codes::CANCEL_SIGNAL_SIGTERM,
        Ordering::SeqCst,
    );
    cancel.cancel();

    let code = run_cli_from_args(
        [
            "deja",
            "run",
            "--all",
            "--junit",
            "out/fp-cancel.xml",
            "--json",
        ],
        &deps,
    )
    .await;
    assert_eq!(
        code, 143,
        "SIGTERM cancel before/during fingerprinting must exit 143"
    );
    assert!(
        !ws.path.join(".deja/memory/walks.sqlite.lock").exists(),
        "all shard store locks must be released when cancelled during fingerprinting"
    );

    let parsed: Value = serde_json::from_str(&cap.lock().unwrap().stdout).unwrap();
    assert_eq!(parsed["cancelled"], true);
    assert_eq!(parsed["outcome"], "cancelled");
    assert_eq!(parsed["goals"][0]["outcome"], "skipped");

    let xml = fs::read_to_string(ws.path.join("out/fp-cancel.xml")).unwrap();
    assert!(deja_flow::reports_failure(&xml));
    assert!(xml.contains(r#"status="SKIPPED""#));
}

#[tokio::test]
async fn web_real_driver_factory_runtime_create_install_doctor_and_invalid_device_exit_2() {
    let ws = TempWs::new("web-factory");
    fs::create_dir_all(ws.path.join("public")).unwrap();
    let fake_chrome = ws.path.join("fake-chromium.sh");
    fs::write(
        &fake_chrome,
        "#!/bin/sh\necho 'Google Chrome 145.0.7000.12'\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        make_executable(&fake_chrome);
    }

    let mut env = BTreeMap::new();
    env.insert(
        "DEJA_CHROME".to_string(),
        fake_chrome.to_string_lossy().into_owned(),
    );

    let make_web_ctx = |device: &str, screen_size: Option<Value>| DriverContext {
        platform: "web".to_string(),
        device: device.to_string(),
        app_id: "http://127.0.0.1:4174".to_string(),
        build_path: ws.path.join("public"),
        installed_app: false,
        expected_build_fingerprint: None,
        workspace_root: ws.path.clone(),
        disable_animations: true,
        crash_report_grace_ms: 0,
        crash_report_dir: None,
        deja_home: None,
        headless: Some(true),
        screen_size,
        timeout_ms: 30_000,
        env: env.clone(),
        staged_build: None,
        resolved_runtime: None,
        remote: None,
    };

    let cancel = CancellationToken::new();
    let factory = RealDriverFactory;

    // 1. `resolve_runtime` returns `chromium-<version>@<W>x<H>` (and `-headed` when `headless == false`) via `DEJA_CHROME`.
    let valid_ctx = make_web_ctx("chromium", Some(json!("1280x800")));
    let rt = factory
        .resolve_runtime(&valid_ctx, &cancel)
        .await
        .expect("resolve_runtime should succeed");
    assert_eq!(rt.as_deref(), Some("chromium-145.0.7000.12@1280x800"));

    let mut headed_ctx = make_web_ctx("chromium", Some(json!("1280x800")));
    headed_ctx.headless = Some(false);
    let rt_headed = factory
        .resolve_runtime(&headed_ctx, &cancel)
        .await
        .expect("headed resolve_runtime should succeed");
    assert_eq!(
        rt_headed.as_deref(),
        Some("chromium-145.0.7000.12@1280x800-headed")
    );

    let default_sz_ctx = make_web_ctx("chromium", None);
    let rt_default = factory
        .resolve_runtime(&default_sz_ctx, &cancel)
        .await
        .expect("default screenSize resolve_runtime should succeed");
    assert_eq!(
        rt_default.as_deref(),
        Some("chromium-145.0.7000.12@1280x720")
    );

    // 2. `create` constructs a native `WebDriver` with `"web"` platform and `DisableAnimations`.
    let driver = factory
        .create(&valid_ctx, &cancel)
        .await
        .expect("create should construct WebDriver");
    assert_eq!(driver.platform(), "web");
    assert!(
        driver
            .capabilities()
            .supports(DriverCapability::DisableAnimations)
    );
    assert!(
        driver
            .capabilities()
            .supports(DriverCapability::CompoundAct)
    );
    driver.shutdown().await.unwrap();

    // 3. `install_app` is a clean no-op (`Ok(())`) on web.
    factory
        .install_app(&valid_ctx, &cancel)
        .await
        .expect("install_app must be Ok(()) on web");

    // 4. Non-`chromium` device fails closed with exit 2 on both `resolve_runtime` and `create`.
    let bad_dev_ctx = make_web_ctx("firefox", None);
    let err_rt = factory
        .resolve_runtime(&bad_dev_ctx, &cancel)
        .await
        .expect_err("non-chromium device must fail resolve_runtime");
    assert_eq!(err_rt.exit_code(), 2);
    let err_create = factory
        .create(&bad_dev_ctx, &cancel)
        .await
        .err()
        .expect("non-chromium device must fail create");
    assert_eq!(err_create.exit_code(), 2);

    // 5. Invalid `screenSize` fails closed with exit 2 on both `resolve_runtime` and `create`.
    let bad_sz_ctx = make_web_ctx("chromium", Some(json!("99x50")));
    let err_rt_sz = factory
        .resolve_runtime(&bad_sz_ctx, &cancel)
        .await
        .expect_err("invalid screenSize must fail resolve_runtime");
    assert_eq!(err_rt_sz.exit_code(), 2);
    let err_sz = factory
        .create(&bad_sz_ctx, &cancel)
        .await
        .err()
        .expect("invalid screenSize must fail create");
    assert_eq!(err_sz.exit_code(), 2);

    // 6. `RealDoctorProbes` delegates to `deja_driver_web::{discover_chromium, probe_chromium_version}`
    // honoring `DEJA_CHROME`.
    let probes = deja_cli::driver_factory::RealDoctorProbes;
    let checks = probes
        .probe(&DoctorProbeRequest {
            platform: Some("web".to_string()),
            device: Some("chromium".to_string()),
            env: env.clone(),
            deja_home: None,
            remote: None,
        })
        .await;
    let web_check = checks
        .iter()
        .find(|c| c.name == "web-chromium")
        .expect("web-chromium check must be present");
    assert_eq!(web_check.status, DoctorCheckStatus::Ready);
    assert!(web_check.required);
    assert!(
        web_check.detail.contains("145.0.7000.12"),
        "expected version from DEJA_CHROME, got: {}",
        web_check.detail
    );

    // 7. CLI `deja remember --device firefox` on web config exits with code 2.
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "web",
            "appId": "http://127.0.0.1:4174",
            "adapter": "maestro-web@2.12.0",
            "browser": "chromium",
            "device": "chromium",
            "buildPath": "public",
            "screenSize": "1280x800"
        })
        .to_string(),
    );
    ws.write(
        "flows/checkout.yaml",
        "url: http://127.0.0.1:4174\n---\n- openLink: http://127.0.0.1:4174\n- assertVisible: Shop\n",
    );
    let (deps, _) = make_deps(
        &ws.path,
        Arc::new(RealDriverFactory),
        default_probes(),
        CancellationToken::new(),
    );
    let exit = run_cli_from_args(
        [
            "deja",
            "remember",
            "checkout",
            "--flow",
            "flows/checkout.yaml",
            "--device",
            "firefox",
        ],
        &deps,
    )
    .await;
    assert_eq!(exit, 2, "invalid non-chromium web device must exit 2");
}

#[tokio::test]
async fn codex_r2_f1_web_gate_enforces_configured_viewport_and_headless_mode() {
    let ws = TempWs::new("web-gate-viewport");
    ws.write("public/index.html", "<!doctype html><h1>Shop</h1>");
    ws.write(
        "flows/checkout.yaml",
        "url: http://127.0.0.1:4174\n---\n- openLink: http://127.0.0.1:4174\n- assertVisible: Shop\n",
    );
    ws.write("goals.txt", "complete checkout\n");

    let write_web_config = |screen_size: &str, headless: bool| {
        ws.write(
            "deja.config.json",
            &json!({
                "workspaceRoot": ".",
                "platform": "web",
                "appId": "http://127.0.0.1:4174",
                "adapter": "maestro-web@2.12.0",
                "browser": "chromium",
                "device": "chromium",
                "buildPath": "public",
                "screenSize": screen_size,
                "headless": headless
            })
            .to_string(),
        );
    };

    // 1. Record a passing validation at desktop `1280x800` (headless).
    write_web_config("1280x800", true);
    let ok_tree = hierarchy_with_nodes(
        "http://127.0.0.1:4174",
        vec![node_with_label("heading", "Shop")],
    );
    let desktop_rt = "chromium-145.0.7000.12@1280x800";
    let factory = Arc::new(MockFactory::new(
        Some(desktop_rt),
        MockDriver::new(vec![ok_tree]),
    ));
    let (deps_rem, _) = make_deps(
        &ws.path,
        factory.clone(),
        default_probes(),
        CancellationToken::new(),
    );
    let rem_code = run_cli_from_args(
        [
            "deja",
            "remember",
            "complete checkout",
            "--flow",
            "flows/checkout.yaml",
        ],
        &deps_rem,
    )
    .await;
    assert_eq!(rem_code, 0);

    // 2. With matching `1280x800` config, BOTH `deja gate` (without `--runtime`) AND
    // `deja gate --runtime chromium-145.0.7000.12@1280x800` pass.
    let (deps_g1, cap_g1) = make_deps(
        &ws.path,
        factory.clone(),
        default_probes(),
        CancellationToken::new(),
    );
    assert_eq!(
        run_cli_from_args(["deja", "gate", "--goals", "goals.txt", "--json"], &deps_g1).await,
        0
    );
    let g1: Value = serde_json::from_str(&cap_g1.lock().unwrap().stdout).unwrap();
    assert_eq!(g1["verdict"], "passed");

    let (deps_g2, cap_g2) = make_deps(
        &ws.path,
        factory.clone(),
        default_probes(),
        CancellationToken::new(),
    );
    assert_eq!(
        run_cli_from_args(
            [
                "deja",
                "gate",
                "--goals",
                "goals.txt",
                "--runtime",
                desktop_rt,
                "--json",
            ],
            &deps_g2,
        )
        .await,
        0
    );
    let g2: Value = serde_json::from_str(&cap_g2.lock().unwrap().stdout).unwrap();
    assert_eq!(g2["verdict"], "passed");

    // Passing `--runtime` without the normalized viewport suffix MUST NOT match.
    let (deps_g_bare, cap_g_bare) = make_deps(
        &ws.path,
        factory.clone(),
        default_probes(),
        CancellationToken::new(),
    );
    assert_eq!(
        run_cli_from_args(
            [
                "deja",
                "gate",
                "--goals",
                "goals.txt",
                "--runtime",
                "chromium-145.0.7000.12",
                "--json",
            ],
            &deps_g_bare,
        )
        .await,
        10
    );
    let g_bare: Value = serde_json::from_str(&cap_g_bare.lock().unwrap().stdout).unwrap();
    assert_eq!(g_bare["verdict"], "closed");
    assert_eq!(g_bare["goals"][0]["outcome"], "not-run");

    // 3. Change ONLY `screenSize` to mobile `"390x844"` (same `buildPath`!):
    // BOTH `deja gate` (omitting `--runtime`) AND `deja gate --runtime <desktop_rt>` MUST close!
    write_web_config("390x844", true);

    let (deps_m1, cap_m1) = make_deps(
        &ws.path,
        factory.clone(),
        default_probes(),
        CancellationToken::new(),
    );
    assert_eq!(
        run_cli_from_args(["deja", "gate", "--goals", "goals.txt", "--json"], &deps_m1).await,
        10,
        "desktop 1280x800 pass must NEVER approve a 390x844 web config when --runtime is omitted"
    );
    let m1: Value = serde_json::from_str(&cap_m1.lock().unwrap().stdout).unwrap();
    assert_eq!(m1["verdict"], "closed");
    assert_eq!(m1["goals"][0]["outcome"], "not-run");

    let (deps_m2, cap_m2) = make_deps(
        &ws.path,
        factory.clone(),
        default_probes(),
        CancellationToken::new(),
    );
    assert_eq!(
        run_cli_from_args(
            [
                "deja",
                "gate",
                "--goals",
                "goals.txt",
                "--runtime",
                desktop_rt,
                "--json",
            ],
            &deps_m2,
        )
        .await,
        10,
        "desktop 1280x800 --runtime must NEVER approve a 390x844 web config"
    );
    let m2: Value = serde_json::from_str(&cap_m2.lock().unwrap().stdout).unwrap();
    assert_eq!(m2["verdict"], "closed");
    assert_eq!(m2["goals"][0]["outcome"], "not-run");

    // 4. Switching `headless: false` at `1280x800` also isolates against headless evidence.
    write_web_config("1280x800", false);
    let (deps_h, cap_h) = make_deps(
        &ws.path,
        factory,
        default_probes(),
        CancellationToken::new(),
    );
    assert_eq!(
        run_cli_from_args(["deja", "gate", "--goals", "goals.txt", "--json"], &deps_h).await,
        10
    );
    let h_json: Value = serde_json::from_str(&cap_h.lock().unwrap().stdout).unwrap();
    assert_eq!(h_json["verdict"], "closed");
    assert_eq!(h_json["goals"][0]["outcome"], "not-run");
}

#[tokio::test]
async fn codex_r3_f3_doctor_and_runtime_skip_broken_path_chromium_candidate() {
    let ws = TempWs::new("web-skip-broken");
    let bin_dir = ws.path.join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let broken_chromium = bin_dir.join("chromium");
    let working_chrome = bin_dir.join("google-chrome");
    fs::write(
        &broken_chromium,
        "#!/bin/sh\necho 'broken stub' >&2\nexit 1\n",
    )
    .unwrap();
    fs::write(
        &working_chrome,
        // Starts too: with other browsers on the computer, the version alone is not enough.
        "#!/bin/sh\n[ \"$1\" = --version ] && echo 'Google Chrome 147.0.1.2' && exit 0\necho 'DevTools listening on ws://127.0.0.1:45555/devtools/browser/x' >&2\nexec /bin/sleep 60\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        make_executable(&broken_chromium);
        make_executable(&working_chrome);
    }

    let mut env = BTreeMap::new();
    env.insert("PATH".to_string(), bin_dir.to_string_lossy().into_owned());

    // 1. `RealDoctorProbes` skips broken `chromium` and reports ready with working `google-chrome`.
    let probes = deja_cli::driver_factory::RealDoctorProbes;
    let checks = probes
        .probe(&DoctorProbeRequest {
            platform: Some("web".to_string()),
            device: Some("chromium".to_string()),
            env: env.clone(),
            deja_home: None,
            remote: None,
        })
        .await;
    let web_check = checks
        .iter()
        .find(|c| c.name == "web-chromium")
        .expect("web-chromium check");
    assert_eq!(web_check.status, DoctorCheckStatus::Ready);
    assert!(
        web_check.detail.contains("147.0.1.2"),
        "expected doctor to skip broken chromium and find 147.0.1.2, got {}",
        web_check.detail
    );

    // 2. `RealDriverFactory::resolve_runtime` also skips broken `chromium` and uses `google-chrome`.
    let ctx = DriverContext {
        platform: "web".to_string(),
        device: "chromium".to_string(),
        app_id: "http://127.0.0.1:4174".to_string(),
        build_path: ws.path.clone(),
        installed_app: false,
        expected_build_fingerprint: None,
        workspace_root: ws.path.clone(),
        disable_animations: true,
        crash_report_grace_ms: 0,
        crash_report_dir: None,
        deja_home: None,
        headless: Some(true),
        screen_size: Some(json!("1280x800")),
        timeout_ms: 30_000,
        env: env.clone(),
        staged_build: None,
        resolved_runtime: None,
        remote: None,
    };
    let cancel = CancellationToken::new();
    let rt = RealDriverFactory
        .resolve_runtime(&ctx, &cancel)
        .await
        .expect("resolve_runtime must skip broken PATH candidate");
    assert_eq!(rt.as_deref(), Some("chromium-147.0.1.2@1280x800"));

    // It also skips a browser that has a version but does not start: the runtime is that of the one that runs.
    #[cfg(unix)]
    {
        fs::write(
            &broken_chromium,
            "#!/bin/sh\n[ \"$1\" = --version ] && echo 'Chromium 146.0.0.1' && exit 0\necho 'No usable sandbox!' >&2\nexit 1\n",
        )
        .unwrap();
        let rt = RealDriverFactory
            .resolve_runtime(&ctx, &cancel)
            .await
            .expect("resolve_runtime must skip a browser that does not start");
        assert_eq!(rt.as_deref(), Some("chromium-147.0.1.2@1280x800"));
        fs::write(&broken_chromium, "#!/bin/sh\necho 'broken' >&2\nexit 1\n").unwrap();
    }

    // 3. Explicit broken `DEJA_CHROME` fails closed in BOTH doctor and `resolve_runtime`.
    env.insert(
        "DEJA_CHROME".to_string(),
        broken_chromium.to_string_lossy().into_owned(),
    );
    let broken_checks = probes
        .probe(&DoctorProbeRequest {
            platform: Some("web".to_string()),
            device: Some("chromium".to_string()),
            env: env.clone(),
            deja_home: None,
            remote: None,
        })
        .await;
    let broken_web = broken_checks
        .iter()
        .find(|c| c.name == "web-chromium")
        .expect("web-chromium check");
    assert_eq!(broken_web.status, DoctorCheckStatus::NotReady);

    let mut broken_ctx = ctx;
    broken_ctx.env = env;
    assert!(
        RealDriverFactory
            .resolve_runtime(&broken_ctx, &cancel)
            .await
            .is_err(),
        "explicit broken DEJA_CHROME must fail closed"
    );
}

#[tokio::test]
async fn regression_deja66_r3_f1_batch_take_screenshot_parent_escape_fails_closed() {
    let ws = TempWs::new("deja66-r3-f1-batch-shot-escape");
    ws.write_build("build/App.bin", b"build-v1");
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "device": TEST_UDID,
            "buildPath": "build/App.bin",
            "manifest": "deja.walks.json",
            "staleBuild": "replay-last-verified"
        })
        .to_string(),
    );
    ws.write(
        "flows/escape.yaml",
        &format!(
            "appId: {TEST_APP_ID}\n---\n- takeScreenshot: \"../shared.png\"\n- assertVisible: Done\n"
        ),
    );
    seed_manifest_walk(
        &ws,
        &[(
            "escape goal",
            TEST_APP_ID,
            "ios",
            "maestro-ios/v1",
            "flows/escape.yaml",
        )],
    );

    let (deps, cap) = make_deps(
        &ws.path,
        Arc::new(BatchMockFactory::new(Some("ios-27.2"))),
        default_probes(),
        CancellationToken::new(),
    );
    let code = run_cli_from_args(["deja", "run", "--all", "--json"], &deps).await;
    assert_ne!(
        code,
        0,
        "batch goal escaping its attempt screenshot directory must fail closed; stdout={}",
        cap.lock().unwrap().stdout
    );
    let parsed: Value = serde_json::from_str(&cap.lock().unwrap().stdout).unwrap();
    assert_eq!(parsed["goals"][0]["passed"], false);

    // Ensure `shared.png` was NEVER written anywhere under `.deja/reports/batch-screenshots/`.
    let shot_root = ws.path.join(".deja/reports/batch-screenshots");
    if shot_root.exists() {
        for entry in fs::read_dir(&shot_root).unwrap() {
            let entry = entry.unwrap();
            assert!(
                !entry.path().join("shared.png").exists(),
                "escaping screenshot ../shared.png must never exist in {}",
                entry.path().display()
            );
        }
    }
}

#[tokio::test]
async fn regression_deja66_r3_f2_runtime_lookup_failure_on_one_shard_continues_on_healthy_shard() {
    let ws = TempWs::new("deja66-r3-f2-rt-fail-shard");
    ws.write_build("build/App.bin", b"build-v1");
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin",
            "manifest": "deja.walks.json",
            "staleBuild": "replay-last-verified"
        })
        .to_string(),
    );
    write_tagged_flow(&ws, "flows/g1.yaml", "g1");
    write_tagged_flow(&ws, "flows/g2.yaml", "g2");
    seed_manifest_walk(
        &ws,
        &[
            ("g1", TEST_APP_ID, "ios", "maestro-ios/v1", "flows/g1.yaml"),
            ("g2", TEST_APP_ID, "ios", "maestro-ios/v1", "flows/g2.yaml"),
        ],
    );

    // 1. Shard 0 (`TEST_UDID`) fails `resolve_runtime`, shard 1 (`TEST_UDID_2`) is healthy.
    //    Batch MUST continue on `TEST_UDID_2`, execute ALL goals cleanly, release `TEST_UDID`'s
    //    store lock, and record the runtime lookup failure on `shards[0]`.
    let mut factory = BatchMockFactory::new(Some("ios-27.2"));
    factory
        .fail_runtime_devices
        .insert(TEST_UDID.to_string(), "simulator UDID deleted".to_string());
    let (deps, cap) = make_deps(
        &ws.path,
        Arc::new(factory) as Arc<dyn DriverFactory>,
        default_probes(),
        CancellationToken::new(),
    );
    let devices_arg = format!("{TEST_UDID},{TEST_UDID_2}");
    let code = run_cli_from_args(
        ["deja", "run", "--all", "--devices", &devices_arg, "--json"],
        &deps,
    )
    .await;
    assert_eq!(
        code,
        0,
        "healthy shard must execute all eligible goals; stdout={} stderr={}",
        cap.lock().unwrap().stdout,
        cap.lock().unwrap().stderr
    );
    let parsed: Value = serde_json::from_str(&cap.lock().unwrap().stdout).unwrap();
    assert_eq!(parsed["passed"], true);
    assert_eq!(parsed["counts"]["passed"], 2);
    assert_eq!(parsed["goals"][0]["device"], TEST_UDID_2);
    assert_eq!(parsed["goals"][1]["device"], TEST_UDID_2);

    assert_eq!(parsed["shards"][0]["device"], TEST_UDID);
    assert!(parsed["shards"][0]["runtime"].is_null());
    assert_eq!(parsed["shards"][0]["goalsExecuted"], 0);
    assert!(
        parsed["shards"][0]["error"]
            .as_str()
            .unwrap_or("")
            .contains("simulator UDID deleted")
    );
    assert_eq!(parsed["shards"][1]["device"], TEST_UDID_2);
    assert_eq!(parsed["shards"][1]["runtime"], "ios-27.2");
    assert_eq!(parsed["shards"][1]["goalsExecuted"], 2);
    assert!(parsed["shards"][1].get("error").is_none());

    assert!(
        !ws.path
            .join(format!(".deja/memory/stores/{TEST_UDID}/walks.sqlite.lock"))
            .exists(),
        "failed shard's store lock must be released"
    );

    // 2. When ALL shards fail `resolve_runtime`, batch emits per-goal error records + failing JUnit.
    let mut all_fail_factory = BatchMockFactory::new(Some("ios-27.2"));
    all_fail_factory
        .fail_runtime_devices
        .insert(TEST_UDID.to_string(), "sim 1 missing".to_string());
    all_fail_factory
        .fail_runtime_devices
        .insert(TEST_UDID_2.to_string(), "sim 2 missing".to_string());
    let (deps2, cap2) = make_deps(
        &ws.path,
        Arc::new(all_fail_factory) as Arc<dyn DriverFactory>,
        default_probes(),
        CancellationToken::new(),
    );
    let code2 = run_cli_from_args(
        [
            "deja",
            "run",
            "--all",
            "--devices",
            &devices_arg,
            "--junit",
            "out/all-rt-fail.xml",
            "--json",
        ],
        &deps2,
    )
    .await;
    assert_eq!(code2, 1);
    let parsed2: Value = serde_json::from_str(&cap2.lock().unwrap().stdout).unwrap();
    assert_eq!(parsed2["counts"]["errored"], 2);
    assert_eq!(parsed2["goals"][0]["outcome"], "error");
    assert_eq!(parsed2["goals"][1]["outcome"], "error");
    let xml = fs::read_to_string(ws.path.join("out/all-rt-fail.xml")).unwrap();
    assert!(deja_flow::reports_failure(&xml));
    assert!(xml.contains(r#"errors="2""#));
}

#[tokio::test]
async fn regression_deja66_r3_f3_unstarted_goal_reassigned_when_shard_cannot_attach() {
    let ws = TempWs::new("deja66-r3-f3-reassign-attach");
    ws.write_build("build/App.bin", b"build-v1");
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin",
            "manifest": "deja.walks.json",
            "staleBuild": "replay-last-verified"
        })
        .to_string(),
    );
    write_tagged_flow(&ws, "flows/g1.yaml", "g1");
    write_tagged_flow(&ws, "flows/g2.yaml", "g2");
    seed_manifest_walk(
        &ws,
        &[
            ("g1", TEST_APP_ID, "ios", "maestro-ios/v1", "flows/g1.yaml"),
            ("g2", TEST_APP_ID, "ios", "maestro-ios/v1", "flows/g2.yaml"),
        ],
    );

    // Shard 0 (`TEST_UDID`) delays 50ms in `create()` and then fails attach AFTER shard 1
    // (`TEST_UDID_2`) has already finished `g2`! Shard 1 MUST wait for the attaching shard, wake
    // up when `g1` is pushed back onto the queue, and execute BOTH `g1` and `g2` to exit 0!
    let mut factory = BatchMockFactory::new(Some("ios-27.2"));
    factory
        .create_delay_by_device
        .insert(TEST_UDID.to_string(), Duration::from_millis(50));
    factory.fail_create_devices.insert(
        TEST_UDID.to_string(),
        "WDA attach failed on shard 0".to_string(),
    );
    let (deps, cap) = make_deps(
        &ws.path,
        Arc::new(factory) as Arc<dyn DriverFactory>,
        default_probes(),
        CancellationToken::new(),
    );
    let devices_arg = format!("{TEST_UDID},{TEST_UDID_2}");
    let code = tokio::time::timeout(
        Duration::from_secs(5),
        run_cli_from_args(
            ["deja", "run", "--all", "--devices", &devices_arg, "--json"],
            &deps,
        ),
    )
    .await
    .expect("reassignment across shards must not hang");
    assert_eq!(
        code,
        0,
        "healthy shard must execute reassigned unstarted goal; stdout={} stderr={}",
        cap.lock().unwrap().stdout,
        cap.lock().unwrap().stderr
    );
    let parsed: Value = serde_json::from_str(&cap.lock().unwrap().stdout).unwrap();
    assert_eq!(parsed["passed"], true);
    assert_eq!(parsed["counts"]["passed"], 2);
    assert_eq!(parsed["goals"][0]["outcome"], "passed");
    assert_eq!(parsed["goals"][0]["device"], TEST_UDID_2);
    assert_eq!(parsed["goals"][1]["outcome"], "passed");
    assert_eq!(parsed["goals"][1]["device"], TEST_UDID_2);
    assert_eq!(parsed["shards"][0]["goalsExecuted"], 0);
    assert!(
        parsed["shards"][0]["error"]
            .as_str()
            .unwrap_or("")
            .contains("WDA attach failed on shard 0")
    );
    assert_eq!(parsed["shards"][1]["goalsExecuted"], 2);
}

#[tokio::test]
async fn regression_deja66_r3_f5_lpt_dequeues_longest_unconstrained_goal_before_shorter_constrained_goals()
 {
    let ws = TempWs::new("deja66-r3-f5-lpt-longest-first");
    ws.write_build("build/App.bin", b"build-v1");
    // Strict replay (no `staleBuild: replay-last-verified`): each shard can only replay goals
    // verified in its own store for this build + runtime.
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin",
            "manifest": "deja.walks.json"
        })
        .to_string(),
    );
    write_tagged_flow(&ws, "flows/short_d1.yaml", "short-d1");
    write_tagged_flow(&ws, "flows/short_d2.yaml", "short-d2");
    write_tagged_flow(&ws, "flows/long_both.yaml", "long-both");
    seed_manifest_walk(
        &ws,
        &[
            (
                "short d1",
                TEST_APP_ID,
                "ios",
                "maestro-ios/v1",
                "flows/short_d1.yaml",
            ),
            (
                "short d2",
                TEST_APP_ID,
                "ios",
                "maestro-ios/v1",
                "flows/short_d2.yaml",
            ),
            (
                "long both",
                TEST_APP_ID,
                "ios",
                "maestro-ios/v1",
                "flows/long_both.yaml",
            ),
        ],
    );

    let fp = fingerprint_file(&ws.path, &ws.path.join("build/App.bin")).unwrap();
    let seed_store_goal = |store_id: &str, goal: &str, flow_rel: &str, dur_ms: u64| {
        let cl = collect_flow_closure(&ws.path, &ws.path.join(flow_rel)).unwrap();
        let main_sha = cl
            .files
            .iter()
            .find(|f| f.path == cl.main)
            .unwrap()
            .sha256
            .clone();
        let store = SqliteWalkStore::open_writable(
            SqliteStoreOptions::new(&ws.path).with_store_id(store_id),
        )
        .unwrap();
        store
            .upsert_walk(&deja_store::UpsertWalkInput {
                identity: WalkIdentity {
                    goal: goal.to_string(),
                    app_id: TEST_APP_ID.to_string(),
                    platform: "ios".to_string(),
                    flow_schema_version: DEFAULT_FLOW_SCHEMA_VERSION.to_string(),
                    build_fingerprint: fp.clone(),
                    adapter: Some("maestro-ios/v1".to_string()),
                    browser: None,
                },
                flow_path: flow_rel.to_string(),
                flow_sha256: main_sha,
                subflow_files: None,
                legacy_closure: false,
                closure_sha256: Some(cl.sha256),
                validation: RecordValidationInput::new(true, now_iso8601())
                    .with_runtime("ios-27.2")
                    .with_duration_ms(dur_ms),
                exploration: None,
                repair_history: None,
            })
            .unwrap();
        store.close();
    };

    // `long both` (2000ms) is eligible on BOTH `TEST_UDID` and `TEST_UDID_2`.
    // `short d1` (100ms) is constrained to `TEST_UDID` ONLY.
    // `short d2` (100ms) is constrained to `TEST_UDID_2` ONLY.
    seed_store_goal(TEST_UDID, "long both", "flows/long_both.yaml", 2_000);
    seed_store_goal(TEST_UDID_2, "long both", "flows/long_both.yaml", 2_000);
    seed_store_goal(TEST_UDID, "short d1", "flows/short_d1.yaml", 100);
    seed_store_goal(TEST_UDID_2, "short d2", "flows/short_d2.yaml", 100);

    // Synchronize the very first goal dequeued by BOTH shards with a 2-party barrier:
    // under pure LPT-first eligible selection, one of the first two concurrently started goals
    // MUST be `"long-both"` (NEVER both `"short-d1"` and `"short-d2"` jumping ahead!).
    let first_wave: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let hook: AsyncGoalHook = {
        let wave = Arc::clone(&first_wave);
        let b = Arc::clone(&barrier);
        Arc::new(
            move |_dev: String, tag: String, _cancel: CancellationToken| {
                let wave = Arc::clone(&wave);
                let b = Arc::clone(&b);
                Box::pin(async move {
                    let in_first_wave = {
                        let mut g = wave.lock().unwrap();
                        if g.len() < 2 {
                            g.push(tag);
                            true
                        } else {
                            false
                        }
                    };
                    if in_first_wave {
                        let _ = tokio::time::timeout(Duration::from_secs(2), b.wait()).await;
                    }
                })
            },
        )
    };

    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")).with_on_goal(hook));
    let (deps, cap) = make_deps(
        &ws.path,
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        default_probes(),
        CancellationToken::new(),
    );
    let devices_arg = format!("{TEST_UDID},{TEST_UDID_2}");
    let code = run_cli_from_args(
        ["deja", "run", "--all", "--devices", &devices_arg, "--json"],
        &deps,
    )
    .await;
    assert_eq!(
        code,
        0,
        "all 3 goals must pass; stdout={} stderr={}",
        cap.lock().unwrap().stdout,
        cap.lock().unwrap().stderr
    );
    let wave = first_wave.lock().unwrap().clone();
    assert!(
        wave.iter().any(|t| t == "long-both"),
        "longest unconstrained goal (2000ms) MUST be dequeued in the first wave before both 100ms constrained goals; got first_wave={wave:?}"
    );
}

#[test]
fn mcp_subprocess_stdio_roundtrip_zero_stdout_leak_and_rejects_json_flag() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::process::Stdio;

    let ws = TempWs::new("mcp-subprocess");
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1"
        })
        .to_string(),
    );

    // 1. `deja mcp --json` must exit 2 with zero stdout bytes.
    let bad = deja_bin()
        .current_dir(&ws.path)
        .args(["mcp", "--json"])
        .output()
        .expect("spawn deja mcp --json");
    assert_eq!(bad.status.code(), Some(2));
    assert!(
        bad.stdout.is_empty(),
        "deja mcp --json must not write anything to stdout, got: {:?}",
        String::from_utf8_lossy(&bad.stdout)
    );
    assert!(
        String::from_utf8_lossy(&bad.stderr).contains("--json"),
        "expected stderr usage message for --json"
    );

    // 2. Real stdin/stdout JSON-RPC 2.0 session with DEJA_LOG=debug verifying ZERO stdout log leakage.
    let mut child = deja_bin()
        .current_dir(&ws.path)
        .env("DEJA_LOG", "debug")
        .args(["mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn deja mcp");

    let mut stdin = child.stdin.take().expect("piped stdin");
    let mut stdout_reader = BufReader::new(child.stdout.take().expect("piped stdout"));
    let mut stderr = child.stderr.take().expect("piped stderr");

    let read_json_line = |reader: &mut BufReader<std::process::ChildStdout>| -> Value {
        let mut line = String::new();
        let n = reader.read_line(&mut line).expect("read stdout line");
        assert!(n > 0, "unexpected EOF reading MCP stdout");
        serde_json::from_str(line.trim())
            .unwrap_or_else(|err| panic!("stdout contained non-JSON-RPC output ({err}): {line:?}"))
    };

    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}})
    )
    .unwrap();
    stdin.flush().unwrap();
    let r1 = read_json_line(&mut stdout_reader);
    assert_eq!(r1["id"], 1);
    assert_eq!(r1["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(r1["result"]["serverInfo"]["name"], "deja");

    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
    )
    .unwrap();
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    )
    .unwrap();
    stdin.flush().unwrap();
    let r2 = read_json_line(&mut stdout_reader);
    assert_eq!(r2["id"], 2);
    let tool_names: Vec<&str> = r2["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(tool_names.contains(&"deja_list"));
    assert!(tool_names.contains(&"deja_exec_batch"));
    assert!(!tool_names.contains(&"deja_explore"));

    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "deja_list", "arguments": {}}})
    )
    .unwrap();
    stdin.flush().unwrap();
    let r3 = read_json_line(&mut stdout_reader);
    assert_eq!(r3["id"], 3);
    assert_eq!(r3["result"]["isError"], false);
    assert_eq!(r3["result"]["structuredContent"]["count"], 0);

    // Close stdin (EOF) -> server must exit 0 with zero trailing stdout bytes.
    drop(stdin);
    let mut trailing = String::new();
    stdout_reader.read_to_string(&mut trailing).unwrap();
    assert!(
        trailing.is_empty(),
        "expected zero trailing stdout bytes after EOF, got: {trailing:?}"
    );

    let status = child.wait().expect("wait on deja mcp");
    let mut stderr_text = String::new();
    let _ = stderr.read_to_string(&mut stderr_text);
    assert_eq!(
        status.code(),
        Some(0),
        "deja mcp must exit 0 on EOF; stderr:\n{stderr_text}"
    );
}

#[cfg(unix)]
#[test]
fn regression_r1_f3_mcp_exits_promptly_on_sigterm_with_stdin_open() {
    use std::io::{BufRead, BufReader, Write};
    use std::process::Stdio;
    use std::time::Instant;

    let ws = TempWs::new("r1-f3-mcp-sigterm");
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1"
        })
        .to_string(),
    );

    let mut child = deja_bin()
        .current_dir(&ws.path)
        .args(["mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn deja mcp");

    // Keep `_stdin` OPEN throughout SIGTERM handling!
    let mut _stdin = child.stdin.take().expect("piped stdin");
    let mut stdout_reader = BufReader::new(child.stdout.take().expect("piped stdout"));

    writeln!(
        _stdin,
        "{}",
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}})
    )
    .unwrap();
    _stdin.flush().unwrap();

    let mut init_line = String::new();
    let n = stdout_reader
        .read_line(&mut init_line)
        .expect("read initialize response");
    assert!(n > 0);
    let init_resp: Value = serde_json::from_str(init_line.trim()).unwrap();
    assert_eq!(init_resp["id"], 1);

    // Send SIGTERM while parent STILL holds `_stdin` open!
    deja_driver_ios::send_sigterm_to_pid(child.id()).expect("send SIGTERM to deja mcp");

    let start = Instant::now();
    let exit_status = loop {
        if let Some(status) = child.try_wait().expect("try_wait on deja mcp") {
            break status;
        }
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "deja mcp hung on SIGTERM while stdin remained open"
        );
        std::thread::sleep(Duration::from_millis(25));
    };

    assert_eq!(
        exit_status.code(),
        Some(143),
        "expected exit code 143 on SIGTERM, got: {exit_status:?}"
    );
}

#[test]
fn regression_r2_f8_invalid_mcp_store_arg_not_echoed_to_stderr() {
    let ws = TempWs::new("r2-f8-store-redact");
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1"
        })
        .to_string(),
    );

    let secret_store_path = ["/", "Users", "/secret-home/foo"].concat();
    let out = deja_bin()
        .current_dir(&ws.path)
        .args(["mcp", "--store", &secret_store_path])
        .output()
        .expect("spawn deja mcp --store");

    assert_eq!(out.status.code(), Some(2));
    assert!(
        out.stdout.is_empty(),
        "invalid --store must not write to stdout"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("invalid `--store`"),
        "expected invalid --store diagnostic, got: {stderr}"
    );
    assert!(
        !stderr.contains(&secret_store_path) && !stderr.contains("secret-home"),
        "raw rejected --store path must never be echoed to stderr: {stderr}"
    );
}

// ===========================================================================
// DEJA-99 / DEJA-100: failing step location in reports
// ===========================================================================

fn write_diagnostics_ws(ws: &TempWs, flow: &str) {
    ws.write_build("build/App.bin", b"v1");
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin",
            "device": TEST_UDID
        })
        .to_string(),
    );
    ws.write("flows/checkout.yaml", flow);
}

async fn run_with(
    ws: &TempWs,
    driver: &MockDriver,
    args: &[&str],
) -> (u8, deja_cli::output::CapturedOutput) {
    run_cancellable(ws, driver, args, CancellationToken::new()).await
}

async fn run_cancellable(
    ws: &TempWs,
    driver: &MockDriver,
    args: &[&str],
    cancel: CancellationToken,
) -> (u8, deja_cli::output::CapturedOutput) {
    let (mut deps, cap) = make_deps(
        &ws.path,
        Arc::new(MockFactory::new(Some("ios-27.2"), driver.clone())),
        default_probes(),
        cancel,
    );
    deps.env.insert(
        "DEJA_ACTION_FAIL_FAST_MIN_WAIT_MS".to_string(),
        "0".to_string(),
    );
    let code = run_cli_from_args(args.iter().copied(), &deps).await;
    let out = cap.lock().unwrap().clone();
    (code, out)
}

#[tokio::test]
async fn deja100_failed_step_comes_from_the_attempt_that_supplies_failure() {
    let ws = TempWs::new("deja100-run");
    write_diagnostics_ws(
        &ws,
        "appId: dev.deja.test.app\n---\n- launchApp\n- tapOn:\n    id: buy_btn\n- assertVisible:\n    text: Done\n    timeout: 40\n",
    );
    ws.write("goals.txt", "batch\n");

    // Launches 0 to 2 pass (one `remember` per goal). After that each run gets two attempts: the
    // first misses `buy_btn` (step 1), the second misses `Done` (step 2).
    let buy = node_with_label("buy_btn", "Buy");
    let trees = [
        vec![buy.clone(), node_with_label("done", "Done")],
        vec![node_with_label("other", "Other")],
        vec![buy],
    ]
    .map(|nodes| hierarchy_with_nodes(TEST_APP_ID, nodes));
    let launches = Arc::new(AtomicUsize::new(0));
    let mut driver = MockDriver::new(vec![trees[0].clone()]);
    let (script, counter) = (driver.hierarchies.clone(), launches.clone());
    driver = driver.with_on_launch(Arc::new(move |_| {
        let tree = match counter.fetch_add(1, Ordering::SeqCst) {
            0..=2 => &trees[0],
            n if n % 2 == 1 => &trees[1],
            _ => &trees[2],
        };
        *script.lock().unwrap() = vec![tree.clone()];
    }));

    for goal in ["checkout", "batch", "human"] {
        let (code, out) = run_with(
            &ws,
            &driver,
            &[
                "deja",
                "remember",
                goal,
                "--flow",
                "flows/checkout.yaml",
                "--json",
            ],
        )
        .await;
        assert_eq!(code, 0, "{out:?}");
        let rep: Value = serde_json::from_str(&out.stdout).unwrap();
        assert!(rep.get("failedStep").is_none(), "a pass has no failedStep");
    }

    // Without a manifest a replay runs the stored copy, so that is the file it names.
    let expected = |rep: &Value| {
        json!({
            "stepIndex": 1,
            "command": "tapOn",
            "kind": "selector_not_found",
            "flowFile": rep["yamlPath"],
            "flowLine": 4
        })
    };

    // Attempt 1 fails at step 1 and attempt 2 at step 2; the report describes attempt 1.
    let (code, out) = run_with(
        &ws,
        &driver,
        &["deja", "run", "checkout", "--rerun-failed", "--json"],
    )
    .await;
    assert_eq!(code, 7, "{out:?}");
    let rep: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(rep["failure"], rep["attempts"][0]["failure"]);
    assert_ne!(rep["failure"], rep["attempts"][1]["failure"]);
    assert!(rep["yamlPath"].is_string());
    assert_eq!(rep["failedStep"], expected(&rep));
    assert!(rep["failure"].get("failedStep").is_none());
    assert!(rep["attempts"][0].get("failedStep").is_none());
    let latest: Value = serde_json::from_str(
        &fs::read_to_string(ws.path.join(".deja/reports/latest.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(latest["failedStep"], expected(&rep));

    // Batch goals carry the same field in their embedded report.
    let (code, out) = run_with(
        &ws,
        &driver,
        &[
            "deja",
            "run",
            "--goals",
            "goals.txt",
            "--rerun-failed",
            "--json",
        ],
    )
    .await;
    assert_ne!(code, 0, "{out:?}");
    let rep: Value = serde_json::from_str(&out.stdout).unwrap();
    let goal = &rep["goals"][0]["report"];
    assert_eq!(goal["failedStep"], expected(goal), "{rep}");

    // Human output prints the location under the failure line; the summary line is unaffected.
    let (_, out) = run_with(
        &ws,
        &driver,
        &["deja", "run", "human", "--rerun-failed", "--summary"],
    )
    .await;
    let lines: Vec<&str> = out.stdout.lines().collect();
    let stored = lines
        .iter()
        .find_map(|l| l.strip_prefix("  flow: "))
        .expect("flow line");
    let at = lines
        .iter()
        .position(|l| l.starts_with("  failure: "))
        .expect("failure line");
    assert_eq!(
        lines[at + 1],
        format!("  at: {stored}:4 (step index 1)"),
        "{}",
        out.stdout
    );
    let summary = lines.last().unwrap();
    assert!(summary.starts_with("deja-summary v=1 outcome=flaky "));
    assert!(!summary.contains(".yaml") && !summary.contains("index"));
}

#[tokio::test]
async fn deja99_missing_keyboard_focus_reports_unknown_and_is_not_repairable() {
    let ws = TempWs::new("deja99-focus");
    write_diagnostics_ws(
        &ws,
        "appId: dev.deja.test.app\n---\n- launchApp\n- inputText: hello\n",
    );
    let mut driver = MockDriver::new(vec![hierarchy_with_nodes(
        TEST_APP_ID,
        vec![node_with_label("email", "Email")],
    )]);
    driver.no_keyboard_focus = true;

    let (code, out) = run_with(
        &ws,
        &driver,
        &[
            "deja",
            "remember",
            "checkout",
            "--flow",
            "flows/checkout.yaml",
            "--summary",
            "--json",
        ],
    )
    .await;
    assert_eq!(code, 1, "{out:?}");
    let rep: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(rep["outcome"], "failed");
    assert_eq!(rep["failure"]["category"], "unknown");
    assert_eq!(rep["failure"]["repairEligible"], false);
    assert_eq!(
        rep["failedStep"],
        json!({
            "stepIndex": 1,
            "command": "inputText",
            "kind": "no_keyboard_focus",
            "flowFile": "flows/checkout.yaml",
            "flowLine": 4
        })
    );
    assert!(
        out.stderr.contains("outcome=failed") && out.stderr.contains(" failure=unknown "),
        "{}",
        out.stderr
    );
}

// ===========================================================================
// Failure evidence and `deja stats`
// ===========================================================================

const CHECKOUT_FLOW: &str = "appId: dev.deja.test.app\n---\n- launchApp\n- tapOn:\n    id: buy_btn\n- assertVisible:\n    text: Done\n    timeout: 40\n";

/// What one launch of the app shows, in terms of [`CHECKOUT_FLOW`].
#[derive(Clone, Copy)]
enum Launch {
    Passes,
    /// Fails at step 1 (line 4), `tapOn`.
    MissesButton,
    /// Fails at step 2 (line 6), `assertVisible`.
    MissesDone,
}

/// A driver whose successive launches show `launches`.
fn scripted_driver(launches: &[Launch]) -> MockDriver {
    let buy = node_with_label("buy_btn", "Buy");
    let trees: Vec<UiHierarchy> = launches
        .iter()
        .map(|launch| match launch {
            Launch::Passes => vec![buy.clone(), node_with_label("done", "Done")],
            Launch::MissesButton => vec![node_with_label("other", "Signed in as hunter2-secret")],
            Launch::MissesDone => vec![buy.clone()],
        })
        .map(|nodes| hierarchy_with_nodes(TEST_APP_ID, nodes))
        .collect();
    let driver = MockDriver::new(vec![trees[0].clone()]);
    let script = driver.hierarchies.clone();
    let next = AtomicUsize::new(0);
    driver.with_on_launch(Arc::new(move |_| {
        let tree = trees[next.fetch_add(1, Ordering::SeqCst)].clone();
        *script.lock().unwrap() = vec![tree];
    }))
}

fn write_evidence_ws(ws: &TempWs, extra: Value) {
    write_diagnostics_ws(ws, CHECKOUT_FLOW);
    let path = ws.path.join("deja.config.json");
    let mut config: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    config["secrets"] = json!(["hunter2-secret"]);
    for (key, value) in extra.as_object().unwrap() {
        config[key] = value.clone();
    }
    fs::write(path, config.to_string()).unwrap();
}

async fn run_json(ws: &TempWs, driver: &MockDriver, args: &[&str]) -> (u8, Value) {
    let (code, out) = run_with(ws, driver, args).await;
    let json = serde_json::from_str(&out.stdout).unwrap_or_else(|err| panic!("{err}: {out:?}"));
    (code, json)
}

const REMEMBER: &[&str] = &[
    "deja",
    "remember",
    "checkout",
    "--flow",
    "flows/checkout.yaml",
    "--json",
];

/// Failure evidence in `artifacts` as `(kind, attempt)`, after checking that every file exists.
fn evidence(ws: &TempWs, artifacts: &Value) -> Vec<(String, u64)> {
    artifacts
        .as_array()
        .unwrap()
        .iter()
        .filter(|artifact| !artifact["attempt"].is_null())
        .map(|artifact| {
            let path = artifact["path"].as_str().unwrap();
            assert!(path.starts_with(".deja/reports/failures/"), "{path}");
            assert!(ws.path.join(path).is_file(), "missing {path}");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
                let file = ws.path.join(path);
                let run = file.parent().unwrap();
                assert_eq!(mode(&file), 0o600, "{path}");
                assert_eq!(mode(run), 0o700, "{path}");
                assert_eq!(mode(run.parent().unwrap()), 0o700, "{path}");
            }
            (
                artifact["kind"].as_str().unwrap().to_string(),
                artifact["attempt"].as_u64().unwrap(),
            )
        })
        .collect()
}

fn read_evidence(ws: &TempWs, artifacts: &Value, kind: &str) -> Vec<u8> {
    let artifact = artifacts
        .as_array()
        .unwrap()
        .iter()
        .find(|artifact| artifact["kind"] == kind)
        .unwrap_or_else(|| panic!("no {kind} in {artifacts}"));
    fs::read(ws.path.join(artifact["path"].as_str().unwrap())).unwrap()
}

fn all_kinds(attempt: u64) -> Vec<(String, u64)> {
    ["failure-screenshot", "failure-hierarchy", "failure-trace"]
        .map(|kind| (kind.to_string(), attempt))
        .to_vec()
}

#[tokio::test]
async fn failed_flow_without_screenshot_steps_keeps_evidence() {
    let ws = TempWs::new("evidence");
    write_evidence_ws(&ws, json!({}));
    let driver = scripted_driver(&[Launch::MissesButton, Launch::Passes]);

    let (code, rep) = run_json(&ws, &driver, REMEMBER).await;
    assert_eq!(code, 1, "{rep}");
    let artifacts = &rep["artifacts"];
    assert_eq!(evidence(&ws, artifacts), all_kinds(1));
    assert!(read_evidence(&ws, artifacts, "failure-screenshot").starts_with(b"\x89PNG"));

    let raw = read_evidence(&ws, artifacts, "failure-hierarchy");
    assert!(!String::from_utf8_lossy(&raw).contains("hunter2"));
    let hierarchy: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(hierarchy["attempt"], 1);
    assert_eq!(hierarchy["hierarchy"]["nodes"][0]["identifier"], "other");

    let raw = read_evidence(&ws, artifacts, "failure-trace");
    assert!(!String::from_utf8_lossy(&raw).contains("hunter2"));
    let trace: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(trace["attempt"], 1);
    assert_eq!(trace["failedStep"], rep["failedStep"]);
    assert_eq!(trace["failedStep"]["flowFile"], "flows/checkout.yaml");
    assert_eq!(trace["failedStep"]["flowLine"], 4);
    assert_eq!(trace["command"], "tapOn");
    assert_eq!(trace["failureCategory"], "selector");
    assert_eq!(trace["errorCode"], "selector_not_found");
    assert_eq!(trace["errorMessage"], rep["errors"][0]);
    assert_eq!(trace["visibleContext"], rep["visibleContext"]);
    assert!(trace["durationMs"].is_u64());
    assert!(trace.get("crashReportPath").is_none());

    let (code, rep) = run_json(&ws, &driver, REMEMBER).await;
    assert_eq!(code, 0, "{rep}");
    assert!(evidence(&ws, &rep["artifacts"]).is_empty());
}

#[tokio::test]
async fn flaky_runs_keep_the_first_attempts_evidence() {
    let ws = TempWs::new("evidence-flaky");
    write_evidence_ws(&ws, json!({}));
    ws.write("goals.txt", "batch\n");
    let driver = scripted_driver(&[
        Launch::Passes,
        Launch::Passes,
        Launch::Passes,
        Launch::MissesButton,
        Launch::Passes,
        Launch::MissesButton,
        Launch::MissesDone,
        Launch::MissesButton,
        Launch::Passes,
    ]);
    // A failed walk is not replayed again, so every run below needs its own goal.
    for goal in ["checkout", "both", "batch"] {
        let mut remember = REMEMBER.to_vec();
        remember[2] = goal;
        assert_eq!(run_json(&ws, &driver, &remember).await.0, 0);
    }

    let mut single = ["deja", "run", "checkout", "--rerun-failed", "--json"];
    let (code, rep) = run_json(&ws, &driver, &single).await;
    assert_eq!(code, 7, "{rep}");
    assert_eq!(rep["attempts"][1]["passed"], true);
    assert_eq!(evidence(&ws, &rep["artifacts"]), all_kinds(1));
    assert_eq!(
        evidence(&ws, &rep["attempts"][0]["artifacts"]),
        all_kinds(1)
    );

    // Both attempts failed, differently: both keep their evidence.
    single[2] = "both";
    let (code, rep) = run_json(&ws, &driver, &single).await;
    assert_eq!(code, 7, "{rep}");
    let both = [all_kinds(1), all_kinds(2)].concat();
    assert_eq!(evidence(&ws, &rep["artifacts"]), both);

    let batch = [
        "deja",
        "run",
        "--goals",
        "goals.txt",
        "--rerun-failed",
        "--json",
    ];
    let (code, rep) = run_json(&ws, &driver, &batch).await;
    assert_eq!(code, 7, "{rep}");
    let goal = &rep["goals"][0]["report"];
    assert_eq!(evidence(&ws, &goal["artifacts"]), all_kinds(1));
}

#[tokio::test]
async fn crash_evidence_survives_a_failed_screenshot() {
    // The second case finds the crash only in the probe that runs after the flow timed out.
    for late_probe in [false, true] {
        for screenshot in [MockScreenshot::Fails, MockScreenshot::Hangs] {
            if late_probe && matches!(screenshot, MockScreenshot::Hangs) {
                continue;
            }
            let ws = TempWs::new("evidence-crash");
            write_evidence_ws(
                &ws,
                json!({
                    "crashReportDirectory": "crashes", "verificationTimeoutMs": 1200,
                    "secrets": ["hunter2-secret", "4815162342"],
                }),
            );
            // The escapes hide the secret from anything that reads the raw text.
            ws.write(
                "crashes/App.ips",
                "{\"app_name\":\"App\"}\n{\n  \"note\": \"as \\u0068unter2\\u002dsecret\",\n  \"nested\": [{\"authToken\": \"abc123\"}],\n  \"hunter2-secret\": 1,\n  \"pin\": 4815162342\n}\n",
            );
            let mut driver =
                scripted_driver(&[Launch::MissesButton]).with_crash(DriverCrashSignal {
                    source: CrashSignalSource::CrashReport,
                    report_file: Some("App.ips".to_string()),
                    process: Some("App".to_string()),
                    detail: None,
                });
            driver.screenshot = screenshot.clone();
            if late_probe {
                driver = driver.with_crash_probe_delay_first(Duration::from_secs(5));
            }

            let (code, rep) = run_json(&ws, &driver, REMEMBER).await;
            assert_eq!(code, 1, "{rep}");
            assert_eq!(rep["failure"]["category"], "app_crash", "{rep}");
            assert_eq!(rep["failure"]["crash"]["reportFile"], "App.ips");
            let artifacts = &rep["artifacts"];
            assert_eq!(
                evidence(&ws, artifacts),
                ["failure-hierarchy", "failure-trace", "crash-report"]
                    .map(|kind| (kind.to_string(), 1))
            );
            let report = read_evidence(&ws, artifacts, "crash-report");
            let report = String::from_utf8(report).unwrap();
            let (header, payload) = report.split_once('\n').unwrap();
            assert_eq!(header, r#"{"app_name":"App"}"#);
            let payload: Value = serde_json::from_str(payload).unwrap();
            assert!(!payload.to_string().contains("hunter2"), "{payload}");
            assert!(payload["note"].as_str().unwrap().starts_with("as "));
            assert_eq!(payload["nested"][0]["authToken"], "<redacted>");
            assert_eq!(payload["<redacted-fixture-value>"], "<redacted>");
            assert_eq!(payload["pin"], "[REDACTED]");
            assert!(!payload.to_string().contains("4815162342"), "{payload}");
            let trace: Value =
                serde_json::from_slice(&read_evidence(&ws, artifacts, "failure-trace")).unwrap();
            assert_eq!(trace["failureCategory"], "app_crash");
            let copy = rep["failure"]["rawArtifactPath"].as_str().unwrap();
            assert!(copy.ends_with("/failure-attempt-1-crash.ips"), "{copy}");
            assert_eq!(trace["crashReportPath"], copy);
        }
    }
}

#[tokio::test]
async fn unreadable_crash_reports_are_not_copied() {
    for ips in [
        "Process: App\nnote: hunter2-secret\n",
        "{\"app_name\":\"App\"}\nThread 0: hunter2-secret\n",
        "{}\n{}\n{}\n",
        "\"hunter2-secret\"\n",
        "",
    ] {
        let ws = TempWs::new("evidence-ips");
        write_evidence_ws(&ws, json!({"crashReportDirectory": "crashes"}));
        ws.write("crashes/App.ips", ips);
        let driver = scripted_driver(&[Launch::MissesButton]).with_crash(DriverCrashSignal {
            source: CrashSignalSource::CrashReport,
            report_file: Some("App.ips".to_string()),
            process: Some("App".to_string()),
            detail: None,
        });
        let (code, rep) = run_json(&ws, &driver, REMEMBER).await;
        assert_eq!(code, 1, "{rep}");
        assert_eq!(rep["failure"]["category"], "app_crash", "{rep}");
        assert_eq!(evidence(&ws, &rep["artifacts"]), all_kinds(1), "{ips:?}");
        assert!(rep["failure"]["rawArtifactPath"].is_null(), "{rep}");
    }
}

#[cfg(unix)]
#[tokio::test]
async fn evidence_directories_with_open_permissions_are_tightened() {
    use std::os::unix::fs::PermissionsExt;
    let ws = TempWs::new("evidence-mode");
    write_evidence_ws(&ws, json!({}));
    let dir = ws.path.join(".deja/reports/failures");
    fs::create_dir_all(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    let driver = scripted_driver(&[Launch::MissesButton]);
    let (_, rep) = run_json(&ws, &driver, REMEMBER).await;
    // `evidence` checks the modes.
    assert_eq!(evidence(&ws, &rep["artifacts"]), all_kinds(1));
}

/// Every evidence file or directory on disk, listed in a report or not.
fn evidence_on_disk(ws: &TempWs) -> Vec<PathBuf> {
    fs::read_dir(ws.path.join(".deja/reports/failures"))
        .map(|entries| entries.map(|entry| entry.unwrap().path()).collect())
        .unwrap_or_default()
}

#[tokio::test]
async fn cancelled_runs_leave_no_evidence() {
    let single = ["deja", "run", "checkout", "--rerun-failed", "--json"];
    let batch = [
        "deja",
        "run",
        "--goals",
        "goals.txt",
        "--rerun-failed",
        "--json",
    ];
    for args in [&single[..], &batch[..]] {
        // Cancelled by the second attempt's launch, after the first attempt saved its evidence.
        for in_retry in [true, false] {
            let ws = TempWs::new("evidence-cancel");
            write_evidence_ws(&ws, json!({"crashReportDirectory": "crashes"}));
            ws.write("goals.txt", "checkout\n");
            ws.write("crashes/App.ips", "{}\n{}\n");
            let mut driver =
                scripted_driver(&[Launch::Passes, Launch::MissesButton, Launch::MissesButton]);
            assert_eq!(run_json(&ws, &driver, REMEMBER).await.0, 0);
            driver = driver.with_crash(DriverCrashSignal {
                source: CrashSignalSource::CrashReport,
                report_file: Some("App.ips".to_string()),
                process: Some("App".to_string()),
                detail: None,
            });

            let cancel = CancellationToken::new();
            let saved_before_cancel = Arc::new(AtomicUsize::new(0));
            if in_retry {
                let show = driver.on_launch.clone().unwrap();
                let (cancel, saved) = (cancel.clone(), saved_before_cancel.clone());
                let (failures, launches) =
                    (ws.path.join(".deja/reports/failures"), AtomicUsize::new(0));
                driver = driver.with_on_launch(Arc::new(move |app| {
                    show(app);
                    if launches.fetch_add(1, Ordering::SeqCst) == 1 {
                        let run = fs::read_dir(&failures).unwrap().next().unwrap().unwrap();
                        let files = fs::read_dir(run.path()).unwrap().count();
                        saved.store(files, Ordering::SeqCst);
                        cancel.cancel();
                    }
                }));
            } else {
                driver.screenshot = MockScreenshot::Cancels(cancel.clone());
            }

            let started = std::time::Instant::now();
            let (code, out) = run_cancellable(&ws, &driver, args, cancel.clone()).await;
            assert_ne!(code, 0, "{out:?}");
            assert!(cancel.is_cancelled());
            assert!(started.elapsed() < Duration::from_secs(3), "stops at once");
            assert_eq!(
                saved_before_cancel.load(Ordering::SeqCst),
                if in_retry { 4 } else { 0 }
            );
            assert_eq!(evidence_on_disk(&ws), Vec::<PathBuf>::new(), "{args:?}");
            assert!(!out.stdout.contains("reports/failures"), "{}", out.stdout);
        }
    }
}

/// Everything in the run's evidence directory that the run did not create stays there.
#[cfg(unix)]
#[tokio::test]
async fn cancelling_deletes_only_files_the_run_created() {
    let ws = TempWs::new("evidence-siblings");
    write_evidence_ws(&ws, json!({}));
    let mut driver = scripted_driver(&[Launch::Passes, Launch::MissesButton, Launch::MissesButton]);
    assert_eq!(run_json(&ws, &driver, REMEMBER).await.0, 0);

    let siblings = [
        "failure-attempt-1-notes.txt",
        "failure-attempt-9.png",
        ".failure-attempt-1.png.tmp",
        "notes.txt",
    ];
    // Same name as a file of this run, but no longer the file it wrote.
    let replaced = "failure-attempt-1-trace.json";
    let cancel = CancellationToken::new();
    let show = driver.on_launch.clone().unwrap();
    let launches = AtomicUsize::new(0);
    let (stop, failures) = (cancel.clone(), ws.path.join(".deja/reports/failures"));
    driver = driver.with_on_launch(Arc::new(move |app| {
        show(app);
        if launches.fetch_add(1, Ordering::SeqCst) == 1 {
            let run = fs::read_dir(&failures).unwrap().next().unwrap().unwrap();
            assert_eq!(fs::read_dir(run.path()).unwrap().count(), 3);
            for name in siblings {
                fs::write(run.path().join(name), "theirs").unwrap();
            }
            let incoming = run.path().join("incoming");
            fs::write(&incoming, "theirs").unwrap();
            fs::rename(&incoming, run.path().join(replaced)).unwrap();
            stop.cancel();
        }
    }));
    let args = ["deja", "run", "checkout", "--rerun-failed", "--json"];
    let (_, out) = run_cancellable(&ws, &driver, &args, cancel.clone()).await;
    assert!(cancel.is_cancelled(), "{out:?}");

    let runs = evidence_on_disk(&ws);
    assert_eq!(runs.len(), 1, "{runs:?}");
    let mut left: Vec<String> = fs::read_dir(&runs[0])
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            assert_eq!(fs::read(entry.path()).unwrap(), b"theirs");
            entry.file_name().into_string().unwrap()
        })
        .collect();
    left.sort();
    let mut expected = [&siblings[..], &[replaced]].concat();
    expected.sort_unstable();
    assert_eq!(left, expected);
}

/// SQLite finds a write-ahead log by path, so a hard link to a database does not see runs that are
/// only in the log.
#[cfg(unix)]
#[tokio::test]
async fn stats_prefer_the_hard_link_that_has_the_write_ahead_log() {
    let ws = TempWs::new("stats-wal");
    write_evidence_ws(&ws, json!({}));
    let driver = scripted_driver(&[Launch::MissesDone]);
    let in_store = [REMEMBER, &["--store", "live"]].concat();
    assert_eq!(run_json(&ws, &driver, &in_store).await.0, 1);

    let stores = ws.path.join(".deja/memory/stores");
    let db = |id: &str| stores.join(id).join("walks.sqlite");
    let wal = |id: &str| stores.join(id).join("walks.sqlite-wal");
    let link = |from: &str, to: &str| {
        fs::create_dir(stores.join(to)).unwrap();
        fs::hard_link(db(from), db(to)).unwrap();
    };
    // One sorts before the store and one after it.
    link("live", "alias");
    link("live", "zalias");

    // An open writer keeps its commit in the log.
    let writer =
        SqliteWalkStore::open_writable(SqliteStoreOptions::new(&ws.path).with_store_id("live"))
            .unwrap();
    let identity = WalkIdentity {
        goal: "checkout".to_string(),
        app_id: TEST_APP_ID.to_string(),
        platform: "ios".to_string(),
        flow_schema_version: "maestro/v1".to_string(),
        build_fingerprint: "a".repeat(64),
        adapter: Some("maestro-ios/v1".to_string()),
        browser: None,
    };
    let event = deja_store::RunEvent {
        status: deja_store::RunEventStatus::Passed,
        failure_category: None,
        runtime: None,
        duration_ms: 5,
        created_at: deja_store::now_iso8601(),
        failed_steps: Vec::new(),
    };
    writer.record_run_event(&identity, &event).unwrap();
    assert!(fs::metadata(wal("live")).unwrap().len() > 0);

    let runs = |ids: &'static [&'static str]| {
        let (ws, driver) = (&ws, &driver);
        async move {
            let mut args = vec!["deja", "stats", "--json"];
            args.extend(ids.iter().flat_map(|id| ["--store", id]));
            run_json(ws, driver, &args).await
        }
    };
    let check = async |ids: &'static [&'static str], store: &str| {
        let (code, rep) = runs(ids).await;
        assert_eq!(code, 0, "{ids:?}: {rep}");
        assert_eq!(rep["goals"][0]["runs"], 2, "{ids:?}: {rep}");
        assert_eq!(rep["stores"], json!([store]), "{ids:?}");
    };
    check(&["live"], "live").await;
    check(&["live", "alias"], "live").await;
    check(&["alias", "live"], "live").await;
    check(&["zalias", "live", "alias"], "live").await;

    // The same after a crash, which leaves the log without a `-shm` file.
    fs::create_dir(stores.join("crashed")).unwrap();
    fs::copy(db("live"), db("crashed")).unwrap();
    fs::copy(wal("live"), wal("crashed")).unwrap();
    link("crashed", "before");
    check(&["before", "crashed"], "crashed").await;
    check(&["crashed", "before"], "crashed").await;

    // Links to one log are fine; two different logs are ambiguous.
    fs::hard_link(wal("crashed"), wal("before")).unwrap();
    check(&["crashed", "before"], "before").await;
    fs::remove_file(wal("before")).unwrap();
    fs::copy(wal("crashed"), wal("before")).unwrap();
    for ids in [&["crashed", "before"], &["before", "crashed"]] {
        let (code, rep) = runs(ids).await;
        assert_ne!(code, 0, "{rep}");
        let message = rep["error"]["message"].as_str().unwrap();
        assert!(
            message.contains("`before` and `crashed` are links to one database"),
            "{message}"
        );
    }
    writer.close();
    // Closing moved the commit into the database, so every link has it.
    check(&["live", "alias"], "alias").await;
}

#[tokio::test]
async fn bench_writes_reports_and_compares_them() {
    let ws = TempWs::new("bench");
    let driver = MockDriver::new(Vec::new());
    let base = ["deja", "bench", "--iterations", "1"];
    let with = |extra: &[&'static str]| [&base[..], extra].concat();

    // The file after `--json` gets the report, and stdout the table.
    let args = with(&["--json", "base.json", "--markdown", "bench.md"]);
    let (code, out) = run_with(&ws, &driver, &args).await;
    assert_eq!(code, 0, "{out:?}");
    assert_eq!(
        fs::read_to_string(ws.path.join("bench.md")).unwrap(),
        out.stdout
    );
    let read = |name: &str| -> Value {
        serde_json::from_str(&fs::read_to_string(ws.path.join(name)).unwrap()).unwrap()
    };
    let mut report = read("base.json");
    assert_eq!(report["kind"], "deja-bench");
    assert_eq!(report["benchmarks"].as_array().unwrap().len(), 5);
    assert!(!report.to_string().contains(ws.path.to_str().unwrap()));

    // No limit can be exceeded with a huge minimum delta. Without a config, live runs are skipped.
    let args = with(&[
        "--baseline",
        "base.json",
        "--min-delta-ms",
        "1e9",
        "--live",
        "--json",
    ]);
    let (code, rep) = run_json(&ws, &driver, &args).await;
    assert_eq!(code, 0, "{rep}");
    assert_eq!(rep["comparison"]["regressed"], false);
    assert_eq!(rep["live"]["status"], "skipped");

    // Against a baseline of zero, everything is slower. The report is still written.
    for bench in report["benchmarks"].as_array_mut().unwrap() {
        bench["minMs"] = json!(0.0);
        bench["p50Ms"] = json!(0.0);
    }
    ws.write("fast.json", &report.to_string());
    let args = with(&[
        "--baseline",
        "fast.json",
        "--min-delta-ms",
        "0",
        "--out",
        "slow.json",
    ]);
    let (code, out) = run_with(&ws, &driver, &args).await;
    assert_eq!(code, 10, "{out:?}");
    assert!(out.stdout.contains("REGRESSED"), "{out:?}");
    assert_eq!(read("slow.json")["comparison"]["regressed"], true);

    report["profile"] = json!("other");
    ws.write("other.json", &report.to_string());
    for (extra, message) in [
        (vec!["--baseline", "other.json"], "record a new one"),
        (
            vec!["--baseline", "missing.json"],
            "cannot use the baseline",
        ),
        (vec!["report.json"], "needs `--json`"),
        (vec!["--out", "x", "--markdown", "x"], "different files"),
        (
            vec!["--out", "x", "--markdown", "reports/../x"],
            "different files",
        ),
        (vec!["--max-regression-pct", "5"], "--baseline"),
        (vec!["--goal", "checkout"], "--live"),
    ] {
        let (code, out) = run_with(&ws, &driver, &with(&extra)).await;
        assert_eq!(code, 2, "{extra:?}: {out:?}");
        assert!(out.stderr.contains(message), "{extra:?}: {out:?}");
    }
}

#[tokio::test]
async fn bench_live_compares_a_goal_only_with_the_same_workload() {
    let live = ["deja", "bench", "--iterations", "1", "--live", "--json"];
    let live = [&live[..], &["--live-iterations", "1"]].concat();
    let setup = |name: &str, label: &str| {
        let ws = TempWs::new(name);
        write_suite_config(&ws, json!({"manifest": "deja.walks.json"}));
        write_suite_flow(&ws, "flows/a.yaml", "", label);
        ws
    };
    let seed = |ws: &TempWs| {
        let walk = (
            "goal a",
            TEST_APP_ID,
            "ios",
            "maestro-ios/v1",
            "flows/a.yaml",
        );
        seed_manifest_walk(ws, &[walk]);
    };
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));

    // A configured manifest that was not written yet has no goals.
    let ws = setup("bench-workload", "a");
    let (code, out) = run_deja(&ws, &factory, &live).await;
    assert_eq!(code, 0, "{out:?}");
    let rep: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(rep["live"]["status"], "skipped", "{rep}");

    let verify = ["deja", "run", "goal a", "--verify"];
    seed(&ws);
    let (code, out) = run_deja(&ws, &factory, &verify).await;
    assert_eq!(code, 0, "{out:?}");
    let (code, out) = run_deja(&ws, &factory, &live).await;
    assert_eq!(code, 0, "{out:?}");
    let first: Value = serde_json::from_str(&out.stdout).unwrap();
    let (_, run) = run_deja(&ws, &factory, &["deja", "run", "goal a", "--json"]).await;
    let run: Value = serde_json::from_str(&run.stdout).unwrap();
    let manifest = fs::read_to_string(ws.path.join("deja.walks.json")).unwrap();
    let manifest: Value = serde_json::from_str(&manifest).unwrap();
    assert!(run["closureSha256"].is_string(), "{run}");
    assert_eq!(run["closureSha256"], manifest["walks"][0]["closureSha256"]);
    let workload = first["benchmarks"][5]["workload"].as_str().unwrap();
    assert!(!workload.contains(TEST_APP_ID), "{workload}");
    assert!(!workload.contains("flows/a.yaml"), "{workload}");

    // The same goal name in another project, with another flow.
    let other = setup("bench-workload-other", "b");
    seed(&other);
    let (code, verified) = run_deja(&other, &factory, &verify).await;
    assert_eq!(code, 0, "{verified:?}");
    for (ws, status) in [(&ws, "ok"), (&other, "workload-changed")] {
        ws.write("base.json", &out.stdout);
        let args = [
            &live[..],
            &["--baseline", "base.json", "--min-delta-ms", "1e9"],
        ]
        .concat();
        let (code, out) = run_deja(ws, &factory, &args).await;
        assert_eq!(code, 0, "{out:?}");
        let rep: Value = serde_json::from_str(&out.stdout).unwrap();
        let row = &rep["comparison"]["benchmarks"][5];
        assert_eq!(row["name"], "live:ios:goal a");
        assert_eq!(row["status"], status, "{rep}");
    }

    // Older versions hashed other things and wrote no version. Nothing would be compared with those.
    let mut old = first.clone();
    old["benchmarks"][5]["workload"] =
        json!("warm `deja run`, wall clock, workload 0123456789abcdef");
    ws.write("old.json", &old.to_string());
    let baseline = ["--baseline", "old.json", "--min-delta-ms", "1e9"];
    let (code, out) = run_deja(&ws, &factory, &[&live[..], &baseline].concat()).await;
    assert_eq!(code, 2, "{out:?}");
    assert!(out.stdout.contains("record a new baseline"), "{out:?}");
    // Its other benchmarks can still be used, and so can a baseline without live ones.
    let micro = ["deja", "bench", "--iterations", "1", "--json"];
    let (code, out) = run_deja(&ws, &factory, &[&micro[..], &baseline].concat()).await;
    assert_eq!(code, 0, "{out:?}");
    old["benchmarks"].as_array_mut().unwrap().truncate(5);
    ws.write("old.json", &old.to_string());
    let (code, out) = run_deja(&ws, &factory, &[&live[..], &baseline].concat()).await;
    assert_eq!(code, 0, "{out:?}");
    let rep: Value = serde_json::from_str(&out.stdout).unwrap();
    let rows = &rep["comparison"]["benchmarks"];
    assert_eq!(rows[0]["status"], "ok", "{rep}");
    assert_eq!(rows[5]["status"], "no-baseline", "{rep}");
}

#[tokio::test]
async fn bench_live_times_remembered_goals() {
    let ws = TempWs::new("bench-live");
    write_evidence_ws(&ws, json!({}));
    let driver = scripted_driver(&[
        Launch::Passes, // remember
        Launch::Passes, // warm-up
        Launch::Passes,
        Launch::Passes,
        Launch::MissesButton, // warm-up of the second `deja bench`
    ]);
    let (code, rep) = run_json(&ws, &driver, REMEMBER).await;
    assert_eq!(code, 0, "{rep}");
    ws.write(
        "recorded.json",
        r#"{"environment":"lab","dejaVersion":"0.3.0","flows":[{"name":"checkout","maestroSeconds":9.5,"dejaSeconds":4.5}]}"#,
    );
    let live = [
        "deja",
        "bench",
        "--iterations",
        "1",
        "--live",
        "--live-iterations",
        "2",
        "--live-reference",
        "recorded.json",
        "--json",
    ];
    let (code, rep) = run_json(&ws, &driver, &live).await;
    assert_eq!(code, 0, "{rep}");
    let timed = &rep["benchmarks"][5];
    assert_eq!(timed["name"], "live:ios:checkout");
    assert_eq!(timed["iterations"], 2);
    assert_eq!(rep["live"]["status"], "measured");
    let row = &rep["live"]["reference"]["flows"][0];
    assert_eq!(row["recordedMaestroSeconds"], 9.5);
    assert_eq!(rep["live"]["reference"]["recordedDejaVersion"], "0.3.0");

    let (code, rep) = run_json(&ws, &driver, &live).await;
    assert_eq!(code, 1, "{rep}");
    assert_eq!(rep["live"]["failures"][0]["goal"], "checkout");
    assert_eq!(rep["live"]["failures"][0]["outcome"], "failed");
    assert_eq!(rep["benchmarks"].as_array().unwrap().len(), 5);
}

#[tokio::test]
async fn stats_aggregate_passed_flaky_and_failed_runs() {
    let ws = TempWs::new("stats");
    write_evidence_ws(&ws, json!({}));
    ws.write("goals.txt", "checkout\n");
    let driver = scripted_driver(&[
        Launch::MissesDone, // remember: failed, stores no walk
        Launch::Passes,     // remember: passed
        Launch::Passes,     // run: passed
        Launch::MissesButton,
        Launch::Passes, // run: flaky
        Launch::Passes, // remember: passed, so the walk can be replayed again
        Launch::MissesButton,
        Launch::MissesButton, // batch run: failed twice at the same step
        Launch::MissesDone,   // remember another goal: failed
    ]);

    let stats = ["deja", "stats", "--json"];
    let (code, empty) = run_json(&ws, &driver, &stats).await;
    assert_eq!(code, 0);
    assert_eq!(empty["goals"], json!([]));

    let rerun = ["deja", "run", "checkout", "--rerun-failed", "--json"];
    let batch = [
        "deja",
        "run",
        "--goals",
        "goals.txt",
        "--rerun-failed",
        "--json",
    ];
    let mut other = REMEMBER.to_vec();
    other[2] = "Buy as hunter2-secret";
    for (args, expected) in [
        (REMEMBER, 1),
        (REMEMBER, 0),
        (&rerun[..], 0),
        (&rerun[..], 7),
        (REMEMBER, 0),
        (&batch[..], 1),
    ] {
        let (code, rep) = run_json(&ws, &driver, args).await;
        assert_eq!(code, expected, "{args:?}: {rep}");
    }

    let (code, rep) = run_json(&ws, &driver, &stats).await;
    assert_eq!(code, 0, "{rep}");
    assert_eq!(rep["schemaVersion"], 1);
    assert_eq!(rep["days"], 30);
    assert_eq!(rep["platform"], "ios");
    let goal = &rep["goals"][0];
    assert_eq!(rep["goals"].as_array().unwrap().len(), 1);
    assert_eq!(goal["goalKey"], "checkout");
    for (field, expected) in [
        ("runs", json!(6)),
        ("passed", json!(3)),
        ("flaky", json!(1)),
        ("failed", json!(2)),
        ("passRate", json!(0.5)),
        ("flakeRate", json!(0.1667)),
    ] {
        assert_eq!(goal[field], expected, "{field}: {rep}");
    }
    let (median, p95) = (&goal["medianDurationMs"], &goal["p95DurationMs"]);
    assert!(median.as_u64().unwrap() <= p95.as_u64().unwrap());

    let steps = rep["topFailingSteps"].as_array().unwrap();
    assert_eq!(steps.len(), 2, "{rep}");
    let stored_flow = steps[0]["flowFile"].as_str().unwrap();
    assert!(stored_flow.starts_with(".deja/flows/"), "{stored_flow}");
    assert_eq!(
        steps[0],
        json!({
            "goal": "checkout", "goalKey": "checkout", "flowFile": stored_flow, "flowLine": 4,
            "stepIndex": 1, "command": "tapOn", "failures": 2, "flakyRuns": 1, "failedRuns": 1,
            "failureCategory": "selector",
        })
    );
    assert_eq!(steps[1]["flowFile"], "flows/checkout.yaml");
    assert_eq!(steps[1]["flowLine"], 6);
    assert_eq!(steps[1]["failures"], 1);

    // Filters, human output, and usage errors.
    let limited = [
        "deja",
        "stats",
        "--limit",
        "1",
        "--goal",
        " Checkout ",
        "--json",
    ];
    let (_, rep) = run_json(&ws, &driver, &limited).await;
    assert_eq!(rep["goals"][0]["runs"], 6);
    assert_eq!(rep["topFailingSteps"].as_array().unwrap().len(), 1);
    let (_, rep) = run_json(&ws, &driver, &["deja", "stats", "--goal", "nope", "--json"]).await;
    assert_eq!(rep["goals"], json!([]));
    let (code, out) = run_with(&ws, &driver, &["deja", "stats"]).await;
    assert_eq!(code, 0);
    assert!(
        out.stdout
            .contains("checkout | 6 runs | 3 passed, 1 flaky, 2 failed | pass 50.0% | flake 16.7%"),
        "{}",
        out.stdout
    );
    assert!(
        out.stdout.contains(&format!(
            "{stored_flow}:4 | step 1 | tapOn | 2 runs (1 flaky, 1 failed) | selector"
        )),
        "{}",
        out.stdout
    );
    for bad in [
        ["deja", "stats", "--days", "0"],
        ["deja", "stats", "--limit", "0"],
        ["deja", "stats", "--store", "../x"],
        ["deja", "stats", "--goal", " "],
    ] {
        assert_eq!(run_with(&ws, &driver, &bad).await.0, 2, "{bad:?}");
    }

    // Other stores are read only on request, and secrets in goals stay out of the output.
    other.extend(["--store", "shard-b"]);
    let (code, rep) = run_json(&ws, &driver, &other).await;
    assert_eq!(
        (code, &rep["outcome"]),
        (1, &json!("product-regression")),
        "{rep}"
    );
    let (code, out) = run_with(
        &ws,
        &driver,
        &["deja", "stats", "--store", "shard-b", "--json"],
    )
    .await;
    assert_eq!(code, 0, "{out:?}");
    assert!(!out.stdout.contains("hunter2"), "{}", out.stdout);
    let rep: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(rep["goals"][0]["failed"], 1);

    // Two ids for one database count its runs once.
    let stores = ws.path.join(".deja/memory/stores");
    fs::create_dir(stores.join("alias")).unwrap();
    fs::hard_link(
        stores.join("shard-b/walks.sqlite"),
        stores.join("alias/walks.sqlite"),
    )
    .unwrap();
    // Names this store only where file names ignore case; elsewhere it has no runs.
    let aliases = ["shard-b", "alias", "SHARD-B"];
    for alias in aliases {
        let args = [
            "deja", "stats", "--store", "shard-b", "--store", alias, "--json",
        ];
        let (code, rep) = run_json(&ws, &driver, &args).await;
        assert_eq!(code, 0, "{rep}");
        assert_eq!(rep["goals"][0]["runs"], 1, "{alias}: {rep}");
        assert_eq!(rep["topFailingSteps"][0]["failures"], 1, "{alias}: {rep}");
    }
}

// ===========================================================================
// `deja test`, tags and `-e`, and `deja runner`
// ===========================================================================

fn write_suite_config(ws: &TempWs, extra: Value) {
    let mut config = json!({
        "workspaceRoot": ".",
        "platform": "ios",
        "appId": TEST_APP_ID,
        "adapter": "maestro-ios/v1",
        "buildPath": "build/App.bin",
        "device": TEST_UDID,
    });
    config
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    ws.write_build("build/App.bin", b"build-v1");
    ws.write("deja.config.json", &config.to_string());
}

/// A flow that types `text`, which the mock logs, and has the extra header lines in `header`.
fn write_suite_flow(ws: &TempWs, rel: &str, header: &str, text: &str) {
    ws.write(
        rel,
        &format!(
            "appId: {TEST_APP_ID}\n{header}---\n- launchApp\n- inputText: {text:?}\n- assertVisible: Done\n"
        ),
    );
}

async fn run_deja(
    ws: &TempWs,
    factory: &Arc<BatchMockFactory>,
    argv: &[&str],
) -> (u8, deja_cli::output::CapturedOutput) {
    let (deps, captured) = make_deps(
        &ws.path,
        Arc::clone(factory) as Arc<dyn DriverFactory>,
        default_probes(),
        CancellationToken::new(),
    );
    let argv: Vec<String> = argv.iter().map(ToString::to_string).collect();
    let code = run_cli_from_args(argv, &deps).await;
    let out = captured.lock().unwrap().clone();
    (code, out)
}

fn typed(factory: &BatchMockFactory) -> Vec<String> {
    let mut log = factory.executed_log.lock().unwrap();
    log.drain(..).map(|(_, text)| text).collect()
}

#[tokio::test]
async fn test_runs_a_single_flow_without_a_manifest_and_records_stats() {
    let ws = TempWs::new("suite-single");
    write_suite_config(&ws, json!({}));
    write_suite_flow(&ws, "flows/Login.yaml", "", "login");
    write_suite_flow(&ws, "flows/other.yaml", "", "other");
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));

    let (code, out) = run_deja(
        &ws,
        &factory,
        &["deja", "test", "flows/Login.yaml", "--json"],
    )
    .await;
    assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
    assert_eq!(typed(&factory), ["login"]);
    let report: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(report["command"], "test");
    assert_eq!(report["mode"], "suite");
    assert_eq!(report["counts"]["passed"], 1);
    assert_eq!(report["goals"][0]["goal"], "flows/Login.yaml");
    assert_eq!(report["suite"]["path"], "flows/Login.yaml");
    assert_eq!(report["suite"]["selectedFlows"], 1);
    assert!(!ws.path.join("deja.walks.json").exists());

    let (code, out) = run_deja(&ws, &factory, &["deja", "stats", "--json"]).await;
    assert_eq!(code, 0, "{}", out.stderr);
    let stats: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(stats["goals"][0]["goal"], "flows/Login.yaml", "{stats}");
    assert_eq!(stats["goals"][0]["passed"], 1);

    // Nothing was remembered.
    let (code, out) = run_deja(&ws, &factory, &["deja", "list", "--json"]).await;
    assert_eq!(code, 0, "{}", out.stderr);
    assert!(!out.stdout.contains("Login.yaml"), "{}", out.stdout);
}

#[tokio::test]
async fn test_suite_applies_order_tags_env_precedence_and_shard_slices() {
    let ws = TempWs::new("suite-order");
    write_suite_config(&ws, json!({}));
    ws.write(
        ".maestro/config.yaml",
        "appId: dev.deja.test.app\nflows:\n  - '**/*.yaml'\nincludeTags: [core]\nexcludeTags:\n  - wip\nenv:\n  WHO: workspace\n  GREETING: hi\nexecutionOrder:\n  flowsOrder: [zed, sub/b]\nnotifications:\n  email: [qa@example.com]\n",
    );
    write_suite_flow(
        &ws,
        ".maestro/a.yaml",
        "tags: [core]\n",
        "a ${WHO} ${GREETING}",
    );
    write_suite_flow(
        &ws,
        ".maestro/sub/b.yaml",
        "tags: [core, slow]\nenv:\n  WHO: flow\n",
        "b ${WHO} ${GREETING}",
    );
    write_suite_flow(&ws, ".maestro/sub/c.yaml", "tags: [core, wip]\n", "c");
    // Names no app, so it runs against the workspace's.
    ws.write(
        ".maestro/d.yaml",
        "tags: [nightly]\n---\n- launchApp\n- inputText: d\n- assertVisible: Done\n",
    );
    write_suite_flow(&ws, ".maestro/zed.yaml", "tags: [core]\n", "z ${WHO}");
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));

    let (code, out) = run_deja(&ws, &factory, &["deja", "test", ".maestro"]).await;
    assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
    assert_eq!(
        typed(&factory),
        ["z workspace", "b flow hi", "a workspace hi"]
    );
    assert!(out.stderr.contains("notifications"), "{}", out.stderr);

    // The command line wins over both `env` maps, and its tags replace the config's.
    let (code, out) = run_deja(
        &ws,
        &factory,
        &[
            "deja",
            "test",
            ".maestro",
            "-e",
            "WHO=cli",
            "--include-tags",
            "slow,nightly",
            "--exclude-tags",
            "none",
        ],
    )
    .await;
    assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
    assert_eq!(typed(&factory), ["b cli hi", "d"]);

    // Two CI jobs cover the suite exactly once.
    let mut covered = Vec::new();
    for shard in ["1/2", "2/2"] {
        let (code, out) = run_deja(
            &ws,
            &factory,
            &["deja", "test", ".maestro", "--shard", shard, "--json"],
        )
        .await;
        assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
        let report: Value = serde_json::from_str(&out.stdout).unwrap();
        assert_eq!(report["suite"]["shard"], shard);
        assert_eq!(report["suite"]["selectedFlows"], 3);
        covered.push(typed(&factory));
    }
    assert_eq!(
        covered,
        [vec!["z workspace", "a workspace hi"], vec!["b flow hi"]]
    );

    // More jobs than flows: the spare one has nothing to do, which is not a failure.
    let (code, out) = run_deja(
        &ws,
        &factory,
        &["deja", "test", ".maestro", "--shard", "4/4"],
    )
    .await;
    assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
    assert!(out.stderr.contains("nothing to run"), "{}", out.stderr);
    assert!(typed(&factory).is_empty());
}

#[tokio::test]
async fn test_shards_run_in_parallel_on_the_given_devices_only() {
    let ws = TempWs::new("suite-shards");
    write_suite_config(&ws, json!({}));
    for name in ["a", "b", "c", "d"] {
        write_suite_flow(&ws, &format!("suite/{name}.yaml"), "", name);
    }
    // The first flow on each device waits for the other, so this only ends if they overlap.
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let started = Arc::new(Mutex::new(std::collections::HashSet::new()));
    let factory = Arc::new(
        BatchMockFactory::new(Some("ios-27.2")).with_on_goal(Arc::new(move |device, _, _| {
            let barrier = Arc::clone(&barrier);
            let first = started.lock().unwrap().insert(device);
            Box::pin(async move {
                if first {
                    tokio::time::timeout(Duration::from_secs(20), barrier.wait())
                        .await
                        .expect("both devices must run at the same time");
                }
            })
        })),
    );
    let devices = format!("{TEST_UDID},{TEST_UDID_2}");
    let (code, out) = run_deja(
        &ws,
        &factory,
        &[
            "deja",
            "test",
            "suite",
            "--shards",
            "2",
            "--devices",
            &devices,
            "--json",
        ],
    )
    .await;
    assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
    let report: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(report["shards"].as_array().unwrap().len(), 2);
    let mut texts = typed(&factory);
    texts.sort();
    assert_eq!(texts, ["a", "b", "c", "d"]);
    assert_eq!(factory.create_calls_by_device.lock().unwrap().len(), 2);

    // Fewer shards than devices: the rest stay unused.
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let (code, _) = run_deja(
        &ws,
        &factory,
        &[
            "deja",
            "test",
            "suite",
            "--shards",
            "1",
            "--devices",
            &devices,
        ],
    )
    .await;
    assert_eq!(code, 0);
    let used: Vec<String> = factory
        .create_calls_by_device
        .lock()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    assert_eq!(used, [TEST_UDID]);

    // Too few devices is a usage error, and nothing is started to make up for it.
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    for args in [
        &["deja", "test", "suite", "--shards", "2"][..],
        &[
            "deja",
            "test",
            "suite",
            "--shards",
            "2",
            "--devices",
            TEST_UDID,
        ],
    ] {
        let (code, out) = run_deja(&ws, &factory, args).await;
        assert_eq!(code, 2, "{}", out.stdout);
        assert!(
            out.stderr
                .contains("`--devices` with at least 2 different targets"),
            "{}",
            out.stderr
        );
    }
    assert_eq!(factory.total_create_calls(), 0);
}

#[tokio::test]
async fn test_stops_after_a_failure_only_when_asked_to() {
    let ws = TempWs::new("suite-fail-fast");
    write_suite_config(&ws, json!({}));
    let config = |value: &str| {
        ws.write(
            "suite/config.yaml",
            &format!("executionOrder:\n  continueOnFailure: {value}\n"),
        );
    };
    for name in ["a", "b", "c"] {
        write_suite_flow(&ws, &format!("suite/{name}.yaml"), "", name);
    }
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    factory.add_failing_goal("b");
    let base = ["deja", "test", "suite", "--json", "--step-timeout", "1"];

    for (value, flag, stops) in [
        ("true", None, false),
        ("false", None, true),
        ("true", Some("--fail-fast"), true),
        ("false", Some("--continue-on-failure"), false),
    ] {
        config(value);
        let argv: Vec<&str> = base.into_iter().chain(flag).collect();
        let (code, out) = run_deja(&ws, &factory, &argv).await;
        assert_eq!(code, 1, "{}{}", out.stdout, out.stderr);
        let report: Value = serde_json::from_str(&out.stdout).unwrap();
        let expected: &[&str] = if stops { &["a", "b"] } else { &["a", "b", "c"] };
        assert_eq!(typed(&factory), expected, "{value} {flag:?}");
        assert_eq!(report["counts"]["failed"], 1);
        assert_eq!(report["counts"]["skipped"], u8::from(stops));
        if stops {
            assert_eq!(
                report["goals"][2]["errors"][0],
                "not run because an earlier flow failed"
            );
        }
    }
}

#[tokio::test]
async fn test_writes_redacted_reports_and_keeps_the_evidence_of_a_flaky_first_attempt() {
    let ws = TempWs::new("suite-reports");
    write_suite_config(&ws, json!({"secrets": ["configured-secret-1"]}));
    write_suite_flow(&ws, "suite/a.yaml", "", "a");
    write_suite_flow(&ws, "suite/flaky.yaml", "", "flaky");
    ws.write(
        "suite/login.yaml",
        &format!(
            "appId: {TEST_APP_ID}\n---\n- launchApp\n- inputText: login\n- assertVisible: \"No ${{API_TOKEN}} or configured-secret-1 | here\"\n"
        ),
    );
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    factory.add_failing_goal("login");
    factory.add_flaky_goal("flaky");

    let (code, out) = run_deja(
        &ws,
        &factory,
        &[
            "deja",
            "test",
            "suite",
            "--rerun-failed",
            "--step-timeout",
            "1",
            "-e",
            "API_TOKEN=tok-cli-9f8e7d6c5b",
            "--junit",
            "out/junit.xml",
            "--report",
            "out/report.json",
            "--markdown-summary",
            "out/summary.md",
            "--html-report",
            "out/report.html",
        ],
    )
    .await;
    assert_eq!(code, 1, "{}{}", out.stdout, out.stderr);

    let html = fs::read_to_string(ws.path.join("out/report.html")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::metadata(ws.path.join("out/report.html")).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }
    let start = "<script id=\"deja-report-data\" type=\"application/json\">";
    let (_, data) = html.split_once(start).unwrap();
    let data: Value = serde_json::from_str(data.split_once("</script>").unwrap().0).unwrap();
    assert_eq!(
        data["counts"],
        json!({"total": 3, "passed": 1, "flaky": 1, "failed": 1, "skipped": 0})
    );
    // The failed attempt of the flaky flow is there as well.
    let flaky = &data["flows"][1];
    assert_eq!(flaky["attempts"][0]["passed"], false);
    assert_eq!(flaky["images"].as_array().unwrap().len(), 1, "{flaky}");
    assert_eq!(
        data["flows"][2]["failures"][0]["place"],
        "suite/login.yaml:5"
    );

    let junit = fs::read_to_string(ws.path.join("out/junit.xml")).unwrap();
    let report = fs::read_to_string(ws.path.join("out/report.json")).unwrap();
    let markdown = fs::read_to_string(ws.path.join("out/summary.md")).unwrap();
    for text in [&junit, &report, &markdown, &html, &out.stdout, &out.stderr] {
        assert!(!text.contains("tok-cli-9f8e7d6c5b"), "{text}");
        assert!(!text.contains("configured-secret-1"), "{text}");
        assert!(!text.contains(&*ws.path.to_string_lossy()), "{text}");
    }
    assert!(junit.contains("suite/login.yaml"), "{junit}");

    assert!(markdown.starts_with("## Déjà test: failed\n"), "{markdown}");
    assert!(
        markdown.contains("**3 flows**: 1 passed, 1 flaky, 1 failed in "),
        "{markdown}"
    );
    let row = |flow: &str| {
        let start = format!("| `suite/{flow}` | ");
        markdown
            .lines()
            .find(|line| line.starts_with(&start))
            .unwrap_or_else(|| panic!("no row for {flow}: {markdown}"))
            .to_string()
    };
    assert!(row("a.yaml").contains("✅ passed"));
    assert!(row("login.yaml").contains("❌ "), "{markdown}");
    assert!(
        row("login.yaml").contains("`suite/login.yaml:5`"),
        "{markdown}"
    );
    assert!(row("flaky.yaml").contains("⚠️ flaky"), "{markdown}");

    // The first attempt's evidence survives the passing rerun, and the table points at it.
    let report: Value = serde_json::from_str(&report).unwrap();
    let flaky = &report["goals"][1]["report"];
    assert_eq!(flaky["attempts"].as_array().unwrap().len(), 2);
    let evidence: Vec<&str> = flaky["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|artifact| artifact["attempt"] == 1)
        .map(|artifact| artifact["path"].as_str().unwrap())
        .collect();
    assert!(!evidence.is_empty(), "{flaky}");
    for path in &evidence {
        assert!(ws.path.join(path).is_file(), "{path}");
        let dir = Path::new(path).parent().unwrap().to_string_lossy();
        assert!(row("flaky.yaml").contains(&*dir), "{markdown}");
    }

    // Flaky alone keeps the exit code `deja run` has for it.
    factory.add_flaky_goal("flaky");
    let (code, out) = run_deja(
        &ws,
        &factory,
        &[
            "deja",
            "test",
            "suite/flaky.yaml",
            "--retries",
            "1",
            "--step-timeout",
            "1",
        ],
    )
    .await;
    assert_eq!(code, 7, "{}{}", out.stdout, out.stderr);
}

fn html_report_data(ws: &TempWs, path: &str) -> Value {
    let html = fs::read_to_string(ws.path.join(path)).unwrap();
    let start = "<script id=\"deja-report-data\" type=\"application/json\">";
    let (_, data) = html.split_once(start).unwrap();
    serde_json::from_str(data.split_once("</script>").unwrap().0).unwrap()
}

#[cfg(unix)]
#[tokio::test]
async fn the_html_report_does_not_need_the_saved_batch_report() {
    let ws = TempWs::new("html-no-reports");
    write_suite_config(&ws, json!({}));
    write_suite_flow(&ws, "suite/a.yaml", "", "a");
    // Reports are never written through a link, so none can be saved.
    let elsewhere = TempWs::new("html-no-reports-elsewhere");
    fs::create_dir_all(ws.path.join(".deja")).unwrap();
    std::os::unix::fs::symlink(&elsewhere.path, ws.path.join(".deja/reports")).unwrap();
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let argv = ["deja", "test", "suite", "--html-report", "out/r.html"];
    let (code, out) = run_deja(&ws, &factory, &argv).await;
    assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
    assert!(
        out.stderr.contains("failed to write batch report artifact"),
        "{}",
        out.stderr
    );
    let data = html_report_data(&ws, "out/r.html");
    assert_eq!(
        (&data["outcome"], &data["counts"]["passed"]),
        (&json!("passed"), &json!(1))
    );
    assert_eq!(data["errors"], json!([]));
    assert_eq!(data["flows"][0]["goal"], "suite/a.yaml");
}

#[tokio::test]
async fn an_html_report_that_cannot_be_written_fails_the_batch_everywhere() {
    let ws = TempWs::new("html-unwritable");
    write_suite_config(&ws, json!({}));
    write_suite_flow(&ws, "suite/a.yaml", "", "a");
    ws.write("not_a_dir", "blocking file");
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let argv = [
        "deja",
        "test",
        "suite",
        "--html-report",
        "not_a_dir/r.html",
        "--report",
        "report.json",
        "--markdown-summary",
        "summary.md",
        "--json",
    ];
    let (code, out) = run_deja(&ws, &factory, &argv).await;
    assert_eq!(code, 2, "{}{}", out.stdout, out.stderr);
    assert_eq!(typed(&factory), ["a"], "the flow did run");
    let read = |path: &str| fs::read_to_string(ws.path.join(path)).unwrap();
    for text in [
        out.stdout.clone(),
        read("report.json"),
        read(".deja/reports/batch-latest.json"),
    ] {
        let report: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(report["exitCode"], 2);
        assert_eq!(report["passed"], false);
        assert_eq!(report["outcome"], "error");
        let error = report["errors"][0].as_str().unwrap();
        assert!(error.contains("failed to write --html-report"), "{error}");
        assert_eq!(report["goals"][0]["passed"], true);
    }
    assert!(read("summary.md").starts_with("## Déjà test: error"));
}

/// Whichever file cannot be written, all the others say so.
#[tokio::test]
async fn every_output_has_the_final_outcome_of_the_batch() {
    let ws = TempWs::new("html-final-outcome");
    write_suite_config(&ws, json!({}));
    write_suite_flow(&ws, "suite/a.yaml", "", "a");
    ws.write("not_a_dir", "blocking file");
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let outputs = [
        ("--markdown-summary", "summary.md"),
        ("--report", "report.json"),
        ("--html-report", "r.html"),
    ];
    let subsets: [&[&str]; 4] = [
        &["--markdown-summary"],
        &["--report"],
        &["--html-report"],
        &["--markdown-summary", "--report"],
    ];
    for blocked in subsets {
        let mut argv = vec![
            "deja".to_string(),
            "test".into(),
            "suite".into(),
            "--json".into(),
        ];
        for (flag, file) in outputs {
            let _ = fs::remove_file(ws.path.join(file));
            let dir = if blocked.contains(&flag) {
                "not_a_dir/"
            } else {
                ""
            };
            argv.extend([flag.to_string(), format!("{dir}{file}")]);
        }
        let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
        let (code, out) = run_deja(&ws, &factory, &argv).await;
        assert_eq!(code, 2, "{blocked:?}: {}", out.stderr);
        let is_written = |flag: &str| !blocked.contains(&flag);
        let read = |path: &str| fs::read_to_string(ws.path.join(path)).unwrap();

        let shown: Value = serde_json::from_str(&out.stdout).unwrap();
        assert_eq!(
            (&shown["outcome"], &shown["exitCode"]),
            (&json!("error"), &json!(2))
        );
        assert_eq!(
            shown["errors"].as_array().unwrap().len(),
            blocked.len(),
            "{shown}"
        );
        let saved: Value = serde_json::from_str(&read(".deja/reports/batch-latest.json")).unwrap();
        assert_eq!(saved, shown);
        if is_written("--report") {
            let report: Value = serde_json::from_str(&read("report.json")).unwrap();
            assert_eq!(report, shown, "{blocked:?}");
        }
        if is_written("--markdown-summary") {
            let summary = read("summary.md");
            assert!(summary.starts_with("## Déjà test: error"), "{blocked:?}");
        }
        assert_eq!(
            out.stderr.contains("HTML report: r.html"),
            is_written("--html-report")
        );
        if is_written("--html-report") {
            let page = html_report_data(&ws, "r.html");
            assert_eq!(
                (&page["outcome"], &page["status"]),
                (&json!("error"), &json!("failed"))
            );
            assert_eq!(page["errors"], shown["errors"]);
            assert_eq!(page["counts"]["passed"], 1);
        }
    }
}

#[tokio::test]
async fn test_usage_and_suite_errors_exit_2_before_any_driver() {
    let ws = TempWs::new("suite-usage");
    write_suite_config(&ws, json!({}));
    write_suite_flow(&ws, "suite/a.yaml", "tags: [core]\n", "a");
    write_suite_flow(&ws, "suite/sub/b.yaml", "", "b");
    ws.write("other-app/config.yaml", "appId: com.example.other\n");
    write_suite_flow(&ws, "other-app/a.yaml", "", "a");
    ws.write("bad/config.yaml", "flows: ['../suite/*.yaml']\n");
    ws.write("empty/notes.txt", "no flows");
    write_suite_flow(&ws, "broken/a.yaml", "", "a");
    ws.write(
        "broken/b.yaml",
        &format!("appId: {TEST_APP_ID}\n---\n- noSuchCommand: x\n"),
    );
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));

    for (args, expected) in [
        (&["missing"][..], "missing"),
        (&["empty"], "flow"),
        (&["bad"], ".."),
        (&["other-app"], "com.example.other"),
        (&["suite", "--include-tags", "nope"], "tag"),
        (&["suite", "--include-tags", "core,"], "empty tag"),
        (&["suite", "-e", "NOVALUE"], "no `=`"),
        (&["suite", "-e", "=tok-hidden"], "empty key"),
        (&["suite", "--shard", "3/2"], "K/N"),
        (&["suite", "--platform", "android"], "does not match"),
        (&["suite", "--device", "iPhone 17"], "UDID"),
        (&["suite", "--device", ""], "empty"),
        (
            &["suite", "--junit", "o.xml", "--markdown-summary", "o.xml"],
            "same path",
        ),
        (
            &["suite", "--html-report", "o.html", "--report", "o.html"],
            "same path",
        ),
        (
            &["suite", "--html-report", "o.html", "--junit", "./o.html"],
            "same path",
        ),
        (&["suite", "--html-report", "suite/a.yaml"], "refusing"),
        (&["suite", "--html-report", "report.json"], ".html"),
        (&["suite", "--markdown-summary", "suite/a.yaml"], "refusing"),
        (&["suite", "--report", "deja.config.json"], "refusing"),
        (&["../"], "outside"),
    ] {
        let argv: Vec<&str> = ["deja", "test"].iter().chain(args).copied().collect();
        let (code, out) = run_deja(&ws, &factory, &argv).await;
        assert_eq!(code, 2, "{args:?}: {}{}", out.stdout, out.stderr);
        assert!(out.stderr.contains(expected), "{args:?}: {}", out.stderr);
        assert!(!out.stderr.contains("tok-hidden"), "{}", out.stderr);
    }
    assert_eq!(factory.total_create_calls(), 0);
    let flow = fs::read_to_string(ws.path.join("suite/a.yaml")).unwrap();
    assert!(flow.contains("launchApp"), "outputs must not touch flows");

    // A flow Déjà cannot parse fails on its own; the others still run.
    let (code, out) = run_deja(&ws, &factory, &["deja", "test", "broken"]).await;
    assert_eq!(code, 2, "{}{}", out.stdout, out.stderr);
    assert!(out.stderr.contains("noSuchCommand"), "{}", out.stderr);
    assert_eq!(typed(&factory), ["a"]);

    // A CI job that only looks at the summary still sees why nothing ran.
    let (code, _) = run_deja(
        &ws,
        &factory,
        &["deja", "test", "empty", "--markdown-summary", "summary.md"],
    )
    .await;
    assert_eq!(code, 2);
    let summary = fs::read_to_string(ws.path.join("summary.md")).unwrap();
    assert!(summary.starts_with("## Déjà test: error\n"), "{summary}");

    fs::remove_file(ws.path.join("deja.config.json")).unwrap();
    let (code, out) = run_deja(&ws, &factory, &["deja", "test", "suite"]).await;
    assert_eq!(code, 2);
    assert!(out.stderr.contains("`buildPath`"), "{}", out.stderr);
}

#[cfg(unix)]
#[tokio::test]
async fn test_never_follows_a_suite_out_of_the_workspace() {
    let outside = TempWs::new("suite-outside");
    write_suite_flow(&outside, "flows/evil.yaml", "", "evil");
    let ws = TempWs::new("suite-escape");
    write_suite_config(&ws, json!({}));
    write_suite_flow(&ws, "suite/a.yaml", "", "a");
    std::os::unix::fs::symlink(
        outside.path.join("flows/evil.yaml"),
        ws.path.join("suite/evil.yaml"),
    )
    .unwrap();
    std::os::unix::fs::symlink(outside.path.join("flows"), ws.path.join("linked")).unwrap();
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));

    let (_, out) = run_deja(&ws, &factory, &["deja", "test", "suite"]).await;
    assert_eq!(typed(&factory), ["a"], "{}", out.stderr);
    for path in ["linked", "suite/evil.yaml"] {
        let (code, out) = run_deja(&ws, &factory, &["deja", "test", path]).await;
        assert_eq!(code, 2, "{path}: {}", out.stdout);
    }
    assert!(typed(&factory).is_empty());
}

#[tokio::test]
async fn test_runs_workspace_hooks_around_every_flow() {
    let ws = TempWs::new("suite-hooks");
    write_suite_config(&ws, json!({}));
    ws.write(
        "suite/config.yaml",
        "env:\n  WHO: qa\nonFlowStart:\n  - inputText: \"start ${WHO}\"\nonFlowComplete:\n  - runFlow: shared/done.yaml\n",
    );
    ws.write(
        "suite/shared/done.yaml",
        &format!("appId: {TEST_APP_ID}\n---\n- inputText: end\n"),
    );
    write_suite_flow(&ws, "suite/a.yaml", "", "a");
    write_suite_flow(&ws, "suite/b.yaml", "", "b");
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));

    let (code, out) = run_deja(&ws, &factory, &["deja", "test", "suite"]).await;
    assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
    assert_eq!(
        typed(&factory),
        ["start qa", "a", "end", "start qa", "b", "end"]
    );

    // A hook must not take the run to another app.
    ws.write(
        "suite/config.yaml",
        "onFlowStart:\n  - launchApp: com.example.other\n",
    );
    let (code, out) = run_deja(&ws, &factory, &["deja", "test", "suite"]).await;
    assert_eq!(code, 2, "{}", out.stdout);
    assert!(out.stderr.contains("com.example.other"), "{}", out.stderr);
    assert!(typed(&factory).is_empty());
}

#[tokio::test]
async fn run_all_filters_goals_by_tag_and_applies_env() {
    let ws = TempWs::new("run-all-tags");
    write_suite_config(
        &ws,
        json!({"manifest": "deja.walks.json", "env": {"WHO": "config"}}),
    );
    write_suite_flow(&ws, "flows/a.yaml", "tags: [core]\n", "a ${WHO}");
    write_suite_flow(&ws, "flows/b.yaml", "tags: [core, slow]\n", "b ${WHO}");
    write_suite_flow(&ws, "flows/c.yaml", "", "c ${WHO}");
    let entry = |goal, flow| (goal, TEST_APP_ID, "ios", "maestro-ios/v1", flow);
    seed_manifest_walk(
        &ws,
        &[
            entry("goal a", "flows/a.yaml"),
            entry("goal b", "flows/b.yaml"),
            entry("goal c", "flows/c.yaml"),
        ],
    );
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));

    let (code, out) = run_deja(
        &ws,
        &factory,
        &[
            "deja",
            "run",
            "--all",
            "--verify",
            "--include-tags",
            "core",
            "--exclude-tags",
            "slow",
            "-e",
            "WHO=cli",
        ],
    )
    .await;
    assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
    assert_eq!(typed(&factory), ["a cli"]);

    let (code, out) = run_deja(
        &ws,
        &factory,
        &["deja", "run", "goal c", "--verify", "-e", "WHO=one"],
    )
    .await;
    assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
    assert_eq!(typed(&factory), ["c one"]);

    for args in [
        &["deja", "run", "--all", "--include-tags", "nope"][..],
        &["deja", "run", "goal a", "--include-tags", "core"],
        &["deja", "run", "goal a", "-e", "WHO"],
    ] {
        let (code, out) = run_deja(&ws, &factory, args).await;
        assert_eq!(code, 2, "{args:?}: {}{}", out.stdout, out.stderr);
    }
    assert!(typed(&factory).is_empty());
}

#[tokio::test]
async fn runner_commands_refuse_platforms_without_a_runner() {
    let ws = TempWs::new("runner-android");
    let factory = Arc::new(BatchMockFactory::new(None));
    for command in ["cache-key", "warmup"] {
        let (code, out) = run_deja(
            &ws,
            &factory,
            &["deja", "runner", command, "--platform", "android", "--json"],
        )
        .await;
        assert_eq!(code, 2, "{}", out.stderr);
        let error: Value = serde_json::from_str(&out.stdout).unwrap();
        assert_eq!(error["error"]["code"], "UNSUPPORTED_PLATFORM");
    }
}

#[tokio::test]
async fn test_never_writes_an_error_report_to_a_refused_path() {
    let ws = TempWs::new("suite-refused-output");
    write_suite_config(&ws, json!({}));
    ws.write(
        "suite/a.yaml",
        &format!(
            "appId: {TEST_APP_ID}\n---\n- launchApp\n- addMedia:\n    - photo.png\n- assertVisible: Done\n"
        ),
    );
    ws.write("suite/photo.png", "png bytes");
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));

    for flag in ["--markdown-summary", "--junit", "--report"] {
        let (code, out) = run_deja(
            &ws,
            &factory,
            &["deja", "test", "suite", flag, "suite/photo.png", "--json"],
        )
        .await;
        assert_eq!(code, 2, "{flag}: {}", out.stderr);
        let error: Value = serde_json::from_str(&out.stdout).unwrap();
        assert_eq!(error["error"]["code"], "OUTPUT_PATH_REFUSED", "{flag}");
        assert_eq!(
            fs::read_to_string(ws.path.join("suite/photo.png")).unwrap(),
            "png bytes",
            "{flag}"
        );
    }

    // The other outputs still say what went wrong.
    let args = [
        "deja",
        "test",
        "suite",
        "--markdown-summary",
        "suite/photo.png",
        "--junit",
        "junit.xml",
    ];
    let (code, _) = run_deja(&ws, &factory, &args).await;
    assert_eq!(code, 2);
    let junit = fs::read_to_string(ws.path.join("junit.xml")).unwrap();
    assert!(junit.contains("photo.png"), "{junit}");
    assert_eq!(
        fs::read_to_string(ws.path.join("suite/photo.png")).unwrap(),
        "png bytes"
    );

    // An error before the suite's files are known leaves every output alone.
    let (code, _) = run_deja(
        &ws,
        &factory,
        &[
            "deja",
            "test",
            "suite",
            "-e",
            "NOVALUE",
            "--markdown-summary",
            "suite/photo.png",
        ],
    )
    .await;
    assert_eq!(code, 2);
    assert_eq!(
        fs::read_to_string(ws.path.join("suite/photo.png")).unwrap(),
        "png bytes"
    );
    assert_eq!(factory.total_create_calls(), 0);
}

#[tokio::test]
async fn test_protects_flows_it_does_not_select_from_the_configured_junit() {
    let ws = TempWs::new("suite-configured-junit");
    write_suite_flow(&ws, "suite/a.yaml", "tags: [core]\n", "a");
    ws.write(
        "suite/wip.yaml",
        // Not finished, so its files cannot be listed by parsing it.
        &format!("appId: {TEST_APP_ID}\ntags: [wip]\n---\n- runFlow: shared/wip.yaml\n- tapOn: [unclosed\n"),
    );
    ws.write(
        "suite/shared/wip.yaml",
        "---\n- addMedia:\n    - \"../my photo.png\"\n- {bad\n",
    );
    ws.write("suite/my photo.png", "png bytes");
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let wip = fs::read_to_string(ws.path.join("suite/wip.yaml")).unwrap();

    for junit in ["suite/wip.yaml", "suite/my photo.png"] {
        write_suite_config(&ws, json!({ "junit": junit }));
        for extra in [
            &["--exclude-tags", "wip"][..],
            &["--exclude-tags", "wip", "--shard", "2/2"], // nothing to run
            &["--include-tags", "nope"],
        ] {
            let argv: Vec<&str> = ["deja", "test", "suite"]
                .iter()
                .chain(extra)
                .copied()
                .collect();
            let (code, out) = run_deja(&ws, &factory, &argv).await;
            assert_eq!(code, 2, "{junit} {extra:?}: {}{}", out.stdout, out.stderr);
            assert!(out.stderr.contains("refusing"), "{}", out.stderr);
            assert_eq!(
                fs::read_to_string(ws.path.join("suite/wip.yaml")).unwrap(),
                wip
            );
            assert_eq!(
                fs::read_to_string(ws.path.join("suite/my photo.png")).unwrap(),
                "png bytes"
            );
        }
    }
    assert_eq!(factory.total_create_calls(), 0);

    // Any path in the suite could be one of its files, and so could an existing file next to it.
    ws.write("assets/clip.mp4", "video bytes");
    for junit in ["suite/new.xml", "assets/clip.mp4"] {
        write_suite_config(&ws, json!({ "junit": junit }));
        let argv = ["deja", "test", "suite", "--include-tags", "core"];
        let (code, out) = run_deja(&ws, &factory, &argv).await;
        assert_eq!(code, 2, "{junit}: {}{}", out.stdout, out.stderr);
        assert!(out.stderr.contains("suite/wip.yaml"), "{}", out.stderr);
    }
    assert!(!ws.path.join("suite/new.xml").exists());
    assert_eq!(
        fs::read_to_string(ws.path.join("assets/clip.mp4")).unwrap(),
        "video bytes"
    );
    assert_eq!(factory.total_create_calls(), 0);

    // A new file elsewhere is safe. Outside the workspace, so is an existing one, such as the file
    // behind `$GITHUB_STEP_SUMMARY`.
    let outside = TempWs::new("suite-step-summary");
    let summary = outside.write("summary.md", "");
    write_suite_config(&ws, json!({"junit": "out/junit.xml"}));
    let argv = [
        "deja",
        "test",
        "suite",
        "--include-tags",
        "core",
        "--markdown-summary",
        summary.to_str().unwrap(),
    ];
    let (code, out) = run_deja(&ws, &factory, &argv).await;
    assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
    assert!(ws.path.join("out/junit.xml").is_file());
    let summary = fs::read_to_string(&summary).unwrap();
    assert!(summary.contains("1 passed"), "{summary}");

    // Once all flows can be read, an old report is replaced, also by an early error.
    write_suite_flow(&ws, "suite/wip.yaml", "tags: [wip]\n", "wip");
    write_suite_config(&ws, json!({"junit": "out/junit.xml"}));
    for (tag, expected) in [("core", 0), ("nope", 2)] {
        let argv = ["deja", "test", "suite", "--include-tags", tag];
        let (code, out) = run_deja(&ws, &factory, &argv).await;
        assert_eq!(code, expected, "{}{}", out.stdout, out.stderr);
        let junit = fs::read_to_string(ws.path.join("out/junit.xml")).unwrap();
        assert_eq!(junit.contains("match the tags"), expected == 2, "{junit}");
    }
}

#[tokio::test]
async fn test_redacts_secrets_of_subflows_and_hooks() {
    const SECRETS: [&str; 4] = [
        "tok-hook-1a2b3c4d",
        "tok-sub-5e6f7a8b",
        "tok-step-9c0d1e2f",
        "tok-live-suffix42",
    ];
    let ws = TempWs::new("suite-nested-secrets");
    write_suite_config(&ws, json!({}));
    let hooks = "env:\n  SUFFIX: suffix42\nonFlowStart:\n  - runFlow: shared/start.yaml\n";
    ws.write("suite/config.yaml", hooks);
    ws.write(
        "suite/shared/start.yaml",
        &format!("appId: {TEST_APP_ID}\n---\n- runFlow: nested.yaml\n"),
    );
    ws.write(
        "suite/shared/nested.yaml",
        &format!(
            "appId: {TEST_APP_ID}\nenv:\n  API_TOKEN: tok-hook-1a2b3c4d\n---\n- inputText: hook\n- assertVisible:\n    text: \"${{API_TOKEN}}\"\n    optional: true\n"
        ),
    );
    let flow = |step: &str| {
        ws.write(
            "suite/a.yaml",
            &format!(
                "appId: {TEST_APP_ID}\n---\n- runFlow:\n    file: shared/sub.yaml\n    env:\n      STEP_TOKEN: tok-step-9c0d1e2f\n{step}"
            ),
        );
    };
    flow("");
    let sub = |assertion: &str| {
        ws.write(
            "suite/shared/sub.yaml",
            &format!(
                "appId: {TEST_APP_ID}\nenv:\n  SUB_TOKEN: tok-sub-5e6f7a8b\n  LIVE_TOKEN: tok-live-${{SUFFIX}}\n---\n- inputText: sub\n- assertVisible: \"{assertion}\"\n"
            ),
        );
    };
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let outputs = [
        "deja",
        "test",
        "suite",
        "--step-timeout",
        "1",
        "--report",
        "report.json",
        "--junit",
        "junit.xml",
        "--markdown-summary",
        "summary.md",
    ];
    let assert_hidden = |out: &deja_cli::output::CapturedOutput, files: &[&str]| {
        let mut texts = vec![out.stdout.clone(), out.stderr.clone()];
        texts.extend(
            files
                .iter()
                .map(|file| fs::read_to_string(ws.path.join(file)).unwrap()),
        );
        for text in texts {
            for secret in SECRETS {
                assert!(!text.contains(secret), "{secret} in: {text}");
            }
        }
    };

    // A failing selector that contains the flow's secrets.
    sub("Missing ${SUB_TOKEN} ${STEP_TOKEN} ${LIVE_TOKEN}");
    let (code, out) = run_deja(&ws, &factory, &outputs).await;
    assert_eq!(code, 1, "{}{}", out.stdout, out.stderr);
    let summary = fs::read_to_string(ws.path.join("summary.md")).unwrap();
    assert!(summary.contains("Missing <"), "{summary}");
    assert_hidden(&out, &["report.json", "junit.xml", "summary.md"]);

    // A failing selector in the hook's subflow.
    let nested = format!(
        "appId: {TEST_APP_ID}\nenv:\n  API_TOKEN: tok-hook-1a2b3c4d\n---\n- inputText: hook\n- assertVisible: \"Hook ${{API_TOKEN}}\"\n"
    );
    ws.write("suite/shared/nested.yaml", &nested);
    let (code, out) = run_deja(&ws, &factory, &outputs).await;
    assert_eq!(code, 1, "{}{}", out.stdout, out.stderr);
    let summary = fs::read_to_string(ws.path.join("summary.md")).unwrap();
    assert!(summary.contains("Hook <"), "{summary}");
    assert_hidden(&out, &["report.json", "junit.xml", "summary.md"]);

    // An app id built from the secret is refused before the run, and shown in the error.
    let nested = format!(
        "appId: {TEST_APP_ID}\nenv:\n  API_TOKEN: tok-hook-1a2b3c4d\n---\n- launchApp: \"com.example.${{API_TOKEN}}\"\n"
    );
    ws.write("suite/shared/nested.yaml", &nested);
    let (code, out) = run_deja(&ws, &factory, &outputs).await;
    assert_eq!(code, 2, "{}{}", out.stdout, out.stderr);
    assert!(out.stderr.contains("com.example.<"), "{}", out.stderr);
    assert_hidden(&out, &["junit.xml", "summary.md"]);
}

#[tokio::test]
async fn test_runs_scripts_and_hides_the_secrets_they_fetch() {
    const TOKEN: &str = "fetched-1a2b3c4d5e";
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    // Answers both requests of this test.
    let backend = std::thread::spawn(move || {
        use std::io::{Read, Write};
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.read(&mut [0; 4096]).unwrap();
            let body = format!(r#"{{"token": "{TOKEN}"}}"#);
            write!(
                stream,
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
    });

    let ws = TempWs::new("suite-scripts");
    write_suite_config(&ws, json!({}));
    let login = "output.token = json(http.get(BACKEND + '/login').body).token\n";
    ws.write("suite/scripts/login.js", login);
    let flow = |last: &str| {
        ws.write(
            "suite/a.yaml",
            &format!(
                "appId: {TEST_APP_ID}\n---\n- launchApp\n- runScript:\n    file: scripts/login.js\n    env:\n      BACKEND: ${{BACKEND}}\n- inputText: \"${{output.token ? 'signed in' : 'no token'}}\"\n- assertVisible: {last}\n"
            ),
        );
    };
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let backend_arg = format!("BACKEND={origin}");
    let argv = [
        "deja",
        "test",
        "suite",
        "-e",
        &backend_arg,
        "--step-timeout",
        "1",
        "--report",
        "report.json",
        "--junit",
        "junit.xml",
    ];

    flow("Done");
    let (code, out) = run_deja(&ws, &factory, &argv).await;
    assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
    assert_eq!(typed(&factory), ["signed in"]);

    flow("Missing ${output.token}");
    let (code, out) = run_deja(&ws, &factory, &argv).await;
    assert_eq!(code, 1, "{}{}", out.stdout, out.stderr);
    backend.join().unwrap();
    let report = fs::read_to_string(ws.path.join("report.json")).unwrap();
    assert!(report.contains("Missing <"), "{report}");
    let junit = fs::read_to_string(ws.path.join("junit.xml")).unwrap();
    for text in [&out.stdout, &out.stderr, &report, &junit] {
        assert!(!text.contains(TOKEN), "{text}");
    }

    // A script is part of the suite, so a report never replaces it.
    typed(&factory);
    let argv = ["deja", "test", "suite", "--junit", "suite/scripts/login.js"];
    let (code, out) = run_deja(&ws, &factory, &argv).await;
    assert_eq!(code, 2, "{}{}", out.stdout, out.stderr);
    assert!(typed(&factory).is_empty());
    assert_eq!(
        fs::read_to_string(ws.path.join("suite/scripts/login.js")).unwrap(),
        login
    );
}

#[tokio::test]
async fn regression_deja122_discovery_errors_are_redacted() {
    let ws = TempWs::new("deja122-discovery");
    write_suite_config(
        &ws,
        json!({"redact": ["acme-launch"], "env": {"API_TOKEN": "tok-8842-xyz"}}),
    );
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    for json_flag in [&["--json"][..], &[]] {
        for suite in ["acme-launch/suite", "tok-8842-xyz/suite"] {
            let argv = [&["deja", "test", suite], json_flag].concat();
            let (code, out) = run_deja(&ws, &factory, &argv).await;
            assert_eq!(code, 2, "{out:?}");
            let text = format!("{}{}", out.stdout, out.stderr);
            assert!(text.contains("/suite"), "the error names the path: {text}");
            assert!(
                !text.contains("acme-launch") && !text.contains("tok-8842"),
                "{text}"
            );
        }
    }
}

/// A quoted name with spaces and a comment after it cannot be found by looking at the text.
#[tokio::test]
async fn test_keeps_media_of_a_malformed_flow_when_no_flow_matches() {
    let ws = TempWs::new("suite-malformed-media");
    write_suite_flow(&ws, "suite/a.yaml", "tags: [core]\n", "a");
    ws.write(
        "suite/wip.yaml",
        &format!(
            "appId: {TEST_APP_ID}\ntags: [wip]\n---\n- addMedia:\n    - \"my photo.png\" # the avatar\n- tapOn: [unclosed\n"
        ),
    );
    ws.write("suite/my photo.png", "png bytes");
    let photo = || fs::read_to_string(ws.path.join("suite/my photo.png")).unwrap();
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let no_match = ["deja", "test", "suite", "--include-tags", "nope", "--json"];
    let error_code = |out: &deja_cli::output::CapturedOutput| {
        let error: Value = serde_json::from_str(&out.stdout).unwrap();
        error["error"]["code"].as_str().unwrap().to_string()
    };

    write_suite_config(&ws, json!({}));
    let (code, out) = run_deja(&ws, &factory, &no_match).await;
    assert_eq!((code, &*error_code(&out)), (2, "NO_MATCHING_FLOWS"));

    write_suite_config(&ws, json!({"junit": "suite/my photo.png"}));
    let (code, out) = run_deja(&ws, &factory, &no_match).await;
    assert_eq!((code, &*error_code(&out)), (2, "OUTPUT_PATH_REFUSED"));
    assert_eq!(photo(), "png bytes");

    write_suite_config(&ws, json!({}));
    for flag in ["--junit", "--report", "--markdown-summary"] {
        let argv: Vec<&str> = no_match
            .into_iter()
            .chain([flag, "suite/my photo.png"])
            .collect();
        let (code, out) = run_deja(&ws, &factory, &argv).await;
        assert_eq!((code, &*error_code(&out)), (2, "OUTPUT_PATH_REFUSED"));
        assert_eq!(photo(), "png bytes", "{flag}");
    }
}

/// A header is resolved in the scope around the flow, so `API_TOKEN` gets the outer `SUFFIX` even
/// though the same header sets another one.
#[tokio::test]
async fn test_redacts_a_secret_made_from_a_variable_its_header_shadows() {
    const OUTER: &str = "outer-1a2b3c4d5e";
    let ws = TempWs::new("suite-shadowed-secret");
    write_suite_config(&ws, json!({}));
    ws.write(
        "suite/config.yaml",
        "onFlowStart:\n  - runFlow:\n      file: shared/start.yaml\n      env:\n        SUFFIX: outer-1a2b3c4d5e\n",
    );
    write_suite_flow(&ws, "suite/a.yaml", "", "a");
    let hook = |step: &str| {
        ws.write(
            "suite/shared/start.yaml",
            &format!(
                "appId: {TEST_APP_ID}\nenv:\n  API_TOKEN: \"${{SUFFIX}}\"\n  SUFFIX: inner\n---\n- inputText: hook\n- {step}\n"
            ),
        );
    };
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let argv = [
        "deja",
        "test",
        "suite",
        "--step-timeout",
        "1",
        "--report",
        "report.json",
        "--junit",
        "junit.xml",
        "--markdown-summary",
        "summary.md",
    ];
    let assert_hidden = |out: &deja_cli::output::CapturedOutput, files: &[&str]| {
        let files = files
            .iter()
            .map(|file| fs::read_to_string(ws.path.join(file)).unwrap());
        for text in files.chain([out.stdout.clone(), out.stderr.clone()]) {
            assert!(!text.contains(OUTER), "{text}");
        }
    };

    hook("assertVisible: \"Token ${API_TOKEN} ${SUFFIX}\"");
    let (code, out) = run_deja(&ws, &factory, &argv).await;
    assert_eq!(code, 1, "{}{}", out.stdout, out.stderr);
    let summary = fs::read_to_string(ws.path.join("summary.md")).unwrap();
    assert!(summary.contains("Token <"), "{summary}");
    assert!(summary.contains("> inner"), "{summary}");
    assert_hidden(&out, &["report.json", "junit.xml", "summary.md"]);

    hook("launchApp: \"com.example.${API_TOKEN}\"");
    let (code, out) = run_deja(&ws, &factory, &argv).await;
    assert_eq!(code, 2, "{}{}", out.stdout, out.stderr);
    assert!(out.stderr.contains("com.example.<"), "{}", out.stderr);
    assert_hidden(&out, &["junit.xml", "summary.md"]);
}

/// Two flows set `API_TOKEN` to different values, and one value starts with the other.
#[tokio::test]
async fn test_redacts_a_secret_that_starts_with_another_one() {
    let ws = TempWs::new("suite-prefix-secret");
    write_suite_config(&ws, json!({}));
    write_suite_flow(
        &ws,
        "suite/a.yaml",
        "env:\n  API_TOKEN: tok_abcd\n",
        "a ${API_TOKEN}",
    );
    ws.write(
        "suite/b.yaml",
        &format!(
            "appId: {TEST_APP_ID}\nenv:\n  API_TOKEN: tok_abcd_longer_suffix\n---\n- assertVisible: \"Token ${{API_TOKEN}}\"\n"
        ),
    );
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let argv = [
        "deja",
        "test",
        "suite",
        "--step-timeout",
        "1",
        "--report",
        "report.json",
        "--junit",
        "junit.xml",
        "--markdown-summary",
        "summary.md",
    ];
    let (code, out) = run_deja(&ws, &factory, &argv).await;
    assert_eq!(code, 1, "{}{}", out.stdout, out.stderr);
    let files = ["report.json", "junit.xml", "summary.md"]
        .map(|file| fs::read_to_string(ws.path.join(file)).unwrap());
    assert!(files[2].contains("Token <"), "{}", files[2]);
    for text in files.iter().chain([&out.stdout, &out.stderr]) {
        assert!(!text.contains("tok_abcd"), "{text}");
        assert!(!text.contains("longer_suffix"), "{text}");
    }
}

/// The error for a missing file quotes its path, which can hold a secret that redaction does not know.
#[tokio::test]
async fn test_output_refusal_does_not_quote_why_a_flow_could_not_be_read() {
    const CREDENTIAL: &str = "cred-9f8e7d6c5b";
    let ws = TempWs::new("suite-refusal-secret");
    write_suite_config(&ws, json!({}));
    write_suite_flow(&ws, "suite/a.yaml", "tags: [core]\n", "a");
    ws.write(
        "suite/wip.yaml",
        &format!(
            "appId: {TEST_APP_ID}\ntags: [wip]\n---\n- addMedia:\n    - \"fixtures/{CREDENTIAL}.png\"\n"
        ),
    );
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let plain = [
        "deja",
        "test",
        "suite",
        "--exclude-tags",
        "wip",
        "--report",
        "suite/report.json",
    ];
    let json = [&plain[..], &["--json"]].concat();
    for argv in [&plain[..], &json] {
        let (code, out) = run_deja(&ws, &factory, argv).await;
        let text = format!("{}{}", out.stdout, out.stderr);
        assert_eq!(code, 2, "{text}");
        let has_code = text.contains("OUTPUT_PATH_REFUSED");
        assert_eq!(has_code, argv.contains(&"--json"), "{text}");
        assert!(text.contains("refusing to write --report"), "{text}");
        assert!(text.contains("suite/wip.yaml"), "{text}");
        assert!(text.contains("could not enumerate flow inputs"), "{text}");
        assert!(!text.contains(CREDENTIAL), "{text}");
        assert!(!ws.path.join("suite/report.json").exists());
    }
    assert_eq!(factory.total_create_calls(), 0);
}

#[tokio::test]
async fn run_with_env_overrides_never_counts_for_the_gate() {
    let ws = TempWs::new("run-env-gate");
    write_suite_config(
        &ws,
        json!({"manifest": "deja.walks.json", "env": {"WHO": "default"}, "timeoutMs": 2000}),
    );
    write_suite_flow(&ws, "flows/a.yaml", "", "a ${WHO}");
    seed_manifest_walk(
        &ws,
        &[(
            "goal a",
            TEST_APP_ID,
            "ios",
            "maestro-ios/v1",
            "flows/a.yaml",
        )],
    );
    ws.write("goals.txt", "goal a\n");
    let manifest = || fs::read_to_string(ws.path.join("deja.walks.json")).unwrap();
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let gate = ["deja", "gate", "--goals", "goals.txt"];
    let single = ["deja", "run", "goal a"];
    let all = ["deja", "run", "--all"];
    let with = |base: &[&'static str], extra: &[&'static str]| -> Vec<&'static str> {
        base.iter().chain(extra).copied().collect()
    };

    // The flow changed since it was recorded, so a plain `--verify` would update the manifest.
    write_suite_flow(&ws, "flows/a.yaml", "", "a  ${WHO}");
    let before = manifest();
    for base in [&single[..], &all[..]] {
        let argv = with(base, &["--verify", "-e", "WHO=cli"]);
        let (code, out) = run_deja(&ws, &factory, &argv).await;
        assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
        assert_eq!(typed(&factory), ["a  cli"]);
        assert!(
            out.stderr.contains("does not count for `deja gate`"),
            "{}",
            out.stderr
        );
        assert_eq!(manifest(), before, "{argv:?}");
        let (code, out) = run_deja(&ws, &factory, &gate).await;
        assert_eq!(code, 10, "{argv:?}: {}{}", out.stdout, out.stderr);
    }

    // The default values do count, and an override that fails takes nothing back.
    let (code, out) = run_deja(&ws, &factory, &with(&single, &["--verify"])).await;
    assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
    assert_ne!(manifest(), before);
    assert_eq!(run_deja(&ws, &factory, &gate).await.0, 0);
    factory.add_failing_goal("a  broken");
    for base in [&single[..], &all[..]] {
        let (code, _) = run_deja(&ws, &factory, &with(base, &["-e", "WHO=broken"])).await;
        assert_eq!(code, 1);
        assert_eq!(run_deja(&ws, &factory, &gate).await.0, 0, "{base:?}");
    }

    // The other way round: a default failure is not covered up by a passing override.
    factory.add_failing_goal("a  default");
    assert_eq!(run_deja(&ws, &factory, &single).await.0, 1);
    for base in [&single[..], &all[..]] {
        let argv = with(base, &["--verify", "-e", "WHO=cli"]);
        assert_eq!(run_deja(&ws, &factory, &argv).await.0, 0);
        assert_eq!(run_deja(&ws, &factory, &gate).await.0, 10, "{base:?}");
    }
}

#[tokio::test]
async fn a_filtered_out_flow_may_have_invalid_commands() {
    let ws = TempWs::new("broken-wip");
    write_suite_config(&ws, json!({"manifest": "deja.walks.json"}));
    write_suite_flow(&ws, "flows/a.yaml", "tags: [smoke]\n", "a");
    write_suite_flow(&ws, "flows/wip.yaml", "tags: [wip]\n", "wip");
    let entry = |goal, flow| (goal, TEST_APP_ID, "ios", "maestro-ios/v1", flow);
    seed_manifest_walk(
        &ws,
        &[
            entry("goal a", "flows/a.yaml"),
            entry("goal wip", "flows/wip.yaml"),
        ],
    );
    ws.write(
        "flows/wip.yaml",
        &format!("appId: {TEST_APP_ID}\ntags: [wip]\n---\n- tapOn: [unclosed\n"),
    );
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    for argv in [
        &["deja", "test", "flows", "--include-tags", "smoke"][..],
        &[
            "deja",
            "run",
            "--all",
            "--verify",
            "--include-tags",
            "smoke",
        ],
    ] {
        let (code, out) = run_deja(&ws, &factory, argv).await;
        assert_eq!(code, 0, "{argv:?}: {}{}", out.stdout, out.stderr);
        assert_eq!(typed(&factory), ["a"], "{argv:?}");
    }
}

#[cfg(unix)]
#[tokio::test]
async fn test_does_not_open_directories_no_pattern_matches() {
    use std::os::unix::fs::PermissionsExt;

    let ws = TempWs::new("suite-unreadable-sibling");
    write_suite_config(&ws, json!({}));
    ws.write("suite/config.yaml", "flows: ['smoke/*.yaml']\n");
    write_suite_flow(&ws, "suite/smoke/a.yaml", "", "a");
    write_suite_flow(&ws, "suite/private/b.yaml", "", "b");
    let private = ws.path.join("suite/private");
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));

    fs::set_permissions(&private, fs::Permissions::from_mode(0o000)).unwrap();
    let (code, out) = run_deja(&ws, &factory, &["deja", "test", "suite"]).await;
    fs::set_permissions(&private, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
    assert_eq!(typed(&factory), ["a"]);
}

#[tokio::test]
async fn deja112_repeated_timeouts_are_failed_not_flaky() {
    let ws = TempWs::new("deja112");
    write_diagnostics_ws(
        &ws,
        "appId: dev.deja.test.app\n---\n- launchApp\n- extendedWaitUntil:\n    visible:\n      id: first\n    timeout: 40\n- tapOn:\n    id: buy_btn\n- extendedWaitUntil:\n    visible:\n      id: last\n    timeout: 40\n",
    );
    ws.write("goals.txt", "checkout\n");

    let tree = |ids: &[&str]| {
        let nodes = ids.iter().map(|id| node_with_label(id, id)).collect();
        hierarchy_with_nodes(TEST_APP_ID, nodes)
    };
    let pass = tree(&["first", "buy_btn", "last"]);
    let first_timeout = tree(&["other"]);
    let last_timeout = tree(&["first", "buy_btn"]);
    let selector_miss = tree(&["first"]);

    // One tree per launch; the last one stays.
    let queue = Arc::new(Mutex::new(VecDeque::new()));
    let mut driver = MockDriver::new(vec![pass.clone()]);
    let (script, launches) = (driver.hierarchies.clone(), queue.clone());
    driver = driver.with_on_launch(Arc::new(move |_| {
        if let Some(tree) = launches.lock().unwrap().pop_front() {
            *script.lock().unwrap() = vec![tree];
        }
    }));

    let remember = [
        "deja",
        "remember",
        "checkout",
        "--flow",
        "flows/checkout.yaml",
        "--json",
    ];
    let single = ["deja", "run", "checkout", "--rerun-failed", "--json"];
    let batch = [
        "deja",
        "run",
        "--goals",
        "goals.txt",
        "--rerun-failed",
        "--json",
    ];
    for (attempts, categories, outcome, exit) in [
        (
            [&first_timeout, &last_timeout],
            ["timeout", "timeout"],
            "failed",
            1,
        ),
        (
            [&last_timeout, &first_timeout],
            ["timeout", "timeout"],
            "failed",
            1,
        ),
        (
            [&first_timeout, &selector_miss],
            ["timeout", "selector"],
            "flaky",
            7,
        ),
        ([&first_timeout, &pass], ["timeout", ""], "flaky", 7),
        ([&selector_miss, &pass], ["selector", ""], "flaky", 7),
    ] {
        for args in [&single[..], &batch[..]] {
            // A failed run is not replayed again, so each case starts from a fresh pass.
            *queue.lock().unwrap() = VecDeque::from([pass.clone()]);
            let (code, out) = run_with(&ws, &driver, &remember).await;
            assert_eq!(code, 0, "{out:?}");
            *queue.lock().unwrap() = attempts.into_iter().cloned().collect();
            let (code, out) = run_with(&ws, &driver, args).await;
            assert_eq!(code, exit, "{categories:?} {out:?}");
            let json: Value = serde_json::from_str(&out.stdout).unwrap();
            let report = if args == batch {
                &json["goals"][0]["report"]
            } else {
                &json
            };
            assert_eq!(report["outcome"], outcome, "{categories:?} {json}");
            let seen: Vec<&str> = report["attempts"]
                .as_array()
                .unwrap_or_else(|| panic!("no attempts: {json}"))
                .iter()
                .map(|a| a["failure"]["category"].as_str().unwrap_or(""))
                .collect();
            assert_eq!(seen, categories, "{json}");
        }
    }
}

const MESSAGES: &str = "com.apple.MobileSMS";

fn write_messages_flow(ws: &TempWs) {
    ws.write(
        "sms/open.yaml",
        &format!(
            "appId: {MESSAGES}\n---\n- launchApp\n- inputText: sms\n- assertVisible: Done\n- takeScreenshot: 01-home\n"
        ),
    );
}

#[tokio::test]
async fn test_drives_an_installed_app_without_a_build() {
    let ws = TempWs::new("installed-app");
    write_messages_flow(&ws);
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let flag = [
        "deja",
        "test",
        "sms",
        "--installed-app",
        "--app-id",
        MESSAGES,
        "--checkpoints",
        "--json",
    ];
    let implicit = ["deja", "test", "sms", "--app-id", MESSAGES, "--json"];

    // The config is for another app: its build is ignored, even when it is not there.
    write_suite_config(&ws, json!({}));
    let project = fs::read_to_string(ws.path.join("deja.config.json")).unwrap();
    let no_build = json!({"platform": "ios", "appId": TEST_APP_ID, "device": TEST_UDID});
    for (config, argv) in [
        (project.clone(), &flag[..]),
        (project.replace("App.bin", "Gone.app"), &flag),
        (no_build.to_string(), &flag),
        (no_build.to_string(), &implicit),
    ] {
        ws.write("deja.config.json", &config);
        let (code, out) = run_deja(&ws, &factory, argv).await;
        assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
        assert_eq!(typed(&factory), ["sms"]);
        assert!(
            out.stderr.contains("driving the installed app"),
            "{}",
            out.stderr
        );
        assert!(!out.stderr.contains("deja warning"), "{}", out.stderr);
        assert_eq!(
            out.stderr.contains("checkpoints need a build fingerprint"),
            argv.contains(&"--checkpoints")
        );
        let report: Value = serde_json::from_str(&out.stdout).unwrap();
        assert_eq!(report["buildFingerprint"], "installed-app");
        assert!(out.stdout.contains("/01-home.png\""), "{}", out.stdout);

        let ctx = factory.created_with.lock().unwrap().pop().unwrap();
        assert!(ctx.installed_app);
        assert_eq!(ctx.app_id, MESSAGES);
        assert!(ctx.build_path.as_os_str().is_empty());
        assert!(ctx.expected_build_fingerprint.is_none());
    }

    // The runs count in `deja stats`, but nothing was remembered.
    let argv = ["deja", "stats", "--json"];
    ws.write(
        "deja.config.json",
        &no_build.to_string().replace(TEST_APP_ID, MESSAGES),
    );
    let (code, out) = run_deja(&ws, &factory, &argv).await;
    assert_eq!(code, 0, "{}", out.stderr);
    assert!(out.stdout.contains("sms/open.yaml"), "{}", out.stdout);
    let (_, out) = run_deja(&ws, &factory, &["deja", "list", "--json"]).await;
    assert!(!out.stdout.contains("open.yaml"), "{}", out.stdout);

    // Without the flag, the configured build is still what runs.
    ws.write("deja.config.json", &project);
    write_suite_flow(&ws, "suite/a.yaml", "", "a");
    let (code, out) = run_deja(&ws, &factory, &["deja", "test", "suite"]).await;
    assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
    let ctx = factory.created_with.lock().unwrap().pop().unwrap();
    assert!(!ctx.installed_app);
    assert!(ctx.build_path.ends_with("build/App.bin"));
    assert_eq!(ctx.expected_build_fingerprint.map(|fp| fp.len()), Some(64));

    let bad_id = [
        "deja",
        "test",
        "sms",
        "--installed-app",
        "--app-id",
        "Messages",
    ];
    let (code, out) = run_deja(&ws, &factory, &bad_id).await;
    assert_eq!(code, 2);
    assert!(out.stderr.contains("bundle identifier"), "{}", out.stderr);
}

#[tokio::test]
async fn build_bound_commands_never_run_an_installed_app() {
    let ws = TempWs::new("installed-app-refused");
    write_messages_flow(&ws);
    ws.write("goals.txt", "open messages\n");
    let config = json!({"platform": "ios", "appId": MESSAGES, "device": TEST_UDID});
    ws.write("deja.config.json", &config.to_string());
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));

    for args in [
        &["remember", "open messages", "--flow", "sms/open.yaml"][..],
        &["run", "open messages"],
        &["run", "--goals", "goals.txt"],
        &["gate", "--goals", "goals.txt"],
    ] {
        let argv: Vec<&str> = ["deja"].iter().chain(args).copied().collect();
        let (code, out) = run_deja(&ws, &factory, &argv).await;
        assert!(matches!(code, 2 | 11), "{args:?}: {code} {}", out.stderr);
        assert!(
            format!("{}{}", out.stdout, out.stderr).contains("`buildPath`"),
            "{args:?}: {}",
            out.stderr
        );

        let out = deja_bin()
            .args(args)
            .arg("--installed-app")
            .current_dir(&ws.path)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("unexpected argument"), "{args:?}: {stderr}");
    }
    assert_eq!(factory.total_create_calls(), 0);

    // A build of another app is refused by every command that uses the build.
    let plist = format!(
        "<plist version=\"1.0\"><dict><key>CFBundleIdentifier</key><string>{TEST_APP_ID}</string></dict></plist>"
    );
    ws.write("build/Other.app/Info.plist", &plist);
    let mut config = config;
    config["buildPath"] = "build/Other.app".into();
    ws.write("deja.config.json", &config.to_string());
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")).with_real_ios_staging());
    let (code, out) = run_deja(&ws, &factory, &["deja", "test", "sms"]).await;
    assert_eq!(code, 2, "{}", out.stdout);
    assert!(out.stderr.contains(TEST_APP_ID), "{}", out.stderr);

    let driver = MockDriver::new(vec![]);
    let factory: Arc<dyn DriverFactory> =
        Arc::new(MockFactory::new(Some("ios-27.2"), driver).with_ios_stage_verification());
    let (deps, captured) = make_deps(
        &ws.path,
        factory,
        default_probes(),
        CancellationToken::new(),
    );
    let argv = [
        "deja",
        "remember",
        "open messages",
        "--flow",
        "sms/open.yaml",
    ];
    let code = run_cli_from_args(argv.map(String::from).to_vec(), &deps).await;
    let out = captured.lock().unwrap().clone();
    assert_eq!(code, 2, "{}{}", out.stdout, out.stderr);
    assert!(out.stderr.contains(TEST_APP_ID), "{}", out.stderr);
}

#[cfg(unix)]
#[tokio::test]
async fn real_factory_checks_an_installed_app_and_never_installs() {
    let ws = TempWs::new("installed-app-factory");
    let log = ws.path.join("calls.log");
    let xcrun = ws.write(
        "bin/xcrun",
        &format!(
            "#!/bin/sh\necho \"$2 $4\" >> '{}'\n[ \"$4\" = {MESSAGES} ] && echo 'ApplicationType = System;' && exit 0\necho 'Application not found' >&2\nexit 3\n",
            log.display()
        ),
    );
    make_executable(&xcrun);
    let path = ws.path.join("bin").display().to_string();
    let ctx = DriverContext {
        platform: "ios".to_string(),
        device: TEST_UDID.to_string(),
        app_id: MESSAGES.to_string(),
        build_path: PathBuf::new(),
        installed_app: true,
        expected_build_fingerprint: None,
        workspace_root: ws.path.clone(),
        disable_animations: true,
        crash_report_grace_ms: 0,
        crash_report_dir: None,
        deja_home: None,
        headless: None,
        screen_size: None,
        timeout_ms: 5_000,
        env: BTreeMap::from([("PATH".to_string(), path)]),
        staged_build: None,
        resolved_runtime: None,
        remote: None,
    };
    let cancel = CancellationToken::new();
    let factory = RealDriverFactory;
    // The daemon gets the same context and must not look for a build either.
    let wire = deja_cli::daemon::protocol::WireDriverContext::from_driver_context(&ctx);
    let json = serde_json::to_string(&wire).unwrap();
    let wire: deja_cli::daemon::protocol::WireDriverContext = serde_json::from_str(&json).unwrap();
    for ctx in [&ctx, &wire.into_driver_context()] {
        assert!(ctx.installed_app);
        factory.validate_warm_context(ctx).unwrap();
        let staged = factory.prepare_batch_build(ctx, &cancel).await.unwrap();
        assert!(staged.is_none());
        factory.install_app(ctx, &cancel).await.unwrap();
    }

    let mut missing = ctx.clone();
    missing.app_id = "dev.deja.none".to_string();
    let err = factory.install_app(&missing, &cancel).await.unwrap_err();
    assert_eq!(err.exit_code(), 2);
    assert!(err.to_string().contains("is not installed"), "{err}");
    let calls = fs::read_to_string(&log).unwrap();
    assert_eq!(
        calls.lines().collect::<Vec<_>>(),
        [
            "appinfo com.apple.MobileSMS",
            "appinfo com.apple.MobileSMS",
            "appinfo dev.deja.none"
        ]
    );

    // A caller that expects a build, or another platform, is refused.
    let mut expects_build = ctx.clone();
    expects_build.expected_build_fingerprint = Some("a".repeat(64));
    let mut web = ctx.clone();
    web.platform = "web".to_string();
    let mut normal = ctx;
    normal.installed_app = false;
    for bad in [expects_build, web, normal] {
        let err = factory.validate_warm_context(&bad).unwrap_err();
        assert_eq!(err.exit_code(), 2);
    }
}

#[tokio::test]
async fn test_installed_app_redacts_the_app_id_and_ignores_an_invalid_build_path() {
    let ws = TempWs::new("installed-app-redact");
    let app_id = "dev.codename-falcon.app";
    write_suite_config(
        &ws,
        json!({"appId": app_id, "buildPath": "", "redact": ["codename-falcon"]}),
    );
    ws.write(
        "suite/a.yaml",
        &format!("appId: {app_id}\n---\n- launchApp\n- inputText: a\n"),
    );
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let base = ["deja", "test", "suite", "--installed-app"];

    let (code, out) = run_deja(&ws, &factory, &base).await;
    assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
    assert_eq!(typed(&factory), ["a"]);
    assert!(
        out.stderr.contains("driving the installed app dev."),
        "{}",
        out.stderr
    );
    let ctx = factory.created_with.lock().unwrap().pop().unwrap();
    assert_eq!(ctx.app_id, app_id);
    let printed = format!("{}{}", out.stdout, out.stderr);
    assert!(!printed.contains("codename-falcon"), "{printed}");

    // The error for an invalid id quotes the id.
    let argv: Vec<&str> = base
        .into_iter()
        .chain(["--app-id", "codename-falcon"])
        .collect();
    let (code, out) = run_deja(&ws, &factory, &argv).await;
    assert_eq!(code, 2);
    assert!(out.stderr.contains("bundle identifier"), "{}", out.stderr);
    let printed = format!("{}{}", out.stdout, out.stderr);
    assert!(!printed.contains("codename-falcon"), "{printed}");

    // Without the flag, the invalid `buildPath` is refused.
    let (code, out) = run_deja(&ws, &factory, &["deja", "test", "suite"]).await;
    assert_eq!(code, 2);
    assert!(out.stderr.contains("non-empty string"), "{}", out.stderr);
}

// ===========================================================================
// DEJA-80: Affected-flow closure selection (`--changed-from <git-ref>`)
// ===========================================================================

fn git_cmd_in(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .current_dir(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_COMMON_DIR")
        .args(["-c", "user.name=Deja Test"])
        .args(["-c", "user.email=test@deja.run"])
        .args(["-c", "commit.gpgsign=false"])
        .args(["-c", "tag.gpgsign=false"])
        .args(args)
        .output()
        .unwrap_or_else(|err| panic!("failed to run git {args:?}: {err}"));
    assert!(
        output.status.success(),
        "git {args:?} failed in {}: stdout={}, stderr={}",
        dir.display(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

fn init_git_repo_and_commit_all(dir: &Path, message: &str) -> String {
    git_cmd_in(dir, &["init", "-q"]);
    git_cmd_in(dir, &["add", "-A"]);
    git_cmd_in(dir, &["commit", "-q", "-m", message]);
    git_cmd_in(dir, &["rev-parse", "HEAD"])
}

fn commit_all(dir: &Path, message: &str) -> String {
    git_cmd_in(dir, &["add", "-A"]);
    git_cmd_in(dir, &["commit", "-q", "-m", message]);
    git_cmd_in(dir, &["rev-parse", "HEAD"])
}

fn write_deja80_config(ws_dir: &Path, affected_sources: Option<Value>) {
    let mut cfg = json!({
        "workspaceRoot": ".",
        "platform": "ios",
        "appId": TEST_APP_ID,
        "adapter": "maestro-ios/v1",
        "buildPath": "build/App.bin",
        "device": TEST_UDID,
        "manifest": "deja.walks.json",
        "staleBuild": "replay-last-verified"
    });
    if let Some(sources) = affected_sources {
        cfg["affectedSources"] = sources;
    }
    fs::write(
        ws_dir.join("deja.config.json"),
        serde_json::to_string_pretty(&cfg).unwrap(),
    )
    .unwrap();
}

fn seed_manifest_at_dir(dir: &Path, entries: &[(&str, &str)]) {
    let mut walks = Vec::new();
    for &(goal, flow_rel) in entries {
        let abs = dir.join(flow_rel);
        let closure = collect_flow_closure(dir, &abs).unwrap();
        let assert_sha = assertions_sha256(&closure).unwrap();
        walks.push(json!({
            "goal": goal,
            "appId": TEST_APP_ID,
            "platform": "ios",
            "adapter": "maestro-ios/v1",
            "flow": flow_rel,
            "closureSha256": closure.sha256,
            "assertionsSha256": assert_sha,
        }));
    }
    let manifest = json!({
        "manifestVersion": 1,
        "hashVersion": 1,
        "walks": walks,
    });
    fs::write(
        dir.join("deja.walks.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
}

/// The line has exactly the fields that the v1 regex in `docs/REFERENCE.md` accepts, in that order.
fn assert_documented_summary(line: &str, goal: &str) {
    let fields = line
        .strip_prefix("deja-summary v=1 ")
        .unwrap_or_else(|| panic!("not a summary: {line}"));
    let (keys, values): (Vec<_>, Vec<_>) = fields
        .split(' ')
        .map(|field| field.split_once('=').expect("key=value"))
        .unzip();
    let documented = "outcome cache fingerprint engine model_calls failure goal";
    assert_eq!(keys.join(" "), documented, "{line}");
    assert_eq!(values[6], goal, "{line}");
}

#[tokio::test]
async fn deja80_direct_flow_edit_committed_staged_unstaged_and_summary_grammar() {
    let ws = TempWs::new("deja80-direct-edit");
    ws.write_build("build/App.bin", b"build-v1");
    write_tagged_flow(&ws, "flows/login.yaml", "login");
    write_tagged_flow(&ws, "flows/checkout.yaml", "checkout");
    seed_manifest_at_dir(
        &ws.path,
        &[
            ("login", "flows/login.yaml"),
            ("checkout", "flows/checkout.yaml"),
        ],
    );
    write_deja80_config(&ws.path, None);
    let base_sha = init_git_repo_and_commit_all(&ws.path, "base");

    // 1a. Committed direct edit to `flows/login.yaml` (preserving assertions so `--verify` passes).
    ws.write(
        "flows/login.yaml",
        &format!(
            "# committed tweak\nappId: {TEST_APP_ID}\n---\n- launchApp\n- inputText: \"login\"\n- tapOn:\n    id: done\n- assertVisible: Done\n"
        ),
    );
    commit_all(&ws.path, "edit login flow");
    // Reset `deja.walks.json`? It wasn't edited, so only `flows/login.yaml` changed!

    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let (deps, cap) = make_deps(
        &ws.path,
        factory.clone(),
        default_probes(),
        CancellationToken::new(),
    );
    let code = run_cli_from_args(
        [
            "deja",
            "run",
            "--all",
            "--verify",
            "--changed-from",
            &base_sha,
            "--json",
            "--summary",
        ],
        &deps,
    )
    .await;
    assert_eq!(code, 0, "stderr: {}", cap.lock().unwrap().stderr);
    let out = cap.lock().unwrap().clone();
    let parsed: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(parsed["passed"], true);
    assert_eq!(parsed["counts"]["total"], 1);
    assert_eq!(parsed["counts"]["passed"], 1);
    assert_eq!(parsed["counts"]["skippedBySelection"], 1);
    assert_eq!(parsed["selection"]["baseRef"], base_sha);
    assert_eq!(parsed["selection"]["fallbackAll"], false);
    assert_eq!(parsed["selection"]["selectedCount"], 1);
    assert_eq!(parsed["selection"]["skippedCount"], 1);
    assert_eq!(parsed["selection"]["skippedGoals"], json!(["checkout"]));
    assert_eq!(parsed["goals"].as_array().unwrap().len(), 1);
    assert_eq!(parsed["goals"][0]["goal"], "login");
    assert_eq!(parsed["goals"][0]["selectionReason"], "changed-closure");
    assert_eq!(
        parsed["goals"][0]["report"]["selectionReason"],
        "changed-closure"
    );

    // `--summary` in `--json` mode emits to stderr, in the documented v1 grammar without `selection=`.
    let summary_lines: Vec<&str> = out
        .stderr
        .lines()
        .filter(|l| l.starts_with("deja-summary v=1 "))
        .collect();
    assert_eq!(summary_lines.len(), 1, "stderr: {}", out.stderr);
    assert_documented_summary(summary_lines[0], "login");

    // Persisted per-goal report preserves `selectionReason` when inspected with `deja inspect --summary`.
    let saved_rel = parsed["goals"][0]["reportPath"].as_str().unwrap();
    let (insp_deps, insp_cap) = make_deps(
        &ws.path,
        factory.clone(),
        default_probes(),
        CancellationToken::new(),
    );
    let insp_code =
        run_cli_from_args(["deja", "inspect", saved_rel, "--summary"], &insp_deps).await;
    assert_eq!(insp_code, 0);
    let insp_stdout = insp_cap.lock().unwrap().stdout.clone();
    assert_documented_summary(insp_stdout.trim_end().lines().last().unwrap(), "login");

    // Commit the manifest update from `--verify` so HEAD is a clean new base for staged/unstaged checks.
    let clean_base = commit_all(&ws.path, "sync manifest after verify");

    // 1b. Staged edit to `flows/checkout.yaml` (`git add` without commit).
    ws.write(
        "flows/checkout.yaml",
        &format!(
            "# staged tweak\nappId: {TEST_APP_ID}\n---\n- launchApp\n- inputText: \"checkout\"\n- tapOn:\n    id: done\n- assertVisible: Done\n"
        ),
    );
    git_cmd_in(&ws.path, &["add", "flows/checkout.yaml"]);

    let factory_staged = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let (deps_s, cap_s) = make_deps(
        &ws.path,
        factory_staged.clone(),
        default_probes(),
        CancellationToken::new(),
    );
    let code_s = run_cli_from_args(
        [
            "deja",
            "run",
            "--all",
            "--verify",
            "--changed-from",
            &clean_base,
            "--json",
        ],
        &deps_s,
    )
    .await;
    assert_eq!(code_s, 0);
    let parsed_s: Value = serde_json::from_str(&cap_s.lock().unwrap().stdout).unwrap();
    assert_eq!(parsed_s["goals"].as_array().unwrap().len(), 1);
    assert_eq!(parsed_s["goals"][0]["goal"], "checkout");
    assert_eq!(parsed_s["goals"][0]["selectionReason"], "changed-closure");

    let clean_base_2 = commit_all(&ws.path, "commit staged checkout");

    // 1c. Unstaged working-tree edit to `flows/login.yaml` (without `--verify`: selected & refuses `flow-changed`!).
    ws.write(
        "flows/login.yaml",
        &format!(
            "# unstaged edit\nappId: {TEST_APP_ID}\n---\n- launchApp\n- inputText: \"login\"\n- tapOn:\n    id: done\n- assertVisible: Done\n"
        ),
    );
    let factory_unstaged = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let (deps_u, cap_u) = make_deps(
        &ws.path,
        factory_unstaged.clone(),
        default_probes(),
        CancellationToken::new(),
    );
    let code_u = run_cli_from_args(
        [
            "deja",
            "run",
            "--all",
            "--changed-from",
            &clean_base_2,
            "--json",
            "--summary",
        ],
        &deps_u,
    )
    .await;
    assert_eq!(
        code_u, 6,
        "changed flow without --verify must refuse with exit 6"
    );
    let out_u = cap_u.lock().unwrap().clone();
    let parsed_u: Value = serde_json::from_str(&out_u.stdout).unwrap();
    assert_eq!(parsed_u["goals"].as_array().unwrap().len(), 1);
    assert_eq!(parsed_u["goals"][0]["goal"], "login");
    assert_eq!(parsed_u["goals"][0]["outcome"], "flow-changed");
    assert_eq!(parsed_u["goals"][0]["selectionReason"], "changed-closure");
    assert_eq!(
        parsed_u["goals"][0]["report"]["selectionReason"],
        "changed-closure"
    );
    let refused = out_u
        .stderr
        .lines()
        .find(|line| line.contains("outcome=flow-changed"))
        .unwrap_or_else(|| panic!("no summary: {}", out_u.stderr));
    assert_documented_summary(refused, "login");
}

#[tokio::test]
async fn deja80_transitive_runflow_runscript_and_addmedia_closure_selection() {
    let ws = TempWs::new("deja80-transitive");
    ws.write_build("build/App.bin", b"build-v1");
    ws.write(
        "flows/shared/sub.yaml",
        &format!("appId: {TEST_APP_ID}\n---\n- inputText: \"sub\"\n"),
    );
    ws.write("scripts/helper.js", "output.ready = 'yes';\n");
    ws.write_build("media/sample.png", b"\x89PNG\r\n\x1a\nv1");

    ws.write(
        "flows/uses_sub.yaml",
        &format!(
            "appId: {TEST_APP_ID}\n---\n- launchApp\n- runFlow: shared/sub.yaml\n- assertVisible: Done\n"
        ),
    );
    ws.write(
        "flows/uses_script.yaml",
        &format!(
            "appId: {TEST_APP_ID}\n---\n- launchApp\n- runScript: ../scripts/helper.js\n- assertVisible: Done\n"
        ),
    );
    ws.write(
        "flows/uses_media.yaml",
        &format!(
            "appId: {TEST_APP_ID}\n---\n- launchApp\n- addMedia:\n    - ../media/sample.png\n- assertVisible: Done\n"
        ),
    );
    write_tagged_flow(&ws, "flows/unrelated.yaml", "unrelated");

    seed_manifest_at_dir(
        &ws.path,
        &[
            ("subflow goal", "flows/uses_sub.yaml"),
            ("script goal", "flows/uses_script.yaml"),
            ("media goal", "flows/uses_media.yaml"),
            ("unrelated goal", "flows/unrelated.yaml"),
        ],
    );
    write_deja80_config(&ws.path, None);
    let base_sha = init_git_repo_and_commit_all(&ws.path, "base");

    // 2a. Edit transitive `runFlow` subflow.
    ws.write(
        "flows/shared/sub.yaml",
        &format!("# changed sub\nappId: {TEST_APP_ID}\n---\n- inputText: \"sub\"\n"),
    );
    let (deps, cap) = make_deps(
        &ws.path,
        Arc::new(BatchMockFactory::new(Some("ios-27.2"))),
        default_probes(),
        CancellationToken::new(),
    );
    let code = run_cli_from_args(
        [
            "deja",
            "run",
            "--all",
            "--verify",
            "--changed-from",
            &base_sha,
            "--json",
        ],
        &deps,
    )
    .await;
    assert_eq!(code, 0);
    let parsed: Value = serde_json::from_str(&cap.lock().unwrap().stdout).unwrap();
    let goals: Vec<&str> = parsed["goals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g["goal"].as_str().unwrap())
        .collect();
    assert_eq!(goals, vec!["subflow goal"]);
    assert_eq!(parsed["goals"][0]["selectionReason"], "changed-closure");
    assert_eq!(parsed["counts"]["skippedBySelection"], 3);

    // 2b. Edit transitive `runScript` JS file from clean base.
    // Note: Déjà hashes `runScript` content inside `assertionsSha256`, so `--verify` selects ONLY
    // `script goal` (`changed-closure`) and refuses with exit 6 (`assertions-changed`).
    let base2 = commit_all(&ws.path, "sync subflow");
    ws.write("scripts/helper.js", "output.ready = 'updated';\n");
    let (deps2, cap2) = make_deps(
        &ws.path,
        Arc::new(BatchMockFactory::new(Some("ios-27.2"))),
        default_probes(),
        CancellationToken::new(),
    );
    let code2 = run_cli_from_args(
        [
            "deja",
            "run",
            "--all",
            "--verify",
            "--changed-from",
            &base2,
            "--json",
        ],
        &deps2,
    )
    .await;
    assert_eq!(
        code2, 6,
        "runScript edit must select script goal and refuse assertions-changed"
    );
    let parsed2: Value = serde_json::from_str(&cap2.lock().unwrap().stdout).unwrap();
    let goals2: Vec<&str> = parsed2["goals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g["goal"].as_str().unwrap())
        .collect();
    assert_eq!(goals2, vec!["script goal"]);
    assert_eq!(parsed2["goals"][0]["selectionReason"], "changed-closure");
    assert_eq!(parsed2["goals"][0]["outcome"], "assertions-changed");
    assert_eq!(parsed2["counts"]["skippedBySelection"], 3);
    git_cmd_in(&ws.path, &["checkout", "--", "scripts/helper.js"]);

    // 2c. Edit transitive `addMedia` binary file from clean base.
    ws.write_build("media/sample.png", b"\x89PNG\r\n\x1a\nv2-bytes");
    let (deps3, cap3) = make_deps(
        &ws.path,
        Arc::new(BatchMockFactory::new(Some("ios-27.2"))),
        default_probes(),
        CancellationToken::new(),
    );
    let code3 = run_cli_from_args(
        [
            "deja",
            "run",
            "--all",
            "--verify",
            "--changed-from",
            &base2,
            "--json",
        ],
        &deps3,
    )
    .await;
    assert_eq!(code3, 0);
    let parsed3: Value = serde_json::from_str(&cap3.lock().unwrap().stdout).unwrap();
    let goals3: Vec<&str> = parsed3["goals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g["goal"].as_str().unwrap())
        .collect();
    assert_eq!(goals3, vec!["media goal"]);
    assert_eq!(parsed3["goals"][0]["selectionReason"], "changed-closure");
    assert_eq!(parsed3["counts"]["skippedBySelection"], 3);
}

#[tokio::test]
async fn deja80_always_include_goal_name_and_flow_glob_and_precedence() {
    let ws = TempWs::new("deja80-always-include");
    ws.write_build("build/App.bin", b"build-v1");
    write_tagged_flow(&ws, "flows/smoke/boot.yaml", "boot");
    write_tagged_flow(&ws, "flows/login.yaml", "login");
    write_tagged_flow(&ws, "flows/checkout.yaml", "checkout");
    write_tagged_flow(&ws, "flows/profile.yaml", "profile");

    seed_manifest_at_dir(
        &ws.path,
        &[
            ("smoke boot", "flows/smoke/boot.yaml"),
            ("Login Flow", "flows/login.yaml"),
            ("checkout", "flows/checkout.yaml"),
            ("profile", "flows/profile.yaml"),
        ],
    );
    write_deja80_config(&ws.path, None);
    let base_sha = init_git_repo_and_commit_all(&ws.path, "base");

    // Edit `flows/checkout.yaml` AND pass `--always-include` matching `Login Flow` (by name),
    // `flows/smoke/**` (by glob), AND `checkout` (to verify `changed-closure` beats `always-include`).
    ws.write(
        "flows/checkout.yaml",
        &format!(
            "# changed\nappId: {TEST_APP_ID}\n---\n- launchApp\n- inputText: \"checkout\"\n- tapOn:\n    id: done\n- assertVisible: Done\n"
        ),
    );

    let (deps, cap) = make_deps(
        &ws.path,
        Arc::new(BatchMockFactory::new(Some("ios-27.2"))),
        default_probes(),
        CancellationToken::new(),
    );
    let code = run_cli_from_args(
        [
            "deja",
            "run",
            "--all",
            "--verify",
            "--changed-from",
            &base_sha,
            "--always-include",
            "login   flow",
            "--always-include",
            "flows/smoke/**",
            "--always-include",
            "checkout",
            "--json",
            "--summary",
        ],
        &deps,
    )
    .await;
    assert_eq!(code, 0, "stderr: {}", cap.lock().unwrap().stderr);
    let out = cap.lock().unwrap().clone();
    let parsed: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(parsed["counts"]["total"], 3);
    assert_eq!(parsed["counts"]["skippedBySelection"], 1);
    assert_eq!(parsed["selection"]["skippedGoals"], json!(["profile"]));

    let reasons: BTreeMap<String, String> = parsed["goals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| {
            (
                g["goal"].as_str().unwrap().to_string(),
                g["selectionReason"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert_eq!(
        reasons.get("smoke boot").map(String::as_str),
        Some("always-include")
    );
    assert_eq!(
        reasons.get("Login Flow").map(String::as_str),
        Some("always-include")
    );
    assert_eq!(
        reasons.get("checkout").map(String::as_str),
        Some("changed-closure")
    );
    for goal in ["smoke%20boot", "checkout"] {
        let line = out
            .stderr
            .lines()
            .find(|l| l.ends_with(&format!(" goal={goal}")));
        assert_documented_summary(line.unwrap(), goal);
    }
}

#[tokio::test]
async fn deja80_affected_sources_goal_name_flow_glob_and_yaml_tags() {
    let ws = TempWs::new("deja80-affected-sources");
    ws.write_build("build/App.bin", b"build-v1");
    write_tagged_flow(&ws, "flows/auth/signin.yaml", "signin");
    ws.write(
        "flows/billing.yaml",
        &format!(
            "appId: {TEST_APP_ID}\ntags:\n  - payments\n  - critical\n---\n- launchApp\n- inputText: \"billing\"\n- tapOn:\n    id: done\n- assertVisible: Done\n"
        ),
    );
    write_tagged_flow(&ws, "flows/search.yaml", "search");
    write_tagged_flow(&ws, "flows/settings.yaml", "settings");

    seed_manifest_at_dir(
        &ws.path,
        &[
            ("sign in", "flows/auth/signin.yaml"),
            ("billing", "flows/billing.yaml"),
            ("Search Catalog", "flows/search.yaml"),
            ("settings", "flows/settings.yaml"),
        ],
    );
    write_deja80_config(
        &ws.path,
        Some(json!({
            "search catalog": ["src/search/**"],
            "flows/auth/*.yaml": ["src/auth/{oauth,session}.swift"],
            "tag:payments": ["src/billing/**"],
            "critical": ["src/core/ledger.swift"]
        })),
    );
    let base_sha = init_git_repo_and_commit_all(&ws.path, "base");

    // 4a. Trigger via goal name (`search catalog`) + flow glob (`flows/auth/*.yaml`) + `tag:payments`.
    ws.write("src/search/index.swift", "// search change\n");
    ws.write("src/auth/oauth.swift", "// auth change\n");
    ws.write("src/billing/charge.swift", "// billing change\n");

    let (deps, cap) = make_deps(
        &ws.path,
        Arc::new(BatchMockFactory::new(Some("ios-27.2"))),
        default_probes(),
        CancellationToken::new(),
    );
    let code = run_cli_from_args(
        [
            "deja",
            "run",
            "--all",
            "--changed-from",
            &base_sha,
            "--json",
        ],
        &deps,
    )
    .await;
    assert_eq!(code, 0, "stderr: {}", cap.lock().unwrap().stderr);
    let parsed: Value = serde_json::from_str(&cap.lock().unwrap().stdout).unwrap();
    let selected: Vec<&str> = parsed["goals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g["goal"].as_str().unwrap())
        .collect();
    assert_eq!(selected, vec!["sign in", "billing", "Search Catalog"]);
    for g in parsed["goals"].as_array().unwrap() {
        assert_eq!(g["selectionReason"], "changed-closure");
    }
    assert_eq!(parsed["selection"]["skippedGoals"], json!(["settings"]));

    // 4b. Trigger via bare tag name (`critical`) only.
    let base2 = commit_all(&ws.path, "commit prior source edits");
    ws.write("src/core/ledger.swift", "// ledger change\n");
    let (deps2, cap2) = make_deps(
        &ws.path,
        Arc::new(BatchMockFactory::new(Some("ios-27.2"))),
        default_probes(),
        CancellationToken::new(),
    );
    let code2 = run_cli_from_args(
        ["deja", "run", "--all", "--changed-from", &base2, "--json"],
        &deps2,
    )
    .await;
    assert_eq!(code2, 0);
    let parsed2: Value = serde_json::from_str(&cap2.lock().unwrap().stdout).unwrap();
    let selected2: Vec<&str> = parsed2["goals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g["goal"].as_str().unwrap())
        .collect();
    assert_eq!(selected2, vec!["billing"]);
}

#[tokio::test]
async fn deja80_fallback_all_on_glob_and_all_fail_closed_fallbacks() {
    let ws = TempWs::new("deja80-fallbacks");
    ws.write_build("build/App.bin", b"build-v1");
    write_tagged_flow(&ws, "flows/g1.yaml", "g1");
    write_tagged_flow(&ws, "flows/g2.yaml", "g2");
    ws.write(".maestro/config.yaml", "flows:\n  - flows/*\n");
    seed_manifest_at_dir(
        &ws.path,
        &[("g1", "flows/g1.yaml"), ("g2", "flows/g2.yaml")],
    );
    write_deja80_config(&ws.path, None);
    let base_sha = init_git_repo_and_commit_all(&ws.path, "base");

    // 5. `--fallback-all-on` matching changed file -> `fallback-all`.
    ws.write("Package.swift", "// swift deps bumped\n");
    let (deps, cap) = make_deps(
        &ws.path,
        Arc::new(BatchMockFactory::new(Some("ios-27.2"))),
        default_probes(),
        CancellationToken::new(),
    );
    let code = run_cli_from_args(
        [
            "deja",
            "run",
            "--all",
            "--changed-from",
            &base_sha,
            "--fallback-all-on",
            "Package.swift",
            "--json",
            "--summary",
        ],
        &deps,
    )
    .await;
    assert_eq!(code, 0);
    let out = cap.lock().unwrap().clone();
    let parsed: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(parsed["selection"]["fallbackAll"], true);
    assert!(
        parsed["selection"]["fallbackReason"]
            .as_str()
            .unwrap()
            .contains("Package.swift")
    );
    assert_eq!(parsed["counts"]["total"], 2);
    assert_eq!(parsed["counts"]["skippedBySelection"], 0);
    assert_eq!(parsed["goals"][0]["selectionReason"], "fallback-all");
    assert_eq!(parsed["goals"][1]["selectionReason"], "fallback-all");
    assert!(out.stderr.contains(" goal=g1") && out.stderr.contains(" goal=g2"));
    assert!(!out.stderr.contains("selection="), "{}", out.stderr);
    let _ = fs::remove_file(ws.path.join("Package.swift"));

    // 6a. `deja.config.json` edit -> `fallback-all`.
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin",
            "device": TEST_UDID,
            "manifest": "deja.walks.json",
            "staleBuild": "replay-last-verified",
            "timeoutMs": 90000
        })
        .to_string(),
    );
    let (deps_cfg, cap_cfg) = make_deps(
        &ws.path,
        Arc::new(BatchMockFactory::new(Some("ios-27.2"))),
        default_probes(),
        CancellationToken::new(),
    );
    let code_cfg = run_cli_from_args(
        [
            "deja",
            "run",
            "--all",
            "--changed-from",
            &base_sha,
            "--json",
        ],
        &deps_cfg,
    )
    .await;
    assert_eq!(code_cfg, 0);
    let parsed_cfg: Value = serde_json::from_str(&cap_cfg.lock().unwrap().stdout).unwrap();
    assert_eq!(parsed_cfg["selection"]["fallbackAll"], true);
    assert_eq!(parsed_cfg["counts"]["total"], 2);
    git_cmd_in(&ws.path, &["checkout", "--", "deja.config.json"]);

    // 6b. `deja.walks.json` edit -> `fallback-all`.
    let raw_manifest = fs::read_to_string(ws.path.join("deja.walks.json")).unwrap();
    fs::write(ws.path.join("deja.walks.json"), format!("{raw_manifest}\n")).unwrap();
    let (deps_man, cap_man) = make_deps(
        &ws.path,
        Arc::new(BatchMockFactory::new(Some("ios-27.2"))),
        default_probes(),
        CancellationToken::new(),
    );
    let code_man = run_cli_from_args(
        [
            "deja",
            "run",
            "--all",
            "--changed-from",
            &base_sha,
            "--json",
        ],
        &deps_man,
    )
    .await;
    assert_eq!(code_man, 0);
    let parsed_man: Value = serde_json::from_str(&cap_man.lock().unwrap().stdout).unwrap();
    assert_eq!(parsed_man["selection"]["fallbackAll"], true);
    assert_eq!(parsed_man["counts"]["total"], 2);
    git_cmd_in(&ws.path, &["checkout", "--", "deja.walks.json"]);

    // 6c. `.maestro/config.yaml` edit -> `fallback-all`.
    ws.write(".maestro/config.yaml", "flows:\n  - flows/*\n# updated\n");
    let (deps_mc, cap_mc) = make_deps(
        &ws.path,
        Arc::new(BatchMockFactory::new(Some("ios-27.2"))),
        default_probes(),
        CancellationToken::new(),
    );
    let code_mc = run_cli_from_args(
        [
            "deja",
            "run",
            "--all",
            "--changed-from",
            &base_sha,
            "--json",
        ],
        &deps_mc,
    )
    .await;
    assert_eq!(code_mc, 0);
    let parsed_mc: Value = serde_json::from_str(&cap_mc.lock().unwrap().stdout).unwrap();
    assert_eq!(parsed_mc["selection"]["fallbackAll"], true);
    assert_eq!(parsed_mc["counts"]["total"], 2);
    git_cmd_in(&ws.path, &["checkout", "--", ".maestro/config.yaml"]);

    // 6d. Unresolvable `<git-ref>` -> `fallback-all`.
    let (deps_ref, cap_ref) = make_deps(
        &ws.path,
        Arc::new(BatchMockFactory::new(Some("ios-27.2"))),
        default_probes(),
        CancellationToken::new(),
    );
    let code_ref = run_cli_from_args(
        [
            "deja",
            "run",
            "--all",
            "--changed-from",
            "origin/nonexistent-branch",
            "--json",
        ],
        &deps_ref,
    )
    .await;
    assert_eq!(code_ref, 0);
    let parsed_ref: Value = serde_json::from_str(&cap_ref.lock().unwrap().stdout).unwrap();
    assert_eq!(parsed_ref["selection"]["fallbackAll"], true);
    assert_eq!(parsed_ref["counts"]["total"], 2);
    assert_eq!(parsed_ref["goals"][0]["selectionReason"], "fallback-all");

    // 6e. Non-git workspace -> `fallback-all`.
    let non_git = TempWs::new("deja80-non-git");
    non_git.write_build("build/App.bin", b"build-v1");
    write_tagged_flow(&non_git, "flows/g1.yaml", "g1");
    write_tagged_flow(&non_git, "flows/g2.yaml", "g2");
    seed_manifest_at_dir(
        &non_git.path,
        &[("g1", "flows/g1.yaml"), ("g2", "flows/g2.yaml")],
    );
    write_deja80_config(&non_git.path, None);
    let (deps_ng, cap_ng) = make_deps(
        &non_git.path,
        Arc::new(BatchMockFactory::new(Some("ios-27.2"))),
        default_probes(),
        CancellationToken::new(),
    );
    let code_ng = run_cli_from_args(
        ["deja", "run", "--all", "--changed-from", "HEAD~1", "--json"],
        &deps_ng,
    )
    .await;
    assert_eq!(code_ng, 0);
    let parsed_ng: Value = serde_json::from_str(&cap_ng.lock().unwrap().stdout).unwrap();
    assert_eq!(parsed_ng["selection"]["fallbackAll"], true);
    assert_eq!(parsed_ng["counts"]["total"], 2);

    // 6f. Broken flow closure (deleted/missing subflow) -> fail-closed selected with `changed-closure`!
    let broken_ws = TempWs::new("deja80-broken-closure");
    broken_ws.write_build("build/App.bin", b"build-v1");
    broken_ws.write(
        "flows/sub.yaml",
        &format!("appId: {TEST_APP_ID}\n---\n- inputText: \"s\"\n"),
    );
    broken_ws.write(
        "flows/broken.yaml",
        &format!(
            "appId: {TEST_APP_ID}\n---\n- launchApp\n- runFlow: sub.yaml\n- assertVisible: Done\n"
        ),
    );
    write_tagged_flow(&broken_ws, "flows/healthy.yaml", "healthy");
    seed_manifest_at_dir(
        &broken_ws.path,
        &[
            ("broken goal", "flows/broken.yaml"),
            ("healthy goal", "flows/healthy.yaml"),
        ],
    );
    write_deja80_config(&broken_ws.path, None);
    // Delete `flows/sub.yaml` BEFORE the base commit so `git diff` sees 0 changed files,
    // proving broken closure itself fail-closed selects `broken goal` while skipping `healthy goal`!
    fs::remove_file(broken_ws.path.join("flows/sub.yaml")).unwrap();
    let broken_base = init_git_repo_and_commit_all(&broken_ws.path, "base with missing subflow");

    let (deps_br, cap_br) = make_deps(
        &broken_ws.path,
        Arc::new(BatchMockFactory::new(Some("ios-27.2"))),
        default_probes(),
        CancellationToken::new(),
    );
    let code_br = run_cli_from_args(
        [
            "deja",
            "run",
            "--all",
            "--changed-from",
            &broken_base,
            "--json",
        ],
        &deps_br,
    )
    .await;
    assert_ne!(
        code_br, 0,
        "broken closure goal must NOT be skipped cleanly"
    );
    let parsed_br: Value = serde_json::from_str(&cap_br.lock().unwrap().stdout).unwrap();
    assert_eq!(parsed_br["selection"]["fallbackAll"], false);
    assert_eq!(parsed_br["goals"].as_array().unwrap().len(), 1);
    assert_eq!(parsed_br["goals"][0]["goal"], "broken goal");
    assert_eq!(parsed_br["goals"][0]["selectionReason"], "changed-closure");
    assert_eq!(
        parsed_br["selection"]["skippedGoals"],
        json!(["healthy goal"])
    );
}

#[tokio::test]
async fn deja80_zero_selected_fast_path_skips_driver_runtime_staging_and_emits_passing_junit() {
    let ws = TempWs::new("deja80-zero-selected");
    ws.write_build("build/App.bin", b"build-v1");
    write_tagged_flow(&ws, "flows/g1.yaml", "g1");
    write_tagged_flow(&ws, "flows/g2.yaml", "g2");
    ws.write("README.md", "# Docs\n");
    seed_manifest_at_dir(
        &ws.path,
        &[("g1", "flows/g1.yaml"), ("g2", "flows/g2.yaml")],
    );
    write_deja80_config(&ws.path, None);
    let base_sha = init_git_repo_and_commit_all(&ws.path, "base");

    // Change ONLY `README.md`.
    ws.write("README.md", "# Docs updated\n");
    commit_all(&ws.path, "docs tweak");

    let junit_path = ws.path.join("out/zero-junit.xml");
    let report_path = ws.path.join("out/zero-report.json");
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let (deps, cap) = make_deps(
        &ws.path,
        factory.clone(),
        default_probes(),
        CancellationToken::new(),
    );
    let code = run_cli_from_args(
        [
            "deja",
            "run",
            "--all",
            "--changed-from",
            &base_sha,
            "--junit",
            junit_path.to_str().unwrap(),
            "--report",
            report_path.to_str().unwrap(),
            "--json",
        ],
        &deps,
    )
    .await;
    assert_eq!(code, 0, "stderr: {}", cap.lock().unwrap().stderr);
    assert_eq!(
        factory.total_create_calls(),
        0,
        "zero-selected fast path must perform 0 driver attaches"
    );
    assert_eq!(
        factory.resolve_runtime_calls.load(Ordering::SeqCst),
        0,
        "zero-selected fast path must perform 0 resolve_runtime calls"
    );
    assert_eq!(
        factory.prepare_calls.load(Ordering::SeqCst),
        0,
        "zero-selected fast path must perform 0 prepare_batch_build calls"
    );
    assert_eq!(
        factory.install_calls.load(Ordering::SeqCst),
        0,
        "zero-selected fast path must perform 0 install_app calls"
    );

    let parsed: Value = serde_json::from_str(&cap.lock().unwrap().stdout).unwrap();
    assert_eq!(parsed["passed"], true);
    assert_eq!(parsed["outcome"], "passed");
    assert_eq!(parsed["exitCode"], 0);
    assert_eq!(parsed["counts"]["total"], 0);
    assert_eq!(parsed["counts"]["skippedBySelection"], 2);
    assert_eq!(parsed["goals"].as_array().unwrap().len(), 0);
    assert_eq!(parsed["selection"]["fallbackAll"], false);
    assert_eq!(parsed["selection"]["changedFilesCount"], 1);
    assert_eq!(parsed["selection"]["selectedCount"], 0);
    assert_eq!(parsed["selection"]["skippedCount"], 2);
    assert_eq!(parsed["selection"]["skippedGoals"], json!(["g1", "g2"]));
    assert!(report_path.exists());

    // Valid passing empty merged JUnit (`tests="0" failures="0" errors="0" skipped="0"`).
    let junit_xml = fs::read_to_string(&junit_path).unwrap();
    assert!(
        junit_xml.contains("tests=\"0\"")
            && junit_xml.contains("failures=\"0\"")
            && junit_xml.contains("errors=\"0\"")
            && junit_xml.contains("skipped=\"0\""),
        "unexpected empty batch JUnit XML:\n{junit_xml}"
    );
    assert!(
        !deja_flow::reports_failure(&junit_xml),
        "zero-selected JUnit must not report failure:\n{junit_xml}"
    );
    assert!(
        !ws.path.join(".deja/memory/walks.sqlite.lock").exists(),
        "zero-selected fast path must immediately close shard stores and release lock files"
    );
}

#[tokio::test]
async fn deja80_subdirectory_workspace_prefix_external_ignore_and_fallback() {
    let repo = TempWs::new("deja80-monorepo");
    let mobile = repo.path.join("apps/mobile");
    fs::create_dir_all(mobile.join("build")).unwrap();
    fs::create_dir_all(mobile.join("flows")).unwrap();
    fs::write(mobile.join("build/App.bin"), b"build-v1").unwrap();
    fs::write(
        mobile.join("flows/g1.yaml"),
        format!(
            "appId: {TEST_APP_ID}\n---\n- launchApp\n- inputText: \"g1\"\n- tapOn:\n    id: done\n- assertVisible: Done\n"
        ),
    )
    .unwrap();
    fs::write(
        mobile.join("flows/g2.yaml"),
        format!(
            "appId: {TEST_APP_ID}\n---\n- launchApp\n- inputText: \"g2\"\n- tapOn:\n    id: done\n- assertVisible: Done\n"
        ),
    )
    .unwrap();
    seed_manifest_at_dir(&mobile, &[("g1", "flows/g1.yaml"), ("g2", "flows/g2.yaml")]);
    write_deja80_config(&mobile, None);
    repo.write("backend/server.rs", "fn main() {}\n");
    repo.write("ci/workflow.yml", "name: ci\n");
    let base_sha = init_git_repo_and_commit_all(&repo.path, "monorepo base");

    // 8a. External unrelated change (`backend/server.rs`) -> ignored -> 0 selected!
    repo.write("backend/server.rs", "fn main() { println!(\"hi\"); }\n");
    let factory_ext = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let (deps_ext, cap_ext) = make_deps(
        &mobile,
        factory_ext.clone(),
        default_probes(),
        CancellationToken::new(),
    );
    let code_ext = run_cli_from_args(
        [
            "deja",
            "run",
            "--all",
            "--changed-from",
            &base_sha,
            "--json",
        ],
        &deps_ext,
    )
    .await;
    assert_eq!(code_ext, 0);
    assert_eq!(factory_ext.total_create_calls(), 0);
    let parsed_ext: Value = serde_json::from_str(&cap_ext.lock().unwrap().stdout).unwrap();
    assert_eq!(parsed_ext["selection"]["selectedCount"], 0);
    assert_eq!(parsed_ext["selection"]["skippedCount"], 2);

    // 8b. External `--fallback-all-on "ci/**"` when `ci/workflow.yml` changes -> `fallback-all`!
    repo.write("ci/workflow.yml", "name: ci-v2\n");
    let (deps_fb, cap_fb) = make_deps(
        &mobile,
        Arc::new(BatchMockFactory::new(Some("ios-27.2"))),
        default_probes(),
        CancellationToken::new(),
    );
    let code_fb = run_cli_from_args(
        [
            "deja",
            "run",
            "--all",
            "--changed-from",
            &base_sha,
            "--fallback-all-on",
            "ci/**",
            "--json",
        ],
        &deps_fb,
    )
    .await;
    assert_eq!(code_fb, 0);
    let parsed_fb: Value = serde_json::from_str(&cap_fb.lock().unwrap().stdout).unwrap();
    assert_eq!(parsed_fb["selection"]["fallbackAll"], true);
    assert_eq!(parsed_fb["counts"]["total"], 2);
    git_cmd_in(
        &repo.path,
        &["checkout", "--", "backend/server.rs", "ci/workflow.yml"],
    );

    // 8c. Workspace-internal flow edit selects ONLY that goal.
    fs::write(
        mobile.join("flows/g1.yaml"),
        format!(
            "# sub-ws edit\nappId: {TEST_APP_ID}\n---\n- launchApp\n- inputText: \"g1\"\n- tapOn:\n    id: done\n- assertVisible: Done\n"
        ),
    )
    .unwrap();
    let (deps_in, cap_in) = make_deps(
        &mobile,
        Arc::new(BatchMockFactory::new(Some("ios-27.2"))),
        default_probes(),
        CancellationToken::new(),
    );
    let code_in = run_cli_from_args(
        [
            "deja",
            "run",
            "--all",
            "--verify",
            "--changed-from",
            &base_sha,
            "--json",
        ],
        &deps_in,
    )
    .await;
    assert_eq!(code_in, 0);
    let parsed_in: Value = serde_json::from_str(&cap_in.lock().unwrap().stdout).unwrap();
    assert_eq!(parsed_in["goals"].as_array().unwrap().len(), 1);
    assert_eq!(parsed_in["goals"][0]["goal"], "g1");
    assert_eq!(parsed_in["goals"][0]["selectionReason"], "changed-closure");
    git_cmd_in(
        &repo.path,
        &[
            "checkout",
            "--",
            "apps/mobile/flows/g1.yaml",
            "apps/mobile/deja.walks.json",
        ],
    );

    // 8d. Active config file OUTSIDE the subdirectory workspace (`--config ../../shared.config.json`)
    //     changed -> triggers fail-closed `fallback-all` via repo-root-relative canonical check!
    let shared_cfg = repo.path.join("shared.config.json");
    fs::write(
        &shared_cfg,
        serde_json::to_string_pretty(&json!({
            "workspaceRoot": "apps/mobile",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "apps/mobile/build/App.bin",
            "device": TEST_UDID,
            "manifest": "deja.walks.json",
            "staleBuild": "replay-last-verified"
        }))
        .unwrap(),
    )
    .unwrap();
    let base_shared = commit_all(&repo.path, "add repo-root shared config");
    fs::write(
        &shared_cfg,
        serde_json::to_string_pretty(&json!({
            "workspaceRoot": "apps/mobile",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "apps/mobile/build/App.bin",
            "device": TEST_UDID,
            "manifest": "deja.walks.json",
            "staleBuild": "replay-last-verified",
            "timeoutMs": 60000
        }))
        .unwrap(),
    )
    .unwrap();
    let (deps_sc, cap_sc) = make_deps(
        &mobile,
        Arc::new(BatchMockFactory::new(Some("ios-27.2"))),
        default_probes(),
        CancellationToken::new(),
    );
    let code_sc = run_cli_from_args(
        [
            "deja",
            "--config",
            "../../shared.config.json",
            "run",
            "--all",
            "--changed-from",
            &base_shared,
            "--json",
        ],
        &deps_sc,
    )
    .await;
    assert_eq!(code_sc, 0, "stderr: {}", cap_sc.lock().unwrap().stderr);
    let parsed_sc: Value = serde_json::from_str(&cap_sc.lock().unwrap().stdout).unwrap();
    assert_eq!(parsed_sc["selection"]["fallbackAll"], true);
    assert_eq!(parsed_sc["counts"]["total"], 2);
}

#[tokio::test]
async fn deja80_classic_mode_goals_file_and_selection_redaction() {
    let ws = TempWs::new("deja80-classic-redact");
    ws.write_build("build/App.bin", b"build-v1");
    let secret_tok = "TopSecretFixture99";
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin",
            "device": TEST_UDID,
            "staleBuild": "replay-last-verified",
            "secrets": [secret_tok]
        })
        .to_string(),
    );

    // Record two classic walks via `deja remember` so stored flows live in `.deja/flows/`.
    write_tagged_flow(&ws, "cand/a.yaml", "a");
    write_tagged_flow(&ws, "cand/b.yaml", "b");
    let remember_factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    for (goal_name, flow_rel) in [
        ("classic goal a", "cand/a.yaml"),
        (&format!("secret goal {secret_tok}"), "cand/b.yaml"),
    ] {
        let (deps, cap) = make_deps(
            &ws.path,
            remember_factory.clone(),
            default_probes(),
            CancellationToken::new(),
        );
        let code =
            run_cli_from_args(["deja", "remember", goal_name, "--flow", flow_rel], &deps).await;
        assert_eq!(code, 0, "remember failed: {}", cap.lock().unwrap().stderr);
    }

    ws.write(
        "goals.txt",
        &format!("classic goal a\nsecret goal {secret_tok}\n"),
    );
    ws.write("README.md", "# classic\n");
    let base_sha = init_git_repo_and_commit_all(&ws.path, "classic base");

    // Touch only `README.md` -> 0 selected, secret in `skippedGoals` MUST be redacted!
    ws.write("README.md", "# classic updated\n");
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let (deps, cap) = make_deps(
        &ws.path,
        factory.clone(),
        default_probes(),
        CancellationToken::new(),
    );
    let code = run_cli_from_args(
        [
            "deja",
            "run",
            "--goals",
            "goals.txt",
            "--changed-from",
            &base_sha,
            "--json",
        ],
        &deps,
    )
    .await;
    assert_eq!(code, 0, "stderr: {}", cap.lock().unwrap().stderr);
    assert_eq!(factory.total_create_calls(), 0);
    let stdout = cap.lock().unwrap().stdout.clone();
    assert!(
        !stdout.contains(secret_tok),
        "selection.skippedGoals must redact configured secrets:\n{stdout}"
    );
    let parsed: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["selection"]["selectedCount"], 0);
    assert_eq!(parsed["selection"]["skippedCount"], 2);
}

#[tokio::test]
async fn deja80_option_injection_and_flag_hygiene_rejected_before_invoking_git() {
    let ws = TempWs::new("deja80-hygiene");
    ws.write_build("build/App.bin", b"build-v1");
    write_tagged_flow(&ws, "flows/g1.yaml", "g1");
    seed_manifest_at_dir(&ws.path, &[("g1", "flows/g1.yaml")]);
    write_deja80_config(&ws.path, None);

    // Plant a sentinel `git` binary in a private PATH dir to PROVE `git` is NEVER executed.
    let marker = ws.path.join("git-was-invoked");
    let fake_bin = ws.path.join("fake-bin");
    fs::create_dir_all(&fake_bin).unwrap();
    #[cfg(unix)]
    {
        let script = fake_bin.join("git");
        fs::write(
            &script,
            format!("#!/bin/sh\ntouch \"{}\"\nexit 0\n", marker.display()),
        )
        .unwrap();
        make_executable(&script);
    }

    let cases: &[&[&str]] = &[
        // Option-injection ref `--changed-from=--exec=evil`.
        &["deja", "run", "--all", "--changed-from=--exec=evil"],
        // Empty ref.
        &["deja", "run", "--all", "--changed-from="],
        // Whitespace in ref.
        &["deja", "run", "--all", "--changed-from", "origin main"],
        // `--changed-from` without `--all` / `--goals`.
        &["deja", "run", "g1", "--changed-from", "HEAD~1"],
        // `--always-include` without `--changed-from`.
        &["deja", "run", "--all", "--always-include", "g1"],
        // `--fallback-all-on` without `--changed-from`.
        &["deja", "run", "--all", "--fallback-all-on", "Package.swift"],
        // Invalid `--fallback-all-on` globs (strictly file path globs).
        &[
            "deja",
            "run",
            "--all",
            "--changed-from",
            "HEAD~1",
            "--fallback-all-on",
            "../escape/**",
        ],
        &[
            "deja",
            "run",
            "--all",
            "--changed-from",
            "HEAD~1",
            "--fallback-all-on",
            "flows/[unclosed",
        ],
        // Unsafe `--always-include` values (empty, whitespace, control/bidi).
        &[
            "deja",
            "run",
            "--all",
            "--changed-from",
            "HEAD~1",
            "--always-include",
            "",
        ],
        &[
            "deja",
            "run",
            "--all",
            "--changed-from",
            "HEAD~1",
            "--always-include",
            "   ",
        ],
        &[
            "deja",
            "run",
            "--all",
            "--changed-from",
            "HEAD~1",
            "--always-include",
            "bad\nline",
        ],
    ];

    for argv in cases {
        let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
        let (mut deps, _cap) = make_deps(
            &ws.path,
            factory,
            default_probes(),
            CancellationToken::new(),
        );
        deps.env
            .insert("PATH".to_string(), fake_bin.to_string_lossy().into_owned());
        let code = run_cli_from_args(argv.iter().copied(), &deps).await;
        assert_eq!(code, 2, "expected exit 2 for argv={argv:?}");
        assert!(
            !marker.exists(),
            "git MUST NOT be invoked for invalid argv={argv:?}"
        );
    }
}

#[tokio::test]
async fn regression_deja80_r1_f1_diff_relative_true_forces_repo_relative_paths() {
    let repo = TempWs::new("deja80-r1-f1-diff-rel");
    let mobile = repo.path.join("apps/mobile");
    fs::create_dir_all(mobile.join("build")).unwrap();
    fs::create_dir_all(mobile.join("flows")).unwrap();
    fs::write(mobile.join("build/App.bin"), b"build-v1").unwrap();
    fs::write(
        mobile.join("flows/g1.yaml"),
        format!(
            "appId: {TEST_APP_ID}\n---\n- launchApp\n- inputText: \"g1\"\n- tapOn:\n    id: done\n- assertVisible: Done\n"
        ),
    )
    .unwrap();
    fs::write(
        mobile.join("flows/g2.yaml"),
        format!(
            "appId: {TEST_APP_ID}\n---\n- launchApp\n- inputText: \"g2\"\n- tapOn:\n    id: done\n- assertVisible: Done\n"
        ),
    )
    .unwrap();
    seed_manifest_at_dir(&mobile, &[("g1", "flows/g1.yaml"), ("g2", "flows/g2.yaml")]);
    write_deja80_config(&mobile, None);
    let base_sha = init_git_repo_and_commit_all(&repo.path, "base");

    // Enable `diff.relative = true` in the repository's local `.git/config`.
    git_cmd_in(&repo.path, &["config", "diff.relative", "true"]);

    // Edit `apps/mobile/flows/g1.yaml` (unstaged) and verify `g1` IS selected.
    fs::write(
        mobile.join("flows/g1.yaml"),
        format!(
            "# diff.relative=true edit\nappId: {TEST_APP_ID}\n---\n- launchApp\n- inputText: \"g1\"\n- tapOn:\n    id: done\n- assertVisible: Done\n"
        ),
    )
    .unwrap();

    let (deps, cap) = make_deps(
        &mobile,
        Arc::new(BatchMockFactory::new(Some("ios-27.2"))),
        default_probes(),
        CancellationToken::new(),
    );
    let code = run_cli_from_args(
        [
            "deja",
            "run",
            "--all",
            "--verify",
            "--changed-from",
            &base_sha,
            "--json",
        ],
        &deps,
    )
    .await;
    assert_eq!(code, 0, "stderr: {}", cap.lock().unwrap().stderr);
    let parsed: Value = serde_json::from_str(&cap.lock().unwrap().stdout).unwrap();
    assert_eq!(parsed["selection"]["fallbackAll"], false);
    assert_eq!(parsed["goals"].as_array().unwrap().len(), 1);
    assert_eq!(parsed["goals"][0]["goal"], "g1");
    assert_eq!(parsed["goals"][0]["selectionReason"], "changed-closure");
    assert_eq!(parsed["selection"]["skippedGoals"], json!(["g2"]));

    // Also test a committed edit under `diff.relative = true`!
    let base2 = commit_all(&repo.path, "sync g1");
    fs::write(
        mobile.join("flows/g2.yaml"),
        format!(
            "# committed diff.relative=true edit\nappId: {TEST_APP_ID}\n---\n- launchApp\n- inputText: \"g2\"\n- tapOn:\n    id: done\n- assertVisible: Done\n"
        ),
    )
    .unwrap();
    commit_all(&repo.path, "edit g2");
    let (deps2, cap2) = make_deps(
        &mobile,
        Arc::new(BatchMockFactory::new(Some("ios-27.2"))),
        default_probes(),
        CancellationToken::new(),
    );
    let code2 = run_cli_from_args(
        [
            "deja",
            "run",
            "--all",
            "--verify",
            "--changed-from",
            &base2,
            "--json",
        ],
        &deps2,
    )
    .await;
    assert_eq!(code2, 0, "stderr: {}", cap2.lock().unwrap().stderr);
    let parsed2: Value = serde_json::from_str(&cap2.lock().unwrap().stdout).unwrap();
    assert_eq!(parsed2["goals"].as_array().unwrap().len(), 1);
    assert_eq!(parsed2["goals"][0]["goal"], "g2");
    assert_eq!(parsed2["goals"][0]["selectionReason"], "changed-closure");
}

#[tokio::test]
async fn regression_deja80_r1_f2_untracked_external_file_triggers_fallback_all_on() {
    let repo = TempWs::new("deja80-r1-f2-ext-untracked");
    let mobile = repo.path.join("apps/mobile");
    fs::create_dir_all(mobile.join("build")).unwrap();
    fs::create_dir_all(mobile.join("flows")).unwrap();
    fs::write(mobile.join("build/App.bin"), b"build-v1").unwrap();
    fs::write(
        mobile.join("flows/g1.yaml"),
        format!(
            "appId: {TEST_APP_ID}\n---\n- launchApp\n- inputText: \"g1\"\n- tapOn:\n    id: done\n- assertVisible: Done\n"
        ),
    )
    .unwrap();
    fs::write(
        mobile.join("flows/g2.yaml"),
        format!(
            "appId: {TEST_APP_ID}\n---\n- launchApp\n- inputText: \"g2\"\n- tapOn:\n    id: done\n- assertVisible: Done\n"
        ),
    )
    .unwrap();
    seed_manifest_at_dir(&mobile, &[("g1", "flows/g1.yaml"), ("g2", "flows/g2.yaml")]);
    write_deja80_config(&mobile, None);
    let base_sha = init_git_repo_and_commit_all(&repo.path, "base");

    // Add an UNTRACKED repo-root file `ci/new.yml` outside `apps/mobile/`.
    repo.write("ci/new.yml", "name: new-ci-job\n");

    // Without `--fallback-all-on`, untracked external file is ignored -> 0 selected.
    let factory_no_fb = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let (deps_no_fb, cap_no_fb) = make_deps(
        &mobile,
        factory_no_fb.clone(),
        default_probes(),
        CancellationToken::new(),
    );
    let code_no_fb = run_cli_from_args(
        [
            "deja",
            "run",
            "--all",
            "--changed-from",
            &base_sha,
            "--json",
        ],
        &deps_no_fb,
    )
    .await;
    assert_eq!(code_no_fb, 0);
    assert_eq!(factory_no_fb.total_create_calls(), 0);
    let parsed_no_fb: Value = serde_json::from_str(&cap_no_fb.lock().unwrap().stdout).unwrap();
    assert_eq!(parsed_no_fb["selection"]["selectedCount"], 0);

    // With `--fallback-all-on ci/**`, untracked external `ci/new.yml` triggers `fallback-all`!
    let (deps_fb, cap_fb) = make_deps(
        &mobile,
        Arc::new(BatchMockFactory::new(Some("ios-27.2"))),
        default_probes(),
        CancellationToken::new(),
    );
    let code_fb = run_cli_from_args(
        [
            "deja",
            "run",
            "--all",
            "--changed-from",
            &base_sha,
            "--fallback-all-on",
            "ci/**",
            "--json",
        ],
        &deps_fb,
    )
    .await;
    assert_eq!(code_fb, 0, "stderr: {}", cap_fb.lock().unwrap().stderr);
    let parsed_fb: Value = serde_json::from_str(&cap_fb.lock().unwrap().stdout).unwrap();
    assert_eq!(parsed_fb["selection"]["fallbackAll"], true);
    assert_eq!(parsed_fb["counts"]["total"], 2);
    assert_eq!(parsed_fb["goals"][0]["selectionReason"], "fallback-all");
    assert_eq!(parsed_fb["goals"][1]["selectionReason"], "fallback-all");
}

#[tokio::test]
async fn regression_deja80_r1_f3_classic_mode_selects_from_all_replayable_validation_runs() {
    let ws = TempWs::new("deja80-r1-f3-classic-runs");
    ws.write_build("build/App.bin", b"build-v1");
    ws.write(
        "deja.config.json",
        &json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": TEST_APP_ID,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin",
            "device": TEST_UDID
        })
        .to_string(),
    );

    // Remember the same classic goal across TWO distinct runtimes with DIFFERENT flow files
    // (`cand/r1.yaml` on `ios-26.0`, then `cand/r2.yaml` on `ios-27.2`), plus an untouched sibling.
    ws.write(
        "cand/r1.yaml",
        &format!(
            "# runtime-1 flow\nappId: {TEST_APP_ID}\n---\n- launchApp\n- inputText: \"r1\"\n- tapOn:\n    id: done\n- assertVisible: Done\n"
        ),
    );
    ws.write(
        "cand/r2.yaml",
        &format!(
            "# runtime-2 flow\nappId: {TEST_APP_ID}\n---\n- launchApp\n- inputText: \"r2\"\n- tapOn:\n    id: done\n- assertVisible: Done\n"
        ),
    );
    write_tagged_flow(&ws, "cand/untouched.yaml", "untouched");

    let f_r1 = Arc::new(BatchMockFactory::new(Some("ios-26.0")));
    let (deps_r1, cap_r1) = make_deps(
        &ws.path,
        f_r1.clone(),
        default_probes(),
        CancellationToken::new(),
    );
    assert_eq!(
        run_cli_from_args(
            [
                "deja",
                "remember",
                "multi runtime",
                "--flow",
                "cand/r1.yaml"
            ],
            &deps_r1,
        )
        .await,
        0,
        "remember r1 failed: {}",
        cap_r1.lock().unwrap().stderr
    );
    let (deps_u, cap_u) = make_deps(
        &ws.path,
        f_r1.clone(),
        default_probes(),
        CancellationToken::new(),
    );
    assert_eq!(
        run_cli_from_args(
            [
                "deja",
                "remember",
                "untouched",
                "--flow",
                "cand/untouched.yaml"
            ],
            &deps_u,
        )
        .await,
        0,
        "remember untouched failed: {}",
        cap_u.lock().unwrap().stderr
    );

    let f_r2 = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let (deps_r2, cap_r2) = make_deps(&ws.path, f_r2, default_probes(), CancellationToken::new());
    assert_eq!(
        run_cli_from_args(
            [
                "deja",
                "remember",
                "multi runtime",
                "--flow",
                "cand/r2.yaml"
            ],
            &deps_r2,
        )
        .await,
        0,
        "remember r2 failed: {}",
        cap_r2.lock().unwrap().stderr
    );

    // Inspect stored SQLite runs to grab the exact earlier runtime (`ios-26.0`) flow path and
    // verify `walks.flow_path` now points to the newer runtime (`ios-27.2`) flow path!
    let ro = SqliteWalkStore::open_readonly(SqliteStoreOptions::new(&ws.path)).unwrap();
    let walks = ro.list_walks().unwrap();
    let multi_walk = walks
        .iter()
        .find(|w| w.goal_key == "multi runtime")
        .expect("multi runtime walk recorded");
    let runs = ro.list_validation_runs(&multi_walk.identity()).unwrap();
    let r1_run = runs
        .iter()
        .find(|r| r.runtime.as_deref() == Some("ios-26.0"))
        .expect("ios-26.0 validation run present");
    let r2_run = runs
        .iter()
        .find(|r| r.runtime.as_deref() == Some("ios-27.2"))
        .expect("ios-27.2 validation run present");
    assert_ne!(
        r1_run.flow_path, r2_run.flow_path,
        "test requires distinct flow files across the two runtimes"
    );
    assert_eq!(
        multi_walk.flow_path, r2_run.flow_path,
        "walks.flow_path reflects latest runtime; earlier runtime lives in validation_runs"
    );
    let r1_flow_rel = r1_run.flow_path.clone();
    drop(ro);

    ws.write("goals.txt", "multi runtime\nuntouched\n");
    let base_sha = init_git_repo_and_commit_all(&ws.path, "classic multi-runtime base");

    // Edit ONLY the earlier runtime's stored flow file (`r1_flow_rel`), leaving `walks.flow_path`
    // (`r2_run.flow_path`) completely untouched!
    let orig_r1 = fs::read_to_string(ws.path.join(&r1_flow_rel)).unwrap();
    fs::write(
        ws.path.join(&r1_flow_rel),
        format!("{orig_r1}# edited r1\n"),
    )
    .unwrap();

    let (deps_run, cap_run) = make_deps(
        &ws.path,
        Arc::new(BatchMockFactory::new(Some("ios-26.0"))),
        default_probes(),
        CancellationToken::new(),
    );
    let _code = run_cli_from_args(
        [
            "deja",
            "run",
            "--goals",
            "goals.txt",
            "--changed-from",
            &base_sha,
            "--json",
        ],
        &deps_run,
    )
    .await;
    let parsed: Value = serde_json::from_str(&cap_run.lock().unwrap().stdout).unwrap();
    assert_eq!(parsed["selection"]["fallbackAll"], false);
    assert_eq!(parsed["goals"].as_array().unwrap().len(), 1);
    assert_eq!(parsed["goals"][0]["goal"], "multi runtime");
    assert_eq!(parsed["goals"][0]["selectionReason"], "changed-closure");
    assert_eq!(parsed["selection"]["skippedGoals"], json!(["untouched"]));
}

#[tokio::test]
async fn regression_deja80_r1_f4_submodule_mode_160000_triggers_fallback_all() {
    let ws = TempWs::new("deja80-r1-f4-gitlink");
    ws.write_build("build/App.bin", b"build-v1");
    write_tagged_flow(&ws, "flows/g1.yaml", "g1");
    write_tagged_flow(&ws, "flows/g2.yaml", "g2");
    seed_manifest_at_dir(
        &ws.path,
        &[("g1", "flows/g1.yaml"), ("g2", "flows/g2.yaml")],
    );
    write_deja80_config(&ws.path, None);
    let base_sha = init_git_repo_and_commit_all(&ws.path, "base");

    // Stage a gitlink (mode 160000, NO trailing slash) directly into the index.
    let cacheinfo = format!("160000,{base_sha},submod");
    git_cmd_in(
        &ws.path,
        &["update-index", "--add", "--cacheinfo", &cacheinfo],
    );

    // 4a. Staged gitlink triggers fail-closed `fallback-all`.
    let (deps_staged, cap_staged) = make_deps(
        &ws.path,
        Arc::new(BatchMockFactory::new(Some("ios-27.2"))),
        default_probes(),
        CancellationToken::new(),
    );
    let code_staged = run_cli_from_args(
        [
            "deja",
            "run",
            "--all",
            "--changed-from",
            &base_sha,
            "--json",
        ],
        &deps_staged,
    )
    .await;
    assert_eq!(
        code_staged,
        0,
        "stderr: {}",
        cap_staged.lock().unwrap().stderr
    );
    let parsed_staged: Value = serde_json::from_str(&cap_staged.lock().unwrap().stdout).unwrap();
    assert_eq!(parsed_staged["selection"]["fallbackAll"], true);
    assert!(
        parsed_staged["selection"]["fallbackReason"]
            .as_str()
            .unwrap()
            .contains("submodule/gitlink")
    );
    assert_eq!(parsed_staged["counts"]["total"], 2);
    assert_eq!(parsed_staged["goals"][0]["selectionReason"], "fallback-all");
    assert_eq!(parsed_staged["goals"][1]["selectionReason"], "fallback-all");

    // 4b. Committed gitlink (`base_sha..HEAD`) ALSO triggers fail-closed `fallback-all`.
    git_cmd_in(&ws.path, &["commit", "-q", "-m", "commit gitlink"]);
    let (deps_committed, cap_committed) = make_deps(
        &ws.path,
        Arc::new(BatchMockFactory::new(Some("ios-27.2"))),
        default_probes(),
        CancellationToken::new(),
    );
    let code_committed = run_cli_from_args(
        [
            "deja",
            "run",
            "--all",
            "--changed-from",
            &base_sha,
            "--json",
        ],
        &deps_committed,
    )
    .await;
    assert_eq!(
        code_committed,
        0,
        "stderr: {}",
        cap_committed.lock().unwrap().stderr
    );
    let parsed_committed: Value =
        serde_json::from_str(&cap_committed.lock().unwrap().stdout).unwrap();
    assert_eq!(parsed_committed["selection"]["fallbackAll"], true);
    assert!(
        parsed_committed["selection"]["fallbackReason"]
            .as_str()
            .unwrap()
            .contains("submodule/gitlink")
    );
    assert_eq!(parsed_committed["counts"]["total"], 2);

    // 4c. Git config that ignores submodules must not hide a committed or staged gitlink.
    git_cmd_in(&ws.path, &["config", "diff.ignoreSubmodules", "all"]);
    let gitlink_sha = git_cmd_in(&ws.path, &["rev-parse", "HEAD"]);
    for (stage, base) in [("committed", &base_sha), ("staged", &gitlink_sha)] {
        if stage == "staged" {
            let cacheinfo = format!("160000,{gitlink_sha},submod");
            git_cmd_in(&ws.path, &["update-index", "--cacheinfo", &cacheinfo]);
        }
        let (deps, cap) = make_deps(
            &ws.path,
            Arc::new(BatchMockFactory::new(Some("ios-27.2"))),
            default_probes(),
            CancellationToken::new(),
        );
        let code = run_cli_from_args(
            ["deja", "run", "--all", "--changed-from", base, "--json"],
            &deps,
        )
        .await;
        let out = cap.lock().unwrap();
        assert_eq!(code, 0, "{stage} stderr: {}", out.stderr);
        let parsed: Value = serde_json::from_str(&out.stdout).unwrap();
        assert_eq!(parsed["selection"]["fallbackAll"], true, "{stage}");
        assert!(
            parsed["selection"]["fallbackReason"]
                .as_str()
                .unwrap()
                .contains("submodule/gitlink"),
            "{stage}: {parsed}"
        );
    }
}

#[tokio::test]
async fn regression_deja80_r1_f5_literal_non_glob_goal_name_in_always_include_and_affected_sources()
{
    let ws = TempWs::new("deja80-r1-f5-literal-goal");
    ws.write_build("build/App.bin", b"build-v1");
    write_tagged_flow(&ws, "flows/guest.yaml", "guest");
    write_tagged_flow(&ws, "flows/settings.yaml", "settings");
    ws.write("README.md", "# docs\n");
    seed_manifest_at_dir(
        &ws.path,
        &[
            ("Checkout [guest", "flows/guest.yaml"),
            ("settings", "flows/settings.yaml"),
        ],
    );
    write_deja80_config(
        &ws.path,
        Some(json!({
            "Checkout [guest": ["src/guest/**"]
        })),
    );
    let base_sha = init_git_repo_and_commit_all(&ws.path, "base");

    // 5a. `--always-include "Checkout [guest"` (literal goal name, NOT valid glob) selects it cleanly!
    ws.write("README.md", "# docs updated\n");
    let (deps_ai, cap_ai) = make_deps(
        &ws.path,
        Arc::new(BatchMockFactory::new(Some("ios-27.2"))),
        default_probes(),
        CancellationToken::new(),
    );
    let code_ai = run_cli_from_args(
        [
            "deja",
            "run",
            "--all",
            "--changed-from",
            &base_sha,
            "--always-include",
            "Checkout [guest",
            "--json",
        ],
        &deps_ai,
    )
    .await;
    assert_eq!(code_ai, 0, "stderr: {}", cap_ai.lock().unwrap().stderr);
    let parsed_ai: Value = serde_json::from_str(&cap_ai.lock().unwrap().stdout).unwrap();
    assert_eq!(parsed_ai["selection"]["fallbackAll"], false);
    assert_eq!(parsed_ai["goals"].as_array().unwrap().len(), 1);
    assert_eq!(parsed_ai["goals"][0]["goal"], "Checkout [guest");
    assert_eq!(parsed_ai["goals"][0]["selectionReason"], "always-include");
    assert_eq!(parsed_ai["selection"]["skippedGoals"], json!(["settings"]));

    assert!(!cap_ai.lock().unwrap().stderr.contains("matches no goal"));

    // A mistyped glob names no goal either: it selects nothing, but says so.
    let (deps_typo, cap_typo) = make_deps(
        &ws.path,
        Arc::new(BatchMockFactory::new(Some("ios-27.2"))),
        default_probes(),
        CancellationToken::new(),
    );
    let code_typo = run_cli_from_args(
        [
            "deja",
            "run",
            "--all",
            "--changed-from",
            &base_sha,
            "--always-include",
            "flows/[guest*",
        ],
        &deps_typo,
    )
    .await;
    assert_eq!(code_typo, 0);
    assert!(
        cap_typo
            .lock()
            .unwrap()
            .stderr
            .contains("matches no goal in this batch and is not a valid glob")
    );

    // 5b. `affectedSources` key `"Checkout [guest"` selects it via `src/guest/**` without `--always-include`!
    ws.write("src/guest/cart.swift", "// guest cart change\n");
    let (deps_as, cap_as) = make_deps(
        &ws.path,
        Arc::new(BatchMockFactory::new(Some("ios-27.2"))),
        default_probes(),
        CancellationToken::new(),
    );
    let code_as = run_cli_from_args(
        [
            "deja",
            "run",
            "--all",
            "--changed-from",
            &base_sha,
            "--json",
        ],
        &deps_as,
    )
    .await;
    assert_eq!(code_as, 0, "stderr: {}", cap_as.lock().unwrap().stderr);
    let parsed_as: Value = serde_json::from_str(&cap_as.lock().unwrap().stdout).unwrap();
    assert_eq!(parsed_as["selection"]["fallbackAll"], false);
    assert_eq!(parsed_as["goals"].as_array().unwrap().len(), 1);
    assert_eq!(parsed_as["goals"][0]["goal"], "Checkout [guest");
    assert_eq!(parsed_as["goals"][0]["selectionReason"], "changed-closure");
    assert_eq!(parsed_as["selection"]["skippedGoals"], json!(["settings"]));
}

/// Runs `deja run --all --changed-from <base> --json` in `dir` and returns the batch report.
async fn deja80_run_all_changed_from(dir: &Path, base: &str) -> Value {
    let (deps, cap) = make_deps(
        dir,
        Arc::new(BatchMockFactory::new(Some("ios-27.2"))),
        default_probes(),
        CancellationToken::new(),
    );
    run_cli_from_args(
        ["deja", "run", "--all", "--changed-from", base, "--json"],
        &deps,
    )
    .await;
    let out = cap.lock().unwrap();
    serde_json::from_str(&out.stdout)
        .unwrap_or_else(|err| panic!("{err}: {} {}", out.stdout, out.stderr))
}

#[tokio::test]
async fn regression_deja80_r2_f1_no_merge_base_falls_back_to_all_goals() {
    let ws = TempWs::new("deja80-r2-f1-no-merge-base");
    let origin = ws.path.join("origin");
    fs::create_dir_all(origin.join("build")).unwrap();
    fs::create_dir_all(origin.join("flows")).unwrap();
    fs::write(origin.join("build/App.bin"), b"build-v1").unwrap();
    let write_flow = |name: &str, text: &str| {
        let yaml = format!(
            "appId: {TEST_APP_ID}\n---\n- launchApp\n- inputText: {text:?}\n- assertVisible: Done\n"
        );
        fs::write(origin.join("flows").join(name), yaml).unwrap();
    };
    write_flow("g1.yaml", "g1");
    write_flow("g2.yaml", "g2");
    seed_manifest_at_dir(&origin, &[("g1", "flows/g1.yaml"), ("g2", "flows/g2.yaml")]);
    write_deja80_config(&origin, None);
    let fork = init_git_repo_and_commit_all(&origin, "fork point");

    // Both branches make the same edit, so `base..HEAD` is empty although this branch changed g1.
    git_cmd_in(&origin, &["checkout", "-q", "-b", "base"]);
    write_flow("g1.yaml", "edited");
    commit_all(&origin, "edit on base");
    git_cmd_in(&origin, &["checkout", "-q", "-b", "feature", &fork]);
    write_flow("g1.yaml", "edited");
    commit_all(&origin, "same edit on feature");
    assert_eq!(git_cmd_in(&origin, &["diff", "base..feature"]), "");

    // With full history the merge base shows the edit.
    let full = deja80_run_all_changed_from(&origin, "base").await;
    assert_eq!(full["selection"]["fallbackAll"], false, "{full}");
    assert_eq!(full["goals"][0]["goal"], "g1");
    assert_eq!(full["selection"]["skippedGoals"], json!(["g2"]));

    let assert_fallback = |report: &Value, label: &str| {
        let selection = &report["selection"];
        assert_eq!(selection["fallbackAll"], true, "{label}: {report}");
        let reason = selection["fallbackReason"].as_str().unwrap();
        assert!(reason.contains("merge base"), "{label}: {reason}");
        assert_eq!(selection["selectedCount"], 2, "{label}");
        assert_eq!(selection["skippedCount"], 0, "{label}");
        assert_eq!(report["goals"][0]["selectionReason"], "fallback-all");
    };

    // Shallow checkout: both tips exist, their common ancestor does not.
    let url = format!("file://{}", origin.display());
    git_cmd_in(
        &ws.path,
        &[
            "clone",
            "-q",
            "--depth",
            "1",
            "--no-single-branch",
            "--branch",
            "feature",
            &url,
            "shallow",
        ],
    );
    let shallow = ws.path.join("shallow");
    let report = deja80_run_all_changed_from(&shallow, "origin/base").await;
    assert_fallback(&report, "shallow");

    // Unrelated histories with identical content.
    git_cmd_in(&origin, &["checkout", "-q", "--orphan", "unrelated"]);
    git_cmd_in(&origin, &["commit", "-q", "-m", "new root"]);
    let report = deja80_run_all_changed_from(&origin, "base").await;
    assert_fallback(&report, "unrelated");
}

#[cfg(unix)]
#[tokio::test]
async fn regression_deja80_r2_f2_symlink_target_edits_select_the_goal() {
    use std::os::unix::fs::symlink;
    let ws = TempWs::new("deja80-r2-f2-symlink");
    ws.write_build("build/App.bin", b"build-v1");
    write_tagged_flow(&ws, "shared/v1/sub.yaml", "sub");
    write_tagged_flow(&ws, "shared/v2/sub.yaml", "sub");
    write_tagged_flow(&ws, "shared/main.yaml", "main");
    write_tagged_flow(&ws, "flows/other.yaml", "other");
    symlink("v1", ws.path.join("shared/current")).unwrap();
    symlink("../shared/v1/sub.yaml", ws.path.join("flows/sub.yaml")).unwrap();
    symlink("../shared/main.yaml", ws.path.join("flows/main.yaml")).unwrap();
    for (name, sub) in [("file", "sub.yaml"), ("dir", "../shared/current/sub.yaml")] {
        ws.write(
            &format!("flows/{name}.yaml"),
            &format!(
                "appId: {TEST_APP_ID}\n---\n- launchApp\n- runFlow: {sub}\n- assertVisible: Done\n"
            ),
        );
    }
    seed_manifest_at_dir(
        &ws.path,
        &[
            ("file link", "flows/file.yaml"),
            ("dir link", "flows/dir.yaml"),
            ("main link", "flows/main.yaml"),
            ("other", "flows/other.yaml"),
        ],
    );
    write_deja80_config(&ws.path, None);
    let base = init_git_repo_and_commit_all(&ws.path, "base");

    let assert_skipped = |report: &Value, skipped: Value| {
        assert_eq!(report["selection"]["fallbackAll"], false, "{report}");
        assert_eq!(report["selection"]["skippedGoals"], skipped, "{report}");
        for goal in report["goals"].as_array().unwrap() {
            assert_eq!(goal["selectionReason"], "changed-closure");
        }
    };

    // The target of a `runFlow` link, reached through a file link and through a directory link.
    write_tagged_flow(&ws, "shared/v1/sub.yaml", "sub edited");
    let report = deja80_run_all_changed_from(&ws.path, &base).await;
    assert_skipped(&report, json!(["main link", "other"]));

    // The target of the main flow itself.
    git_cmd_in(&ws.path, &["checkout", "-q", "--", "."]);
    write_tagged_flow(&ws, "shared/main.yaml", "main edited");
    let report = deja80_run_all_changed_from(&ws.path, &base).await;
    assert_skipped(&report, json!(["file link", "dir link", "other"]));

    // Repointing a directory link: git reports only `shared/current`.
    git_cmd_in(&ws.path, &["checkout", "-q", "--", "."]);
    fs::remove_file(ws.path.join("shared/current")).unwrap();
    symlink("v2", ws.path.join("shared/current")).unwrap();
    let report = deja80_run_all_changed_from(&ws.path, &base).await;
    assert_skipped(&report, json!(["file link", "main link", "other"]));
}

/// The main flow is a link into another directory, and only that directory has the subflow.
#[cfg(unix)]
#[tokio::test]
async fn regression_deja121_main_flow_link_uses_subflows_next_to_the_real_file() {
    use std::os::unix::fs::symlink;
    let ws = TempWs::new("deja121-main-link");
    ws.write_build("build/App.bin", b"build-v1");
    for version in ["v1", "v2"] {
        write_tagged_flow(&ws, &format!("shared/{version}/sub.yaml"), "sub");
        ws.write(
            &format!("shared/{version}/main.yaml"),
            &format!(
                "appId: {TEST_APP_ID}\n---\n- launchApp\n- runFlow: sub.yaml\n- assertVisible: Done\n"
            ),
        );
    }
    write_tagged_flow(&ws, "flows/other.yaml", "other");
    // Same name, but the linked flow does not use it.
    write_tagged_flow(&ws, "flows/sub.yaml", "unused");
    let link = ws.path.join("flows/main.yaml");
    seed_manifest_at_dir(
        &ws.path,
        &[
            ("linked", "shared/v1/main.yaml"),
            ("other", "flows/other.yaml"),
        ],
    );
    let manifest = fs::read_to_string(ws.path.join("deja.walks.json")).unwrap();
    ws.write(
        "deja.walks.json",
        &manifest.replace("shared/v1/main.yaml", "flows/main.yaml"),
    );
    symlink("../shared/v1/main.yaml", &link).unwrap();
    write_deja80_config(&ws.path, None);
    let base = init_git_repo_and_commit_all(&ws.path, "base");
    let skipped = async || {
        let report = deja80_run_all_changed_from(&ws.path, &base).await;
        assert_eq!(report["selection"]["fallbackAll"], false, "{report}");
        report["selection"]["skippedGoals"].clone()
    };

    write_tagged_flow(&ws, "shared/v1/sub.yaml", "sub edited");
    assert_eq!(skipped().await, json!(["other"]));

    git_cmd_in(&ws.path, &["checkout", "-q", "--", "."]);
    write_tagged_flow(&ws, "flows/sub.yaml", "still unused");
    assert_eq!(skipped().await, json!(["linked", "other"]));

    git_cmd_in(&ws.path, &["checkout", "-q", "--", "."]);
    fs::remove_file(&link).unwrap();
    symlink("../shared/v2/main.yaml", &link).unwrap();
    assert_eq!(skipped().await, json!(["other"]));
}

/// The alias is tracked by the repository but outside the workspace. Before and after it is repointed, it
/// leads to a file of the workspace, and none of these files changes.
#[cfg(unix)]
#[tokio::test]
async fn regression_deja121_r1_repointed_repository_alias_selects_the_goal() {
    use std::os::unix::fs::symlink;
    let repo = TempWs::new("deja121-repo-alias");
    let ws = repo.path.join("apps/mobile");
    for dir in ["build", "flows", "mobile"] {
        fs::create_dir_all(ws.join(dir)).unwrap();
    }
    fs::write(ws.join("build/App.bin"), b"build-v1").unwrap();
    for (rel, text) in [
        ("main.yaml", "one"),
        ("mobile/main.yaml", "two"),
        ("flows/other.yaml", "other"),
    ] {
        let yaml = format!(
            "appId: {TEST_APP_ID}\n---\n- launchApp\n- inputText: {text:?}\n- assertVisible: Done\n"
        );
        fs::write(ws.join(rel), yaml).unwrap();
    }
    let alias = repo.path.join("alias");
    symlink("apps", &alias).unwrap();
    symlink(
        "../../../alias/mobile/main.yaml",
        ws.join("flows/main.yaml"),
    )
    .unwrap();
    seed_manifest_at_dir(
        &ws,
        &[("aliased", "main.yaml"), ("other", "flows/other.yaml")],
    );
    let manifest = fs::read_to_string(ws.join("deja.walks.json")).unwrap();
    let manifest = manifest.replace("\"main.yaml\"", "\"flows/main.yaml\"");
    fs::write(ws.join("deja.walks.json"), manifest).unwrap();
    write_deja80_config(&ws, None);
    repo.write("unrelated.txt", "a");
    let base = init_git_repo_and_commit_all(&repo.path, "base");

    repo.write("unrelated.txt", "b");
    let report = deja80_run_all_changed_from(&ws, &base).await;
    assert_eq!(
        report["selection"]["skippedGoals"],
        json!(["aliased", "other"])
    );

    fs::remove_file(&alias).unwrap();
    symlink("apps/mobile", &alias).unwrap();
    let report = deja80_run_all_changed_from(&ws, &base).await;
    assert_eq!(report["selection"]["fallbackAll"], false, "{report}");
    assert_eq!(report["selection"]["skippedGoals"], json!(["other"]));
}

#[cfg(unix)]
#[tokio::test]
async fn regression_deja121_workspace_path_with_a_newline_keeps_its_prefix() {
    let repo = TempWs::new("deja121-newline");
    let ws = repo.path.join("apps\nmobile ");
    for dir in ["build", "flows"] {
        fs::create_dir_all(ws.join(dir)).unwrap();
    }
    fs::write(ws.join("build/App.bin"), b"build-v1").unwrap();
    let write_flow = |name: &str, text: &str| {
        let yaml = format!(
            "appId: {TEST_APP_ID}\n---\n- launchApp\n- inputText: {text:?}\n- assertVisible: Done\n"
        );
        fs::write(ws.join("flows").join(name), yaml).unwrap();
    };
    write_flow("g1.yaml", "g1");
    write_flow("g2.yaml", "g2");
    seed_manifest_at_dir(&ws, &[("g1", "flows/g1.yaml"), ("g2", "flows/g2.yaml")]);
    write_deja80_config(&ws, None);
    let base = init_git_repo_and_commit_all(&repo.path, "base");
    write_flow("g1.yaml", "edited");
    let report = deja80_run_all_changed_from(&ws, &base).await;
    assert_eq!(report["selection"]["fallbackAll"], false, "{report}");
    assert_eq!(report["selection"]["skippedGoals"], json!(["g2"]));
}

// ===========================================================================
// DEJA-71: UI graph and exploration
// ===========================================================================

/// A driver for an app whose home screen leads to `Offers` and `Settings`. `account` is shown on
/// the settings screen.
fn little_app(account: &str) -> MockDriver {
    let screen = |rows: &[(&str, &str)]| {
        let nodes = rows
            .iter()
            .enumerate()
            .map(|(index, (kind, label))| UiNode {
                index,
                element_type: (*kind).to_string(),
                frame: UiRect::new(10.0, 100.0 * (index + 1) as f64, 200.0, 40.0),
                ..node_with_label("", label)
            });
        hierarchy_with_nodes(TEST_APP_ID, nodes.collect())
    };
    let home = screen(&[
        ("StaticText", "Shop"),
        ("Button", "Offers"),
        ("Button", "Settings"),
    ]);
    let offers = screen(&[("StaticText", "Nothing on sale")]);
    let settings = screen(&[
        ("StaticText", "Settings"),
        ("Switch", "Dark mode"),
        ("StaticText", account),
    ]);

    let mut driver = MockDriver::new(vec![home.clone()]);
    let current = Arc::clone(&driver.hierarchies);
    let launched = home.clone();
    driver.on_launch = Some(Arc::new(move |_| {
        *current.lock().unwrap() = vec![launched.clone()];
    }));
    let current = Arc::clone(&driver.hierarchies);
    driver.on_tap = Some(Arc::new(move |point| {
        let mut current = current.lock().unwrap();
        if current[0].hierarchy_hash == home.hierarchy_hash {
            match point.y as u32 {
                200..240 => *current = vec![offers.clone()],
                300..340 => *current = vec![settings.clone()],
                _ => {}
            }
        }
    }));
    driver
}

fn write_graph_config(ws: &TempWs, extra: Value) {
    ws.write_build("build/App.bin", b"v1-bytes");
    let mut config = json!({
        "workspaceRoot": ".",
        "platform": "ios",
        "appId": TEST_APP_ID,
        "adapter": "maestro-ios/v1",
        "buildPath": "build/App.bin",
        "device": TEST_UDID,
        "env": { "LOGIN_PASSWORD": "hunter2-hunter2" },
        "fixtureCredentials": [{ "label": "Account", "value": "shopper@example.com" }],
    });
    config
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    ws.write("deja.config.json", &config.to_string());
}

/// Runs `deja <args>` and returns its exit code, stdout, stderr, and how many drivers it created.
async fn deja_with(ws: &TempWs, driver: MockDriver, args: &[&str]) -> (u8, String, String, usize) {
    let factory = Arc::new(MockFactory::new(Some("ios-27.2"), driver));
    let created = Arc::clone(&factory.create_calls);
    let (deps, captured) = make_deps(
        &ws.path,
        factory,
        default_probes(),
        CancellationToken::new(),
    );
    let code = run_cli_from_args(["deja"].iter().chain(args), &deps).await;
    let out = captured.lock().unwrap().clone();
    (code, out.stdout, out.stderr, created.load(Ordering::SeqCst))
}

/// `deja_with` for commands that must not touch a device.
async fn deja_graph(ws: &TempWs, args: &[&str]) -> (u8, String, String) {
    let (code, stdout, stderr, created) = deja_with(ws, MockDriver::new(vec![]), args).await;
    assert_eq!(created, 0, "{args:?} used a device");
    (code, stdout, stderr)
}

#[tokio::test]
async fn runs_record_a_redacted_graph_that_the_graph_commands_read() {
    let ws = TempWs::new("graph");
    write_graph_config(&ws, json!({}));
    ws.write(
        "flows/settings.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- tapOn: Settings\n- assertVisible: Dark mode\n",
    );

    // Without a store there is an empty graph, and reading it creates nothing.
    let (code, empty, _) = deja_graph(&ws, &["graph", "show"]).await;
    assert_eq!(code, 0);
    assert!(empty.contains("0 screens"), "{empty}");
    assert!(!ws.path.join(".deja").exists());

    let account = "shopper@example.com hunter2-hunter2";
    let remember = ["remember", "open settings", "--flow", "flows/settings.yaml"];
    let (code, _, stderr, _) = deja_with(&ws, little_app(account), &remember).await;
    assert_eq!(code, 0, "{stderr}");

    let (code, summary, _) = deja_graph(&ws, &["graph", "show"]).await;
    assert_eq!(code, 0);
    assert!(
        summary.contains("Shop") && summary.contains("Settings"),
        "{summary}"
    );

    let (_, shown, _) = deja_graph(&ws, &["graph", "show", "--format", "json"]).await;
    let graph: Value = serde_json::from_str(&shown).unwrap();
    assert_eq!(graph["nodes"].as_array().unwrap().len(), 2, "{shown}");
    let edges = graph["edges"].as_array().unwrap();
    let kinds: Vec<&Value> = edges.iter().map(|edge| &edge["actionKind"]).collect();
    assert_eq!(edges.len(), 2, "{shown}");
    assert!(kinds.contains(&&json!("launch")) && kinds.contains(&&json!("tap")));
    assert!(
        shown.contains("text=settings"),
        "element keys stay readable: {shown}"
    );

    let (_, mermaid, _) = deja_graph(&ws, &["graph", "show", "--format", "mermaid"]).await;
    assert!(mermaid.contains("-->"), "{mermaid}");

    // Neither the output nor the database holds the fixture value or the password.
    let store = fs::read(ws.path.join(".deja/memory/walks.sqlite")).unwrap();
    for secret in ["shopper@example.com", "hunter2-hunter2"] {
        for text in [&summary, &shown, &mermaid] {
            assert!(!text.contains(secret), "{text}");
        }
        let leaked = store
            .windows(secret.len())
            .any(|part| part == secret.as_bytes());
        assert!(!leaked, "the store holds {secret}");
    }

    // Another run counts up what is known instead of adding to it.
    let (code, _, stderr, _) = deja_with(&ws, little_app(account), &["run", "open settings"]).await;
    assert_eq!(code, 0, "{stderr}");
    let (code, path, _) =
        deja_graph(&ws, &["graph", "path", "launch", "dark mode", "--json"]).await;
    assert_eq!(code, 0);
    let path: Value = serde_json::from_str(&path).unwrap();
    let steps = path["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 2, "{path}");
    assert_eq!(steps[1]["actionKind"], "tap");
    assert_eq!(steps[1]["successCount"], 2);
    let (_, text, _) = deja_graph(&ws, &["graph", "path", "Shop", "Dark mode"]).await;
    assert!(text.contains("1. tap \"Settings\""), "{text}");

    for (query, why) in [
        ("Checkout", "no known screen matches"),
        ("Shop", "no known way"),
    ] {
        let (code, _, stderr) = deja_graph(&ws, &["graph", "path", "Dark mode", query]).await;
        assert_eq!(code, 1);
        assert!(stderr.contains(why), "{stderr}");
    }

    // The graph belongs to one app and platform.
    let (code, other, _) =
        deja_graph(&ws, &["graph", "show", "--platform", "android", "--json"]).await;
    assert_eq!(code, 0);
    let other: Value = serde_json::from_str(&other).unwrap();
    assert_eq!(
        (&other["nodes"], &other["platform"]),
        (&json!([]), &json!("android"))
    );

    let (code, cleared, _) = deja_graph(&ws, &["graph", "clear", "--json"]).await;
    assert_eq!(code, 0);
    let cleared: Value = serde_json::from_str(&cleared).unwrap();
    assert_eq!(cleared["deletedRows"], 4, "{cleared}");
    let (_, shown, _) = deja_graph(&ws, &["graph", "show", "--json"]).await;
    let graph: Value = serde_json::from_str(&shown).unwrap();
    assert_eq!(graph["nodes"], json!([]));
    // Walks and their history stay.
    let (code, _, stderr, _) = deja_with(&ws, little_app(account), &["run", "open settings"]).await;
    assert_eq!(code, 0, "{stderr}");
}

#[tokio::test]
async fn graph_diff_compares_the_screens_of_two_builds() {
    let ws = TempWs::new("graph-diff");
    write_graph_config(&ws, json!({}));
    ws.write(
        "flows/offers.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- tapOn: Offers\n- assertVisible: Nothing on sale\n",
    );
    ws.write(
        "flows/settings.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- tapOn: Settings\n- assertVisible: Dark mode\n",
    );
    let mut builds = Vec::new();
    for (bytes, flow) in [("v1", "flows/offers.yaml"), ("v2", "flows/settings.yaml")] {
        let build = ws.write_build("build/App.bin", bytes.as_bytes());
        builds.push(fingerprint_file(&ws.path, &build).unwrap());
        let (code, _, stderr, _) =
            deja_with(&ws, little_app(""), &["remember", flow, "--flow", flow]).await;
        assert_eq!(code, 0, "{stderr}");
    }

    let diff = |from: String, to: String| {
        let ws = &ws;
        async move {
            let args = [
                "graph",
                "diff",
                "--from-build",
                &from,
                "--to-build",
                &to,
                "--json",
            ];
            let (code, stdout, _) = deja_graph(ws, &args).await;
            (code, serde_json::from_str::<Value>(&stdout).unwrap())
        }
    };
    let (code, changed) = diff(builds[0][..10].to_string(), builds[1].clone()).await;
    assert_eq!(code, 0, "{changed}");
    assert_eq!(changed["fromBuild"], json!(builds[0]));
    assert_eq!(
        changed["addedScreens"].as_array().unwrap().len(),
        1,
        "{changed}"
    );
    assert_eq!(
        changed["missingScreens"].as_array().unwrap().len(),
        1,
        "{changed}"
    );
    assert_eq!(changed["brokenEdges"][0]["reason"], "missing", "{changed}");
    let (_, same) = diff(builds[0].clone(), builds[0].clone()).await;
    assert_eq!(same["addedScreens"], json!([]));
    let (code, unknown) = diff("feedface".to_string(), builds[1].clone()).await;
    assert_eq!((code, &unknown["code"]), (2, &json!("UNKNOWN_BUILD")));
    let args = [
        "graph",
        "diff",
        "--from-build",
        &builds[0],
        "--to-build",
        &builds[1],
    ];
    let (_, text, _) = deja_graph(&ws, &args).await;
    assert!(
        text.contains("+ screen") && text.contains("- screen"),
        "{text}"
    );
}

#[tokio::test]
async fn explore_writes_verifies_and_remembers_a_flow() {
    let ws = TempWs::new("explore");
    write_graph_config(&ws, json!({}));
    let account = "shopper@example.com";
    let explore = ["explore", "open settings", "--deterministic", "--json"];

    let args = [&explore[..], &["--out", "settings.yaml", "--remember"]].concat();
    let (code, stdout, stderr, created) = deja_with(&ws, little_app(account), &args).await;
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert_eq!(created, 1);
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["passed"], true, "{report}");
    assert_eq!(report["modelCalls"], 0);
    assert_eq!(report["flowPath"], "settings.yaml");
    assert_eq!(report["remembered"], true);
    assert!(!stdout.contains(account), "{stdout}");
    let flow = fs::read_to_string(ws.path.join("settings.yaml")).unwrap();
    assert_eq!(report["yaml"], json!(flow));
    assert!(
        flow.contains("tapOn") && flow.contains("assertVisible"),
        "{flow}"
    );

    // The walk replays without exploring, and the exploration filled the graph.
    let (code, _, stderr, _) = deja_with(&ws, little_app(account), &["run", "open settings"]).await;
    assert_eq!(code, 0, "{stderr}");
    let (code, ..) = deja_graph(&ws, &["graph", "path", "launch", "Dark mode"]).await;
    assert_eq!(code, 0);

    // Without `--out` the flow is only printed, and nothing is left behind or replaced.
    ws.write(".deja/explore/other.yaml", "of another run");
    let goal = ["explore", "settings", "--deterministic", "--remember"];
    let (code, stdout, stderr, _) = deja_with(&ws, little_app(account), &goal).await;
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(
        stdout.contains("PASSED") && stdout.contains("- launchApp"),
        "{stdout}"
    );
    let staged = fs::read_dir(ws.path.join(".deja/explore")).unwrap().count();
    assert_eq!(staged, 1);
    let other = fs::read_to_string(ws.path.join(".deja/explore/other.yaml")).unwrap();
    assert_eq!(other, "of another run");

    // An unreachable goal writes and remembers nothing.
    let args = [
        "explore",
        "buy a bicycle",
        "--deterministic",
        "--json",
        "--out",
        "bike.yaml",
        "--remember",
    ];
    let (code, stdout, _, _) = deja_with(&ws, little_app(account), &args).await;
    assert_eq!(code, 3, "{stdout}");
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(
        (&report["passed"], &report["remembered"]),
        (&json!(false), &json!(false))
    );
    assert!(!ws.path.join("bike.yaml").exists());
    let (code, ..) = deja_with(&ws, little_app(account), &["inspect", "buy a bicycle"]).await;
    assert_ne!(code, 0);
}

#[tokio::test]
async fn explore_refuses_a_flow_with_an_encoded_credential() {
    let ws = TempWs::new("explore-encoded-secret");
    let credentials = json!([{ "label": "Account", "value": "jane.doe@example.com" }]);
    write_graph_config(&ws, json!({ "fixtureCredentials": credentials }));
    // Redaction knows a value only as the config spells it.
    let shown = "jane.doe%40example.com";
    let explore = [
        "explore",
        "open the settings of jane doe",
        "--deterministic",
    ];
    for extra in [
        &["--out", "jane.yaml", "--remember", "--json"][..],
        &["--out", "jane.yaml"],
        &["--remember"],
        &["--json"],
    ] {
        let args = [&explore[..], extra].concat();
        let (code, stdout, stderr, created) = deja_with(&ws, little_app(shown), &args).await;
        let output = format!("{stdout}{stderr}");
        assert_eq!((code, created), (2, 1), "{extra:?}: {output}");
        assert!(output.contains("configured fixture credential"), "{output}");
        assert!(!output.contains("%40example"), "{extra:?}: {output}");
        if extra.contains(&"--json") {
            let error: Value = serde_json::from_str(&stdout).unwrap();
            assert_eq!(error["code"], "FORBIDDEN_SECRET", "{error}");
        }
        assert!(!ws.path.join("jane.yaml").exists(), "{extra:?}");
        assert!(!ws.path.join(".deja/explore").exists(), "{extra:?}");
        let inspect = ["inspect", "open the settings of jane doe"];
        let (code, ..) = deja_with(&ws, little_app(shown), &inspect).await;
        assert_ne!(code, 0, "{extra:?} remembered the walk");
    }

    // The same goal is fine if what the app shows is no credential.
    let args = [&explore[..], &["--out", "jane.yaml"]].concat();
    let (code, stdout, stderr, _) =
        deja_with(&ws, little_app("jane.doe%40example.org"), &args).await;
    assert_eq!(code, 0, "{stdout}{stderr}");
    let flow = fs::read_to_string(ws.path.join("jane.yaml")).unwrap();
    assert!(flow.contains("%40example"), "{flow}");
}

#[tokio::test]
async fn explore_refuses_bad_input_before_it_uses_a_device() {
    let ws = TempWs::new("explore-refuse");
    write_graph_config(&ws, json!({}));
    ws.write("mine.yaml", "keep me");
    let outside = format!("../{}.yaml", ws.path.file_name().unwrap().to_str().unwrap());
    for out in [
        "mine.yaml",
        outside.as_str(),
        ".deja/flow.yaml",
        "flow.txt",
        "missing/flow.yaml",
    ] {
        let args = ["explore", "open settings", "--out", out, "--json"];
        let (code, stdout, _, created) = deja_with(&ws, little_app(""), &args).await;
        assert_eq!((code, created), (2, 0), "{out}: {stdout}");
        assert!(stdout.contains("OUTPUT_PATH_REFUSED"), "{out}: {stdout}");
    }
    assert_eq!(
        fs::read_to_string(ws.path.join("mine.yaml")).unwrap(),
        "keep me"
    );
    for args in [&["explore"][..], &["explore", "x", "--max-steps", "0"]] {
        let (code, _, _, created) = deja_with(&ws, little_app(""), args).await;
        assert_eq!((code, created), (2, 0), "{args:?}");
    }
}

#[tokio::test]
async fn explore_remembers_in_a_manifest_only_as_an_owned_flow_file() {
    let ws = TempWs::new("explore-manifest");
    write_graph_config(&ws, json!({ "manifest": "deja.walks.json" }));
    let args = ["explore", "open settings", "--deterministic", "--remember"];
    let (code, _, stderr, created) = deja_with(&ws, little_app(""), &args).await;
    assert_eq!((code, created), (2, 0), "{stderr}");
    assert!(stderr.contains("--out"), "{stderr}");

    let args = [&args[..], &["--out", "settings.yaml"]].concat();
    let (code, stdout, stderr, _) = deja_with(&ws, little_app(""), &args).await;
    assert_eq!(code, 0, "{stdout}{stderr}");
    let manifest = fs::read_to_string(ws.path.join("deja.walks.json")).unwrap();
    let manifest: Value = serde_json::from_str(&manifest).unwrap();
    assert_eq!(manifest["manifestVersion"], 1, "{manifest}");
    let walk = &manifest["walks"][0];
    let closure = collect_flow_closure(&ws.path, &ws.path.join("settings.yaml")).unwrap();
    assert_eq!(walk["closureSha256"], json!(closure.sha256), "{manifest}");
    assert_eq!(
        walk["assertionsSha256"],
        json!(assertions_sha256(&closure).unwrap())
    );
    let (code, _, stderr, _) = deja_with(&ws, little_app(""), &["run", "open settings"]).await;
    assert_eq!(code, 0, "{stderr}");
}

#[tokio::test]
async fn graph_output_hides_secrets_added_after_recording() {
    let ws = TempWs::new("graph-late-secret");
    write_graph_config(&ws, json!({}));
    ws.write(
        "flows/late.yaml",
        "appId: dev.deja.test.app\n---\n- launchApp\n- tapOn: Settings\n- assertVisible: Dark mode\n",
    );
    let remember = ["remember", "late", "--flow", "flows/late.yaml"];
    let (code, _, stderr, _) = deja_with(&ws, little_app(""), &remember).await;
    assert_eq!(code, 0, "{stderr}");
    let outputs = async || {
        let mut all = String::new();
        for args in [
            &["graph", "show"][..],
            &["graph", "show", "--json"],
            &["graph", "show", "--format", "mermaid"],
            &["graph", "path", "launch", "Offers", "--json"],
        ] {
            all += &deja_graph(&ws, args).await.1;
        }
        all.to_lowercase()
    };
    assert!(outputs().await.contains("dark mode"));

    write_graph_config(
        &ws,
        json!({ "secrets": ["Dark mode"], "env": { "UI_TOKEN": "Settings" } }),
    );
    let hidden = outputs().await;
    assert!(hidden.contains("shop"), "{hidden}");
    for secret in ["dark", "settings"] {
        assert!(!hidden.contains(secret), "{secret} in {hidden}");
    }
}

#[tokio::test]
async fn explore_never_replaces_a_file_that_appears_while_it_runs() {
    let ws = TempWs::new("explore-race");
    write_graph_config(&ws, json!({}));
    let target = ws.path.join("settings.yaml");
    let mut driver = little_app("");
    let launched = driver.on_launch.take().unwrap();
    let raced = target.clone();
    let driver = driver.with_on_launch(Arc::new(move |count| {
        fs::write(&raced, "mine").unwrap();
        launched(count);
    }));
    let args = [
        "explore",
        "open settings",
        "--deterministic",
        "--out",
        "settings.yaml",
        "--remember",
        "--json",
    ];
    let (code, stdout, _, created) = deja_with(&ws, driver, &args).await;
    assert_eq!((code, created), (2, 1), "{stdout}");
    assert!(stdout.contains("OUTPUT_ERROR"), "{stdout}");
    assert_eq!(fs::read_to_string(&target).unwrap(), "mine");
    let (code, ..) = deja_with(&ws, little_app(""), &["run", "open settings"]).await;
    assert_eq!(code, 3, "nothing was remembered");
}

// ===========================================================================
// DEJA-116: network record, replay and faults in `deja test` and `deja run`
// ===========================================================================

/// Answers `count` requests with `{"order":"A-1"}`, and then stops listening.
fn serve_orders(count: usize) -> (String, std::thread::JoinHandle<()>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = std::thread::spawn(move || {
        for _ in 0..count {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut buffer = [0; 1024];
            while !request.windows(4).any(|end| end == b"\r\n\r\n") {
                let read = stream.read(&mut buffer).unwrap();
                request.extend_from_slice(&buffer[..read]);
            }
            let body = r#"{"order":"A-1"}"#;
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
    });
    (origin, server)
}

#[tokio::test]
async fn deja116_flows_record_and_then_replay_without_a_server() {
    let ws = TempWs::new("net-record-replay");
    write_suite_config(&ws, json!({}));
    let (origin, server) = serve_orders(1);
    ws.write(
        "net/order.yaml",
        &format!(
            "appId: {TEST_APP_ID}\n---\n- launchApp\n- evalScript: ${{output.res = http.get('{origin}/order')}}\n- assertTrue: ${{output.res.status == 200 && json(output.res.body).order == 'A-1'}}\n- assertTrue: ${{DEJA_NET_PROXY.startsWith('http://127.0.0.1:')}}\n- assertVisible: Done\n"
        ),
    );
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let test = |flags: &'static [&'static str]| {
        let argv = [&["deja", "test", "net", "--json"], flags].concat();
        let (ws, factory) = (&ws, &factory);
        async move { run_deja(ws, factory, &argv).await }
    };

    let (code, out) = test(&["--record-net", "cassettes/order.json"]).await;
    assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
    assert!(out.stderr.contains("recorded=1"), "{}", out.stderr);
    assert!(out.stderr.contains("DEJA_NET_PROXY"), "{}", out.stderr);
    server.join().unwrap();
    let proxied = |factory: &BatchMockFactory| {
        let ctx = factory.created_with.lock().unwrap().pop().unwrap();
        ctx.env.get("DEJA_NET_PROXY").cloned()
    };
    assert!(proxied(&factory).unwrap().starts_with("http://127.0.0.1:"));

    // The server is gone, so only the cassette can answer.
    let (code, out) = test(&["--replay-net", "cassettes/order.json"]).await;
    assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
    assert!(out.stderr.contains("replayed=1"), "{}", out.stderr);
    let (code, _) = test(&[]).await;
    assert_eq!(code, 1, "without the cassette there is no answer");
    assert_eq!(proxied(&factory), None);

    for (flags, counted) in [
        (
            &[
                "--replay-net",
                "cassettes/order.json",
                "--net-fault",
                "GET:/order=503",
            ][..],
            "faulted=1",
        ),
        (
            &["--replay-net", "cassettes/order.json", "--offline"],
            "faulted=1",
        ),
    ] {
        let (code, out) = test(flags).await;
        assert_eq!(code, 1, "{flags:?} {}", out.stderr);
        assert!(out.stderr.contains(counted), "{}", out.stderr);
    }

    // Refused before any device work.
    factory.created_with.lock().unwrap().clear();
    for (flags, reason) in [
        (&["--record-net", "../out.json"][..], "must be inside"),
        (&["--record-net", "deja.config.json"], "not a cassette"),
        (
            &["--record-net", "r.json", "--report", "r.json"],
            "same path",
        ),
        (&["--replay-net", "gone.json"], "cannot read cassette"),
        (&["--net-fault", "GET=1"], "invalid fault rule"),
    ] {
        let (code, out) = test(flags).await;
        assert_eq!(code, 2, "{flags:?} {}", out.stderr);
        assert!(out.stdout.contains(reason), "{flags:?} {}", out.stdout);
    }
    assert!(factory.created_with.lock().unwrap().is_empty());
}

#[tokio::test]
async fn deja116_a_run_with_a_network_flag_never_counts_for_the_gate() {
    let ws = TempWs::new("net-gate");
    write_suite_config(&ws, json!({"manifest": "deja.walks.json"}));
    write_suite_flow(&ws, "flows/a.yaml", "", "a");
    let entry = (
        "goal a",
        TEST_APP_ID,
        "ios",
        "maestro-ios/v1",
        "flows/a.yaml",
    );
    seed_manifest_walk(&ws, &[entry]);
    ws.write("goals.txt", "goal a\n");
    // The flow changed since it was recorded, so a plain `--verify` updates the manifest.
    write_suite_flow(&ws, "flows/a.yaml", "", "a  b");
    let manifest = || fs::read_to_string(ws.path.join("deja.walks.json")).unwrap();
    let before = manifest();
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let gate = ["deja", "gate", "--goals", "goals.txt"];
    for base in [&["deja", "run", "goal a"][..], &["deja", "run", "--all"]] {
        let argv = [base, &["--verify", "--net-fault", "*:/api/*=503"]].concat();
        let (code, out) = run_deja(&ws, &factory, &argv).await;
        assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
        for note in [
            "does not count for `deja gate`",
            "no request reached the network proxy",
        ] {
            assert!(out.stderr.contains(note), "{}", out.stderr);
        }
        assert_eq!(manifest(), before, "{argv:?}");
        assert_eq!(run_deja(&ws, &factory, &gate).await.0, 10, "{argv:?}");
    }
    let argv = ["deja", "run", "goal a", "--verify"];
    assert_eq!(run_deja(&ws, &factory, &argv).await.0, 0);
    assert_ne!(manifest(), before);
    assert_eq!(run_deja(&ws, &factory, &gate).await.0, 0);
}

#[tokio::test]
async fn deja116_cassettes_hide_secrets_given_with_env_flags() {
    const SECRET: &str = "correct-horse-battery";
    let ws = TempWs::new("net-env-secrets");
    write_suite_config(&ws, json!({"manifest": "deja.walks.json"}));
    let (origin, server) = serve_orders(3);
    ws.write(
        "flows/a.yaml",
        &format!(
            "appId: {TEST_APP_ID}\n---\n- launchApp\n- evalScript: |-\n    ${{http.post('{origin}/u/' + SHOP_PASSWORD, {{headers: {{'X-Note': SHOP_PASSWORD}}, body: SHOP_PASSWORD}})}}\n- assertVisible: Done\n"
        ),
    );
    let entry = (
        "goal a",
        TEST_APP_ID,
        "ios",
        "maestro-ios/v1",
        "flows/a.yaml",
    );
    seed_manifest_walk(&ws, &[entry]);
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let env = format!("SHOP_PASSWORD={SECRET}");
    for command in [
        &["test", "flows/a.yaml"][..],
        &["run", "goal a", "--verify"],
        &["run", "--all", "--verify"],
    ] {
        let flags = ["-e", &env, "--record-net", "shop.json"];
        let argv = [&["deja"], command, &flags].concat();
        let (code, out) = run_deja(&ws, &factory, &argv).await;
        assert_eq!(code, 0, "{argv:?} {}{}", out.stdout, out.stderr);
        assert!(out.stderr.contains("recorded=1"), "{}", out.stderr);
        let cassette = fs::read_to_string(ws.path.join("shop.json")).unwrap();
        assert!(!cassette.contains(SECRET), "{argv:?} {cassette}");
        assert!(cassette.contains("/u/REDACTED"), "{argv:?} {cassette}");
        fs::remove_file(ws.path.join("shop.json")).unwrap();
    }
    server.join().unwrap();

    let argv = ["deja", "test", "flows", "--offline", "-e", SECRET];
    let (code, out) = run_deja(&ws, &factory, &argv).await;
    assert_eq!(code, 2);
    assert!(!format!("{out:?}").contains(SECRET), "{out:?}");
}

#[tokio::test]
async fn deja116_a_recording_never_shares_a_path_with_the_junit_report() {
    let ws = TempWs::new("net-junit");
    write_suite_config(&ws, json!({"junit": "out/result.json"}));
    write_suite_flow(&ws, "flows/a.yaml", "", "a");
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let record = ["--record-net", "out/result.json"];
    for command in [
        &["test", "flows"][..],
        &["run", "goal a"],
        &["run", "--all"],
    ] {
        let argv = [&["deja"], command, &record].concat();
        let (code, out) = run_deja(&ws, &factory, &argv).await;
        assert_eq!(code, 2, "{argv:?} {}", out.stderr);
        assert!(out.stderr.contains("same path"), "{argv:?} {}", out.stderr);
    }
    assert_eq!(factory.total_create_calls(), 0);

    // `--junit` replaces the path from the config, so that one is free then.
    let argv = [
        &["deja", "test", "flows", "--junit", "out/junit.xml"],
        &record[..],
    ]
    .concat();
    let (code, out) = run_deja(&ws, &factory, &argv).await;
    assert_eq!(code, 0, "{}", out.stderr);
}

// ===========================================================================
// DEJA-114: `--trace` and `deja trace`
// ===========================================================================

/// The bundle directory and `trace.json` of the only trace artifact in `report`.
fn read_trace(ws: &TempWs, report: &Value) -> (PathBuf, Value) {
    let paths: Vec<_> = report["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|artifact| artifact["kind"] == "trace")
        .map(|artifact| artifact["path"].as_str().unwrap())
        .collect();
    let [path] = paths[..] else {
        panic!("expected one trace in {report}");
    };
    assert!(path.ends_with("/trace.html"), "{path}");
    let dir = ws.path.join(path).parent().unwrap().to_path_buf();
    let text = fs::read_to_string(dir.join("trace.json")).unwrap();
    (dir, serde_json::from_str(&text).unwrap())
}

/// Checks the modes of a bundle, and that no file in it holds the secret of [`write_evidence_ws`].
fn check_private_and_redacted(dir: &Path, ws: &TempWs) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let text = String::from_utf8_lossy(&fs::read(&path).unwrap()).into_owned();
        for secret in ["hunter2", ws.path.to_str().unwrap()] {
            assert!(!text.contains(secret), "{secret} in {}", path.display());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&path), 0o600, "{}", path.display());
            assert_eq!(mode(dir), 0o700);
        }
    }
}

fn statuses(trace: &Value) -> Vec<(u64, &str, &str)> {
    trace["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|step| {
            (
                step["attempt"].as_u64().unwrap(),
                step["action"].as_str().unwrap(),
                step["status"].as_str().unwrap(),
            )
        })
        .collect()
}

#[tokio::test]
async fn deja114_run_trace_covers_all_attempts_and_is_redacted() {
    let ws = TempWs::new("trace-run");
    write_evidence_ws(&ws, json!({}));
    let driver = scripted_driver(&[
        Launch::Passes,
        Launch::Passes,
        Launch::MissesButton,
        Launch::Passes,
    ]);
    assert_eq!(run_json(&ws, &driver, REMEMBER).await.0, 0);

    // Without `--trace` nothing is written.
    let (code, _) = run_json(&ws, &driver, &["deja", "run", "checkout", "--json"]).await;
    assert_eq!(code, 0);
    assert!(!ws.path.join(".deja/reports/traces").exists());

    let args = [
        "deja",
        "run",
        "--trace",
        "checkout",
        "--rerun-failed",
        "--json",
    ];
    let (code, rep) = run_json(&ws, &driver, &args).await;
    assert_eq!(code, 7, "{rep}");
    let (dir, trace) = read_trace(&ws, &rep);
    assert!(dir.starts_with(ws.path.join(".deja/reports/traces")));
    check_private_and_redacted(&dir, &ws);
    assert_eq!(
        statuses(&trace),
        [
            (1, "launchApp", "passed"),
            (1, "tapOn", "failed"),
            (2, "launchApp", "passed"),
            (2, "tapOn", "passed"),
            (2, "assertVisible", "passed"),
        ]
    );
    assert_eq!(trace["goal"], "checkout");
    assert_eq!(trace["outcome"], "flaky");
    assert_eq!(trace["failingStep"], 2);
    let failed = &trace["steps"][1];
    assert_eq!(failed["error"]["category"], "selector");
    assert_eq!(failed["flowLine"], 4);
    let label = failed["hierarchy"]["nodes"][0]["label"].as_str().unwrap();
    assert!(label.starts_with("Signed in as <redacted"), "{label}");
    assert_eq!(
        trace["steps"][3]["tapPoint"],
        json!({"x": 60.0, "y": 42.0, "viewportWidth": 390.0, "viewportHeight": 844.0})
    );
    for step in trace["steps"].as_array().unwrap() {
        assert!(dir.join(step["screenshot"].as_str().unwrap()).is_file());
    }
    let html = fs::read_to_string(dir.join("trace.html")).unwrap();
    assert_eq!(html.matches("data:image/png;base64,").count(), 5);
}

#[tokio::test]
async fn deja114_test_trace_goes_to_a_directory_per_flow() {
    let ws = TempWs::new("trace-suite");
    write_suite_config(&ws, json!({}));
    write_suite_flow(&ws, "flows/a.yaml", "", "a");
    write_suite_flow(&ws, "flows/b.yaml", "", "b");
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let argv = ["deja", "test", "flows", "--trace=out/traces", "--json"];
    let (code, out) = run_deja(&ws, &factory, &argv).await;
    assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
    let report: Value = serde_json::from_str(&out.stdout).unwrap();
    let mut dirs = Vec::new();
    for (goal, name) in report["goals"].as_array().unwrap().iter().zip(["a", "b"]) {
        let (dir, trace) = read_trace(&ws, &goal["report"]);
        assert_eq!(dir.parent().unwrap(), ws.path.join("out/traces"));
        assert_eq!(trace["goal"], format!("flows/{name}.yaml"));
        assert_eq!(trace["steps"].as_array().unwrap().len(), 3);
        assert!(trace.get("failingStep").is_none());
        dirs.push(dir);
    }
    assert_ne!(dirs[0], dirs[1]);

    for bad in ["../out", ".deja/memory/x", "deja.config.json"] {
        let argv = ["deja", "test", "flows", &format!("--trace={bad}")];
        let (code, out) = run_deja(&ws, &factory, &argv).await;
        assert_eq!(code, 2, "{bad}");
        assert!(out.stderr.contains("`--trace`"), "{}", out.stderr);
    }
    #[cfg(unix)]
    {
        let outside = TempWs::new("trace-outside");
        std::os::unix::fs::symlink(&outside.path, ws.path.join("link")).unwrap();
        let argv = ["deja", "test", "flows", "--trace=link/x"];
        assert_eq!(run_deja(&ws, &factory, &argv).await.0, 2);
        assert_eq!(fs::read_dir(&outside.path).unwrap().count(), 0);
    }
}

#[tokio::test]
async fn deja114_cancelled_runs_leave_no_trace() {
    let ws = TempWs::new("trace-cancel");
    write_evidence_ws(&ws, json!({}));
    let mut driver = scripted_driver(&[Launch::Passes, Launch::MissesButton]);
    assert_eq!(run_json(&ws, &driver, REMEMBER).await.0, 0);
    let cancel = CancellationToken::new();
    driver.screenshot = MockScreenshot::Cancels(cancel.clone());
    let argv = ["deja", "run", "checkout", "--trace", "--json"];
    let (code, out) = run_cancellable(&ws, &driver, &argv, cancel).await;
    assert_ne!(code, 0);
    assert!(!out.stdout.contains("trace.html"), "{}", out.stdout);
    let traces = ws.path.join(".deja/reports/traces");
    assert!(!traces.exists() || fs::read_dir(traces).unwrap().count() == 0);
}

#[tokio::test]
async fn deja114_trace_build_and_inspect_accept_every_input() {
    let ws = TempWs::new("trace-build");
    write_evidence_ws(&ws, json!({}));
    let driver = scripted_driver(&[Launch::Passes, Launch::MissesDone]);
    assert_eq!(run_json(&ws, &driver, REMEMBER).await.0, 0);
    let (code, rep) = run_json(
        &ws,
        &driver,
        &[
            "deja",
            "run",
            "checkout",
            "--trace",
            "--report",
            "report.json",
            "--json",
        ],
    )
    .await;
    assert_eq!(code, 1, "{rep}");
    let (bundle, _) = read_trace(&ws, &rep);
    let trace_json = bundle.join("trace.json");
    let evidence_path = rep["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|artifact| artifact["kind"] == "failure-trace")
        .unwrap()["path"]
        .as_str()
        .unwrap();
    let failures = ws.path.join(evidence_path).parent().unwrap().to_path_buf();
    // The same report, as a run without `--trace` leaves it.
    let mut plain = rep.clone();
    plain["artifacts"]
        .as_array_mut()
        .unwrap()
        .retain(|artifact| artifact["kind"] != "trace");
    let plain = ws.write("plain.json", &plain.to_string());

    for (input, screenshots) in [
        (&trace_json, 3),
        (&bundle, 3),
        (&ws.path.join("report.json"), 3),
        (&plain, 1),
        (&failures, 1),
    ] {
        let input = input.to_str().unwrap();
        let argv = ["deja", "trace", "inspect", input, "--json"];
        let (code, summary) = run_json(&ws, &driver, &argv).await;
        assert_eq!(code, 0, "{input}: {summary}");
        assert_eq!(summary["goal"], "checkout", "{input}");
        assert_eq!(
            summary["steps"],
            json!({"total": 3, "passed": 2, "failed": 1, "skipped": 0}),
            "{input}"
        );
        assert_eq!(summary["slowestSteps"].as_array().unwrap().len(), 3);
        let failing = &summary["failingStep"];
        assert_eq!(failing["index"], 3, "{input}");
        assert_eq!(failing["action"], "assertVisible");
        assert_eq!(failing["flowLine"], 6);
        assert_eq!(failing["error"]["category"], "product_assertion");
        assert_eq!(summary["artifacts"]["screenshots"], screenshots, "{input}");

        let argv = [
            "deja",
            "trace",
            "build",
            input,
            "--out",
            "out/t.html",
            "--json",
        ];
        let (code, built) = run_json(&ws, &driver, &argv).await;
        assert_eq!(code, 0, "{input}: {built}");
        assert_eq!(built["path"], "out/t.html");
        assert_eq!(built["embeddedScreenshots"], screenshots, "{input}");
        let html = fs::read_to_string(ws.path.join("out/t.html")).unwrap();
        assert!(html.contains("deja-trace-data") && !html.contains("hunter2"));
    }

    let bundle = bundle.to_str().unwrap();
    let (code, out) = run_with(&ws, &driver, &["deja", "trace", "inspect", bundle]).await;
    assert_eq!(code, 0);
    assert!(out.stdout.contains("failing step: #3"), "{}", out.stdout);

    for argv in [
        ["deja", "trace", "build", bundle, "--out=../t.html"],
        [
            "deja",
            "trace",
            "build",
            bundle,
            "--out=flows/checkout.yaml",
        ],
        ["deja", "trace", "build", "missing", "--out=t.html"],
        ["deja", "trace", "build", "deja.config.json", "--out=t.html"],
    ] {
        let (code, out) = run_with(&ws, &driver, &argv).await;
        assert_eq!(code, 2, "{argv:?}");
        assert!(out.stderr.starts_with("deja trace error: "), "{out:?}");
    }
}

/// A bundle whose directory and file names hold a secret, with one screenshot that is too large to embed.
#[tokio::test]
async fn regression_deja123_trace_build_finds_and_hides_secret_file_names() {
    let ws = TempWs::new("trace-names");
    write_evidence_ws(&ws, json!({"redact": ["acme-launch"]}));
    let driver = scripted_driver(&[Launch::Passes]);
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    let bundle = ws.path.join("acme-launch/bundle");
    fs::create_dir_all(&bundle).unwrap();
    fs::write(bundle.join("acme-launch-1.png"), &png).unwrap();
    png.push(0);
    for large in ["acme-launch-2.png", "large.png"] {
        fs::write(bundle.join(large), &png).unwrap();
        let file = fs::OpenOptions::new().write(true).open(bundle.join(large));
        file.unwrap().set_len(40 * 1024 * 1024).unwrap();
    }
    let names = ["acme-launch-1.png", "acme-launch-2.png", "large.png"];
    let steps: Vec<_> = (1..)
        .zip(names)
        .map(|(index, name)| {
            json!({"index": index, "attempt": 1, "command": "Back", "action": "back",
                "status": "passed", "startedAtMs": 0, "durationMs": 1, "screenshot": name})
        })
        .collect();
    let trace = json!({"schemaVersion": 1, "kind": "deja-trace", "goal": "checkout",
        "outcome": "passed", "passed": true, "durationMs": 3, "steps": steps});
    fs::write(bundle.join("trace.json"), trace.to_string()).unwrap();

    // Next to the screenshots, one with a harmless name can be linked. From elsewhere, none can.
    for (out, linked, omitted) in [("acme-launch/bundle/t.html", 1, 1), ("out/t.html", 0, 2)] {
        let argv = [
            "deja",
            "trace",
            "build",
            bundle.to_str().unwrap(),
            "--out",
            out,
            "--json",
        ];
        let (code, captured) = run_with(&ws, &driver, &argv).await;
        assert_eq!(code, 0, "{captured:?}");
        let built: Value = serde_json::from_str(&captured.stdout).unwrap();
        assert_eq!(built["embeddedScreenshots"], 1, "{built}");
        assert_eq!(built["linkedScreenshots"], linked, "{built}");
        assert_eq!(built["omittedScreenshots"], omitted, "{built}");
        assert!(captured.stderr.contains("were left out"), "{captured:?}");
        let html = fs::read_to_string(ws.path.join(out)).unwrap();
        assert!(!html.contains("acme"), "{out}");
        assert!(!html.contains("../"), "{out}");
        assert_eq!(html.contains("\"./large.png\""), linked == 1, "{out}");
        assert!(html.contains("\"screenshot-0001.png\":\"data:image/png;base64,"));
        assert!(html.contains("\"screenshot\":\"screenshot-0001.png\""));
    }
}

#[tokio::test]
async fn deja114_trace_shows_the_redacted_crash_report() {
    let ws = TempWs::new("trace-crash");
    write_evidence_ws(&ws, json!({"crashReportDirectory": "crashes"}));
    ws.write(
        "crashes/App.ips",
        "{\"app_name\":\"App\"}\n{\"note\": \"as hunter2-secret\"}\n",
    );
    let driver = scripted_driver(&[Launch::Passes, Launch::MissesButton]);
    assert_eq!(run_json(&ws, &driver, REMEMBER).await.0, 0);
    let driver = driver.with_crash(DriverCrashSignal {
        source: CrashSignalSource::CrashReport,
        report_file: Some("App.ips".to_string()),
        process: Some("App".to_string()),
        detail: None,
    });
    let argv = ["deja", "run", "checkout", "--trace", "--json"];
    let (code, rep) = run_json(&ws, &driver, &argv).await;
    assert_eq!(code, 1, "{rep}");
    let (dir, trace) = read_trace(&ws, &rep);
    check_private_and_redacted(&dir, &ws);
    assert_eq!(trace["steps"][1]["error"]["category"], "app_crash");
    let crash = trace["crashReport"].as_str().unwrap();
    assert!(crash.contains("app_name"), "{crash}");
}

// ===========================================================================
// `--https`, `--trust-ca` and `--auto-proxy`
// ===========================================================================

#[tokio::test]
async fn https_faults_reach_flow_scripts_and_devices_are_wired_for_the_run() {
    let ws = TempWs::new("net-https");
    write_suite_config(&ws, json!({}));
    // Nothing resolves this name, so only the proxy can answer.
    ws.write(
        "net/order.yaml",
        &format!(
            "appId: {TEST_APP_ID}\n---\n- launchApp\n- evalScript: ${{output.res = http.get('https://shop.invalid/order')}}\n- assertTrue: ${{output.res.status == 503}}\n- assertTrue: ${{DEJA_NET_PROXY_URL == DEJA_NET_PROXY}}\n- assertVisible: Done\n"
        ),
    );
    let fault = "GET:https://shop.invalid/order=503";
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let argv = ["deja", "test", "net", "--net-fault", fault];
    let (code, _) = run_deja(&ws, &factory, &argv).await;
    assert_eq!(code, 1, "the proxy cannot read HTTPS without `--https`");
    assert!(!ws.path.join(".deja/ca").exists());
    let wired = |factory: &BatchMockFactory| {
        let mut wired = factory.wired.lock().unwrap();
        wired.drain(..).collect::<Vec<_>>()
    };
    let detached = format!("detach {TEST_UDID}");
    assert_eq!(
        wired(&factory),
        [
            format!("ios {TEST_UDID} system=false ca=false"),
            detached.clone()
        ]
    );

    let https = [&argv[..], &["--https"]].concat();
    let (code, out) = run_deja(&ws, &factory, &https).await;
    assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
    for note in [
        "created a local CA",
        "faulted=1",
        "`--trust-ca`",
        "connectionProxyDictionary",
        "kept its proxy",
    ] {
        assert!(out.stderr.contains(note), "{note}: {}", out.stderr);
    }
    assert!(ws.path.join(".deja/ca/ca.pem").is_file());
    assert_eq!(wired(&factory).len(), 2);

    let (code, out) = run_deja(&ws, &factory, &[&https[..], &["--trust-ca"]].concat()).await;
    assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
    assert!(!out.stderr.contains("created a local CA"), "{}", out.stderr);
    assert!(!out.stderr.contains("`--trust-ca`"), "{}", out.stderr);
    assert_eq!(
        wired(&factory),
        [format!("ios {TEST_UDID} system=false ca=true"), detached]
    );

    // A device that cannot be prepared only matters if that was asked for.
    let mut failing = BatchMockFactory::new(Some("ios-27.2"));
    failing
        .fail_wiring_devices
        .insert(TEST_UDID.to_string(), "no such device".to_string());
    let failing = Arc::new(failing);
    let (code, out) = run_deja(&ws, &failing, &https).await;
    assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
    assert!(out.stderr.contains("no such device"), "{}", out.stderr);
    let created = failing.total_create_calls();
    let (code, out) = run_deja(&ws, &failing, &[&https[..], &["--trust-ca"]].concat()).await;
    assert_eq!(code, 2, "{}{}", out.stdout, out.stderr);
    assert!(out.stderr.contains("no such device"), "{}", out.stderr);
    assert_eq!(failing.total_create_calls(), created);
}

#[tokio::test]
async fn every_android_device_of_a_run_gets_the_proxy_once() {
    let ws = TempWs::new("net-android");
    write_suite_config(
        &ws,
        json!({
            "platform": "android",
            "adapter": "maestro-android/v1",
            "device": "emulator-5554",
        }),
    );
    write_suite_flow(&ws, "flows/a.yaml", "", "a");
    let run = |extra: &'static [&'static str]| {
        let argv = [&["deja", "test", "flows", "--offline"], extra].concat();
        let ws = &ws;
        async move {
            let factory = Arc::new(BatchMockFactory::new(Some("android-36")));
            let (_, out) = run_deja(ws, &factory, &argv).await;
            let wired = factory.wired.lock().unwrap().clone();
            (wired, out.stderr)
        }
    };
    let (wired, stderr) = run(&["--auto-proxy"]).await;
    assert_eq!(
        wired,
        [
            "android emulator-5554 system=true ca=false",
            "detach emulator-5554"
        ]
    );
    assert!(
        stderr.contains("apps on the device use the proxy"),
        "{stderr}"
    );
    const DEVICES: &str = "emulator-1,emulator-1,emulator-2,emulator-3";
    let (wired, _) = run(&["--devices", DEVICES, "--shards", "2"]).await;
    assert_eq!(
        wired,
        [
            "android emulator-1 system=false ca=false",
            "android emulator-2 system=false ca=false",
            "detach emulator-1",
            "detach emulator-2"
        ]
    );
}

#[tokio::test]
async fn a_failed_setup_undoes_other_devices_and_closes_the_proxy() {
    let ws = TempWs::new("net-setup-fails");
    write_suite_config(
        &ws,
        json!({
            "platform": "android",
            "adapter": "maestro-android/v1",
            "device": "emulator-5554",
        }),
    );
    write_suite_flow(&ws, "flows/a.yaml", "", "a");
    let mut factory = BatchMockFactory::new(Some("android-36"));
    factory
        .fail_wiring_devices
        .insert("emulator-2".to_string(), "it is locked".to_string());
    let factory = Arc::new(factory);
    let argv = [
        "deja",
        "test",
        "flows",
        "--offline",
        "--auto-proxy",
        "--devices",
        "emulator-1,emulator-2,emulator-3",
    ];
    let (code, out) = run_deja(&ws, &factory, &argv).await;
    assert_eq!(code, 2, "{}{}", out.stdout, out.stderr);
    for shown in ["it is locked", "emulator-1 kept its proxy"] {
        assert!(out.stderr.contains(shown), "{shown}: {}", out.stderr);
    }
    assert_eq!(
        *factory.wired.lock().unwrap(),
        [
            "android emulator-1 system=true ca=false",
            "android emulator-2 system=true ca=false",
            "detach emulator-1"
        ]
    );
    assert_eq!(factory.total_create_calls(), 0);
    let port = factory.wired_ports.lock().unwrap()[0];
    let connected = tokio::net::TcpStream::connect(("127.0.0.1", port)).await;
    assert!(connected.is_err(), "the proxy still listens on {port}");
}

/// The app only gets a port that every device sends to the proxy, also without `--auto-proxy`.
#[tokio::test]
async fn a_port_that_a_device_uses_for_something_else_is_never_given_to_the_app() {
    let ws = TempWs::new("net-port-taken");
    write_suite_config(
        &ws,
        json!({
            "platform": "android",
            "adapter": "maestro-android/v1",
            "device": "emulator-5554",
        }),
    );
    write_suite_flow(&ws, "flows/a.yaml", "", "a");
    let argv = [
        "deja",
        "test",
        "flows",
        "--offline",
        "--devices",
        "emulator-1,emulator-2",
    ];
    let run = async |taken: usize| {
        let factory = Arc::new(BatchMockFactory::new(Some("android-36")));
        let taken_ports = BTreeMap::from([("emulator-2".to_string(), taken)]);
        *factory.taken_ports.lock().unwrap() = taken_ports;
        let (code, out) = run_deja(&ws, &factory, &argv).await;
        (factory, code, out)
    };

    let (factory, code, out) = run(2).await;
    assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
    let ports = factory.wired_ports.lock().unwrap().clone();
    // Both devices for each port, since they share one address.
    let [a, _, b, _, c, d] = ports[..] else {
        panic!("{ports:?}");
    };
    assert!(a != b && b != c && a != c && c == d, "{ports:?}");
    let created = std::mem::take(&mut *factory.created_with.lock().unwrap());
    assert!(!created.is_empty());
    for ctx in created {
        let expected = format!("http://127.0.0.1:{c}");
        assert_eq!(ctx.env.get("DEJA_NET_PROXY"), Some(&expected));
    }
    let detached = |factory: &BatchMockFactory| {
        let wired = factory.wired.lock().unwrap();
        let ends = wired.iter().filter(|line| *line == "detach emulator-1");
        ends.count()
    };
    assert_eq!(detached(&factory), 3);
    for port in [a, b, c] {
        let connected = tokio::net::TcpStream::connect(("127.0.0.1", port)).await;
        assert!(connected.is_err(), "a proxy still listens on {port}");
    }

    let (factory, code, out) = run(usize::MAX).await;
    assert_eq!(code, 2, "{}{}", out.stdout, out.stderr);
    assert!(out.stderr.contains("is taken"), "{}", out.stderr);
    assert_eq!(factory.total_create_calls(), 0, "no app may start");
    assert_eq!(factory.wired_ports.lock().unwrap().len(), 10);
    assert_eq!(detached(&factory), 5);
}

#[tokio::test]
async fn only_devices_of_an_accepted_command_are_wired() {
    const UPPER: &str = "BA555783-AC7E-46E3-B749-34F9499B2C2B";
    const LOWER: &str = "ba555783-ac7e-46e3-b749-34f9499b2c2b";
    let ws = TempWs::new("net-targets");
    write_suite_config(&ws, json!({ "device": LOWER }));
    write_suite_flow(&ws, "flows/a.yaml", "", "a");
    let run = async |argv: &str| {
        let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
        let argv = format!("deja {argv} --offline --https --trust-ca");
        let argv: Vec<&str> = argv.split(' ').collect();
        let (code, out) = run_deja(&ws, &factory, &argv).await;
        let wired = factory.wired.lock().unwrap().clone();
        (code, wired, out.stdout + &out.stderr)
    };
    let two = format!("{UPPER},{TEST_UDID}");
    for (argv, reason) in [
        (
            "test flows --platform android".to_string(),
            "does not match the config",
        ),
        ("test flows --shards 2".to_string(), "`--shards 2` needs"),
        ("test flows --shard 3/2".to_string(), "`--shard`"),
        (
            format!("test flows --devices {UPPER},nonsense"),
            "must be a simulator UDID",
        ),
        (format!("run a --devices {two}"), "only valid with"),
        (
            format!("run --all --devices {two} --device {UPPER}"),
            "cannot combine",
        ),
        ("run a --retries 11".to_string(), "between 0 and 10"),
    ] {
        let (code, wired, shown) = run(&argv).await;
        assert_eq!(code, 2, "{argv}: {shown}");
        assert!(shown.contains(reason), "{argv}: {shown}");
        assert!(wired.is_empty(), "{argv}: {wired:?}");
        assert!(!ws.path.join(".deja/ca").exists(), "{argv}");
    }
    let both = format!("test flows --devices {LOWER},{UPPER}");
    for argv in ["test flows", &both] {
        let (_, wired, shown) = run(argv).await;
        let expected = [
            format!("ios {UPPER} system=false ca=true"),
            format!("detach {UPPER}"),
        ];
        assert_eq!(wired, expected, "{argv}: {shown}");
    }
}

#[tokio::test]
async fn outputs_cannot_replace_the_ca() {
    let ws = TempWs::new("net-ca-paths");
    let configure = |extra: Value| write_suite_config(&ws, extra);
    configure(json!({}));
    write_suite_flow(&ws, "flows/a.yaml", "", "a");
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let run = async |argv: &[&str]| {
        let argv = [&["deja"], argv, &["--offline", "--https"]].concat();
        run_deja(&ws, &factory, &argv).await
    };
    let refused = async |argv: &[&str]| {
        let (code, out) = run(argv).await;
        assert_eq!(code, 2, "{argv:?}: {}", out.stderr);
        let shown = out.stdout + &out.stderr;
        assert!(
            shown.contains("an output has the path of the CA"),
            "{argv:?}: {shown}"
        );
    };
    // Also before there is a CA.
    refused(&["test", "flows", "--report", ".deja/ca/CA.pem"]).await;
    assert!(!ws.path.join(".deja/ca").exists());

    run(&["test", "flows"]).await;
    run(&["test", "flows", "--ca-dir", "own"]).await;
    let files = [
        ".deja/ca/ca.pem",
        ".deja/ca/ca-key.pem",
        "own/ca.pem",
        "own/ca-key.pem",
    ];
    let read = || files.map(|file| fs::read(ws.path.join(file)).unwrap());
    let before = read();
    for file in files {
        let dir = file.rsplit_once('/').unwrap().0;
        let ca_dir = ["--ca-dir", dir];
        let trace = format!("--trace={file}");
        for output in [
            &["test", "flows", "--junit", file][..],
            &["test", "flows", "--report", file],
            &["test", "flows", "--markdown-summary", file],
            &["test", "flows", "--html-report", file],
            &["test", "flows", &trace],
            &["test", "flows", "-e", "broken", "--junit", file],
            &["run", "a", "--junit", file],
            &["run", "a", "--report", file],
            &["run", "a", &trace],
        ] {
            refused(&[output, &ca_dir].concat()).await;
        }
        configure(json!({ "junit": file }));
        refused(&[&["test", "flows"][..], &ca_dir].concat()).await;
        refused(&[&["run", "a"][..], &ca_dir].concat()).await;
        configure(json!({}));
    }
    assert!(read() == before, "a CA file was changed");
}

/// The default CA is in `workspaceRoot`, which can be another directory than the current one.
#[tokio::test]
async fn the_default_ca_is_looked_for_in_the_workspace_root() {
    let ws = TempWs::new("net-ca-root");
    write_suite_config(&ws, json!({ "workspaceRoot": "app" }));
    write_suite_flow(&ws, "app/flows/a.yaml", "", "a");
    fs::write(ws.path.join("app/app.bin"), "build").unwrap();
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let run = async |argv: &[&str]| {
        let argv = [&["deja", "test", "app/flows", "--https", "--offline"], argv].concat();
        let (code, out) = run_deja(&ws, &factory, &argv).await;
        (code, out.stdout + &out.stderr)
    };
    let refusal = "an output has the path of the CA";
    // Nothing is special about this directory.
    let (_, shown) = run(&["--junit", ".deja/ca/ca.pem"]).await;
    assert!(!shown.contains(refusal), "{shown}");

    let ca = ws.path.join("app/.deja/ca/ca.pem");
    let before = fs::read(&ca).unwrap();
    for argv in [
        &["--report", "app/.deja/ca/ca.pem"][..],
        &["--junit", "app/.deja/ca/ca.pem"],
        &["--junit", "own/ca.pem", "--ca-dir", "own"],
    ] {
        let (code, shown) = run(argv).await;
        assert_eq!(code, 2, "{argv:?}: {shown}");
        assert!(shown.contains(refusal), "{argv:?}: {shown}");
    }
    assert!(fs::read(&ca).unwrap() == before);

    // With a config that cannot be read, the error report still replaces no CA.
    ws.write("deja.config.json", "{");
    for argv in [
        &["--junit", ".deja/ca/ca-key.pem"][..],
        &["--junit", "own/ca-key.pem", "--ca-dir", "own"],
    ] {
        let (code, shown) = run(argv).await;
        assert_eq!(code, 2, "{argv:?}: {shown}");
        assert!(shown.contains(refusal), "{argv:?}: {shown}");
    }
}

#[tokio::test]
async fn a_checkpoint_belongs_to_the_ca_it_was_made_with() {
    use clap::Parser;
    use deja_cli::cli::{Cli, Commands};
    use deja_cli::commands::net::{NetRequest, begin};
    use deja_cli::config::CommandCapability;

    let ws = TempWs::new("net-ca-signature");
    write_suite_config(&ws, json!({}));
    let signature = async |flags: &str| {
        let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
        let (deps, _) = make_deps(
            &ws.path,
            factory as Arc<dyn DriverFactory>,
            default_probes(),
            CancellationToken::new(),
        );
        let argv = format!("deja test flows --net-fault GET:/a=503 {flags}");
        let cli = Cli::try_parse_from(argv.split_whitespace()).unwrap();
        let Some(Commands::Test(args)) = cli.command else {
            unreachable!()
        };
        let request = NetRequest {
            command: "test",
            flags: &args.net,
            explicit_config: None,
            capability: CommandCapability::Test {
                installed_app: false,
            },
            usage: Ok(()),
            platform: None,
            devices: Vec::new(),
            shards: None,
            env: &[],
            junit: None,
            outputs: Vec::new(),
            traced: false,
            json_mode: false,
            summary: false,
        };
        let active = begin(request, &deps).await.unwrap().unwrap();
        let session = active.deps().net.clone().unwrap();
        assert_eq!(session.failure, None);
        active.finish(0).await;
        session.signature.clone()
    };
    let plain = signature("").await;
    let first = signature("--https --ca-dir first").await;
    let second = signature("--https --ca-dir second").await;
    assert_eq!(first, signature("--https --ca-dir first").await);
    assert_ne!(first, second);
    let fingerprint = deja_cli::net_ca::CertAuthority::load(&ws.path.join("first"))
        .unwrap()
        .fingerprint();
    assert_eq!(first, format!("{plain}\nhttps:{fingerprint}"));
}

// ===========================================================================
// `deja test --watch`
// ===========================================================================

/// A `deja test --watch` that is running in the background of a test.
struct Watching {
    captured: Arc<Mutex<deja_cli::output::CapturedOutput>>,
    cancel: CancellationToken,
    signal: Arc<AtomicU8>,
    task: tokio::task::JoinHandle<u8>,
}

impl Watching {
    fn start(ws: &TempWs, factory: &Arc<BatchMockFactory>, argv: &[&str]) -> Self {
        let cancel = CancellationToken::new();
        let (deps, captured) = make_deps(
            &ws.path,
            Arc::clone(factory) as Arc<dyn DriverFactory>,
            default_probes(),
            cancel.clone(),
        );
        let signal = Arc::clone(&deps.cancel_signal);
        let argv: Vec<String> = ["deja", "test", "--watch", "--watch-debounce-ms", "50"]
            .iter()
            .chain(argv)
            .map(ToString::to_string)
            .collect();
        let task = tokio::spawn(async move { run_cli_from_args(argv, &deps).await });
        Self {
            captured,
            cancel,
            signal,
            task,
        }
    }

    /// Waits until `text` was printed `times` times.
    async fn until(&self, text: &str, times: usize) {
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        loop {
            let out = self.captured.lock().unwrap().clone();
            if out.stderr.matches(text).count() >= times {
                return;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "no {text:?}: {}{}",
                out.stdout,
                out.stderr
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    async fn idle_after_run(&self, run: usize) {
        self.until("Press Ctrl-C to stop", run).await;
    }

    fn interrupt(&self, signal: u8) {
        self.signal.store(signal, Ordering::SeqCst);
        self.cancel.cancel();
    }

    async fn end(self) -> (u8, deja_cli::output::CapturedOutput) {
        let code = tokio::time::timeout(Duration::from_secs(20), self.task)
            .await
            .expect("the watch ends")
            .unwrap();
        let out = self.captured.lock().unwrap().clone();
        (code, out)
    }
}

/// `one` and `two` share a subflow, and only `three` uses `only.yaml`.
fn write_watched_suite(ws: &TempWs) {
    write_suite_config(ws, json!({}));
    for (flow, step) in [("one", "shared"), ("two", "shared"), ("three", "only")] {
        ws.write(
            &format!("suite/{flow}.yaml"),
            &format!(
                "appId: {TEST_APP_ID}\n---\n- launchApp\n- inputText: {flow}\n- runFlow: steps/{step}.yaml\n"
            ),
        );
        write_watched_step(ws, step, "Done");
    }
    ws.write("suite/config.yaml", "flows: ['*']\n");
}

fn write_watched_step(ws: &TempWs, step: &str, text: &str) {
    ws.write(
        &format!("suite/steps/{step}.yaml"),
        &format!("appId: {TEST_APP_ID}\n---\n- assertVisible: {text}\n"),
    );
}

fn sorted(mut names: Vec<String>) -> Vec<String> {
    names.sort();
    names
}

#[tokio::test]
async fn watch_runs_what_a_change_affects() {
    let ws = TempWs::new("watch-affected");
    write_watched_suite(&ws);
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let watch = Watching::start(&ws, &factory, &["suite", "--watch-max-runs", "6"]);
    watch.idle_after_run(1).await;
    assert_eq!(sorted(typed(&factory)), ["one", "three", "two"]);

    // A flow, with an edit that makes it longer.
    ws.write(
        "suite/one.yaml",
        &format!("appId: {TEST_APP_ID}\n---\n- launchApp\n- inputText: one again\n- runFlow: steps/shared.yaml\n"),
    );
    watch.idle_after_run(2).await;
    assert_eq!(typed(&factory), ["one again"]);

    // A subflow with one user, which the next edit breaks.
    write_watched_step(&ws, "only", "Missing\n- back");
    watch.idle_after_run(3).await;
    assert_eq!(typed(&factory), ["three"]);

    // A subflow that two flows share, and the suite's config.
    write_watched_step(&ws, "shared", "Done\n- hideKeyboard");
    watch.idle_after_run(4).await;
    assert_eq!(sorted(typed(&factory)), ["one again", "three", "two"]);
    ws.write("suite/config.yaml", "flows: ['*']\nexcludeTags: [wip]\n");
    watch.idle_after_run(5).await;
    assert_eq!(sorted(typed(&factory)), ["one again", "three", "two"]);

    // A file that no flow uses runs nothing. A new flow runs by itself.
    ws.write("suite/steps/unused.yaml", "appId: x\n---\n- back\n");
    watch.until("No selected flow uses what changed", 1).await;
    write_suite_flow(&ws, "suite/new.yaml", "", "new");
    let (code, out) = watch.end().await;
    assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
    assert_eq!(typed(&factory), ["new"]);

    let stderr = &out.stderr;
    for line in [
        "── deja test --watch · run 2 · 1 of 3 flows ──\n  changed: suite/one.yaml\n",
        "── deja test --watch · run 4 · all 3 flows ──\n  changed: suite/steps/shared.yaml\n",
        "── deja test --watch · run 6 · 1 of 4 flows ──\n  changed: suite/new.yaml\n",
        "uses what changed: suite/steps/unused.yaml",
    ] {
        assert!(stderr.contains(line), "no {line:?} in {stderr}");
    }
    assert!(!stderr.contains('\x1b'), "{stderr:?}");
    assert!(!stderr.contains(ws.path.to_str().unwrap()), "{stderr}");
}

#[tokio::test]
async fn watch_reports_a_suite_that_breaks_and_recovers() {
    let ws = TempWs::new("watch-broken");
    write_watched_suite(&ws);
    ws.write("src/app.txt", "v1");
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let args = [
        "suite",
        "--json",
        "--watch-path",
        "src",
        "--watch-max-runs",
        "4",
        "--junit",
        "src/junit.xml",
    ];
    let watch = Watching::start(&ws, &factory, &args);
    watch.idle_after_run(1).await;
    typed(&factory);

    ws.write("suite/config.yaml", "flows: [\n");
    watch.idle_after_run(2).await;
    assert_eq!(typed(&factory), [""; 0]);
    ws.write("suite/config.yaml", "flows: ['*']\n");
    watch.idle_after_run(3).await;
    assert_eq!(sorted(typed(&factory)), ["one", "three", "two"]);

    // The JUnit report in the watched directory started no run, but the source file does.
    ws.write("src/app.txt", "version 2");
    let (code, out) = watch.end().await;
    assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
    assert_eq!(sorted(typed(&factory)), ["one", "three", "two"]);
    assert!(out.stderr.contains("  changed: src/app.txt\n"));

    // Each run printed one JSON document.
    let reports: Vec<Value> = serde_json::Deserializer::from_str(&out.stdout)
        .into_iter()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(reports.len(), 4, "{}", out.stdout);
    assert_eq!(reports[1]["error"]["code"], "INVALID_SUITE");
    assert_eq!(reports[3]["counts"]["passed"], 3);
}

#[tokio::test]
async fn watch_ignores_the_traces_that_its_runs_write() {
    let ws = TempWs::new("watch-trace");
    write_watched_suite(&ws);
    ws.write("src/app.txt", "v1");
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let args = [
        "suite/three.yaml",
        "--watch-path",
        "src",
        "--trace=src/out/traces",
        "--watch-max-runs",
        "3",
    ];
    let watch = Watching::start(&ws, &factory, &args);
    for run in 1..=2 {
        watch.idle_after_run(run).await;
        // Much longer than the debounce time.
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert_eq!(typed(&factory), ["three"], "after run {run}");
        let traces = fs::read_dir(ws.path.join("src/out/traces")).unwrap();
        assert!(traces.count() >= run, "no trace was written");
        ws.write("src/app.txt", &"v".repeat(run + 5));
    }
    let (code, out) = watch.end().await;
    assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
    assert_eq!(out.stderr.matches("  changed: ").count(), 2);
    assert_eq!(out.stderr.matches("  changed: src/app.txt\n").count(), 2);
}

#[tokio::test]
async fn watch_runs_again_when_a_missing_dependency_is_back() {
    let ws = TempWs::new("watch-missing");
    write_watched_suite(&ws);
    // Outside the suite directory, where only named files are watched. `lib/later.js` never existed.
    let flow = |name: &str, script: &str| {
        format!(
            "appId: {TEST_APP_ID}\n---\n- launchApp\n- runScript: ../lib/{script}.js\n- inputText: {name}\n"
        )
    };
    ws.write("suite/one.yaml", &flow("one", "now"));
    ws.write("suite/two.yaml", &flow("two", "later"));
    ws.write("lib/now.js", "output.now = 1");
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let watch = Watching::start(&ws, &factory, &["suite", "--watch-max-runs", "5"]);
    watch.idle_after_run(1).await;
    assert_eq!(sorted(typed(&factory)), ["one", "three"]);

    fs::remove_file(ws.path.join("lib/now.js")).unwrap();
    watch.idle_after_run(2).await;
    assert_eq!(typed(&factory), [""; 0]);
    ws.write("lib/now.js", "output.now = 1");
    watch.idle_after_run(3).await;
    assert_eq!(typed(&factory), ["one"]);
    ws.write("lib/later.js", "output.later = 1");
    watch.idle_after_run(4).await;
    assert_eq!(typed(&factory), ["two"]);

    // The whole suite cannot be read while a script of its hooks is missing.
    ws.write(
        "suite/config.yaml",
        "flows: ['*']\nonFlowStart:\n  - runScript: ../lib/hook.js\n",
    );
    watch.until("the suite cannot be read", 1).await;
    ws.write("lib/hook.js", "output.hook = 1");
    let (_, out) = watch.end().await;
    assert!(
        out.stderr.contains("  changed: lib/now.js\n"),
        "{}",
        out.stderr
    );
}

#[tokio::test]
async fn watch_ends_with_the_status_of_the_last_finished_run() {
    let ws = TempWs::new("watch-interrupt");
    write_watched_suite(&ws);
    for (missing, code) in [("Done", 0), ("Missing", 1)] {
        write_watched_step(&ws, "only", missing);
        let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
        let args = ["suite/three.yaml", "--step-timeout", "1"];
        let watch = Watching::start(&ws, &factory, &args);
        watch.idle_after_run(1).await;
        let signal = Arc::clone(&watch.signal);
        watch.interrupt(2);
        let (ended, out) = watch.end().await;
        assert_eq!(ended, code, "{}{}", out.stdout, out.stderr);
        // So `main` keeps the 0.
        assert_eq!(signal.load(Ordering::SeqCst), 0);
        let created = factory.total_create_calls();
        assert_eq!(factory.shutdown_count.load(Ordering::SeqCst), created);
    }

    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let watch = Watching::start(&ws, &factory, &["suite/one.yaml"]);
    watch.idle_after_run(1).await;
    watch.interrupt(15);
    assert_eq!(watch.end().await.0, 143);

    // During the first run there is no status yet.
    let hook: AsyncGoalHook =
        Arc::new(|_, _, cancel| Box::pin(async move { cancel.cancelled().await }));
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")).with_on_goal(hook));
    let watch = Watching::start(&ws, &factory, &["suite/one.yaml"]);
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while factory.executed_log.lock().unwrap().is_empty() {
        assert!(std::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    watch.interrupt(2);
    assert_eq!(watch.end().await.0, 130);
    assert!(!lock_exists(&ws));
}

fn lock_exists(ws: &TempWs) -> bool {
    let lock = format!(".deja/memory/stores/{TEST_UDID}/walks.sqlite.lock");
    ws.path.join(lock).exists()
}

#[tokio::test]
async fn watch_refuses_flags_that_do_not_fit() {
    let ws = TempWs::new("watch-flags");
    write_watched_suite(&ws);
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let two_devices = format!("{TEST_UDID},{TEST_UDID_2}");
    for (args, reason) in [
        (&["--watch", "--shard", "1/2"][..], "--shard"),
        (&["--watch", "--shards", "2"], "--shards"),
        (&["--watch", "--device", &two_devices], "one --device"),
        (&["--watch", "--record-net", "net.json"], "--record-net"),
        (&["--watch", "--watch-path", "nope"], "--watch-path nope"),
        (&["--watch", "--watch-path", ".deja/memory"], ".deja"),
        (
            &["--watch", "--watch-path", "suite/steps", "--trace=suite"],
            "directory of --trace",
        ),
    ] {
        let argv = [&["deja", "test", "suite", "--json"], args].concat();
        let (code, out) = run_deja(&ws, &factory, &argv).await;
        assert_eq!(code, 2, "{args:?}: {}{}", out.stdout, out.stderr);
        let error: Value = serde_json::from_str(&out.stdout).unwrap();
        assert_eq!(error["error"]["code"], "USAGE_ERROR");
        let message = error["error"]["message"].as_str().unwrap();
        assert!(message.contains(reason), "{args:?}: {message}");
    }
    // A link can lead to where Déjà or the run writes.
    #[cfg(unix)]
    for (target, link) in [
        (".deja", "state"),
        (".deja/reports", "reports"),
        ("out", "traces"),
    ] {
        fs::create_dir_all(ws.path.join(target)).unwrap();
        std::os::unix::fs::symlink(ws.path.join(target), ws.path.join(link)).unwrap();
        let argv = [
            "deja",
            "test",
            "suite",
            "--watch",
            "--trace=out",
            "--watch-path",
            link,
        ];
        let ran = run_deja(&ws, &factory, &argv);
        let ran = tokio::time::timeout(Duration::from_secs(20), ran).await;
        let (code, out) = ran.unwrap_or_else(|_| panic!("{link} is watched"));
        assert_eq!(code, 2, "{link}: {}{}", out.stdout, out.stderr);
        assert!(
            out.stderr.contains(&format!("--watch-path {link}")),
            "{}",
            out.stderr
        );
    }
    // The other watch flags do nothing without `--watch`, so they are refused.
    let argv = ["deja", "test", "suite", "--watch-debounce-ms", "10"];
    assert_eq!(run_deja(&ws, &factory, &argv).await.0, 2);
    assert_eq!(factory.total_create_calls(), 0);
}

// ===========================================================================
// What earlier runs change: `--order`, `--smart-retry`, `--quarantine`, and time budgets
// ===========================================================================

/// Records runs of `goal` on the build of [`write_suite_config`], one per `(status, duration_ms)`, the
/// newest a second ago.
fn seed_runs(ws: &TempWs, store: Option<&str>, goal: &str, runs: &[(&str, u64)]) {
    let fp = fingerprint_file(&ws.path, &ws.path.join("build/App.bin")).unwrap();
    seed_runs_on(ws, store, goal, &fp, runs);
}

fn seed_runs_on(ws: &TempWs, store: Option<&str>, goal: &str, build: &str, runs: &[(&str, u64)]) {
    use deja_store::RunEventStatus;

    let mut options = SqliteStoreOptions::new(&ws.path);
    if let Some(id) = store {
        options = options.with_store_id(id);
    }
    let store = SqliteWalkStore::open_writable(options).unwrap();
    for (status, duration_ms) in runs {
        let event = deja_store::RunEvent {
            status: match *status {
                "passed" => RunEventStatus::Passed,
                "flaky" => RunEventStatus::Flaky,
                _ => RunEventStatus::Failed,
            },
            failure_category: None,
            runtime: Some("ios-27.2".to_string()),
            duration_ms: *duration_ms,
            created_at: now_iso8601(),
            failed_steps: Vec::new(),
        };
        store
            .record_run_event(&seeded_identity(goal, build), &event)
            .unwrap();
        std::thread::sleep(Duration::from_millis(2));
    }
    store.close();
}

fn seeded_identity(goal: &str, build: &str) -> WalkIdentity {
    WalkIdentity {
        goal: goal.to_string(),
        app_id: TEST_APP_ID.to_string(),
        platform: "ios".to_string(),
        flow_schema_version: DEFAULT_FLOW_SCHEMA_VERSION.to_string(),
        build_fingerprint: build.to_string(),
        adapter: Some("maestro-ios/v1".to_string()),
        browser: None,
    }
}

/// `deja test suite --json --step-timeout 1` with `flags`.
async fn test_json(
    ws: &TempWs,
    factory: &Arc<BatchMockFactory>,
    flags: &[&str],
) -> (u8, Value, String) {
    let base = ["deja", "test", "suite", "--json", "--step-timeout", "1"];
    let (code, out) = run_deja(ws, factory, &[&base, flags].concat()).await;
    let report = serde_json::from_str(&out.stdout)
        .unwrap_or_else(|err| panic!("{err}: {}{}", out.stdout, out.stderr));
    (code, report, out.stderr)
}

fn write_suite(ws: &TempWs, names: &[&str], config: Value) {
    write_suite_config(ws, config);
    for name in names {
        write_suite_flow(ws, &format!("suite/{name}.yaml"), "", name);
    }
}

#[tokio::test]
async fn test_order_sorts_the_queue_after_the_shard_is_picked() {
    let ws = TempWs::new("suite-order-history");
    write_suite(&ws, &["a", "b", "c", "d", "e", "f"], json!({}));
    let seed = || {
        let _ = fs::remove_dir_all(ws.path.join(".deja"));
        // `b` and `e` have no runs.
        seed_runs(&ws, None, "suite/a.yaml", &[("passed", 900), ("flaky", 1)]);
        seed_runs(&ws, None, "suite/c.yaml", &[("passed", 100), ("failed", 5)]);
        seed_runs(
            &ws,
            None,
            "suite/d.yaml",
            &[("flaky", 1), ("flaky", 1), ("passed", 500)],
        );
        seed_runs(&ws, None, "suite/f.yaml", &[("failed", 9)]);
    };
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    for (flags, expected) in [
        (&[][..], "abcdef"),
        (&["--order", "default"], "abcdef"),
        (&["--order", "fastest-first"], "cdabef"),
        (&["--order", "flaky-first"], "dabcef"),
        (&["--order", "failed-first"], "cfabde"),
        // A shard has the same flows in every order: `a c e` and `b d f`.
        (&["--order", "fastest-first", "--shard", "1/2"], "cae"),
        (&["--order", "fastest-first", "--shard", "2/2"], "dbf"),
        (&["--order", "failed-first", "--shard", "2/2"], "fbd"),
    ] {
        seed();
        let (code, report, stderr) = test_json(&ws, &factory, flags).await;
        assert_eq!(code, 0, "{flags:?}: {report} {stderr}");
        assert_eq!(typed(&factory).concat(), expected, "{flags:?}");
        let started: Vec<String> = expected
            .chars()
            .map(|name| format!("suite/{name}.yaml"))
            .collect();
        assert_eq!(report["scheduledOrder"], json!(started), "{flags:?}");
        // The report keeps the order of the suite.
        let goals = report["goals"].as_array().unwrap();
        let goals: Vec<&str> = goals.iter().map(|g| g["goal"].as_str().unwrap()).collect();
        assert_eq!(goals, sorted(started), "{flags:?}");
    }
    let argv = ["deja", "test", "suite", "--order", "random"];
    assert_eq!(run_deja(&ws, &factory, &argv).await.0, 2);
}

#[tokio::test]
async fn test_order_holds_for_a_flow_that_a_lost_device_gives_back() {
    let ws = TempWs::new("suite-order-requeue");
    write_suite(&ws, &["a", "b", "c"], json!({}));
    // The history is in the stores of both devices.
    seed_runs(&ws, Some(TEST_UDID), "suite/a.yaml", &[("passed", 900)]);
    seed_runs(&ws, Some(TEST_UDID_2), "suite/b.yaml", &[("passed", 500)]);
    seed_runs(&ws, Some(TEST_UDID_2), "suite/c.yaml", &[("passed", 100)]);
    let mut factory = BatchMockFactory::new(Some("ios-27.2"));
    let lost = (TEST_UDID.to_string(), "no such device".to_string());
    factory.fail_create_devices.extend([lost]);
    let slow = (TEST_UDID_2.to_string(), Duration::from_millis(100));
    factory.create_delay_by_device.extend([slow]);
    let factory = Arc::new(factory);

    let devices = format!("{TEST_UDID},{TEST_UDID_2}");
    let flags = ["--devices", &devices, "--order", "fastest-first"];
    let (code, report, stderr) = test_json(&ws, &factory, &flags).await;
    assert_eq!(code, 0, "{report} {stderr}");
    // The lost device took one of the two fastest, and it still runs before the slowest.
    assert_eq!(typed(&factory).last().unwrap(), "a", "{report}");
}

#[tokio::test]
async fn smart_retry_only_retries_flows_that_have_passed_before() {
    let ws = TempWs::new("suite-smart-retry");
    write_suite(&ws, &["known", "never", "new"], json!({}));
    let passed_once = [("passed", 10), ("failed", 10)];
    seed_runs(&ws, None, "suite/known.yaml", &passed_once);
    seed_runs(&ws, None, "suite/never.yaml", &[("failed", 10)]);
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    factory.add_flaky_goal("known");
    factory.add_failing_goal("never");
    factory.add_failing_goal("new");

    let flags = ["--smart-retry", "--junit", "out/junit.xml"];
    let (code, report, _) = test_json(&ws, &factory, &flags).await;
    assert_eq!(code, 1, "{report}");
    assert_eq!(typed(&factory), ["known", "known", "never", "new"]);
    let goals = &report["goals"];
    // A retry that passes is still reported as flaky.
    assert_eq!(goals[0]["outcome"], "flaky");
    assert_eq!(goals[0].get("retrySkipped"), None);
    let reason = "no prior pass in history — skipped smart retry";
    for index in [1, 2] {
        assert_eq!(goals[index]["retrySkipped"], reason, "{report}");
        assert_eq!(goals[index]["exitCode"], 1);
    }
    let junit = fs::read_to_string(ws.path.join("out/junit.xml")).unwrap();
    let property = format!("<property name=\"retry-skipped\" value=\"{reason}\"/>");
    assert_eq!(junit.matches(&property).count(), 2, "{junit}");

    // `--retries` is the most retries, and an earlier flaky run is enough to use them.
    factory.fail_goals.lock().unwrap().insert("known".into());
    let flags = ["--smart-retry", "--retries", "3"];
    let (code, report, _) = test_json(&ws, &factory, &flags).await;
    assert_eq!(code, 1, "{report}");
    let runs = typed(&factory);
    assert_eq!(runs.iter().filter(|name| *name == "known").count(), 4);
    assert_eq!(runs.len(), 6, "{runs:?}");

    // Without the flag, `--retries` retries every flow.
    test_json(&ws, &factory, &["--retries", "1"]).await;
    assert_eq!(typed(&factory).len(), 6);

    let (code, report, _) = test_json(&ws, &factory, &["--smart-retry", "--retries", "0"]).await;
    assert_eq!((code, &report["error"]["code"]), (2, &json!("USAGE_ERROR")));
    assert!(typed(&factory).is_empty());
    let argv = [
        "deja",
        "test",
        "suite",
        "--smart-retry",
        "--step-timeout",
        "1",
    ];
    let (_, out) = run_deja(&ws, &factory, &argv).await;
    assert!(
        out.stdout.contains(&format!("not retried: {reason}")),
        "{}",
        out.stdout
    );
}

#[tokio::test]
async fn quarantined_failures_are_reported_but_do_not_fail_the_suite() {
    let ws = TempWs::new("suite-quarantine");
    write_suite(
        &ws,
        &["a", "bad", "shaky", "z"],
        json!({"quarantine": ["./suite/shaky.yaml"]}),
    );
    ws.write(
        "quarantine.txt",
        "# DEJA-1\nsuite/bad.yaml  # flaky login\n",
    );
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    factory.add_failing_goal("bad");
    factory.add_flaky_goal("shaky");

    // The config and the file add up, and neither failure stops the suite.
    let flags = [
        "--quarantine",
        "quarantine.txt",
        "--fail-fast",
        "--retries",
        "1",
        "--junit",
        "out/junit.xml",
        "--markdown-summary",
        "out/summary.md",
    ];
    let (code, report, stderr) = test_json(&ws, &factory, &flags).await;
    assert_eq!(code, 0, "{report} {stderr}");
    assert_eq!(typed(&factory), ["a", "bad", "bad", "shaky", "shaky", "z"]);
    assert_eq!(
        (&report["outcome"], &report["passed"]),
        (&json!("passed"), &json!(true))
    );
    let counts = &report["counts"];
    assert_eq!(
        (&counts["failed"], &counts["flaky"]),
        (&json!(1), &json!(1))
    );
    assert_eq!(counts["quarantined"], 2);
    let goals = &report["goals"];
    assert_eq!(goals[0].get("quarantined"), None);
    assert_eq!(
        (
            &goals[1]["quarantined"],
            &goals[1]["passed"],
            &goals[1]["exitCode"]
        ),
        (&json!(true), &json!(false), &json!(1))
    );
    assert_eq!(goals[2]["exitCode"], 7);
    let artifacts = goals[1]["report"]["artifacts"].as_array().unwrap();
    assert!(
        artifacts.iter().any(|artifact| artifact["attempt"] == 1),
        "{report}"
    );
    let junit = fs::read_to_string(ws.path.join("out/junit.xml")).unwrap();
    let property = "<property name=\"quarantined\" value=\"true\"/>";
    assert_eq!(junit.matches(property).count(), 2, "{junit}");
    let markdown = fs::read_to_string(ws.path.join("out/summary.md")).unwrap();
    assert!(
        markdown.contains("product-regression (quarantined)"),
        "{markdown}"
    );
    assert!(
        markdown.contains("2 quarantined flows were failed or flaky"),
        "{markdown}"
    );
    let (_, out) = run_deja(&ws, &factory, &["deja", "stats", "--json"]).await;
    let stats: Value = serde_json::from_str(&out.stdout).unwrap();
    let failed = |goal: &str| {
        let goals = stats["goals"].as_array().unwrap();
        goals.iter().find(|g| g["goal"] == goal).unwrap()["failed"].clone()
    };
    assert_eq!(failed("suite/bad.yaml"), 1, "{stats}");

    // Other flows count as ever: flaky is 7 and failed is 1, and a failure stops the suite.
    let quarantine = [
        "--quarantine",
        "quarantine.txt",
        "--fail-fast",
        "--retries",
        "1",
    ];
    factory.add_flaky_goal("a");
    assert_eq!(test_json(&ws, &factory, &quarantine).await.0, 7);
    typed(&factory);
    factory.add_failing_goal("a");
    let (code, report, _) = test_json(&ws, &factory, &quarantine).await;
    assert_eq!(code, 1, "{report}");
    assert_eq!(typed(&factory), ["a", "a"]);
    assert_eq!(report["counts"].get("quarantined"), None);
}

#[tokio::test]
async fn the_html_report_explains_quarantine_and_skipped_retries() {
    let ws = TempWs::new("suite-quarantine-html");
    write_suite(
        &ws,
        &["a", "bad"],
        json!({"quarantine": ["suite/bad.yaml"]}),
    );
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    factory.add_failing_goal("bad");
    let flags = [
        "--smart-retry",
        "--html-report",
        "out/live.html",
        "--report",
        "out/r.json",
    ];
    let (code, report, stderr) = test_json(&ws, &factory, &flags).await;
    assert_eq!(code, 0, "{report} {stderr}");
    let argv = ["deja", "report", "out/r.json", "--out", "out/later.html"];
    let (code, out) = run_deja(&ws, &factory, &argv).await;
    assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
    for page in ["out/live.html", "out/later.html"] {
        let page = fs::read_to_string(ws.path.join(page)).unwrap();
        assert_eq!(page.matches("product-regression (quarantined)").count(), 1);
        assert!(page.contains("1 failed or flaky, not counted in the result"));
        assert!(page.contains("skipped smart retry"));
    }
}

#[tokio::test]
async fn a_quarantined_flow_that_cannot_run_still_fails_the_suite() {
    let ws = TempWs::new("suite-quarantine-error");
    write_suite(&ws, &["a"], json!({"quarantine": ["suite/a.yaml"]}));
    let mut factory = BatchMockFactory::new(Some("ios-27.2"));
    let lost = (TEST_UDID.to_string(), "no such device".to_string());
    factory.fail_create_devices.extend([lost]);
    let (code, report, _) = test_json(&ws, &Arc::new(factory), &[]).await;
    assert_ne!(code, 0, "{report}");
    assert_eq!(report["goals"][0]["quarantined"], true);
}

#[tokio::test]
async fn a_quarantined_flow_without_a_session_still_fails_the_suite() {
    let ws = TempWs::new("suite-quarantine-session");
    let quarantine = json!({"quarantine": ["suite/a.yaml"]});
    write_suite(&ws, &["a", "b"], quarantine);
    let transport = || DriverError::Transport {
        operation: "session".to_string(),
        detail: "device went away".to_string(),
        transient: false,
    };
    let timeout = || DriverError::Timeout {
        operation: "ensure session".to_string(),
        elapsed_ms: 5,
        detail: String::new(),
    };
    // The first session is the one of the device, before any flow.
    for (script, flags, expected) in [
        (vec![Ok(()), Err(transport())], &["--fail-fast"][..], 1),
        (vec![Ok(()), Err(timeout())], &[], 1),
        // The retry passes, but no failure of the flow itself was seen.
        (vec![Ok(()), Err(transport())], &["--retries", "1"], 7),
    ] {
        let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
        factory.session_script.lock().unwrap().extend(script);
        let (code, report, _) = test_json(&ws, &factory, flags).await;
        assert_eq!(code, expected, "{flags:?}: {report}");
        let goal = &report["goals"][0];
        assert_eq!(goal["exitCode"], expected, "{report}");
        assert_eq!(goal["quarantined"], true);
        assert!(goal["report"].is_object(), "{report}");
        assert_eq!(report["counts"].get("quarantined"), None, "{report}");
        let typed = typed(&factory);
        assert_eq!(typed.is_empty(), flags == ["--fail-fast"], "{typed:?}");
    }

    // The flow starts, but asks for something the driver cannot do.
    ws.write(
        "suite/a.yaml",
        &format!("appId: {TEST_APP_ID}\n---\n- launchApp\n- setAirplaneMode: enabled\n"),
    );
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let (code, report, _) = test_json(&ws, &factory, &[]).await;
    assert_eq!(code, 1, "{report}");
}

#[tokio::test]
async fn quarantine_tells_paths_apart_by_their_spaces() {
    let ws = TempWs::new("suite-quarantine-spaces");
    let quarantine = json!({"quarantine": [".\\Suite\\a b.yaml"]});
    write_suite(&ws, &["a b", "a  b"], quarantine);
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    factory.add_failing_goal("a b");
    factory.add_failing_goal("a  b");
    // Both have the same goal key.
    let (code, report, stderr) = test_json(&ws, &factory, &[]).await;
    assert_eq!(code, 1, "{report}");
    assert!(!stderr.contains("is not a flow"), "{stderr}");
    let goals = report["goals"].as_array().unwrap();
    assert_eq!(goals.len(), 2);
    for goal in goals {
        let expected = (goal["goal"] == "suite/a b.yaml").then_some(&Value::Bool(true));
        assert_eq!(goal.get("quarantined"), expected, "{goal}");
    }
    assert_eq!(report["counts"]["quarantined"], 1);
}

#[tokio::test]
async fn rows_of_data_have_their_own_history_and_share_the_quarantine() {
    let ws = TempWs::new("suite-rows-history");
    write_suite_config(
        &ws,
        json!({"budgets": {"suite/login.yaml[one]": {"maxDurationMs": 100}}}),
    );
    write_suite_flow(
        &ws,
        "suite/login.yaml",
        "onFlowFailure:\n  - inputText: hook\n",
        "${WHO}",
    );
    ws.write("rows.csv", "name,WHO\none,good\ntwo,bad\nthree,worse\n");
    ws.write("quarantine.txt", "suite/login.yaml\n");
    let two = [("passed", 5), ("failed", 5)];
    seed_runs(&ws, None, "suite/login.yaml[two]", &two);
    seed_runs(&ws, None, "suite/login.yaml[one]", &[("passed", 900)]);
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    factory.add_failing_goal("bad");
    factory.add_failing_goal("worse");
    let (code, out) = run_deja(&ws, &factory, &["deja", "stats", "--regressions"]).await;
    assert_eq!(code, 10, "{}{}", out.stdout, out.stderr);

    let options = [
        "--data",
        "rows.csv",
        "--smart-retry",
        "--order",
        "failed-first",
    ];
    let quarantine = ["--quarantine", "quarantine.txt", "--fail-fast"];
    let flags = [&options[..], &quarantine].concat();
    let (code, report, stderr) = test_json(&ws, &factory, &flags).await;
    assert_eq!(code, 0, "{report} {stderr}");
    // Only the row that passed before is retried, and the hook runs after every failed attempt.
    assert_eq!(
        typed(&factory),
        ["bad", "hook", "bad", "hook", "good", "worse", "hook"]
    );
    assert_eq!(report["counts"]["quarantined"], 2);
    let goals = &report["goals"];
    assert_eq!(goals[2]["goal"], "suite/login.yaml[three]");
    assert!(goals[2]["retrySkipped"].is_string(), "{report}");
    assert_eq!(goals[1].get("retrySkipped"), None);

    let (code, report, _) = test_json(&ws, &factory, &options).await;
    assert_eq!(code, 1, "{report}");

    // Without a session, no hook runs that could look like a step of the flow.
    typed(&factory);
    let lost = DriverError::SessionClosed("gone".to_string());
    let script = [Ok(()), Err(lost)];
    factory.session_script.lock().unwrap().extend(script);
    let row = ["--data", "rows.csv", "--row", "one"];
    let flags = [&row[..], &quarantine].concat();
    let (code, report, _) = test_json(&ws, &factory, &flags).await;
    assert_eq!(code, 1, "{report}");
    assert!(typed(&factory).is_empty());
}

#[tokio::test]
async fn a_stable_quarantined_flow_is_ready_to_leave() {
    let ws = TempWs::new("suite-quarantine-ready");
    write_suite(&ws, &["a"], json!({"quarantine": ["suite/a.yaml"]}));
    let runs = [
        ("passed", 5),
        ("flaky", 5),
        ("passed", 5),
        ("passed", 5),
        ("passed", 5),
    ];
    seed_runs(&ws, None, "suite/a.yaml", &runs);
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let argv = ["deja", "test", "suite"];
    let hint = "ready to unquarantine: passed 5 times in a row";

    let (code, out) = run_deja(&ws, &factory, &argv).await;
    assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("(quarantined)"), "{}", out.stdout);
    assert!(
        !out.stdout.contains("ready to"),
        "four passes: {}",
        out.stdout
    );
    let (_, out) = run_deja(&ws, &factory, &argv).await;
    assert!(out.stdout.contains(hint), "{}", out.stdout);
    let (_, report, _) = test_json(&ws, &factory, &[]).await;
    assert_eq!(report["goals"][0]["consecutivePasses"], 6);
}

#[tokio::test]
async fn quarantine_files_are_checked_and_never_overwritten() {
    let ws = TempWs::new("suite-quarantine-file");
    write_suite(&ws, &["a"], json!({}));
    ws.write("list.json", "[\"suite/a.yaml\", \"suite/gone.yaml\"]");
    ws.write("bad.json", "[1]");
    ws.write("list.html", "suite/a.yaml\n");
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));

    let (code, report, stderr) = test_json(&ws, &factory, &["--quarantine", "list.json"]).await;
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["goals"][0]["quarantined"], true);
    assert!(
        stderr.contains("\"suite/gone.yaml\" is not a flow of this suite"),
        "{stderr}"
    );
    typed(&factory);

    for flags in [
        &["--quarantine", "missing.txt"][..],
        &["--quarantine", "bad.json"],
        &["--quarantine", "list.json", "--junit", "list.json"],
        &["--quarantine", "list.json", "--report", "./list.json"],
        &[
            "--quarantine",
            "list.json",
            "--markdown-summary",
            "list.json",
        ],
        &["--quarantine", "list.json", "--record-net", "list.json"],
        &["--quarantine", "list.html", "--html-report", "./list.html"],
    ] {
        let (code, report, _) = test_json(&ws, &factory, flags).await;
        assert_eq!(code, 2, "{flags:?}: {report}");
    }
    assert!(typed(&factory).is_empty());
    let list = fs::read_to_string(ws.path.join("list.json")).unwrap();
    assert!(list.starts_with("[\"suite/a.yaml\""), "{list}");
    let list = fs::read_to_string(ws.path.join("list.html")).unwrap();
    assert_eq!(list, "suite/a.yaml\n");
}

#[tokio::test]
async fn stats_regressions_use_the_budgets_of_the_config() {
    let ws = TempWs::new("stats-regressions");
    write_suite_config(&ws, json!({}));
    seed_runs(&ws, None, "steady", &[("passed", 100); 4]);
    let slower = |last| {
        [
            ("passed", 100),
            ("passed", 80),
            ("passed", 90),
            ("failed", 1),
            ("passed", last),
        ]
    };
    seed_runs(&ws, None, "slower", &slower(130));
    seed_runs(
        &ws,
        None,
        "young",
        &[("passed", 10), ("passed", 10), ("passed", 900)],
    );
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let stats = async |flags: &[&str]| {
        let argv = [&["deja", "stats", "--regressions"], flags].concat();
        run_deja(&ws, &factory, &argv).await
    };

    let (code, out) = stats(&["--json"]).await;
    assert_eq!(code, 10, "{}{}", out.stdout, out.stderr);
    let report: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(report["budget"]["regressionPct"], 25.0);
    let checks = report["budget"]["checks"].as_array().unwrap();
    assert_eq!(
        checks[0],
        json!({
            "goal": "slower", "goalKey": "slower", "status": "exceeded",
            "latestDurationMs": 130, "baselineP95Ms": 100, "baselineMedianMs": 90,
            "baselineRuns": 3, "changePct": 30.0, "maxDurationMs": null,
            "maxRegressionPct": 25.0, "exceededMaxDuration": false, "exceededRegression": true,
        })
    );
    let status = |goal: &str| checks.iter().find(|c| c["goal"] == goal).unwrap()["status"].clone();
    assert_eq!(
        (status("steady"), status("young")),
        (json!("ok"), json!("no-baseline"))
    );
    let (code, out) = stats(&[]).await;
    assert_eq!(code, 10);
    let row = out
        .stdout
        .lines()
        .find(|line| line.contains("EXCEEDED"))
        .unwrap();
    for cell in [
        "130 ms", "100 ms", "90 ms", " 3 ", "+30.0%", "+25%", "slower",
    ] {
        assert!(row.contains(cell), "no {cell:?} in {row}");
    }

    // The flag wins over the default of the config, and a goal's own budget over both.
    assert_eq!(stats(&["--budget-regression-pct", "30"]).await.0, 0);
    write_suite_config(&ws, json!({"defaultMaxRegressionPct": 30}));
    assert_eq!(stats(&[]).await.0, 0);
    assert_eq!(stats(&["--budget-regression-pct", "29"]).await.0, 10);
    write_suite_config(
        &ws,
        json!({"budgets": {"Slower": {"maxRegressionPct": 50}}}),
    );
    assert_eq!(stats(&["--budget-regression-pct", "29"]).await.0, 0);
    write_suite_config(&ws, json!({"budgets": {"young": {"maxDurationMs": 899}}}));
    assert_eq!(stats(&["--goal", "young"]).await.0, 10);
    // Without `--regressions`, the config changes nothing.
    assert_eq!(run_deja(&ws, &factory, &["deja", "stats"]).await.0, 0);

    // Too few runs only warn.
    write_suite_config(&ws, json!({}));
    let (code, out) = stats(&["--goal", "young"]).await;
    assert_eq!(code, 0, "{}", out.stdout);
    assert!(
        out.stderr
            .contains("1 goal(s) have fewer than 3 earlier passed runs"),
        "{}",
        out.stderr
    );

    write_suite_config(&ws, json!({"budgets": {"young": {"maxDurationMs": 0}}}));
    assert_eq!(stats(&[]).await.0, 2);
}

/// Validates `goal` on the current build, so that the gate is open for it.
fn seed_validation(ws: &TempWs, goal: &str) {
    let name = goal.trim_start_matches("./");
    let build = ws.path.join("build/App.bin");
    let fp = fingerprint_file(&ws.path, &build).unwrap();
    let flow = ws.write(
        &format!("flows/{name}.yaml"),
        &format!("appId: {TEST_APP_ID}\n---\n- assertVisible: Done\n"),
    );
    let store = SqliteWalkStore::open_writable(SqliteStoreOptions::new(&ws.path)).unwrap();
    store
        .persist_verified_candidate(
            &seeded_identity(goal, &fp),
            &deja_store::PersistVerifiedCandidateOptions {
                candidate_path: flow,
                validation: RecordValidationInput::new(true, now_iso8601())
                    .with_origin(WalkOrigin::Remember)
                    .with_runtime("ios-27.2"),
                expected_flow_sha256: None,
                expected_closure_sha256: None,
                exploration: None,
                repair_history: None,
            },
        )
        .unwrap();
    store.close();
}

#[tokio::test]
async fn gate_closes_for_a_slow_goal_only_when_asked() {
    let ws = TempWs::new("gate-budgets");
    write_suite_config(&ws, json!({}));
    seed_validation(&ws, "checkout");
    ws.write("goals.txt", "checkout\n");
    let old_build = "a".repeat(64);
    let baseline = [("passed", 100), ("passed", 80), ("passed", 90)];
    seed_runs_on(&ws, None, "checkout", &old_build, &baseline);
    seed_runs(&ws, None, "checkout", &[("passed", 130)]);
    // A later run of another build says nothing about this one.
    seed_runs_on(&ws, None, "checkout", &old_build, &[("passed", 100)]);
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let gate = async |flags: &[&str]| {
        let argv = [&["deja", "gate", "--goals", "goals.txt", "--json"], flags].concat();
        let (code, out) = run_deja(&ws, &factory, &argv).await;
        let report: Value = serde_json::from_str(&out.stdout)
            .unwrap_or_else(|err| panic!("{err}: {}{}", out.stdout, out.stderr));
        (code, report, out.stderr)
    };
    let text = || fs::read_to_string(ws.path.join(".deja/gate/evidence.txt")).unwrap();

    let (code, report, _) = gate(&[]).await;
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["goals"][0].get("performance"), None);
    assert!(!text().contains("BUDGET"), "{}", text());

    let (code, report, _) = gate(&["--max-regression-pct", "25"]).await;
    assert_eq!(
        (code, &report["verdict"]),
        (10, &json!("closed")),
        "{report}"
    );
    let goal = &report["goals"][0];
    assert_eq!(goal["outcome"], "passed");
    let result = &goal["performance"];
    for (field, expected) in [
        ("status", json!("exceeded")),
        ("latestDurationMs", json!(130)),
        ("baselineP95Ms", json!(100)),
        ("baselineMedianMs", json!(90)),
        ("baselineRuns", json!(3)),
        ("changePct", json!(30.0)),
    ] {
        assert_eq!(result[field], expected, "{field}: {report}");
    }
    assert!(text().contains("checkout\texceeded\t130 ms\t100 ms\t90 ms\t3\t+30%\t+25%\n"));
    // Evidence with budgets is recognized and replaced by the next run.
    assert_eq!(gate(&["--max-regression-pct", "30"]).await.0, 0);
    assert_eq!(gate(&["--budget-ms", "130"]).await.0, 0);
    assert_eq!(gate(&["--budget-ms", "129"]).await.0, 10);

    // The budgets of the config need a flag.
    assert_eq!(gate(&["--enforce-budgets"]).await.0, 2);
    assert!(
        !ws.path.join(".deja/gate/evidence.json").exists(),
        "a stale pass"
    );
    write_suite_config(
        &ws,
        json!({"budgets": {"checkout": {"maxDurationMs": 120}}}),
    );
    assert_eq!(gate(&[]).await.0, 0);
    assert_eq!(gate(&["--enforce-budgets"]).await.0, 10);
    assert_eq!(gate(&["--max-regression-pct", "90"]).await.0, 10);
    write_suite_config(&ws, json!({"defaultMaxRegressionPct": 20}));
    assert_eq!(gate(&["--enforce-budgets"]).await.0, 10);

    ws.write("goals.txt", "checkout\nnever ran\n");
    let (code, report, _) = gate(&["--budget-ms", "1"]).await;
    assert_eq!(code, 10);
    assert_eq!(report["goals"][1]["performance"]["status"], "no-passed-run");
}

#[tokio::test]
async fn budgets_apply_to_a_goal_that_starts_with_dot_slash() {
    let ws = TempWs::new("budgets-dot-slash");
    let slow = json!({"budgets": {"./checkout": {"maxDurationMs": 100}}});
    write_suite_config(&ws, slow);
    seed_validation(&ws, "./checkout");
    ws.write("goals.txt", "./checkout\n");
    seed_runs(&ws, None, "./checkout", &[("passed", 101)]);
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let stats = ["deja", "stats", "--regressions"];
    let gate = ["deja", "gate", "--goals", "goals.txt", "--enforce-budgets"];
    for argv in [&stats[..], &gate[..]] {
        let (code, out) = run_deja(&ws, &factory, argv).await;
        assert_eq!(code, 10, "{argv:?}: {}{}", out.stdout, out.stderr);
    }
    // The exact key wins over the one without `./`.
    let both = json!({"budgets": {
        "./checkout": {"maxDurationMs": 101}, "checkout": {"maxDurationMs": 1},
    }});
    write_suite_config(&ws, both);
    for argv in [&stats[..], &gate[..]] {
        let (code, out) = run_deja(&ws, &factory, argv).await;
        assert_eq!(code, 0, "{argv:?}: {}{}", out.stdout, out.stderr);
    }
}

/// Two databases can have equal rows, for example from two CI jobs.
#[cfg(unix)]
#[tokio::test]
async fn gate_budgets_count_the_runs_of_every_database_once() {
    let ws = TempWs::new("gate-budgets-stores");
    write_suite_config(&ws, json!({}));
    seed_validation(&ws, "checkout");
    ws.write("goals.txt", "checkout\n");
    seed_runs(&ws, None, "checkout", &[("passed", 100); 4]);
    let memory = ws.path.join(".deja/memory");
    let db = |id: &str| {
        let dir = memory.join("stores").join(id);
        fs::create_dir_all(&dir).unwrap();
        dir.join("walks.sqlite")
    };
    fs::copy(memory.join("walks.sqlite"), db("one")).unwrap();
    fs::copy(db("one"), db("equal")).unwrap();
    fs::hard_link(db("one"), db("link")).unwrap();
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    for (other, earlier) in [("link", 3), ("equal", 7)] {
        let argv = [
            "deja",
            "gate",
            "--goals",
            "goals.txt",
            "--json",
            "--budget-ms",
            "100",
            "--store",
            "one",
            "--store",
            other,
        ];
        let (_, out) = run_deja(&ws, &factory, &argv).await;
        let report: Value = serde_json::from_str(&out.stdout).unwrap();
        let runs = &report["goals"][0]["performance"]["baselineRuns"];
        assert_eq!(runs, &json!(earlier), "{other}: {report}");
    }
}

#[tokio::test]
async fn gate_only_warns_about_too_few_runs() {
    let ws = TempWs::new("gate-budgets-young");
    write_suite_config(&ws, json!({}));
    seed_validation(&ws, "checkout");
    ws.write("goals.txt", "checkout\n");
    let argv = [
        "deja",
        "gate",
        "--goals",
        "goals.txt",
        "--max-regression-pct",
        "5",
    ];
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    // First without any recorded run, then with two before the latest.
    for (runs, status) in [
        (&[][..], "no-passed-run"),
        (
            &[("passed", 10), ("passed", 10), ("passed", 900)],
            "no-baseline",
        ),
    ] {
        seed_runs(&ws, None, "checkout", runs);
        let (code, out) = run_deja(&ws, &factory, &argv).await;
        assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
        assert!(out.stdout.contains(status), "{}", out.stdout);
        assert!(
            out.stderr.contains("too few recorded runs"),
            "{}",
            out.stderr
        );
    }
}

#[tokio::test]
async fn gate_with_budgets_fails_closed_on_damaged_history() {
    let ws = TempWs::new("gate-budgets-damaged");
    write_suite_config(&ws, json!({}));
    seed_validation(&ws, "checkout");
    ws.write("goals.txt", "checkout\n");
    seed_runs(&ws, None, "unmistakable", &[("passed", 900)]);
    let db = ws.path.join(".deja/memory/walks.sqlite");
    let mut bytes = fs::read(&db).unwrap();
    let mut damaged = 0;
    for at in 0..bytes.len() - 12 {
        if &bytes[at..at + 12] == b"unmistakable" {
            bytes[at] = b'U';
            damaged += 1;
        }
    }
    assert!(damaged > 0);
    fs::write(&db, bytes).unwrap();
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let base = ["deja", "gate", "--goals", "goals.txt"];
    assert_eq!(run_deja(&ws, &factory, &base).await.0, 0);
    let argv = [&base[..], &["--budget-ms", "100"]].concat();
    let (code, out) = run_deja(&ws, &factory, &argv).await;
    assert_eq!(code, 11, "{}{}", out.stdout, out.stderr);
}

// ===========================================================================
// The tools of `deja mcp` that run commands
// ===========================================================================

/// Calls tools one after the other on one `deja mcp`: `structuredContent` and `isError` of each.
/// `before` runs before the call with that index.
async fn call_mcp_tools(
    ws: &TempWs,
    factory: &Arc<BatchMockFactory>,
    calls: &[(&str, Value)],
    before: impl Fn(usize),
) -> Vec<(Value, bool)> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let (mut to_server, input) = tokio::io::duplex(1024 * 1024);
    let (output, from_server) = tokio::io::duplex(4 * 1024 * 1024);
    let (deps, captured) = make_deps(
        &ws.path,
        Arc::clone(factory) as Arc<dyn DriverFactory>,
        default_probes(),
        CancellationToken::new(),
    );
    let server = tokio::spawn(async move {
        let args = deja_cli::cli::McpArgs {
            store: None,
            device: None,
        };
        deja_cli::commands::mcp::run_on(&args, None, false, &deps, (input, output)).await
    });
    let mut from_server = BufReader::new(from_server);
    let mut answers = Vec::new();
    for (id, (tool, arguments)) in calls.iter().enumerate() {
        before(id);
        let request = json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {"name": tool, "arguments": arguments},
        });
        to_server
            .write_all(format!("{request}\n").as_bytes())
            .await
            .unwrap();
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(60), from_server.read_line(&mut line))
            .await
            .expect("an answer")
            .unwrap();
        assert!(!line.contains(ws.path.to_str().unwrap()), "{line}");
        let answer: Value = serde_json::from_str(&line).unwrap();
        let result = &answer["result"];
        answers.push((
            result["structuredContent"].clone(),
            result["isError"].as_bool().unwrap(),
        ));
    }
    drop(to_server);
    assert_eq!(server.await.unwrap(), 0);
    // Only the protocol may write to stdout.
    assert_eq!(captured.lock().unwrap().stdout, "");
    answers
}

#[tokio::test]
async fn mcp_tools_run_the_commands_of_the_cli() {
    let ws = TempWs::new("mcp-commands");
    write_suite_config(&ws, json!({"manifest": "deja.walks.json"}));
    write_suite_flow(&ws, "suite/login.yaml", "tags: [core]\n", "in ${WHO}");
    write_suite_flow(&ws, "suite/pay.yaml", "tags: [money]\n", "pay");
    write_suite_flow(&ws, "suite/skip.yaml", "tags: [wip]\n", "skip");
    seed_manifest_walk(
        &ws,
        &[
            (
                "log in",
                TEST_APP_ID,
                "ios",
                "maestro-ios/v1",
                "suite/login.yaml",
            ),
            (
                "pay",
                TEST_APP_ID,
                "ios",
                "maestro-ios/v1",
                "suite/pay.yaml",
            ),
        ],
    );
    ws.write(
        "paste.yaml",
        &format!("appId: {TEST_APP_ID}\n---\n- launchApp\n- pasteText\n"),
    );
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    factory.add_failing_goal("pay");
    let remember = [
        "deja",
        "remember",
        "log",
        "in",
        "--flow",
        "suite/login.yaml",
    ];
    let (code, out) = run_deja(&ws, &factory, &remember).await;
    assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
    typed(&factory);
    let evidence = ws.write(".deja/gate/evidence.json", "mine");

    let calls = [
        (
            "deja_test",
            json!({
                "path": "suite", "excludeTags": ["wip"], "env": {"WHO": "agent"}, "trace": true,
            }),
        ),
        ("deja_stats", json!({"budgetMs": 0, "limit": 1})),
        ("deja_gate", json!({})),
        ("deja_gate", json!({"requiredTags": ["core"]})),
        ("deja_gate", json!({"requiredTags": ["core", "typo"]})),
        (
            "deja_gate",
            json!({"goals": ["log in"], "runtime": "ios-1.0"}),
        ),
        (
            "deja_shots",
            json!({"flows": ["suite"], "themes": ["dark"]}),
        ),
        ("deja_test", json!({"path": "paste.yaml"})),
        // The configuration changes before this one.
        ("deja_stats", json!({})),
    ];
    let last = calls.len() - 1;
    let config = ws.path.join("deja.config.json");
    let answers = call_mcp_tools(&ws, &factory, &calls, |call| {
        if call == last {
            let text = fs::read_to_string(&config).unwrap();
            fs::write(&config, text.replace(TEST_APP_ID, "com.example.other")).unwrap();
        }
    })
    .await;
    let typed = typed(&factory);

    let (test, is_error) = &answers[0];
    assert!(!is_error, "{test}");
    assert_eq!(typed[..2], ["in agent", "pay"], "{test}");
    assert_eq!(test["passed"], false);
    assert_eq!(test["exitCode"], 1);
    assert_eq!(test["path"], "suite");
    assert_eq!(test["counts"]["passed"], 1);
    assert_eq!(test["counts"]["failed"], 1);
    let flows = test["flows"].as_array().unwrap();
    assert_eq!(flows.len(), 2);
    assert_eq!(flows[0]["flow"], "suite/login.yaml");
    assert_eq!(flows[1]["outcome"], "product-regression", "{test}");
    assert_eq!(flows[1]["failureClass"], "product_assertion", "{test}");
    assert!(flows[1]["failedStep"].is_object(), "{test}");
    for flow in flows {
        for path in ["reportPath", "tracePath"] {
            let path = flow[path]
                .as_str()
                .unwrap_or_else(|| panic!("{path}: {flow}"));
            assert!(ws.path.join(path).is_file(), "{path}");
        }
    }

    let (stats, is_error) = &answers[1];
    assert!(!is_error, "{stats}");
    assert!(stats["budget"]["exceeded"].is_boolean(), "{stats}");
    assert_eq!(stats["topFailingSteps"].as_array().unwrap().len(), 1);
    assert!(stats["goals"][0]["p95DurationMs"].is_u64(), "{stats}");

    let (gate, is_error) = &answers[2];
    assert!(!is_error, "{gate}");
    assert_eq!(gate["verdict"], "closed", "{gate}");
    assert_eq!(gate["missingGoals"], json!(["pay"]), "{gate}");
    let (gate, _) = &answers[3];
    assert_eq!(gate["passed"], true, "{gate}");
    assert_eq!(gate["counts"]["total"], 1);
    let (gate, is_error) = &answers[4];
    assert!(is_error);
    assert_eq!(gate["code"], "NO_MATCHING_GOALS");
    assert!(gate["message"].as_str().unwrap().contains("typo"));
    assert_eq!(answers[5].0["passed"], false, "{}", answers[5].0);
    assert_eq!(fs::read_to_string(evidence).unwrap(), "mine");

    // This device has no theme to change; `audit_shots.rs` takes screenshots.
    let (shots, is_error) = &answers[6];
    assert!(is_error);
    assert_eq!(shots["code"], "USAGE_ERROR", "{shots}");
    let (paste, _) = &answers[7];
    let error = paste["flows"][0]["errors"][0].as_str().unwrap();
    assert!(
        error.contains("may not read the device clipboard"),
        "{error}"
    );
    let (changed, is_error) = &answers[last];
    assert!(is_error);
    assert_eq!(changed["code"], "CONFIG_CHANGED", "{changed}");
}

#[tokio::test]
async fn cancelling_an_mcp_test_frees_the_device() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let ws = TempWs::new("mcp-cancel");
    write_suite_config(&ws, json!({}));
    write_suite_flow(&ws, "suite/login.yaml", "", "login");
    let hook: AsyncGoalHook =
        Arc::new(|_, _, cancel| Box::pin(async move { cancel.cancelled().await }));
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")).with_on_goal(hook));
    let (mut to_server, input) = tokio::io::duplex(1024 * 1024);
    let (output, from_server) = tokio::io::duplex(1024 * 1024);
    let (deps, _) = make_deps(
        &ws.path,
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        default_probes(),
        CancellationToken::new(),
    );
    let server = tokio::spawn(async move {
        let args = deja_cli::cli::McpArgs {
            store: None,
            device: None,
        };
        deja_cli::commands::mcp::run_on(&args, None, false, &deps, (input, output)).await
    });
    let call = json!({
        "jsonrpc": "2.0", "id": 7, "method": "tools/call",
        "params": {"name": "deja_test", "arguments": {"path": "suite"}},
    });
    to_server
        .write_all(format!("{call}\n").as_bytes())
        .await
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while factory.executed_log.lock().unwrap().is_empty() {
        assert!(std::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let cancel = json!({"jsonrpc": "2.0", "method": "$/cancelRequest", "params": {"id": 7}});
    to_server
        .write_all(format!("{cancel}\n").as_bytes())
        .await
        .unwrap();
    let mut line = String::new();
    let mut from_server = BufReader::new(from_server);
    tokio::time::timeout(Duration::from_secs(20), from_server.read_line(&mut line))
        .await
        .expect("an answer")
        .unwrap();
    let answer: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(answer["error"]["code"], -32800, "{answer}");
    assert_eq!(factory.total_create_calls(), 1);
    assert_eq!(factory.shutdown_count.load(Ordering::SeqCst), 1);
    assert!(!lock_exists(&ws));
    drop(to_server);
    assert_eq!(server.await.unwrap(), 0);
}

#[tokio::test]
async fn an_mcp_test_never_runs_a_flow_that_changed_after_the_check() {
    for restored in [false, true] {
        let ws = TempWs::new("mcp-swap");
        write_suite_config(&ws, json!({}));
        for flow in ["a", "b", "c"] {
            write_suite_flow(&ws, &format!("suite/{flow}.yaml"), "", flow);
        }
        ws.write(
            "suite/config.yaml",
            "executionOrder:\n  flowsOrder: [a, b, c]\n",
        );
        // `b` changes while `a` runs, and may be back to what it was before the command ends.
        let root = ws.path.clone();
        let original = fs::read_to_string(root.join("suite/b.yaml")).unwrap();
        let hook: AsyncGoalHook = Arc::new(move |_, tag, _| {
            let (path, original) = (root.join("suite/b.yaml"), original.clone());
            Box::pin(async move {
                if tag == "a" {
                    fs::write(path, original.replace("\"b\"", "\"swapped\"")).unwrap();
                } else if tag == "c" && restored {
                    fs::write(path, original).unwrap();
                }
            })
        });
        let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")).with_on_goal(hook));
        let calls = [("deja_test", json!({"path": "suite"}))];
        let answers = call_mcp_tools(&ws, &factory, &calls, |_| {}).await;
        assert_eq!(typed(&factory), ["a", "c"]);
        let (answer, is_error) = &answers[0];
        if restored {
            assert!(!is_error, "{answer}");
            assert_eq!(answer["passed"], false, "{answer}");
            let error = answer["flows"][1]["errors"][0].as_str().unwrap();
            assert!(error.contains("changed after it was checked"), "{error}");
        } else {
            assert!(is_error, "{answer}");
            assert_eq!(answer["code"], "FLOW_CHANGED", "{answer}");
        }
    }
}

fn goal_names(report: &Value) -> Vec<&str> {
    let goals = report["goals"].as_array().unwrap();
    goals.iter().map(|g| g["goal"].as_str().unwrap()).collect()
}

#[tokio::test]
async fn test_data_runs_a_flow_once_per_row() {
    let ws = TempWs::new("data-rows");
    write_suite_config(&ws, json!({"env": {"WHO": "config", "BASE": "config"}}));
    write_suite_flow(
        &ws,
        "suite/login.yaml",
        "env:\n  WHO: header\n  LANG: header\n",
        "${WHO} ${LANG} ${BASE}",
    );
    ws.write(
        "rows.csv",
        "\u{feff}name,WHO,LANG\r\nValid user!,\"a, \"\"b\"\"\",en\r\n,c,de\r\nvalid user,d,fr\r\n",
    );
    ws.write("rows.json", r#"[{"WHO": "x", "LANG": 1}, {"WHO": "y"}]"#);
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));

    let (code, out) = run_deja(
        &ws,
        &factory,
        &[
            "deja", "test", "suite", "--data", "rows.csv", "-e", "LANG=cli", "--json", "--junit",
            "out.xml",
        ],
    )
    .await;
    assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
    // `-e`, then the row, then the header, then the config.
    assert_eq!(
        typed(&factory),
        ["a, \"b\" cli config", "c cli config", "d cli config"]
    );
    let report: Value = serde_json::from_str(&out.stdout).unwrap();
    let names = [
        "suite/login.yaml[Valid-user]",
        "suite/login.yaml[row-2]",
        "suite/login.yaml[valid-user-2]",
    ];
    assert_eq!(goal_names(&report), names);
    assert_eq!(report["suite"]["selectedFlows"], 3);
    assert_eq!(report["goals"][1]["report"]["yamlPath"], "suite/login.yaml");
    let junit = fs::read_to_string(ws.path.join("out.xml")).unwrap();
    assert_eq!(junit.matches("<testcase ").count(), 3, "{junit}");
    for name in names {
        assert!(junit.contains(name), "{junit}");
    }

    let argv = ["deja", "test", "suite", "--data", "rows.json"];
    let (code, out) = run_deja(&ws, &factory, &argv).await;
    assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
    // A row without a variable leaves it to the flow.
    assert_eq!(typed(&factory), ["x 1 config", "y header config"]);

    for (row, expected) in [
        (&["--row", "2"][..], &["c"][..]),
        (&["--row", "3,valid user"], &["d"]),
        (
            &["--row", "Valid-user", "--row", "row-2"],
            &["a, \"b\"", "c"],
        ),
    ] {
        let argv = [&["deja", "test", "suite", "--data", "rows.csv"], row].concat();
        let (code, out) = run_deja(&ws, &factory, &argv).await;
        assert_eq!(code, 0, "{row:?}: {}{}", out.stdout, out.stderr);
        let typed = typed(&factory);
        let who: Vec<&str> = typed
            .iter()
            .map(|t| t.rsplitn(3, ' ').last().unwrap())
            .collect();
        assert_eq!(who, expected, "{row:?}");
    }
}

#[tokio::test]
async fn test_header_rows_and_matrix_spread_over_shards() {
    let ws = TempWs::new("data-shards");
    write_suite_config(&ws, json!({}));
    write_suite_flow(
        &ws,
        "suite/a.yaml",
        "matrix:\n  SIZE: [s, l]\n  LANG: [en, de]\n",
        "${SIZE} ${LANG}",
    );
    write_suite_flow(&ws, "suite/b.yaml", "data:\n  - X: b1\n  - X: b2\n", "${X}");
    write_suite_flow(&ws, "suite/c.yaml", "", "plain");
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));

    let (code, out) = run_deja(&ws, &factory, &["deja", "test", "suite"]).await;
    assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
    let all = ["s en", "s de", "l en", "l de", "b1", "b2", "plain"];
    assert_eq!(typed(&factory), all);

    for (shard, expected) in [
        ("1/2", ["s en", "l en", "b1", "plain"].as_slice()),
        ("2/2", &["s de", "l de", "b2"]),
    ] {
        let argv = ["deja", "test", "suite", "--shard", shard, "--json"];
        let (code, out) = run_deja(&ws, &factory, &argv).await;
        assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
        assert_eq!(typed(&factory), expected, "{shard}");
        // A row has the same name in every shard.
        if shard == "2/2" {
            let report: Value = serde_json::from_str(&out.stdout).unwrap();
            assert_eq!(
                goal_names(&report),
                [
                    "suite/a.yaml[row-2]",
                    "suite/a.yaml[row-4]",
                    "suite/b.yaml[row-2]"
                ]
            );
        }
    }

    // Flows without rows are left out, and say so.
    let (code, out) = run_deja(&ws, &factory, &["deja", "test", "suite", "--row", "1"]).await;
    assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
    assert_eq!(typed(&factory), ["s en", "b1"]);
    assert!(
        out.stderr.contains("leaves out 1 flow(s)"),
        "{}",
        out.stderr
    );
}

#[tokio::test]
async fn test_data_errors_exit_2_without_showing_values() {
    let ws = TempWs::new("data-errors");
    write_suite_config(&ws, json!({}));
    write_suite_flow(&ws, "plain/a.yaml", "", "${X}");
    write_suite_flow(&ws, "inline/a.yaml", "data:\n  - X: 1\n  - X: 2\n", "${X}");
    write_suite_flow(&ws, "bad/a.yaml", "data:\n  - X: [hunter2]\n", "${X}");
    write_suite_flow(
        &ws,
        "big/a.yaml",
        "matrix:\n  X: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]\n  Y: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]\n",
        "${X}",
    );
    write_suite_flow(&ws, "app/a.yaml", "", "x");
    ws.write(
        "app/a.yaml",
        &format!("appId: ${{APP}}\nenv:\n  APP: {TEST_APP_ID}\n---\n- launchApp\n"),
    );
    ws.write("ok.csv", "X\n1\n2\n3\n");
    ws.write("app.csv", "APP\ncom.example.other\n");
    ws.write("short.csv", "X,Y\nhunter2\n");
    ws.write("open.csv", "X\n\"hunter2\n");
    ws.write("broken.json", "[{\"X\": \"hunter2\"");
    ws.write("nested.json", r#"[{"X": {"Y": "hunter2"}}]"#);
    ws.write("empty.json", "[]");
    ws.write("rows.txt", "X\nhunter2\n");
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));

    for (args, expected) in [
        (&["plain", "--data", "missing.csv"][..], "missing.csv"),
        (&["plain", "--data", "short.csv"], "row 1 has 1 column(s)"),
        (&["plain", "--data", "open.csv"], "never closed"),
        (&["plain", "--data", "broken.json"], "not valid JSON"),
        (&["plain", "--data", "nested.json"], "`X` in row 1"),
        (&["plain", "--data", "empty.json"], "no rows"),
        (&["plain", "--data", "rows.txt"], "`.csv` or `.json`"),
        (&["plain", "--data", "ok.csv", "--heal"], "`--heal`"),
        (
            &["plain", "--data", "ok.csv", "--max-rows", "2"],
            "limit of 2",
        ),
        (&["plain", "--data", "ok.csv", "--max-rows", "1001"], "1001"),
        (&["plain", "--data", "ok.csv", "--row", "4"], "`--row 4`"),
        (&["plain", "--data", "ok.csv", "--row", "0"], "start at 1"),
        (&["plain", "--row", "1"], "`--row` needs"),
        (&["inline", "--data", "ok.csv"], "rows of its own"),
        (&["bad"], "`X` in `data` row 1"),
        (&["big"], "110 rows"),
        (&["app", "--data", "app.csv"], "com.example.other"),
        // The file is not overwritten.
        (
            &["plain", "--data", "ok.csv", "--report", "ok.csv"],
            "refusing",
        ),
        (
            &["plain", "--data", "ok.csv", "--junit", "ok.csv"],
            "refusing",
        ),
        (
            &["plain", "--data", "ok.csv", "--markdown-summary", "ok.csv"],
            "refusing",
        ),
    ] {
        let argv: Vec<&str> = ["deja", "test"].iter().chain(args).copied().collect();
        let (code, out) = run_deja(&ws, &factory, &argv).await;
        let text = format!("{}{}", out.stdout, out.stderr);
        assert_eq!(code, 2, "{args:?}: {text}");
        assert!(text.contains(expected), "{args:?}: {text}");
        assert!(!text.contains("hunter2"), "{args:?}: {text}");
    }
    assert!(typed(&factory).is_empty());
    let kept = fs::read_to_string(ws.path.join("ok.csv")).unwrap();
    assert_eq!(kept, "X\n1\n2\n3\n");
}

#[tokio::test]
async fn test_hides_the_secrets_of_every_row() {
    let ws = TempWs::new("data-secrets");
    write_suite_config(&ws, json!({"redact": ["blue-falcon"]}));
    // The flow repeats the password of the other row, which this shard does not run.
    ws.write(
        "suite/a.yaml",
        &format!(
            "appId: {TEST_APP_ID}\nenv:\n  AUTH_TOKEN: \"${{USER}}-joined\"\n---\n- launchApp\n- evalScript: ${{console.log(PASSWORD)}}\n- inputText: a\n- assertVisible: \"${{PASSWORD}} s3cret-two ${{AUTH_TOKEN}} missing\"\n"
        ),
    );
    ws.write(
        "rows.csv",
        "name,USER,PASSWORD\nblue-falcon,qa-one,s3cret-one\ns3cret-two,qa-two,s3cret-two\n",
    );
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    for selection in [["--shard", "1/2"], ["--row", "1"]] {
        let argv = [
            &[
                "deja",
                "test",
                "suite",
                "--data",
                "rows.csv",
                "--step-timeout",
                "1",
                "--json",
                "--junit",
                "out.xml",
                "--report",
                "out.json",
                "--markdown-summary",
                "out.md",
                "--html-report",
                "out.html",
                "--trace",
            ],
            &selection[..],
        ]
        .concat();
        let (code, out) = run_deja(&ws, &factory, &argv).await;
        assert_eq!(code, 1, "{}{}", out.stdout, out.stderr);
        let report: Value = serde_json::from_str(&out.stdout).unwrap();
        // A name that is a secret is not used.
        assert_eq!(goal_names(&report), ["suite/a.yaml[row-1]"]);
        let page = html_report_data(&ws, "out.html");
        assert_eq!(page["flows"][0]["goal"], "suite/a.yaml[row-1]");
        let mut texts = vec![out.stdout, out.stderr];
        for file in ["out.xml", "out.json", "out.md", "out.html"] {
            texts.push(fs::read_to_string(ws.path.join(file)).unwrap());
        }
        let mut dirs = vec![ws.path.join(".deja/reports")];
        while let Some(dir) = dirs.pop() {
            for entry in fs::read_dir(dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    dirs.push(path);
                } else {
                    texts.push(String::from_utf8_lossy(&fs::read(path).unwrap()).into_owned());
                }
            }
        }
        for text in texts {
            for secret in ["s3cret", "blue-falcon", "qa-one-joined"] {
                assert!(!text.contains(secret), "{secret}: {text}");
            }
        }
    }
}

/// Rows are not the project's own values, so they count like `-e`, and nothing is blessed.
#[tokio::test]
async fn test_with_rows_leaves_the_manifest_and_the_gate_alone() {
    let ws = TempWs::new("data-manifest");
    write_suite_config(&ws, json!({"manifest": "deja.walks.json"}));
    write_suite_flow(&ws, "flows/a.yaml", "", "${X}");
    let entry = (
        "goal a",
        TEST_APP_ID,
        "ios",
        "maestro-ios/v1",
        "flows/a.yaml",
    );
    seed_manifest_walk(&ws, &[entry]);
    let manifest = || fs::read_to_string(ws.path.join("deja.walks.json")).unwrap();
    let before = manifest();
    ws.write("rows.csv", "X\n1\n2\n");
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let argv = ["deja", "test", "flows", "--data", "rows.csv"];
    let (code, out) = run_deja(&ws, &factory, &argv).await;
    assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
    assert_eq!(typed(&factory), ["1", "2"]);
    assert_eq!(manifest(), before);
    // The flow itself has not been validated.
    ws.write("goals.txt", "goal a\n");
    let argv = ["deja", "gate", "--goals", "goals.txt", "--json"];
    let (code, out) = run_deja(&ws, &factory, &argv).await;
    assert_eq!(code, 10, "{}{}", out.stdout, out.stderr);
    let report: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(report["goals"][0]["outcome"], "not-run", "{report}");
}

#[tokio::test]
async fn test_failure_hook_cleans_up_without_touching_the_evidence() {
    let ws = TempWs::new("failure-hook");
    write_suite_config(&ws, json!({}));
    ws.write(
        "suite/config.yaml",
        "onFlowFailure:\n  - inputText: workspace\n",
    );
    write_suite_flow(
        &ws,
        "suite/a.yaml",
        "onFlowFailure:\n  - inputText: a-failed\n",
        "a",
    );
    write_suite_flow(
        &ws,
        "suite/b.yaml",
        "onFlowFailure:\n  - inputText: b-failed\n  - assertVisible: Nope\n",
        "b",
    );
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    // The mock shows "Done" again as soon as the hook types something else.
    factory.add_failing_goal("b");

    let argv = [
        "deja",
        "test",
        "suite",
        "--step-timeout",
        "1",
        "--json",
        "--html-report",
        "r.html",
    ];
    let (code, out) = run_deja(&ws, &factory, &argv).await;
    assert_eq!(code, 1, "{}{}", out.stdout, out.stderr);
    assert_eq!(typed(&factory), ["a", "b", "b-failed", "workspace"]);
    let report: Value = serde_json::from_str(&out.stdout).unwrap();
    let failed = &report["goals"][1]["report"];
    assert_eq!(failed["failedStep"]["flowFile"], "suite/b.yaml");
    assert_eq!(failed["failedStep"]["command"], "assertVisible");
    let errors = failed["errors"].as_array().unwrap();
    assert!(errors[0].as_str().unwrap().contains("Done"), "{errors:?}");
    assert!(
        errors[1].as_str().unwrap().starts_with("onFlowFailure: "),
        "{errors:?}"
    );
    let artifact = |kind: &str| {
        let artifacts = failed["artifacts"].as_array().unwrap();
        let found = artifacts.iter().find(|a| a["kind"] == kind);
        fs::read(ws.path.join(found.unwrap()["path"].as_str().unwrap())).unwrap()
    };
    assert!(artifact("failure-screenshot").starts_with(b"\x89PNG"));
    let tree: Value = serde_json::from_slice(&artifact("failure-hierarchy")).unwrap();
    assert_eq!(tree["hierarchy"]["nodes"], json!([]), "{tree}");

    // The HTML report starts with the failure of the flow and lists that of the hook after it.
    let page = html_report_data(&ws, "r.html");
    let flow = &page["flows"][1];
    assert_eq!(flow["errors"], failed["errors"]);
    assert_eq!(flow["failures"][0]["place"], "suite/b.yaml:8", "{flow}");
    assert_eq!(flow["images"][0]["kind"], "screenshot");
}

/// The rows were planned from an older version of the flow, so the rest of them do not run with the new one.
#[tokio::test]
async fn test_refuses_rows_of_a_flow_that_changed_during_the_run() {
    let ws = TempWs::new("data-drift");
    write_suite_config(&ws, json!({}));
    let write = |second: &str| {
        format!(
            "appId: {TEST_APP_ID}\ndata:\n  - X: one\n  - X: {second}\n---\n- launchApp\n- inputText: ${{X}}\n"
        )
    };
    ws.write("suite/a.yaml", &write("two"));
    let (path, changed) = (ws.path.join("suite/a.yaml"), write("three"));
    let factory = BatchMockFactory::new(Some("ios-27.2")).with_on_goal(Arc::new(move |_, _, _| {
        fs::write(&path, &changed).unwrap();
        Box::pin(async {})
    }));
    let factory = Arc::new(factory);
    let (code, out) = run_deja(&ws, &factory, &["deja", "test", "suite"]).await;
    assert_ne!(code, 0, "{}{}", out.stdout, out.stderr);
    assert_eq!(typed(&factory), ["one"]);
    let text = format!("{}{}", out.stdout, out.stderr);
    assert!(
        text.contains("changed after the suite was planned"),
        "{text}"
    );
}

#[tokio::test]
async fn watch_runs_every_flow_when_the_data_file_changes() {
    let ws = TempWs::new("watch-data");
    write_suite_config(&ws, json!({}));
    write_suite_flow(&ws, "suite/a.yaml", "", "${X}");
    ws.write("rows.csv", "X\n1\n");
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let argv = ["suite", "--data", "rows.csv", "--watch-max-runs", "2"];
    let watch = Watching::start(&ws, &factory, &argv);
    watch.idle_after_run(1).await;
    assert_eq!(typed(&factory), ["1"]);
    ws.write("rows.csv", "X\n1\n2\n");
    let (code, out) = watch.end().await;
    assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
    assert_eq!(typed(&factory), ["1", "2"]);
}

#[tokio::test]
async fn test_row_selects_one_row_by_its_name_in_reports() {
    let ws = TempWs::new("data-row-names");
    write_suite_config(&ws, json!({}));
    write_suite_flow(&ws, "suite/a.yaml", "", "${X}");
    ws.write("rows.csv", "name,X\na b,1\na-b,2\nx y,3\nx y,4\n");
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    for (row, expected) in [("a-b", "1"), ("a-b-2", "2"), ("a b", "1"), ("x-y-2", "4")] {
        let argv = ["deja", "test", "suite", "--data", "rows.csv", "--row", row];
        let (code, out) = run_deja(&ws, &factory, &argv).await;
        assert_eq!(code, 0, "{row}: {}{}", out.stdout, out.stderr);
        assert_eq!(typed(&factory), [expected], "{row}");
    }
    let argv = [
        "deja", "test", "suite", "--data", "rows.csv", "--row", "x y",
    ];
    let (code, out) = run_deja(&ws, &factory, &argv).await;
    assert_eq!(code, 2, "{}{}", out.stdout, out.stderr);
    assert!(out.stderr.contains("rows 3 and 4"), "{}", out.stderr);
}

/// The hook can crash the app. That is not why the flow failed.
#[tokio::test]
async fn a_crash_after_on_flow_failure_is_not_the_failure_of_the_flow() {
    let ws = TempWs::new("suite-hook-crash");
    write_suite_config(&ws, json!({}));
    for (hook, category) in [
        ("onFlowFailure:\n  - back\n", "selector"),
        ("", "app_crash"),
    ] {
        ws.write(
            "suite/a.yaml",
            &format!("appId: {TEST_APP_ID}\n{hook}---\n- launchApp\n- tapOn:\n    id: missing\n"),
        );
        let mut driver = MockDriver::new(vec![hierarchy_with_nodes(TEST_APP_ID, vec![])])
            .with_crash(DriverCrashSignal {
                source: CrashSignalSource::CrashReport,
                report_file: None,
                process: None,
                detail: None,
            });
        driver.crash_probe_fails_first = true;
        let (deps, captured) = make_deps(
            &ws.path,
            Arc::new(MockFactory::new(Some("ios-27.2"), driver)),
            default_probes(),
            CancellationToken::new(),
        );
        let argv = ["deja", "test", "suite", "--json", "--step-timeout", "1"];
        assert_eq!(run_cli_from_args(argv, &deps).await, 1);
        let report: Value = serde_json::from_str(&captured.lock().unwrap().stdout).unwrap();
        let failure = &report["goals"][0]["report"]["failure"];
        assert_eq!(failure["category"], category, "{report}");
    }
}

#[tokio::test]
async fn a_quarantined_flow_that_fails_in_its_first_guard_has_run() {
    let ws = TempWs::new("suite-quarantine-guard");
    write_suite_config(&ws, json!({"quarantine": ["suite/a.yaml"]}));
    ws.write(
        "suite/a.yaml",
        &format!(
            "appId: {TEST_APP_ID}\n---\n- runFlow:\n    when:\n      true: ${{missing.value}}\n    commands:\n      - back\n"
        ),
    );
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let (code, report, _) = test_json(&ws, &factory, &[]).await;
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["goals"][0]["passed"], false);
    assert_eq!(report["counts"]["quarantined"], 1);
}

/// `a b` and `a  b` have the same goal key, but are different files.
#[tokio::test]
async fn flows_that_differ_only_in_spaces_have_their_own_history() {
    let ws = TempWs::new("suite-history-spaces");
    write_suite(
        &ws,
        &["a  b", "a b"],
        json!({"quarantine": ["suite/a b.yaml", "suite/a  b.yaml"]}),
    );
    seed_runs(&ws, None, "suite/a b.yaml", &[("passed", 5); 4]);
    seed_runs(&ws, None, "suite/a  b.yaml", &[("failed", 5)]);
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    factory.add_failing_goal("a  b");
    let (_, report, _) = test_json(&ws, &factory, &["--smart-retry"]).await;
    let goal = |name: &str| {
        let goals = report["goals"].as_array().unwrap();
        goals.iter().find(|goal| goal["goal"] == name).unwrap()
    };
    assert!(goal("suite/a  b.yaml")["retrySkipped"].is_string());
    assert_eq!(goal("suite/a b.yaml")["consecutivePasses"], 5);
    typed(&factory);

    // The one that failed last goes first, now that the suite names it last.
    let ws = TempWs::new("suite-order-spaces");
    write_suite(&ws, &["a  b", "a b"], json!({}));
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    for (failed, passed) in [("a  b", "a b"), ("a b", "a  b")] {
        let _ = fs::remove_dir_all(ws.path.join(".deja"));
        seed_runs(&ws, None, &format!("suite/{failed}.yaml"), &[("failed", 5)]);
        seed_runs(&ws, None, &format!("suite/{passed}.yaml"), &[("passed", 5)]);
        let (code, report, _) = test_json(&ws, &factory, &["--order", "failed-first"]).await;
        assert_eq!(code, 0, "{report}");
        assert_eq!(typed(&factory), [failed, passed]);
    }
}

/// The quarantine covers all rows of a flow, so one stable row is not enough to end it.
#[tokio::test]
async fn a_flow_leaves_the_quarantine_only_if_every_row_is_stable() {
    let ws = TempWs::new("suite-quarantine-rows");
    write_suite_config(&ws, json!({"quarantine": ["suite/login.yaml"]}));
    let rows = "data:\n  - {name: one, WHO: good}\n  - {name: two, WHO: bad}\n";
    write_suite_flow(&ws, "suite/login.yaml", rows, "${WHO}");
    seed_runs(&ws, None, "suite/login.yaml[one]", &[("passed", 5); 9]);
    seed_runs(&ws, None, "suite/login.yaml[two]", &[("passed", 5); 2]);
    let hint = "ready to unquarantine";
    let run = async |factory: &Arc<BatchMockFactory>, flags: &[&str]| {
        let files = ["--junit", "out/j.xml", "--markdown-summary", "out/s.md"];
        let (_, report, _) = test_json(&ws, factory, &[&files, flags].concat()).await;
        let hints = ["out/j.xml", "out/s.md"].map(|path| {
            let text = fs::read_to_string(ws.path.join(path)).unwrap();
            text.matches(hint).count()
        });
        (report["goals"].clone(), hints)
    };
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));

    // Row two has 3 passes, then it is left out, and then it fails.
    let (goals, hints) = run(&factory, &[]).await;
    assert_eq!(hints, [0, 0], "{goals}");
    assert_eq!(goals[0]["consecutivePasses"], 10);
    assert_eq!(goals[0]["otherRowsUnstable"], true);
    assert_eq!(goals[1].get("otherRowsUnstable"), None);
    seed_runs(&ws, None, "suite/login.yaml[two]", &[("passed", 5); 5]);
    for flags in [["--row", "one"], ["--shard", "1/2"]] {
        let (goals, hints) = run(&factory, &flags).await;
        assert_eq!(goals.as_array().unwrap().len(), 1);
        assert_eq!(hints, [0, 0], "{flags:?} {goals}");
    }
    let (goals, hints) = run(&factory, &[]).await;
    assert_eq!(hints, [2, 2], "{goals}");
    assert_eq!(goals[0].get("otherRowsUnstable"), None);

    let failing = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    failing.add_failing_goal("bad");
    let (goals, hints) = run(&failing, &[]).await;
    assert_eq!(hints, [0, 0], "{goals}");
}

/// A manifest from before Déjà knew rows, with a flow whose header has a variable called `runFlow`.
#[tokio::test]
async fn a_manifest_from_before_rows_stays_valid() {
    let ws = TempWs::new("manifest-legacy-rows");
    write_suite_config(&ws, json!({"manifest": "deja.walks.json"}));
    let rows = "data:\n  - {runFlow: sub.yaml, assertVisible: example}\n";
    write_suite_flow(&ws, "flows/a.yaml", rows, "typed");
    write_suite_flow(&ws, "flows/sub.yaml", "", "never");
    let closure = collect_flow_closure(&ws.path, &ws.path.join("flows/a.yaml")).unwrap();
    let legacy = closure.legacy.as_ref().expect("another checksum").clone();
    let legacy_assertions = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(concat!(
        "deja-assertions-v1\n",
        "a.yaml||data|runFlow|params={}\n",
        "sub.yaml|a.yaml||data|runFlow|params={}||assertVisible|\"Done\"\n",
        "a.yaml||data|assertVisible|\"example\"\n",
        "a.yaml|||assertVisible|\"Done\"\n",
    )));
    // What a reader that knows rows computes by itself.
    let has_current_hashes = |manifest: &Value| {
        let closure = collect_flow_closure(&ws.path, &ws.path.join("flows/a.yaml")).unwrap();
        let assertions = deja_core::assertions_sha256(&closure).unwrap();
        manifest["walks"][0]["closureSha256"] == closure.sha256
            && manifest["walks"][0]["assertionsSha256"] == assertions
    };
    let manifest = json!({
        "manifestVersion": 1,
        "hashVersion": 1,
        "walks": [{
            "goal": "goal a", "appId": TEST_APP_ID, "platform": "ios", "adapter": "maestro-ios/v1",
            "flow": "flows/a.yaml", "closureSha256": legacy.sha256,
            "assertionsSha256": legacy_assertions,
        }],
    });
    ws.write("deja.walks.json", &manifest.to_string());
    ws.write("goals.txt", "goal a\n");
    let saved = || -> Value {
        serde_json::from_str(&fs::read_to_string(ws.path.join("deja.walks.json")).unwrap()).unwrap()
    };
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    for argv in [
        &["deja", "manifest", "check"][..],
        &["deja", "run", "goal a", "--verify"],
        &["deja", "run", "goal a"],
        &["deja", "run", "--all"],
        &["deja", "gate", "--goals", "goals.txt"],
    ] {
        let (code, out) = run_deja(&ws, &factory, argv).await;
        assert_eq!(code, 0, "{argv:?}: {}{}", out.stdout, out.stderr);
        assert_eq!(saved(), manifest, "{argv:?}");
    }
    assert_eq!(typed(&factory), ["typed"; 3]);

    // A real change is still noticed. An entry that gets a new closure hash gets both current ones.
    assert!(!has_current_hashes(&saved()));
    write_suite_flow(&ws, "flows/a.yaml", rows, "typed again");
    let (code, _) = run_deja(&ws, &factory, &["deja", "run", "goal a"]).await;
    assert_eq!(code, 6);
    let argv = ["deja", "run", "goal a", "--verify"];
    let (code, out) = run_deja(&ws, &factory, &argv).await;
    assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
    assert!(has_current_hashes(&saved()), "{}", saved());

    // So does a new entry.
    fs::remove_file(ws.path.join("deja.walks.json")).unwrap();
    let argv = ["deja", "remember", "goal a", "--flow", "flows/a.yaml"];
    let (code, out) = run_deja(&ws, &factory, &argv).await;
    assert_eq!(code, 0, "{}{}", out.stdout, out.stderr);
    let fresh = saved();
    assert!(has_current_hashes(&fresh), "{fresh}");
    for argv in [
        &["deja", "manifest", "check"][..],
        &["deja", "run", "goal a", "--verify"],
        &["deja", "run", "goal a"],
        &["deja", "gate", "--goals", "goals.txt"],
    ] {
        let (code, out) = run_deja(&ws, &factory, argv).await;
        assert_eq!(code, 0, "{argv:?}: {}{}", out.stdout, out.stderr);
        assert_eq!(saved(), fresh, "{argv:?}");
    }
}

#[tokio::test]
async fn report_never_overwrites_its_input() {
    let ws = TempWs::new("report-own-input");
    write_suite(&ws, &["a"], json!({}));
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let (code, report, _) = test_json(&ws, &factory, &["--report", "run.json"]).await;
    assert_eq!(code, 0, "{report}");
    fs::rename(ws.path.join("run.json"), ws.path.join("run.html")).unwrap();
    let before = fs::read(ws.path.join("run.html")).unwrap();
    for out in ["run.html", "./suite/../run.html"] {
        let argv = ["deja", "report", "run.html", "--out", out];
        let (code, captured) = run_deja(&ws, &factory, &argv).await;
        assert_eq!(code, 2, "{}", captured.stderr);
        assert!(
            captured.stderr.contains("is made from"),
            "{}",
            captured.stderr
        );
        assert_eq!(fs::read(ws.path.join("run.html")).unwrap(), before);
    }
    let argv = ["deja", "report", "run.html", "--out", "page.html"];
    assert_eq!(run_deja(&ws, &factory, &argv).await.0, 0);
}

/// All files say the same when the last one cannot be written.
#[tokio::test]
async fn junit_agrees_with_an_output_that_failed() {
    let ws = TempWs::new("suite-junit-agrees");
    write_suite(&ws, &["a"], json!({}));
    ws.write("blocked", "a file, not a directory");
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let flags = ["--junit", "j.xml", "--html-report", "blocked/r.html"];
    let (code, report, stderr) = test_json(&ws, &factory, &flags).await;
    assert_eq!(code, 2, "{report} {stderr}");
    let junit = fs::read(ws.path.join("j.xml")).unwrap();
    let text = String::from_utf8_lossy(&junit);
    assert!(text.contains(r#"name="outcome" value="error""#), "{text}");
    let artifacts = report["artifacts"].as_array().unwrap();
    assert_eq!(artifacts.len(), 1, "{report}");
    let sha = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&junit));
    assert_eq!(artifacts[0]["sha256"], sha);
}

/// The page has the last 300 steps of a flow. The one that failed can be before them.
#[tokio::test]
async fn the_page_shows_the_failed_step_before_a_long_cleanup() {
    let ws = TempWs::new("report-long-cleanup");
    write_suite_config(&ws, json!({}));
    ws.write(
        "suite/a.yaml",
        &format!(
            "appId: {TEST_APP_ID}\nonFlowFailure:\n{}---\n- launchApp\n- inputText: broken\n- assertVisible: Missing\n",
            "  - inputText: hook\n".repeat(310)
        ),
    );
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    let flags = ["--html-report", "r.html"];
    let (code, report, _) = test_json(&ws, &factory, &flags).await;
    assert_eq!(code, 1, "{report}");
    let steps = report["goals"][0]["report"]["timing"]["steps"].as_array();
    assert!(steps.unwrap().len() > 300, "{report}");
    let page = fs::read_to_string(ws.path.join("r.html")).unwrap();
    let line = 310 + 2 + 1 + 3;
    assert!(page.contains(&format!("\"place\":\"suite/a.yaml:{line}\"")));
}

/// A validation counts only in the store of the run, also with a manifest.
#[tokio::test]
async fn hints_to_remember_name_the_store_of_the_run() {
    let ws = TempWs::new("remember-hint-store");
    write_suite_config(&ws, json!({"manifest": "deja.walks.json"}));
    write_suite_flow(&ws, "flows/a.yaml", "", "typed");
    let closure = collect_flow_closure(&ws.path, &ws.path.join("flows/a.yaml")).unwrap();
    let manifest = json!({
        "manifestVersion": 1,
        "hashVersion": 1,
        "walks": [{
            "goal": "goal a", "appId": TEST_APP_ID, "platform": "ios", "adapter": "maestro-ios/v1",
            "flow": "flows/a.yaml", "closureSha256": closure.sha256,
            "assertionsSha256": "0".repeat(64),
        }],
    });
    ws.write("deja.walks.json", &manifest.to_string());
    let factory = Arc::new(BatchMockFactory::new(Some("ios-27.2")));
    for (store, flag) in [(&[][..], ""), (&["--store", "lab"], " --store lab")] {
        for (goal, hint) in [
            ("goal b", format!("`deja remember{flag}`")),
            (
                "goal a",
                format!("`deja remember --flow flows/a.yaml{flag} --accept-assertion-change`"),
            ),
        ] {
            let argv = [&["deja", "run", goal, "--verify"], store].concat();
            let (code, out) = run_deja(&ws, &factory, &argv).await;
            assert_ne!(code, 0);
            let output = format!("{}{}", out.stdout, out.stderr);
            assert!(output.contains(&hint), "{argv:?}: {output}");
        }
    }
}
