//! `--audit`, `deja stats --budget-*` and `deja shots`, in-process with a mock device.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use deja_cli::driver_factory::{
    DriverContext, DriverFactory, DriverFactoryError, FactoryFuture, RealDoctorProbes,
    SimulatorScreen,
};
use deja_cli::output::{CapturedOutput, OutputSink};
use deja_cli::{CliDeps, run_cli_from_args};
use deja_core::{DEFAULT_FLOW_SCHEMA_VERSION, WalkIdentity};
use deja_driver_ios::Appearance;
use deja_flow::{
    DriverCapabilities, DriverCapability, DriverCrashSignal, DriverFuture, KeyPress, LaunchOptions,
    OpenLinkOptions, PlatformDriver, SwipeParams, UiHierarchy, UiNode, UiPoint, UiRect, UiSize,
};
use deja_store::{RunEvent, RunEventStatus, SqliteStoreOptions, SqliteWalkStore, now_iso8601};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;

const APP: &str = "dev.deja.test.app";
const UDID: &str = "11111111-2222-3333-4444-555555555555";

struct Workspace(PathBuf);

impl Workspace {
    fn new(name: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let unique = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "deja-audit-shots-{name}-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let ws = Self(fs::canonicalize(&dir).unwrap());
        ws.write("build/App.bin", "build-v1");
        ws.config("ios", json!({}));
        ws
    }

    fn config(&self, platform: &str, extra: Value) {
        let mut config = json!({
            "workspaceRoot": ".",
            "platform": platform,
            "appId": APP,
            "adapter": "maestro-ios/v1",
            "buildPath": "build/App.bin",
            "device": UDID,
        });
        config
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        self.write("deja.config.json", &config.to_string());
    }

    fn write(&self, path: &str, text: &str) {
        let path = self.0.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn flow(&self, path: &str, steps: &str) {
        self.write(path, &format!("appId: {APP}\n---\n{steps}"));
    }

    fn json(&self, path: &str) -> Value {
        serde_json::from_str(&fs::read_to_string(self.0.join(path)).unwrap()).unwrap()
    }

    /// Records passed runs of `goal`, oldest first.
    fn seed_runs(&self, goal: &str, durations: &[u64]) {
        let store = SqliteWalkStore::open_writable(SqliteStoreOptions::new(&self.0)).unwrap();
        let identity = WalkIdentity {
            goal: goal.to_string(),
            app_id: APP.to_string(),
            platform: "ios".to_string(),
            flow_schema_version: DEFAULT_FLOW_SCHEMA_VERSION.to_string(),
            build_fingerprint: "a".repeat(64),
            adapter: Some("maestro-ios/v1".to_string()),
            browser: None,
        };
        for duration_ms in durations {
            let event = RunEvent {
                status: RunEventStatus::Passed,
                failure_category: None,
                runtime: None,
                duration_ms: *duration_ms,
                created_at: now_iso8601(),
                failed_steps: Vec::new(),
            };
            store.record_run_event(&identity, &event).unwrap();
        }
        store.close();
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A device with one screen, whose screenshots show the current appearance.
#[derive(Clone)]
struct Device {
    platform: &'static str,
    capabilities: DriverCapabilities,
    nodes: Vec<UiNode>,
    /// Shown instead of `nodes` after a swipe, until the next launch.
    nodes_below: Vec<UiNode>,
    is_scrolled: Arc<AtomicBool>,
    launch_delay: Duration,
    cancel_on_launch: Option<CancellationToken>,
    hierarchy_calls: Arc<AtomicUsize>,
    shutdowns: Arc<AtomicUsize>,
    stopped: Arc<AtomicBool>,
    screen: Arc<Screen>,
}

struct Screen {
    appearance: Mutex<Appearance>,
    /// Every change, in order.
    log: Mutex<Vec<String>>,
    fail_status_bar: bool,
}

impl Screen {
    fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }

    fn add(&self, entry: &str) {
        self.log.lock().unwrap().push(entry.to_string());
    }
}

impl SimulatorScreen for Screen {
    fn override_status_bar(&self) -> Result<(), String> {
        self.add("status bar 9:41");
        if self.fail_status_bar {
            return Err("simctl failed".to_string());
        }
        Ok(())
    }

    fn clear_status_bar(&self) -> Result<(), String> {
        self.add("status bar clear");
        Ok(())
    }

    fn appearance(&self) -> Result<Option<Appearance>, String> {
        Ok(Some(*self.appearance.lock().unwrap()))
    }

    fn set_appearance(&self, appearance: Appearance) -> Result<(), String> {
        self.add(appearance.as_str());
        *self.appearance.lock().unwrap() = appearance;
        Ok(())
    }
}

fn button(label: &str, frame: UiRect) -> UiNode {
    UiNode {
        index: 1,
        source: "app".to_string(),
        element_type: "Button".to_string(),
        label: label.to_string(),
        enabled: true,
        hittable: true,
        is_on_screen: true,
        frame,
        ..UiNode::default()
    }
}

impl Device {
    fn new() -> Self {
        Self::with(vec![button("Done", UiRect::new(10.0, 20.0, 100.0, 44.0))])
    }

    fn with(nodes: Vec<UiNode>) -> Self {
        Self {
            platform: "ios",
            capabilities: DriverCapabilities::with([DriverCapability::AccessibilityTree]),
            nodes,
            nodes_below: Vec::new(),
            is_scrolled: Arc::default(),
            launch_delay: Duration::ZERO,
            cancel_on_launch: None,
            hierarchy_calls: Arc::default(),
            shutdowns: Arc::default(),
            stopped: Arc::default(),
            screen: Arc::new(Screen {
                appearance: Mutex::new(Appearance::Dark),
                log: Mutex::default(),
                fail_status_bar: false,
            }),
        }
    }
}

/// 10×10 pixels: white in light mode and black in dark mode, with a red line that is always there.
fn screenshot(appearance: Appearance) -> Vec<u8> {
    let shade = match appearance {
        Appearance::Light => 255,
        Appearance::Dark => 0,
    };
    let mut pixels = [255, 0, 0].repeat(10);
    pixels.extend([shade; 3].repeat(90));
    let mut bytes = Vec::new();
    let mut encoder = png::Encoder::new(&mut bytes, 10, 10);
    encoder.set_color(png::ColorType::Rgb);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header().unwrap();
    writer.write_image_data(&pixels).unwrap();
    writer.finish().unwrap();
    bytes
}

macro_rules! accept {
    ($($name:ident($($arg:ident: $type:ty),*);)*) => {
        $(fn $name<'a>(&'a self, $($arg: $type,)* _cancel: &'a CancellationToken) -> DriverFuture<'a, ()> {
            $(let _ = $arg;)*
            Box::pin(async { Ok(()) })
        })*
    };
}

impl PlatformDriver for Device {
    fn platform(&self) -> &'static str {
        self.platform
    }

    fn capabilities(&self) -> &DriverCapabilities {
        &self.capabilities
    }

    fn launch_app<'a>(
        &'a self,
        _app_id: &'a str,
        _opts: &'a LaunchOptions,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async {
            if let Some(ref run) = self.cancel_on_launch {
                run.cancel();
            }
            tokio::time::sleep(self.launch_delay).await;
            self.stopped.store(false, Ordering::SeqCst);
            self.is_scrolled.store(false, Ordering::SeqCst);
            Ok(())
        })
    }

    fn hierarchy<'a>(
        &'a self,
        app_id: &'a str,
        _include_system_ui: bool,
        _known_hash: Option<&'a str>,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, UiHierarchy> {
        self.hierarchy_calls.fetch_add(1, Ordering::SeqCst);
        let hierarchy = UiHierarchy {
            app_id: app_id.to_string(),
            state: "runningForeground".to_string(),
            viewport: Some(UiSize::new(390.0, 844.0)),
            density: None,
            truncated: false,
            hierarchy_hash: String::new(),
            unchanged: false,
            nodes: if self.is_scrolled.load(Ordering::SeqCst) && !self.nodes_below.is_empty() {
                self.nodes_below.clone()
            } else {
                self.nodes.clone()
            },
        };
        Box::pin(async { Ok(hierarchy) })
    }

    fn swipe<'a>(
        &'a self,
        _params: &'a SwipeParams,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        self.is_scrolled.store(true, Ordering::SeqCst);
        Box::pin(async { Ok(()) })
    }

    fn stop_app<'a>(
        &'a self,
        _app_id: &'a str,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        self.stopped.store(true, Ordering::SeqCst);
        Box::pin(async { Ok(()) })
    }

    fn take_screenshot<'a>(
        &'a self,
        _app_id: &'a str,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, Vec<u8>> {
        let png = if self.stopped.load(Ordering::SeqCst) {
            b"home screen".to_vec()
        } else {
            screenshot(*self.screen.appearance.lock().unwrap())
        };
        Box::pin(async { Ok(png) })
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
        self.shutdowns.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(()) })
    }

    accept! {
        ensure_session();
        kill_app(app_id: &'a str);
        clear_state(app_id: &'a str);
        clear_keychain();
        open_link(app_id: Option<&'a str>, url: &'a str, opts: &'a OpenLinkOptions);
        add_media(paths: &'a [PathBuf]);
        tap_point(app_id: &'a str, point: UiPoint);
        long_press_point(app_id: &'a str, point: UiPoint, duration_ms: Option<u64>);
        double_tap_point(app_id: &'a str, point: UiPoint);
        input_text(app_id: &'a str, text: &'a str);
        erase_text(app_id: &'a str, count: u32);
        press_key(app_id: &'a str, key: &'a KeyPress);
        hide_keyboard(app_id: &'a str);
        back(app_id: &'a str);
    }
}

struct Factory(Device);

impl DriverFactory for Factory {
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
        Box::pin(async { Ok(Box::new(self.0.clone()) as Box<dyn PlatformDriver>) })
    }

    fn install_app<'a>(
        &'a self,
        _ctx: &'a DriverContext,
        _cancel: &'a CancellationToken,
    ) -> FactoryFuture<'a, Result<(), DriverFactoryError>> {
        Box::pin(async { Ok(()) })
    }

    fn simulator_screen(
        &self,
        _ctx: &DriverContext,
    ) -> Result<Option<Arc<dyn SimulatorScreen>>, DriverFactoryError> {
        Ok(Some(Arc::clone(&self.0.screen) as Arc<dyn SimulatorScreen>))
    }
}

fn deps(ws: &Workspace, device: &Device, output: OutputSink) -> CliDeps {
    CliDeps {
        cwd: ws.0.clone(),
        env: BTreeMap::from([(
            "DEJA_ACTION_FAIL_FAST_MIN_WAIT_MS".to_string(),
            "0".to_string(),
        )]),
        home_dir: None,
        output,
        driver_factory: Arc::new(Factory(device.clone())),
        doctor_probes: Arc::new(RealDoctorProbes),
        cancel: device.cancel_on_launch.clone().unwrap_or_default(),
        cancel_signal: Arc::new(AtomicU8::new(0)),
        net: None,
    }
}

async fn deja(ws: &Workspace, device: &Device, args: &[&str]) -> (u8, CapturedOutput) {
    let (output, captured) = OutputSink::captured();
    let deps = deps(ws, device, output);
    let args: Vec<String> = std::iter::once("deja")
        .chain(args.iter().copied())
        .map(str::to_string)
        .collect();
    let code = run_cli_from_args(args, &deps).await;
    let output = captured.lock().unwrap().clone();
    (code, output)
}

async fn deja_json(ws: &Workspace, device: &Device, args: &[&str]) -> (u8, Value) {
    let args = [args, &["--json"]].concat();
    let (code, output) = deja(ws, device, &args).await;
    let json =
        serde_json::from_str(&output.stdout).unwrap_or_else(|err| panic!("{err}: {output:?}"));
    (code, json)
}

fn rules(audit: &Value) -> Vec<&str> {
    let findings = audit["findings"].as_array().unwrap().iter();
    findings.map(|f| f["ruleId"].as_str().unwrap()).collect()
}

// --- `--audit` -------------------------------------------------------------------------------------

const TAP_FLOW: &str = "- launchApp\n- tapOn: Done\n- assertVisible: Done\n";

/// One labeled button that is fine, and an unlabeled small one.
fn flawed_device() -> Device {
    let mut icon = button("", UiRect::new(200.0, 20.0, 20.0, 20.0));
    icon.index = 2;
    let mut device = Device::new();
    device.nodes.push(icon);
    device
}

#[tokio::test]
async fn audit_reports_findings_without_extra_device_calls() {
    let ws = Workspace::new("audit");
    ws.flow("flows/a.yaml", TAP_FLOW);

    let plain = flawed_device();
    let (code, report) = deja_json(&ws, &plain, &["test", "flows/a.yaml"]).await;
    assert_eq!(code, 0, "{report}");
    assert!(report["goals"][0]["report"].get("audit").is_none());

    let audited = flawed_device();
    let args = ["test", "flows/a.yaml", "--audit", "a11y,layout"];
    let (code, report) = deja_json(&ws, &audited, &args).await;
    assert_eq!(code, 0, "{report}");
    let audit = &report["goals"][0]["report"]["audit"];
    assert_eq!(
        rules(audit),
        ["a11y.missing-label", "a11y.small-tap-target"]
    );
    assert_eq!(audit["passed"], true);
    assert_eq!(audit["errorCount"], 1);
    // Seen before the tap in step 1.
    assert_eq!(audit["findings"][0]["stepIndex"], 1);
    assert_eq!(
        audited.hierarchy_calls.load(Ordering::SeqCst),
        plain.hierarchy_calls.load(Ordering::SeqCst)
    );

    let (_, output) = deja(&ws, &flawed_device(), &args).await;
    assert!(
        output
            .stdout
            .contains("audit (a11y,layout): passed, 1 error(s), 1 warning(s)"),
        "{output:?}"
    );
}

#[tokio::test]
async fn the_last_screen_is_audited_before_hooks_leave_it() {
    let ws = Workspace::new("audit-hook");
    ws.write(
        "flows/a.yaml",
        &format!(
            "appId: {APP}\nonFlowComplete:\n  - launchApp\n  - assertVisible: Done\n---\n- launchApp\n- scrollUntilVisible:\n    element: Below\n"
        ),
    );
    let mut device = Device::new();
    device.nodes_below = vec![button("Below", UiRect::new(10.0, 300.0, 100.0, 20.0))];
    let args = ["test", "flows/a.yaml", "--audit", "a11y"];
    let (code, report) = deja_json(&ws, &device, &args).await;
    assert_eq!(code, 0, "{report}");
    let audit = &report["goals"][0]["report"]["audit"];
    assert_eq!(rules(audit), ["a11y.small-tap-target"], "{audit}");
    assert_eq!(audit["findings"][0]["stepIndex"], 1);
}

#[tokio::test]
async fn strict_audit_fails_the_report_but_not_the_recorded_run() {
    let ws = Workspace::new("strict");
    ws.flow("flows/a.yaml", TAP_FLOW);
    let args = ["test", "flows/a.yaml", "--audit", "all", "--audit-strict"];
    let (code, report) = deja_json(&ws, &flawed_device(), &args).await;
    assert_eq!(code, 1, "{report}");
    let run = &report["goals"][0]["report"];
    assert_eq!(run["outcome"], "failed");
    assert_eq!(run["audit"]["passed"], false);
    assert!(
        run["errors"][0]
            .as_str()
            .unwrap()
            .contains("a11y.missing-label")
    );
    let (code, stats) = deja_json(&ws, &Device::new(), &["stats"]).await;
    assert_eq!((code, &stats["goals"][0]["passed"]), (0, &json!(1)));

    let (code, report) = deja_json(&ws, &Device::new(), &args).await;
    assert_eq!(code, 0, "{report}");
}

#[tokio::test]
async fn audit_works_with_deja_run_and_redacts_app_text() {
    let ws = Workspace::new("audit-run");
    ws.config("ios", json!({ "secrets": ["hunter2-secret"] }));
    ws.flow("flows/a.yaml", TAP_FLOW);
    let mut device = Device::new();
    let mut secret = button("Pay hunter2-secret", UiRect::new(200.0, 20.0, 20.0, 20.0));
    secret.index = 2;
    device.nodes.push(secret);
    let remember = ["remember", "checkout", "--flow", "flows/a.yaml"];
    let (code, output) = deja(&ws, &device, &remember).await;
    assert_eq!(code, 0, "{output:?}");
    let run = ["run", "checkout", "--audit", "a11y"];
    let (code, report) = deja_json(&ws, &device, &run).await;
    assert_eq!(code, 0, "{report}");
    assert_eq!(rules(&report["audit"]), ["a11y.small-tap-target"]);
    assert!(!report.to_string().contains("hunter2"), "{report}");
}

#[tokio::test]
async fn audit_flags_slow_steps_and_regressions() {
    let ws = Workspace::new("audit-perf");
    ws.flow("flows/a.yaml", TAP_FLOW);
    let mut slow = Device::new();
    slow.launch_delay = Duration::from_millis(60);
    let args = [
        "test",
        "flows/a.yaml",
        "--audit",
        "perf",
        "--audit-slow-step-ms",
        "50",
    ];
    let (code, report) = deja_json(&ws, &slow, &args).await;
    assert_eq!(code, 0, "{report}");
    let audit = &report["goals"][0]["report"]["audit"];
    assert_eq!(rules(audit), ["perf.slow-step"]);
    assert_eq!(audit["findings"][0]["stepIndex"], 0);
    assert!(
        audit["notes"][0]
            .as_str()
            .unwrap()
            .contains("earlier passed runs")
    );

    let ws = Workspace::new("audit-regression");
    ws.flow("flows/a.yaml", TAP_FLOW);
    ws.seed_runs("flows/a.yaml", &[1, 1, 1]);
    let args = ["test", "flows/a.yaml", "--audit", "perf", "--audit-strict"];
    let (code, report) = deja_json(&ws, &slow, &args).await;
    assert_eq!(code, 1, "{report}");
    let audit = &report["goals"][0]["report"]["audit"];
    assert_eq!(rules(audit), ["perf.regression"]);
}

#[tokio::test]
async fn audit_options_are_checked() {
    let ws = Workspace::new("audit-usage");
    ws.flow("flows/a.yaml", TAP_FLOW);
    for extra in [
        &["--audit-strict"][..],
        &["--audit", "speed"],
        &["--audit", "perf", "--budget-pct", "-1"],
        &["--audit", "perf", "--budget-pct", "NaN"],
    ] {
        let args = [&["test", "flows/a.yaml"], extra].concat();
        assert_eq!(deja(&ws, &Device::new(), &args).await.0, 2, "{extra:?}");
    }
}

// --- `deja stats --budget-*` -----------------------------------------------------------------------

#[tokio::test]
async fn stats_budgets_pass_or_exit_10() {
    let ws = Workspace::new("budgets");
    ws.seed_runs("login", &[100, 110, 100, 200]);
    let device = Device::new();
    let stats = async |args: &[&str]| deja_json(&ws, &device, &[&["stats"], args].concat()).await;

    let (code, report) = stats(&[]).await;
    assert_eq!(code, 0);
    assert!(report.get("budget").is_none());

    let (code, report) = stats(&["--budget-ms", "200", "--budget-regression-pct", "90"]).await;
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["budget"]["checks"][0]["status"], "ok");

    let (code, report) = stats(&["--budget-ms", "199"]).await;
    assert_eq!(code, 10, "{report}");
    let (code, report) = stats(&["--budget-regression-pct", "25"]).await;
    assert_eq!(code, 10, "{report}");
    let check = &report["budget"]["checks"][0];
    assert_eq!(check["baselineP95Ms"], 110);
    assert_eq!(check["exceededRegression"], true);

    let args = ["stats", "--budget-regression-pct", "25"];
    let (code, output) = deja(&ws, &device, &args).await;
    assert_eq!(code, 10);
    assert!(output.stdout.contains("EXCEEDED"), "{output:?}");
    assert!(output.stdout.contains("+81.8%"), "{output:?}");

    ws.seed_runs("new goal", &[100]);
    let args = [
        "stats",
        "--goal",
        "new goal",
        "--budget-regression-pct",
        "0",
    ];
    let (code, output) = deja(&ws, &device, &args).await;
    assert_eq!(code, 0);
    assert!(output.stderr.contains("too few passed runs"), "{output:?}");
}

// --- `deja shots` ----------------------------------------------------------------------------------

const SHOT_FLOW: &str = "- launchApp\n- takeScreenshot: home\n";

fn files_below(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(files_below(&path));
        }
        files.push(path);
    }
    files
}

fn no_staging_left(ws: &Workspace) -> bool {
    fs::read_dir(ws.0.join(".deja")).map_or(true, |entries| {
        entries
            .flatten()
            .all(|entry| !entry.file_name().to_string_lossy().contains("staging"))
    })
}

#[tokio::test]
async fn shots_captures_light_and_dark_and_restores_the_simulator() {
    let ws = Workspace::new("shots");
    ws.flow("flows/login.yaml", SHOT_FLOW);
    ws.flow("flows/plain.yaml", "- launchApp\n");
    let device = Device::new();
    let args = [
        "shots",
        "flows/login.yaml",
        "flows/plain.yaml",
        "--out",
        "shots",
        "--themes",
        "light,dark",
        "--status-bar-clean",
    ];
    let (code, report) = deja_json(&ws, &device, &args).await;
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["kind"], "deja-shots");
    assert_eq!(report, ws.json("shots/shots.json"));
    assert_eq!(
        device.screen.log(),
        [
            "status bar 9:41",
            "light",
            "dark",
            "status bar clear",
            "dark"
        ],
        "ends as it began"
    );
    assert_eq!(device.shutdowns.load(Ordering::SeqCst), 1);

    let shots = report["shots"].as_array().unwrap();
    assert_eq!(shots.len(), 2);
    assert_eq!(shots[0]["name"], "home");
    // A flow without `takeScreenshot` gets one of its last screen.
    assert_eq!(shots[1]["name"], "final");
    assert_eq!(
        shots[0]["images"][1]["path"],
        "shots/dark/flows-login/home.png"
    );
    // All but the red line.
    assert_eq!(shots[0]["lightVsDark"]["changedPct"], 90.0);
    for (theme, appearance) in [("light", Appearance::Light), ("dark", Appearance::Dark)] {
        let file = ws.0.join(format!("shots/{theme}/flows-login/home.png"));
        assert_eq!(fs::read(file).unwrap(), screenshot(appearance));
    }
    let html = fs::read_to_string(ws.0.join("shots/contact-sheet.html")).unwrap();
    assert!(html.contains("light vs dark: 90.00% changed"));
    assert_eq!(html.matches("<img src=\"data:image/png;base64,").count(), 4);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let out = ws.0.join("shots");
        for path in files_below(&out).iter().chain([&out]) {
            let mode = fs::metadata(path).unwrap().permissions().mode() & 0o777;
            let expected = if path.is_dir() { 0o700 } else { 0o600 };
            assert_eq!(mode, expected, "{}", path.display());
        }
    }
    assert!(no_staging_left(&ws));
    // Taking screenshots is no test run.
    let (_, stats) = deja_json(&ws, &device, &["stats"]).await;
    assert_eq!(stats["goals"], json!([]));
}

#[tokio::test]
async fn shots_compares_with_a_baseline() {
    let ws = Workspace::new("baseline");
    ws.flow("flows/login.yaml", SHOT_FLOW);
    let device = Device::new();
    let shots = async |args: &[&str]| {
        deja_json(
            &ws,
            &device,
            &[&["shots", "flows/login.yaml"], args].concat(),
        )
        .await
    };
    let (code, _) = shots(&["--out", "old"]).await;
    assert_eq!(code, 0);
    let args = ["--out", "new", "--baseline", "old"];
    let baseline = |report: &Value| report["shots"][0]["images"][0]["baseline"].clone();
    let (_, report) = shots(&args).await;
    assert_eq!(baseline(&report)["changedPct"], 0.0);

    *device.screen.appearance.lock().unwrap() = Appearance::Light;
    // The directory is ours, so it can be used again.
    let (code, report) = shots(&args).await;
    assert_eq!(code, 0, "{report}");
    assert_eq!(baseline(&report)["changedPct"], 90.0);
    let html = fs::read_to_string(ws.0.join("new/contact-sheet.html")).unwrap();
    assert!(html.contains("baseline: 90.00% changed"));

    fs::remove_file(ws.0.join("old/default/flows-login/home.png")).unwrap();
    let (_, report) = shots(&args).await;
    assert_eq!(baseline(&report)["status"], "missing");

    let (code, _) = shots(&["--out", "old", "--baseline", "old"]).await;
    assert_eq!(code, 2);
    let (code, _) = shots(&[&args[..], &["--contact-sheet=false"]].concat()).await;
    assert_eq!(code, 0);
    assert!(!ws.0.join("new/contact-sheet.html").exists());
}

/// Calls `deja_shots` on a new `deja mcp`: its `structuredContent`.
async fn mcp_shots(ws: &Workspace, device: &Device, arguments: Value) -> Value {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (mut to_server, input) = tokio::io::duplex(1024 * 1024);
    let (output, mut from_server) = tokio::io::duplex(1024 * 1024);
    let deps = deps(ws, device, OutputSink::captured().0);
    let request = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "deja_shots", "arguments": arguments},
    });
    let args = deja_cli::cli::McpArgs {
        store: None,
        device: None,
    };
    let client = async {
        let mut answer = vec![0; 1024 * 1024];
        to_server
            .write_all(format!("{request}\n").as_bytes())
            .await
            .unwrap();
        let mut length = 0;
        while !answer[..length].ends_with(b"\n") {
            length += from_server.read(&mut answer[length..]).await.unwrap();
        }
        drop(to_server);
        serde_json::from_slice::<Value>(&answer[..length]).unwrap()
    };
    let server = deja_cli::commands::mcp::run_on(&args, None, false, &deps, (input, output));
    let (answer, code) = tokio::join!(client, server);
    assert_eq!(code, 0);
    assert_eq!(answer["result"]["isError"], false, "{answer}");
    answer["result"]["structuredContent"].clone()
}

#[tokio::test]
async fn mcp_shots_compare_with_a_baseline() {
    let ws = Workspace::new("mcp-shots");
    ws.flow("flows/login.yaml", SHOT_FLOW);
    let device = Device::new();
    let first = mcp_shots(&ws, &device, json!({"flows": ["flows"]})).await;
    assert_eq!(first["passed"], true, "{first}");
    assert_eq!(first["counts"], json!({"captured": 1}));
    assert_eq!(first["contactSheet"], ".deja/shots/contact-sheet.html");
    assert!(ws.0.join(".deja/shots/contact-sheet.html").is_file());

    let args = ["shots", "flows/login.yaml", "--out", "old"];
    assert_eq!(deja_json(&ws, &device, &args).await.0, 0);
    *device.screen.appearance.lock().unwrap() = Appearance::Light;
    let mut arguments = json!({"flows": ["flows/login.yaml"], "baseline": "old"});
    let changed = mcp_shots(&ws, &device, arguments.clone()).await;
    assert_eq!(changed["passed"], false, "{changed}");
    assert_eq!(changed["shots"][0]["status"], "changed");
    assert_eq!(changed["shots"][0]["diffPct"], 90.0);
    arguments["threshold"] = json!(90);
    let accepted = mcp_shots(&ws, &device, arguments).await;
    assert_eq!(accepted["passed"], true, "{accepted}");
    assert_eq!(accepted["shots"][0]["status"], "matched");
}

#[tokio::test]
async fn shots_keeps_a_final_screenshot_that_a_hook_took() {
    let ws = Workspace::new("shots-hook-final");
    ws.write(
        "flows/hook.yaml",
        &format!(
            "appId: {APP}\nonFlowComplete:\n  - stopApp\n  - takeScreenshot: final\n---\n- launchApp\n"
        ),
    );
    let args = ["shots", "flows/hook.yaml", "--out", "out"];
    let (code, report) = deja_json(&ws, &Device::new(), &args).await;
    assert_eq!(code, 0, "{report}");
    let shots = report["shots"].as_array().unwrap();
    assert_eq!(shots.len(), 1, "{report}");
    assert_eq!(shots[0]["name"], "final");
    // Taken by the hook, after the app was closed.
    let png = fs::read(ws.0.join("out/default/flows-hook/final.png")).unwrap();
    assert_eq!(png, b"home screen");
}

#[tokio::test]
async fn shots_removes_the_screenshots_of_the_last_run() {
    let ws = Workspace::new("shots-reuse");
    ws.flow("flows/a.yaml", "- launchApp\n- takeScreenshot: old\n");
    ws.flow("flows/b.yaml", SHOT_FLOW);
    let device = Device::new();
    let args = ["shots", "flows/a.yaml", "flows/b.yaml", "--out", "out"];
    let (code, report) = deja_json(&ws, &device, &args).await;
    assert_eq!(code, 0, "{report}");
    let out = ws.0.join("out");
    assert!(out.join("default/flows-a/old.png").exists());
    ws.write("out/default/flows-a/mine.png", "mine");
    ws.write("notes.png", "outside");
    // Someone edited the report: nothing but screenshots is deleted.
    let mut edited = ws.json("out/shots.json");
    let image = |path: &str| json!({ "theme": "default", "path": path });
    for path in ["out/keep.png", "out/default/flows-a/mine"] {
        let shot = json!({ "flow": path, "name": path, "images": [image(path)] });
        edited["shots"].as_array_mut().unwrap().push(shot);
    }
    // Screenshots that were edited, or listed without a digest, may be somebody's.
    for name in ["edited", "undated"] {
        let path = format!("out/default/flows-a/{name}.png");
        ws.write(&path, name);
        let mut image = image(&path);
        if name == "edited" {
            image["sha256"] = "0".repeat(64).into();
        }
        let shot = json!({ "flow": name, "name": name, "images": [image] });
        edited["shots"].as_array_mut().unwrap().push(shot);
    }
    ws.write("out/shots.json", &edited.to_string());
    ws.write("out/keep.png", "keep");

    ws.flow("flows/a.yaml", "- launchApp\n- takeScreenshot: new\n");
    let args = ["shots", "flows/a.yaml", "--out", "out"];
    let (code, report) = deja_json(&ws, &device, &args).await;
    assert_eq!(code, 0, "{report}");
    assert!(!out.join("default/flows-a/old.png").exists());
    assert!(!out.join("default/flows-b").exists());
    assert!(out.join("default/flows-a/new.png").exists());
    for kept in ["mine", "edited", "undated"] {
        assert!(out.join(format!("default/flows-a/{kept}.png")).exists());
    }
    assert!(out.join("keep.png").exists());
}

#[tokio::test]
async fn shots_keeps_an_old_screenshot_that_somebody_edited() {
    let ws = Workspace::new("shots-edited");
    ws.flow("flows/a.yaml", "- launchApp\n- takeScreenshot: old\n");
    let args = ["shots", "flows/a.yaml", "--out", "out"];
    let (code, report) = deja_json(&ws, &Device::new(), &args).await;
    assert_eq!(code, 0, "{report}");
    let old = ws.0.join("out/default/flows-a/old.png");
    let digest = hex::encode(Sha256::digest(fs::read(&old).unwrap()));
    assert_eq!(
        report["shots"][0]["images"][0]["sha256"], digest,
        "{report}"
    );

    ws.write("out/default/flows-a/old.png", "with my notes");
    ws.flow("flows/a.yaml", "- launchApp\n- takeScreenshot: new\n");
    let (code, report) = deja_json(&ws, &Device::new(), &args).await;
    assert_eq!(code, 0, "{report}");
    assert_eq!(fs::read(&old).unwrap(), b"with my notes");
    assert!(ws.0.join("out/default/flows-a/new.png").exists());
}

#[tokio::test]
async fn shots_never_replaces_a_file_that_it_did_not_write() {
    let ws = Workspace::new("shots-foreign");
    ws.flow(
        "flows/a.yaml",
        "- launchApp\n- takeScreenshot: first\n- takeScreenshot: old\n",
    );
    let args = ["shots", "flows/a.yaml", "--out", "out"];
    let (code, report) = deja_json(&ws, &Device::new(), &args).await;
    assert_eq!(code, 0, "{report}");
    let read = |path: &str| fs::read(ws.0.join(path)).unwrap();
    let (first, old, list) = (
        "out/default/flows-a/first.png",
        "out/default/flows-a/old.png",
        "out/shots.json",
    );
    let (first_png, old_png, listed) = (read(first), read(old), read(list));
    let refused = |code: u8, report: Value| {
        assert_ne!(code, 0, "{report}");
        assert!(
            report
                .to_string()
                .contains("refusing to replace out/default/flows-a/old.png"),
            "{report}"
        );
        // Not even the files before it.
        assert_eq!(read(first), first_png);
    };

    ws.write(old, "edited by hand");
    let (code, report) = deja_json(&ws, &Device::new(), &args).await;
    refused(code, report);
    assert_eq!(read(old), b"edited by hand");
    assert_eq!(read(list), listed);

    // Its own file, but the report does not list it.
    fs::write(ws.0.join(old), &old_png).unwrap();
    let mut unlisted = ws.json(list);
    unlisted["shots"].as_array_mut().unwrap().remove(1);
    ws.write(list, &unlisted.to_string());
    let (code, report) = deja_json(&ws, &Device::new(), &args).await;
    refused(code, report);
    assert_eq!(read(old), old_png);
    assert_eq!(ws.json(list), unlisted);

    // What the last run wrote is replaced.
    fs::write(ws.0.join(list), &listed).unwrap();
    let (code, report) = deja_json(&ws, &Device::new(), &args).await;
    assert_eq!(code, 0, "{report}");
}

#[tokio::test]
async fn shots_restores_the_simulator_after_a_failure() {
    let ws = Workspace::new("shots-failure");
    ws.flow(
        "flows/bad.yaml",
        "- launchApp\n- takeScreenshot: before\n- assertVisible:\n    text: Nowhere\n    timeout: 50\n",
    );
    let device = Device::new();
    let args = [
        "shots",
        "flows/bad.yaml",
        "--themes",
        "light",
        "--status-bar-clean",
    ];
    let (code, report) = deja_json(&ws, &device, &args).await;
    assert_eq!(code, 1, "{report}");
    assert_eq!(report["passed"], false);
    assert_eq!(report["shots"][0]["name"], "before");
    assert_eq!(
        device.screen.log(),
        ["status bar 9:41", "light", "status bar clear", "dark"]
    );

    // Also when the override itself fails, since it can have taken effect.
    let mut device = Device::new();
    device.screen = Arc::new(Screen {
        appearance: Mutex::new(Appearance::Light),
        log: Mutex::default(),
        fail_status_bar: true,
    });
    let (code, report) = deja_json(&ws, &device, &args).await;
    assert_eq!(code, 1);
    assert_eq!(report["error"]["code"], "SIMULATOR_ERROR");
    assert_eq!(
        device.screen.log(),
        ["status bar 9:41", "status bar clear", "light"]
    );
    assert_eq!(device.shutdowns.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn cancelled_shots_restore_the_simulator_and_save_nothing() {
    let ws = Workspace::new("shots-cancel");
    ws.flow("flows/login.yaml", SHOT_FLOW);
    let mut device = Device::new();
    device.cancel_on_launch = Some(CancellationToken::new());
    let args = [
        "shots",
        "flows/login.yaml",
        "--out",
        "out",
        "--status-bar-clean",
    ];
    let (code, report) = deja_json(&ws, &device, &args).await;
    assert_eq!(code, 1, "{report}");
    assert_eq!(report["error"]["code"], "CANCELLED");
    assert_eq!(device.screen.log(), ["status bar 9:41", "status bar clear"]);
    assert!(!ws.0.join("out").exists());
    assert!(no_staging_left(&ws));
}

#[cfg(unix)]
#[tokio::test]
async fn shots_escapes_and_redacts_names() {
    let ws = Workspace::new("shots-xss");
    ws.config("ios", json!({ "secrets": ["hunter2-secret"] }));
    ws.flow(
        "flows/<img src=x onerror=alert(1)>.yaml",
        "- launchApp\n- takeScreenshot: \"<script>alert(1)<x> hunter2-secret\"\n",
    );
    let (code, report) = deja_json(&ws, &Device::new(), &["shots", "flows"]).await;
    assert_eq!(code, 0, "{report}");
    let out = ws.0.join(".deja/shots");
    let html = fs::read_to_string(out.join("contact-sheet.html")).unwrap();
    assert!(!html.contains("<script") && !html.contains("<img src=x"));
    assert!(html.contains("&lt;script&gt;"));
    let paths = format!("{:?}", files_below(&out));
    for text in [html, report.to_string(), paths] {
        assert!(!text.contains("hunter2"), "{text}");
    }
    assert!(!report.to_string().contains(ws.0.to_str().unwrap()));
}

#[tokio::test]
async fn shots_writes_only_to_its_own_directory_in_the_workspace() {
    let ws = Workspace::new("shots-out");
    ws.flow("flows/login.yaml", SHOT_FLOW);
    ws.write("docs/readme.md", "mine");
    ws.write("fake/shots.json", "{}");
    let mut refused = vec![
        "../out",
        "a/../out",
        ".",
        "/deja-shots-outside",
        "docs",
        "docs/readme.md",
        "fake",
        ".deja/memory",
        ".git/shots",
    ];
    #[cfg(unix)]
    {
        fs::create_dir(ws.0.join("real")).unwrap();
        std::os::unix::fs::symlink(ws.0.join("real"), ws.0.join("link")).unwrap();
        refused.extend(["link", "link/out"]);
    }
    let device = Device::new();
    for out in refused {
        let args = ["shots", "flows/login.yaml", "--out", out];
        let (code, report) = deja_json(&ws, &device, &args).await;
        assert_eq!(code, 2, "{out}: {report}");
        assert_eq!(report["error"]["code"], "OUTPUT_PATH_REFUSED", "{out}");
    }
    assert_eq!(
        device.shutdowns.load(Ordering::SeqCst),
        0,
        "no device was used"
    );
    assert_eq!(
        fs::read_to_string(ws.0.join("docs/readme.md")).unwrap(),
        "mine"
    );

    // Flows cannot leave it either.
    ws.flow(
        "flows/escape.yaml",
        "- launchApp\n- takeScreenshot: ../../../escaped\n",
    );
    let (code, report) = deja_json(&ws, &device, &["shots", "flows/escape.yaml"]).await;
    assert_eq!(code, 1, "{report}");
    assert!(
        files_below(&ws.0)
            .iter()
            .all(|path| !path.ends_with("escaped.png"))
    );
}

#[tokio::test]
async fn shots_takes_goals_and_checks_its_arguments() {
    let ws = Workspace::new("shots-goals");
    ws.flow("flows/login.yaml", SHOT_FLOW);
    let device = Device::new();
    let remember = ["remember", "log in", "--flow", "flows/login.yaml"];
    let (code, output) = deja(&ws, &device, &remember).await;
    assert_eq!(code, 0, "{output:?}");
    let (code, report) = deja_json(&ws, &device, &["shots", "log in"]).await;
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["shots"][0]["flow"], "log in");

    let (code, report) = deja_json(&ws, &device, &["shots", "unknown goal"]).await;
    assert_ne!(code, 0);
    assert_eq!(report["error"]["code"], "GOAL_NOT_RUNNABLE");
    assert_eq!(deja(&ws, &device, &["shots"]).await.0, 2);
    assert_eq!(deja(&ws, &device, &["shots", "flows/none.yaml"]).await.0, 2);

    ws.config("android", json!({}));
    for flags in [&["--themes", "dark"][..], &["--status-bar-clean"]] {
        let args = [&["shots", "flows/login.yaml"], flags].concat();
        let (code, report) = deja_json(&ws, &device, &args).await;
        assert_eq!(code, 2, "{report}");
        assert!(report["error"]["message"].as_str().unwrap().contains("iOS"));
    }
}

#[tokio::test]
async fn shots_planning_errors_hide_suite_secrets() {
    let ws = Workspace::new("shots-plan-secret");
    ws.flow("flows/login.yaml", SHOT_FLOW);
    ws.write(
        "flows/config.yaml",
        "appId: ${API_TOKEN}\nenv:\n  API_TOKEN: tok-from-suite-1234\n",
    );
    for json in [&[][..], &["--json"]] {
        let args = [&["shots", "flows"], json].concat();
        let (code, output) = deja(&ws, &Device::new(), &args).await;
        assert_eq!(code, 2, "{output:?}");
        let text = format!("{}{}", output.stdout, output.stderr);
        assert!(text.contains("config.yaml is for app"), "{text}");
        assert!(!text.contains("tok-from-suite"), "{text}");
    }
}

#[tokio::test]
async fn shots_refuses_a_baseline_that_is_the_output_under_another_name() {
    let ws = Workspace::new("shots-alias");
    ws.flow("flows/login.yaml", SHOT_FLOW);
    let device = Device::new();
    let first = ["shots", "flows/login.yaml", "--out", "shots"];
    assert_eq!(deja(&ws, &device, &first).await.0, 0);
    let before = fs::read(ws.0.join("shots/shots.json")).unwrap();
    // Where case matters, `Shots` does not exist, which is refused as well.
    for (out, baseline) in [
        ("shots", "Shots"),
        ("Shots", "shots"),
        ("SHOTS/new", "shots"),
        ("shots", "SHOTS/default"),
    ] {
        if !ws.0.join(out.split('/').next().unwrap()).exists() {
            continue;
        }
        let args = [
            "shots",
            "flows/login.yaml",
            "--out",
            out,
            "--baseline",
            baseline,
        ];
        let (code, report) = deja_json(&ws, &device, &args).await;
        assert_eq!(code, 2, "{out} {baseline}: {report}");
        assert_eq!(report["error"]["code"], "INVALID_BASELINE", "{report}");
    }
    assert_eq!(fs::read(ws.0.join("shots/shots.json")).unwrap(), before);
}

#[tokio::test]
async fn final_screenshot_is_taken_before_completion_hooks() {
    let ws = Workspace::new("shots-hooks");
    ws.write(
        "own/a.yaml",
        &format!("appId: {APP}\nonFlowComplete:\n  - stopApp\n---\n- launchApp\n"),
    );
    ws.flow("suite/b.yaml", "- launchApp\n");
    ws.write("suite/config.yaml", "onFlowComplete:\n  - stopApp\n");
    let device = Device::new();
    let (code, report) = deja_json(&ws, &device, &["shots", "own/a.yaml", "suite"]).await;
    assert_eq!(code, 0, "{report}");
    assert!(device.stopped.load(Ordering::SeqCst), "the hooks did run");
    let shots = report["shots"].as_array().unwrap();
    assert_eq!(shots.len(), 2);
    for shot in shots {
        assert_eq!(shot["name"], "final");
        let file = ws.0.join(shot["images"][0]["path"].as_str().unwrap());
        assert_eq!(fs::read(file).unwrap(), screenshot(Appearance::Dark));
    }
}

#[tokio::test]
async fn baseline_matches_screens_by_name_and_not_by_file() {
    let ws = Workspace::new("baseline-identity");
    let device = Device::new();
    // `a!` and `a?` both want to be `a.png`. They look different, and swap places in the second run.
    let flow = |first: &str, second: &str| {
        format!(
            "- launchApp\n- takeScreenshot: \"{first}\"\n- stopApp\n- takeScreenshot: \"{second}\"\n"
        )
    };
    ws.flow("flows/login.yaml", &flow("a!", "a?"));
    let old = ["shots", "flows/login.yaml", "--out", "old"];
    let (code, report) = deja_json(&ws, &device, &old).await;
    assert_eq!(code, 0, "{report}");
    assert_eq!(
        report["shots"][1]["images"][0]["path"],
        "old/default/flows-login/a-2.png"
    );

    ws.flow(
        "flows/login.yaml",
        "- stopApp\n- takeScreenshot: \"a?\"\n- launchApp\n- takeScreenshot: \"a!\"\n- takeScreenshot: a\n",
    );
    // The baseline can have been moved, for example as a CI artifact.
    fs::rename(ws.0.join("old"), ws.0.join("moved")).unwrap();
    let new = [
        "shots",
        "flows/login.yaml",
        "--out",
        "new",
        "--baseline",
        "moved",
    ];
    let (code, report) = deja_json(&ws, &device, &new).await;
    assert_eq!(code, 0, "{report}");
    let baseline = |i: usize| &report["shots"][i]["images"][0]["baseline"];
    assert_eq!(baseline(0)["changedPct"], 0.0, "{report}");
    assert_eq!(baseline(1)["changedPct"], 0.0, "{report}");
    assert_eq!(baseline(2)["status"], "missing", "{report}");

    // Without a report, file names are all there is. A broken one is an error.
    fs::remove_file(ws.0.join("moved/shots.json")).unwrap();
    let (code, report) = deja_json(&ws, &device, &new).await;
    assert_eq!(code, 0, "{report}");
    assert_ne!(
        report["shots"][0]["images"][0]["baseline"]["status"],
        "missing"
    );
    ws.write(
        "moved/shots.json",
        "{\"kind\":\"deja-shots\",\"schemaVersion\":1}",
    );
    let (code, report) = deja_json(&ws, &device, &new).await;
    assert_eq!(
        (code, &report["error"]["code"]),
        (2, &json!("INVALID_BASELINE"))
    );
}

#[tokio::test]
async fn strict_audit_fails_when_an_error_follows_a_full_list_of_warnings() {
    let ws = Workspace::new("strict-cap");
    ws.flow("flows/a.yaml", TAP_FLOW);
    let mut device = Device::new();
    for i in 0..600 {
        let mut small = button(&format!("small {i}"), UiRect::new(300.0, 300.0, 10.0, 10.0));
        small.index = 10 + i;
        small.parent_index = Some(10_000 + i);
        device.nodes.push(small);
    }
    let mut icon = button("", UiRect::new(200.0, 20.0, 60.0, 60.0));
    icon.index = 2;
    device.nodes.push(icon);
    let args = ["test", "flows/a.yaml", "--audit", "a11y", "--audit-strict"];
    let (code, report) = deja_json(&ws, &device, &args).await;
    assert_eq!(code, 1);
    let audit = &report["goals"][0]["report"]["audit"];
    assert_eq!(audit["errorCount"], 1);
    assert_eq!(audit["warningCount"], 600);
    assert_eq!(audit["findings"].as_array().unwrap().len(), 500);
}
