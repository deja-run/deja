//! JavaScript, clipboard, random input, and device commands, run against a mock driver.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use deja_core::FailureCategory;
use deja_flow::{
    DeviceOrientation, DriverCapabilities, DriverCapability, DriverCrashSignal, DriverError,
    DriverFuture, FlowExecutionConfig, FlowExecutionOutcome, FlowExecutor, FlowParseError,
    GeoPoint, KeyPress, LaunchOptions, OpenLinkOptions, PlatformDriver, ScriptHttpClient,
    ScriptHttpRequest, ScriptHttpResponse, StepFailureKind, SwipeParams, UiHierarchy, UiNode,
    UiPoint, UiRect, UiSize, parse_flow,
};
use tokio_util::sync::CancellationToken;

const HEADER: &str = "appId: dev.deja.checkout\n---\n";

/// Records what a flow does. Its screen shows `nodes`.
struct Device {
    platform: &'static str,
    caps: DriverCapabilities,
    events: Mutex<Vec<String>>,
    clipboard: Mutex<Option<String>>,
    nodes: Vec<UiNode>,
    /// What the screen shows instead once the location has changed.
    nodes_after_move: Option<Vec<UiNode>>,
    /// Whether the driver has the clipboard and device commands.
    extended: bool,
}

impl Device {
    fn new() -> Self {
        Self {
            caps: DriverCapabilities::with([DriverCapability::AccessibilityTree]),
            events: Mutex::default(),
            clipboard: Mutex::default(),
            nodes: vec![node("home", "Home", None, None)],
            nodes_after_move: None,
            extended: true,
            platform: "ios",
        }
    }

    fn basic() -> Self {
        Self {
            extended: false,
            ..Self::new()
        }
    }

    fn showing(nodes: Vec<UiNode>) -> Self {
        Self {
            nodes,
            ..Self::new()
        }
    }

    fn done(&self, event: String) -> DriverFuture<'_, ()> {
        self.events.lock().unwrap().push(event);
        Box::pin(async { Ok(()) })
    }

    fn events(&self) -> Vec<String> {
        self.events.lock().unwrap().clone()
    }

    fn device_event(&self, capability: DriverCapability, event: String) -> DriverFuture<'_, ()> {
        if self.extended {
            return self.done(event);
        }
        let error = self.unsupported(capability);
        Box::pin(async { Err(error) })
    }
}

fn node(id: &str, label: &str, value: Option<&str>, placeholder: Option<&str>) -> UiNode {
    UiNode {
        identifier: id.to_string(),
        label: label.to_string(),
        value: value.map(str::to_string),
        placeholder_value: placeholder.map(str::to_string),
        enabled: true,
        hittable: true,
        is_on_screen: true,
        frame: UiRect::new(0.0, 0.0, 100.0, 40.0),
        ..UiNode::default()
    }
}

impl PlatformDriver for Device {
    fn platform(&self) -> &'static str {
        self.platform
    }
    fn capabilities(&self) -> &DriverCapabilities {
        &self.caps
    }
    fn ensure_session<'a>(&'a self, _: &'a CancellationToken) -> DriverFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
    fn launch_app<'a>(
        &'a self,
        app_id: &'a str,
        opts: &'a LaunchOptions,
        _: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        let arguments = serde_json::to_string(&opts.arguments).unwrap();
        self.done(format!("launch {app_id} {arguments}"))
    }
    fn stop_app<'a>(&'a self, app: &'a str, _: &'a CancellationToken) -> DriverFuture<'a, ()> {
        self.done(format!("stop {app}"))
    }
    fn kill_app<'a>(&'a self, app: &'a str, _: &'a CancellationToken) -> DriverFuture<'a, ()> {
        self.done(format!("kill {app}"))
    }
    fn clear_state<'a>(&'a self, app: &'a str, _: &'a CancellationToken) -> DriverFuture<'a, ()> {
        self.done(format!("clear {app}"))
    }
    fn clear_keychain<'a>(&'a self, _: &'a CancellationToken) -> DriverFuture<'a, ()> {
        self.done("keychain".to_string())
    }
    fn open_link<'a>(
        &'a self,
        _: Option<&'a str>,
        url: &'a str,
        opts: &'a OpenLinkOptions,
        _: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        self.done(format!("open {url} browser={:?}", opts.browser))
    }
    fn add_media<'a>(&'a self, _: &'a [PathBuf], _: &'a CancellationToken) -> DriverFuture<'a, ()> {
        self.done("media".to_string())
    }
    fn hierarchy<'a>(
        &'a self,
        _: &'a str,
        _: bool,
        _: Option<&'a str>,
        _: &'a CancellationToken,
    ) -> DriverFuture<'a, UiHierarchy> {
        let moved = self.events().iter().any(|e| e.starts_with("location "));
        let nodes = match &self.nodes_after_move {
            Some(nodes) if moved => nodes,
            _ => &self.nodes,
        };
        let mut hierarchy = UiHierarchy {
            app_id: "dev.deja.checkout".to_string(),
            state: "running_foreground".to_string(),
            viewport: Some(UiSize::new(390.0, 844.0)),
            density: None,
            truncated: false,
            hierarchy_hash: String::new(),
            unchanged: false,
            nodes: nodes.clone(),
        };
        hierarchy.hierarchy_hash = hierarchy.hierarchy_hash_hex();
        Box::pin(async move { Ok(hierarchy) })
    }
    fn tap_point<'a>(
        &'a self,
        _: &'a str,
        _: UiPoint,
        _: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        self.done("tap".to_string())
    }
    fn long_press_point<'a>(
        &'a self,
        _: &'a str,
        _: UiPoint,
        _: Option<u64>,
        _: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        self.done("long press".to_string())
    }
    fn double_tap_point<'a>(
        &'a self,
        _: &'a str,
        _: UiPoint,
        _: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        self.done("double tap".to_string())
    }
    fn swipe<'a>(&'a self, _: &'a SwipeParams, _: &'a CancellationToken) -> DriverFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
    fn input_text<'a>(
        &'a self,
        _: &'a str,
        text: &'a str,
        _: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        self.done(format!("type {text}"))
    }
    fn erase_text<'a>(
        &'a self,
        _: &'a str,
        _: u32,
        _: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        self.done("erase".to_string())
    }
    fn press_key<'a>(
        &'a self,
        _: &'a str,
        key: &'a KeyPress,
        _: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        self.done(format!("key {}", key.key))
    }
    fn hide_keyboard<'a>(&'a self, _: &'a str, _: &'a CancellationToken) -> DriverFuture<'a, ()> {
        self.done("hide keyboard".to_string())
    }
    fn back<'a>(&'a self, _: &'a str, _: &'a CancellationToken) -> DriverFuture<'a, ()> {
        self.done("back".to_string())
    }
    fn take_screenshot<'a>(
        &'a self,
        _: &'a str,
        _: &'a CancellationToken,
    ) -> DriverFuture<'a, Vec<u8>> {
        Box::pin(async { Ok(b"png".to_vec()) })
    }
    fn check_app_crash<'a>(
        &'a self,
        _: &'a str,
        _: u64,
        _: &'a CancellationToken,
    ) -> DriverFuture<'a, Option<DriverCrashSignal>> {
        Box::pin(async { Ok(None) })
    }
    fn shutdown<'a>(&'a self) -> DriverFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
    fn get_clipboard<'a>(&'a self, _: &'a CancellationToken) -> DriverFuture<'a, Option<String>> {
        self.events
            .lock()
            .unwrap()
            .push("read clipboard".to_string());
        let text = self.clipboard.lock().unwrap().clone();
        Box::pin(async { Ok(text) })
    }
    fn set_clipboard<'a>(
        &'a self,
        text: &'a str,
        _: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        self.device_event(DriverCapability::Clipboard, format!("clipboard {text}"))
    }
    fn set_location<'a>(
        &'a self,
        point: GeoPoint,
        _: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        self.device_event(
            DriverCapability::Location,
            format!("location {:.3},{:.3}", point.latitude, point.longitude),
        )
    }
    fn set_orientation<'a>(
        &'a self,
        _: &'a str,
        orientation: DeviceOrientation,
        _: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        self.device_event(
            DriverCapability::Orientation,
            format!("orientation {}", orientation.as_str()),
        )
    }
}

/// A workspace that is removed at the end of the test.
struct Workspace(PathBuf);

impl Workspace {
    fn new(files: &[(&str, &str)]) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let name = format!(
            "deja-scripted-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        );
        let root = std::env::temp_dir().join(name);
        for (path, text) in files {
            let path = root.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        fs::create_dir_all(&root).unwrap();
        Self(fs::canonicalize(root).unwrap())
    }

    fn config(&self) -> FlowExecutionConfig {
        FlowExecutionConfig {
            default_step_timeout: Duration::from_millis(300),
            tap_settle_timeout: Duration::ZERO,
            ..FlowExecutionConfig::new(self.0.clone())
        }
    }

    async fn run_file(&self, device: &Device, config: FlowExecutionConfig) -> FlowExecutionOutcome {
        FlowExecutor::new(config)
            .execute_file(device, Path::new("main.yaml"), &CancellationToken::new())
            .await
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

async fn run_with(
    device: &Device,
    config: FlowExecutionConfig,
    steps: &str,
) -> FlowExecutionOutcome {
    FlowExecutor::new(config)
        .execute_yaml(
            device,
            &format!("{HEADER}{steps}"),
            &CancellationToken::new(),
        )
        .await
}

async fn run(device: &Device, steps: &str) -> FlowExecutionOutcome {
    let workspace = Workspace::new(&[]);
    run_with(device, workspace.config(), steps).await
}

async fn run_ok(device: &Device, steps: &str) -> Vec<String> {
    let outcome = run(device, steps).await;
    assert!(outcome.passed, "{steps}\n{:?}", outcome.failed_step);
    device.events()
}

/// The kind and message of the failing step.
async fn run_err(device: &Device, steps: &str) -> (StepFailureKind, String) {
    let outcome = run(device, steps).await;
    let failed = outcome
        .failed_step
        .unwrap_or_else(|| panic!("passed: {steps}"));
    (failed.kind, failed.message)
}

#[tokio::test]
async fn expressions_work_in_every_text() {
    let device = Device::showing(vec![node("row-3", "Total 12.50", None, None)]);
    let steps = r#"
- evalScript: "${output.n = 3; output.user = {name: 'Ann'}}"
- launchApp:
    arguments:
      flavor: "${MISSING == 'duo' ? 'two' : 'one'}"
      plain: "x-${UNKNOWN}"
      n: 5
- tapOn:
    id: "row-${output.n}"
- assertVisible: "Total ${(12.5).toFixed(2)}"
- extendedWaitUntil:
    visible:
      text: "${`Total ${output.n * 4}.50`}"
    timeout: 100
- inputText: "${output.user.name} \\${raw} $5 ${({a: 'b'}).a} ${''}${maestro.platform}"
- pressKey: "${'En' + 'ter'}"
- openLink: "https://example.com/${encodeURIComponent('a b')}"
- runFlow:
    env:
      WHO: "${output.user.name + '!'}"
    commands:
      - inputText: ${WHO}
      - inputText: "${WHO.toUpperCase()}"
      - evalScript: ${output.n = output.n + 1}
- inputText: "${output.n} ${output.missing} ${output.missing ?? null}"
"#;
    assert_eq!(
        run_ok(&device, steps).await,
        [
            r#"launch dev.deja.checkout {"flavor":"one","n":5,"plain":"x-${UNKNOWN}"}"#,
            "tap",
            "type Ann ${raw} $5 b ios",
            "key Enter",
            "open https://example.com/a%20b browser=None",
            "type Ann!",
            "type ANN!",
            "type 4 undefined null",
        ]
    );
}

#[tokio::test]
async fn failing_expressions_name_the_expression() {
    let device = Device::new();
    let (kind, message) = run_err(&device, "- inputText: ${output.user.name}\n").await;
    assert_eq!(kind, StepFailureKind::ScriptError);
    assert!(
        message.contains("`${output.user.name}`: TypeError"),
        "{message}"
    );
    let (kind, message) = run_err(&device, "- inputText: \"${'x'.repeat(70000)}\"\n").await;
    assert_eq!(kind, StepFailureKind::LimitExceeded);
    assert!(message.contains("65536 bytes"), "{message}");
    assert!(device.events().is_empty());
}

#[tokio::test]
async fn assert_true_fails_as_a_product_assertion() {
    let device = Device::new();
    let outcome = run(
        &device,
        "- evalScript: ${output.total = 3}\n- assertTrue: ${output.total == 3}\n- assertTrue:\n    condition: output.total > 5\n    label: Total is high\n",
    )
    .await;
    assert_eq!(outcome.assertions_executed, 2);
    let failed = outcome.failed_step.unwrap();
    assert_eq!(failed.command, "assertTrue");
    assert_eq!(failed.label, "Total is high");
    assert_eq!(failed.kind, StepFailureKind::AssertionFailed);
    assert_eq!(
        failed.message,
        "assertion failed: expected `output.total > 5` to be true, but it is \"false\""
    );
    let failure = outcome.failure.unwrap();
    assert_eq!(failure.category, FailureCategory::ProductAssertion);
    assert!(!failure.repair_eligible);

    // `${A} == ${B}` would always be true as text, so it must not pass.
    let (kind, _) = run_err(&device, "- assertTrue: ${1} == ${2}\n").await;
    assert_eq!(kind, StepFailureKind::ScriptError);
    let (kind, _) = run_err(&device, "- assertTrue: ${MISSING}\n").await;
    assert_eq!(kind, StepFailureKind::AssertionFailed);
}

#[tokio::test]
async fn true_conditions_guard_flows_scripts_and_loops() {
    let device = Device::new();
    let steps = r#"
- evalScript: ${output.i = 0}
- repeat:
    while:
      true: ${output.i < 3}
    commands:
      - inputText: "${output.i++}"
- runFlow:
    when:
      true: ${output.i == 3}
      visible: Home
    commands:
      - inputText: three
- runFlow:
    when:
      true: ${output.i == 4}
    commands:
      - inputText: four
- runFlow:
    when:
      true: true
    commands:
      - inputText: always
- runFlow:
    when:
      platform: Android
      true: ${not.evaluated.here}
    commands:
      - inputText: android
"#;
    assert_eq!(
        run_ok(&device, steps).await,
        ["type 0", "type 1", "type 2", "type three", "type always"]
    );
    let endless =
        "- repeat:\n    while:\n      true: ${true}\n    commands:\n      - evalScript: ${1}\n";
    let (kind, _) = run_err(&device, endless).await;
    assert_eq!(kind, StepFailureKind::LimitExceeded);
}

#[tokio::test]
async fn run_script_reads_files_from_the_closure() {
    let workspace = Workspace::new(&[
        (
            "main.yaml",
            "appId: dev.deja.checkout\nenv:\n  NAME: main\n---\n- runScript:\n    file: scripts/greet.js\n    env:\n      NAME: ${NAME + '-script'}\n- runFlow: sub/child.yaml\n- inputText: ${NAME} ${output.greeting} ${output.child}\n- runScript:\n    file: scripts/fail.js\n    when:\n      true: ${false}\n- runScript:\n    file: scripts/fail.js\n    optional: true\n- runScript: scripts/fail.js\n",
        ),
        (
            "scripts/greet.js",
            "const greeting = 'hi ' + NAME;\noutput.greeting = greeting;\nconsole.log('greeted', NAME);\nObject.create(null);\n",
        ),
        ("scripts/fail.js", "// line 1\nthrow new Error('no');\n"),
        (
            "sub/child.yaml",
            "appId: dev.deja.checkout\n---\n- runScript: ../scripts/child.js\n",
        ),
        ("scripts/child.js", "output.child = typeof greeting"),
    ]);
    let closure =
        deja_core::collect_flow_closure(&workspace.0, &workspace.0.join("main.yaml")).unwrap();
    let mut files: Vec<_> = closure
        .files
        .iter()
        .map(|file| file.path.as_str())
        .collect();
    files.sort_unstable();
    assert_eq!(
        files,
        [
            "main.yaml",
            "scripts/child.js",
            "scripts/fail.js",
            "scripts/greet.js",
            "sub/child.yaml"
        ]
    );

    let on_disk = workspace.config();
    let snapshot = workspace.config().with_closure_snapshot(&closure);
    for (config, change_files) in [(on_disk, false), (snapshot, true)] {
        if change_files {
            fs::write(
                workspace.0.join("scripts/greet.js"),
                "output.greeting = 'changed'",
            )
            .unwrap();
        }
        let device = Device::new();
        let outcome = workspace.run_file(&device, config).await;
        assert_eq!(device.events(), ["type main hi main-script undefined"]);
        assert_eq!(outcome.script_logs, ["greeted main-script"]);
        let failed = outcome.failed_step.unwrap();
        assert_eq!(failed.kind, StepFailureKind::ScriptError);
        assert_eq!(
            failed.message,
            "script failed: scripts/fail.js:2: Error: no"
        );
        assert_eq!(outcome.failure.unwrap().category, FailureCategory::Unknown);
    }
    let changed =
        deja_core::collect_flow_closure(&workspace.0, &workspace.0.join("main.yaml")).unwrap();
    assert_ne!(closure.sha256, changed.sha256);
}

#[tokio::test]
async fn run_script_cannot_leave_the_workspace() {
    let outside = Workspace::new(&[("secret.js", "output.x = 1")]);
    let workspace = Workspace::new(&[]);
    let mut paths = vec![
        "../secret.js".to_string(),
        outside.0.join("secret.js").display().to_string(),
        "${'a.js'}".to_string(),
        "missing.js".to_string(),
    ];
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(outside.0.join("secret.js"), workspace.0.join("link.js"))
            .unwrap();
        paths.push("link.js".to_string());
    }
    for path in paths {
        let steps = format!("- runScript:\n    file: \"{path}\"\n    optional: true\n");
        let outcome = run_with(&Device::new(), workspace.config(), &steps).await;
        let failed = outcome.failed_step.expect(&path);
        assert_eq!(failed.kind, StepFailureKind::ParseOrConfinement, "{path}");
    }
}

#[tokio::test]
async fn runaway_scripts_and_flow_timeouts_end_the_flow() {
    let device = Device::new();
    let started = Instant::now();
    let optional = "- evalScript:\n    script: while (true) {}\n    optional: true\n";
    let (kind, _) = run_err(&device, optional).await;
    assert_eq!(kind, StepFailureKind::LimitExceeded);

    let workspace = Workspace::new(&[]);
    let mut config = workspace.config();
    config.flow_timeout = Some(Duration::from_millis(200));
    let slow = "- evalScript: \"const f = n => n < 1 ? 1 : f(n - 1) + f(n - 1); f(60)\"\n";
    let outcome = run_with(&device, config, slow).await;
    assert_eq!(outcome.failed_step.unwrap().kind, StepFailureKind::Timeout);
    assert!(started.elapsed() < Duration::from_secs(15));
}

#[tokio::test]
async fn clipboard_commands_share_the_copied_text() {
    let nodes = vec![
        node(
            "field",
            "Email",
            Some("ann@example.com"),
            Some("Your email"),
        ),
        node("empty", "Email", Some(""), Some("Your email")),
        node("title", "Welcome", None, None),
        node("blank", "", None, None),
    ];
    let steps = r#"
- copyTextFrom:
    id: field
- pasteText
- copyTextFrom: { id: empty }
- inputText: ${maestro.copiedText}
- copyTextFrom: Welcome
- pasteText: { label: Paste }
- copyTextFrom: { id: gone, optional: true }
- setClipboard: "${maestro.copiedText.toLowerCase()} ${1 + 1}"
- pasteText
- setClipboard: { text: "" }
- pasteText
"#;
    let typed = [
        "type ann@example.com",
        "type Your email",
        "type Welcome",
        "type welcome 2",
    ];
    let device = Device::showing(nodes.clone());
    let events = run_ok(&device, steps).await;
    let types: Vec<_> = events.iter().filter(|e| e.starts_with("type ")).collect();
    assert_eq!(types, typed);
    assert!(events.contains(&"clipboard welcome 2".to_string()));

    // Without a device clipboard, the copied text still works inside the flow.
    let basic = Device {
        extended: false,
        ..Device::showing(nodes)
    };
    assert_eq!(run_ok(&basic, steps).await, typed);

    let (kind, message) = run_err(&basic, "- copyTextFrom: { id: blank }\n").await;
    assert_eq!(kind, StepFailureKind::Other);
    assert!(message.contains("no text to copy"), "{message}");
    let (kind, _) = run_err(&basic, "- copyTextFrom: { id: gone }\n").await;
    assert_eq!(kind, StepFailureKind::SelectorNotFound);
    let (_, message) = run_err(&basic, "- pasteText\n").await;
    assert!(message.contains("nothing to paste"), "{message}");

    // Android reports the visible text as the label and the accessibility label as the title, or the
    // accessibility label as both.
    for (label, title, value, hint, copied) in [
        (
            "ann@example.com",
            "Email",
            None,
            Some("Your email"),
            "ann@example.com",
        ),
        ("Email", "Email", None, Some("Your email"), "Your email"),
        ("Email", "Email", None, None, "Email"),
        ("Email", "", None, Some("Your email"), "Email"),
        ("Wi-Fi", "Wi-Fi", Some("On"), None, "Wi-Fi"),
    ] {
        let android = Device {
            platform: "android",
            ..Device::showing(vec![UiNode {
                title: title.to_string(),
                ..node("field", label, value, hint)
            }])
        };
        assert_eq!(
            run_ok(&android, "- copyTextFrom: { id: field }\n").await,
            [format!("clipboard {copied}")],
            "{label} {title}"
        );
    }

    let device = Device::new();
    *device.clipboard.lock().unwrap() = Some("from the device".to_string());
    assert_eq!(
        run_ok(&device, "- pasteText\n").await,
        ["read clipboard", "type from the device"]
    );
}

#[tokio::test]
async fn flows_without_clipboard_access_only_use_their_own_text() {
    let workspace = Workspace::new(&[]);
    let config = || FlowExecutionConfig {
        allow_system_clipboard: false,
        ..workspace.config()
    };
    let device = Device::new();
    *device.clipboard.lock().unwrap() = Some("from the host".to_string());
    let steps = "- setClipboard: one\n- pasteText\n- copyTextFrom: Home\n- pasteText\n- inputText: ${maestro.copiedText}\n";
    let outcome = run_with(&device, config(), steps).await;
    assert!(outcome.passed, "{:?}", outcome.failed_step);
    assert_eq!(device.events(), ["type one", "type Home", "type Home"]);

    let device = Device::new();
    *device.clipboard.lock().unwrap() = Some("from the host".to_string());
    let outcome = run_with(&device, config(), "- pasteText\n").await;
    let failed = outcome.failed_step.unwrap();
    assert_eq!(failed.command, "pasteText");
    assert_eq!(failed.kind, StepFailureKind::Other);
    assert!(failed.message.contains("nothing to paste"), "{failed:?}");
    assert!(device.events().is_empty());
}

#[tokio::test]
async fn random_input_is_typed_and_repeatable_with_a_seed() {
    let steps = "- inputRandomText\n- inputRandomNumber: { length: 4 }\n- inputRandomEmail\n- inputRandomPersonName\n- inputRandomCityName\n- inputRandomText: { length: 0 }\n";
    let workspace = Workspace::new(&[]);
    let mut runs = Vec::new();
    for seed in [Some(1), Some(1), Some(2)] {
        let device = Device::new();
        let config = FlowExecutionConfig {
            random_seed: seed,
            ..workspace.config()
        };
        assert!(run_with(&device, config, steps).await.passed);
        runs.push(device.events());
    }
    assert_eq!(runs[0], runs[1]);
    assert_ne!(runs[0], runs[2]);
    let lengths: Vec<_> = runs[0].iter().map(|event| event.len() - 5).collect();
    assert_eq!((lengths[0], lengths[1], lengths[5]), (8, 4, 8));
    assert!(runs[0][2].ends_with("@example.com"));
}

#[tokio::test]
async fn device_commands_reach_the_driver() {
    let steps = r#"
- evalScript: ${output.lat = 52.52}
- setLocation: { latitude: "${output.lat}", longitude: -13.4 }
- setOrientation: landscapeLeft
- setOrientation: { orientation: "${'UPSIDE' + '_DOWN'}" }
- openBrowser: "https://example.com/${output.lat}"
- travel:
    points: ["0,0", "0.0,0.001", "${1 - 1}, 0.001"]
    speed: 4000
"#;
    let events = run_ok(&Device::new(), steps).await;
    assert_eq!(
        events,
        [
            "location 52.520,-13.400",
            "orientation LANDSCAPE_LEFT",
            "orientation UPSIDE_DOWN",
            "open https://example.com/52.52 browser=Some(true)",
            "location 0.000,0.000",
            "location 0.000,0.001",
            "location 0.000,0.001",
        ]
    );
}

#[tokio::test]
async fn travel_crosses_the_180th_meridian_the_short_way() {
    let steps = "- travel: { points: [\"0,179\", \"0,-179\"], speed: 700000 }\n";
    let events = run_ok(&Device::new(), steps).await;
    let longitudes: Vec<f64> = events
        .iter()
        .map(|event| event.split_once(',').unwrap().1.parse().unwrap())
        .collect();
    assert!(longitudes.len() >= 3, "{events:?}");
    assert!(longitudes.iter().all(|l| l.abs() >= 179.0), "{events:?}");
    assert_eq!(longitudes.last(), Some(&-179.0));
}

#[tokio::test]
async fn a_new_location_makes_the_known_screen_outdated() {
    for step in [
        "- setLocation: { latitude: 1, longitude: 2 }\n",
        "- travel: { points: [\"1,2\"] }\n",
        "- travel: { points: [\"0,0\", \"0,0.001\"], speed: 4000 }\n",
    ] {
        let device = Device {
            nodes_after_move: Some(vec![node("shop", "Shop nearby", None, None)]),
            ..Device::new()
        };
        let workspace = Workspace::new(&[]);
        let config = FlowExecutionConfig {
            capture_final_visible_context: true,
            ..workspace.config()
        };
        let outcome = run_with(&device, config, &format!("- assertVisible: Home\n{step}")).await;
        assert!(outcome.passed, "{step} {:?}", outcome.failed_step);
        let context = format!("{:?}", outcome.final_visible_context.unwrap());
        assert!(context.contains("Shop nearby"), "{step} {context}");
        assert!(!context.contains("Home"), "{step} {context}");
    }
}

#[tokio::test]
async fn device_commands_reject_bad_values_and_missing_support() {
    let device = Device::new();
    for steps in [
        "- setLocation: { latitude: \"${91}\", longitude: 0 }\n",
        "- setLocation: { latitude: 0, longitude: \"${MISSING}\" }\n",
        "- setOrientation: \"${'SIDEWAYS'}\"\n",
        "- openBrowser: file:///etc/passwd\n",
        "- openBrowser: \"${'java' + 'script:alert(1)'}\"\n",
        "- travel: { points: [\"${'x'}\"] }\n",
    ] {
        let (kind, _) = run_err(&device, steps).await;
        assert_eq!(kind, StepFailureKind::ParseOrConfinement, "{steps}");
    }
    let (kind, _) = run_err(&device, "- travel: { points: [\"0,0\", \"0,90\"] }\n").await;
    assert_eq!(kind, StepFailureKind::LimitExceeded);
    assert!(device.events().is_empty());

    let basic = Device::basic();
    for (steps, capability) in [
        ("- setLocation: { latitude: 0, longitude: 0 }\n", "location"),
        ("- travel: { points: [\"0,0\"] }\n", "location"),
        ("- setOrientation: PORTRAIT\n", "orientation"),
        ("- setAirplaneMode: enabled\n", "airplane_mode"),
        (
            "- toggleAirplaneMode: { optional: true }\n",
            "airplane_mode",
        ),
    ] {
        let (kind, message) = run_err(&basic, steps).await;
        assert_eq!(kind, StepFailureKind::UnsupportedCapability, "{steps}");
        assert!(message.contains(capability), "{message}");
    }
}

#[tokio::test]
async fn travel_stops_when_cancelled() {
    let device = Device::new();
    let cancel = CancellationToken::new();
    let stop = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(100)).await;
        stop.cancel();
    });
    let workspace = Workspace::new(&[]);
    let started = Instant::now();
    let outcome = FlowExecutor::new(workspace.config())
        .execute_yaml(
            &device,
            &format!("{HEADER}- travel: {{ points: [\"0,0\", \"0,0.1\"] }}\n"),
            &cancel,
        )
        .await;
    assert_eq!(
        outcome.failed_step.unwrap().kind,
        StepFailureKind::Cancelled
    );
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(device.events(), ["location 0.000,0.000"]);
}

#[test]
fn malformed_commands_do_not_parse() {
    for steps in [
        "- evalScript\n",
        "- evalScript: ''\n",
        "- evalScript: { label: x }\n",
        "- evalScript: { script: '1', other: 1 }\n",
        "- assertTrue: []\n",
        "- runScript: { env: {} }\n",
        "- runScript: { file: a.js, when: {} }\n",
        "- copyTextFrom\n",
        "- setClipboard\n",
        "- pasteText: text\n",
        "- inputRandomText: { length: 100000 }\n",
        "- inputRandomText: 5\n",
        "- setLocation: { latitude: 1 }\n",
        "- setLocation: { latitude: 91, longitude: 0 }\n",
        "- setOrientation: SIDEWAYS\n",
        "- openBrowser: { label: x }\n",
        "- travel: { points: [] }\n",
        "- travel: { points: ['1'] }\n",
        "- travel: { points: ['1,1'], speed: 0 }\n",
        "- setAirplaneMode: maybe\n",
        "- setAirplaneMode\n",
    ] {
        let error = parse_flow(steps).expect_err(steps);
        assert!(
            matches!(
                error,
                FlowParseError::InvalidStep { .. } | FlowParseError::UnsupportedCommand { .. }
            ),
            "{steps}: {error:?}"
        );
    }
}

#[tokio::test]
async fn waits_can_be_optional() {
    let device = Device::new();
    let steps = "- scrollUntilVisible:\n    element: Missing\n    timeout: 50\n    optional: true\n- extendedWaitUntil:\n    visible: Missing\n    timeout: 50\n    optional: true\n- inputText: reached\n";
    assert_eq!(run_ok(&device, steps).await, ["type reached"]);
}

#[derive(Debug)]
struct LoginServer;

impl ScriptHttpClient for LoginServer {
    fn send(
        &self,
        request: &ScriptHttpRequest,
        _cancel: &CancellationToken,
    ) -> Result<ScriptHttpResponse, String> {
        assert_eq!(request.body.as_deref(), Some("hunter2-static"));
        Ok(ScriptHttpResponse {
            status: 200,
            headers: Vec::new(),
            body: r#"{"accessToken": "fresh-token-1", "name": "Ann"}"#.to_string(),
        })
    }
}

/// Secrets that a script gets while running must not show up in anything an outcome contains.
#[tokio::test]
async fn runtime_secrets_never_reach_the_outcome() {
    let login = "- evalScript: \"const r = http.post('https://example.com', {body: PASSWORD}); console.log(r.body); output.session = json(r.body)\"\n";
    let failures = [
        "- evalScript: throw new Error('bad ' + output.session.accessToken)\n",
        "- assertTrue: \"${output.session.accessToken == 'x' ? 1 : (() => { throw 'no ' + output.session.accessToken })()}\"\n",
        "- assertTrue:\n    condition: ${''}\n    label: x\n",
        "- setClipboard: \"${output.session.accessToken}\"\n- assertVisible: ${maestro.copiedText}\n",
        "- tapOn:\n    id: ${output.session.accessToken}\n",
        "- openLink: https://example.com/?t=${output.session.accessToken}\n- setOrientation: \"${output.session.accessToken}\"\n",
        "- runFlow:\n    env:\n      API_KEY: ${'derived-' + output.session.name}\n    commands:\n      - assertVisible: ${API_KEY}\n",
        "- pressKey: ${output.session.accessToken}\n- back\n- assertVisible: \"${output.session.accessToken}\"\n",
    ];
    for steps in failures {
        let workspace = Workspace::new(&[]);
        let mut config = workspace.config();
        config.script_http = Arc::new(LoginServer);
        config.env = BTreeMap::from([("PASSWORD".to_string(), "hunter2-static".to_string())]);
        config.capture_final_visible_context = true;
        config.provider_redactor = deja_core::provider_key_redactor(config.env.iter());
        let secrets = config.runtime_secrets.clone();
        let mut device = Device::new();
        device.nodes.push(node("t", "fresh-token-1", None, None));
        let outcome = run_with(&device, config, &format!("{login}{steps}")).await;
        let mut public = outcome.clone();
        public.last_hierarchy = None;
        let text = format!("{public:?} {}", serde_json::to_string(&outcome).unwrap());
        for secret in ["fresh-token-1", "hunter2-static", "derived-Ann"] {
            assert!(!text.contains(secret), "{steps} leaks {secret}: {text}");
        }
        assert_eq!(outcome.script_logs.len(), 1);
        assert!(outcome.script_logs[0].contains("Ann"));
        let empty = deja_core::provider_key_redactor(std::iter::empty::<(&str, &str)>());
        assert_eq!(
            secrets.add_to(&empty).redact("fresh-token-1"),
            "<redacted-secret>"
        );
    }
}

/// `output = {...}` replaces the shared object, and the script fails before that takes effect.
#[tokio::test]
async fn secrets_of_a_failing_script_are_redacted() {
    let steps = r#"
- evalScript: |
    output = { apiToken: "secret_thrown_12345" };
    console.log(output.apiToken);
    throw new Error(output.apiToken);
"#;
    let outcome = run(&Device::new(), steps).await;
    assert_eq!(outcome.script_logs, ["<redacted-secret>"]);
    let failed = outcome.failed_step.as_ref().unwrap();
    assert_eq!(failed.kind, StepFailureKind::ScriptError);
    assert!(failed.message.contains("<redacted-secret>"), "{failed:?}");
    assert!(!format!("{outcome:?}").contains("secret_thrown"));
}

/// Shortening before redaction would leave a part of the secret that no longer looks like it.
#[tokio::test]
async fn long_diagnostics_never_show_a_part_of_a_secret() {
    let secret = format!("qqfrontqq{}zzbackzz", "-".repeat(40));
    for limit in [4 * 1024, 16 * 1024, 64 * 1024] {
        // The secret crosses the limit, also with some words in front of the message.
        let steps = format!(
            "- evalScript: \"output.token = '{secret}'\"\n- evalScript: \"const text = 'x'.repeat({}) + output.token + 'y'.repeat(100); console.log(text); throw new Error(text)\"\n",
            limit - 45
        );
        let outcome = run(&Device::new(), &steps).await;
        assert_eq!(outcome.script_logs.len(), 1);
        let failed = outcome.failed_step.as_ref().unwrap();
        assert_eq!(failed.kind, StepFailureKind::ScriptError);
        for text in [&outcome.script_logs[0], &failed.message] {
            assert!(!text.is_empty() && text.chars().count() <= 4 * 1024);
        }
        let all = format!("{outcome:?}");
        assert!(!all.contains("qqf") && !all.contains("zzb"), "{limit}");
    }
}

#[tokio::test]
async fn scripts_have_no_network_unless_the_caller_allows_it() {
    let (kind, message) = run_err(
        &Device::new(),
        "- evalScript: ${http.get('https://example.com')}\n",
    )
    .await;
    assert_eq!(kind, StepFailureKind::ScriptError);
    assert!(
        message.contains("network access is not available"),
        "{message}"
    );
}

#[test]
fn driver_errors_name_the_missing_capability() {
    let error = Device::basic().unsupported(DriverCapability::AirplaneMode);
    assert!(matches!(error, DriverError::Unsupported(_)));
    assert!(error.to_string().contains("airplane_mode"));
}
