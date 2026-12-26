//! Executor-level tests for verified app-state checkpoints (`FlowExecutionConfig::checkpoints`).
//!
//! `AppModel` simulates an app whose persistent state is a single "logged in" flag: the
//! prefix logs in with `inputText: login`, a relaunch shows `Home` when logged in, and the
//! driver snapshots/restores that flag through real files so the checkpoint store is exercised.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use deja_core::FailureCategory;
use deja_flow::{
    CheckpointReport, CheckpointSettings, CheckpointStatus, DriverCapabilities, DriverCapability,
    DriverCrashSignal, DriverFuture, FlowExecutionConfig, FlowExecutionOutcome, FlowExecutor,
    KeyPress, LaunchOptions, ObservationSource, OpenLinkOptions, PlatformDriver, StepFailureKind,
    SwipeParams, UiHierarchy, UiNode, UiPoint, UiRect, UiSize,
};
use tokio_util::sync::CancellationToken;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("deja-ckpt-{label}-{}-{seq}", std::process::id()));
        fs::create_dir_all(&dir).expect("temp dir");
        Self(dir.canonicalize().expect("canonical temp dir"))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
struct Model {
    running: bool,
    logged_in: bool,
    screen: String,
    /// Set by a restore; cleared by a clean launch.
    restored: bool,
    /// A relaunch without clearState forgets the login (state lives outside the container).
    forget_on_relaunch: bool,
    /// `inputText: break` moves to a `Broken` screen while running on restored state.
    break_restored_state: bool,
    scope: Option<String>,
    /// After a non-clean launch, the next N hierarchy reads show `Loading` (a splash screen).
    loading_polls_after_relaunch: usize,
    loading_left: usize,
    /// The next N non-clean launches fail.
    fail_relaunches: usize,
    /// App ids passed to `hierarchy`, in order.
    hierarchy_apps: Vec<String>,
    /// After a non-clean launch, hierarchy reads fail (`Some(false)`) or come back truncated
    /// (`Some(true)`) until the next clean launch.
    unreadable_after_relaunch: Option<bool>,
    unreadable: Option<bool>,
    /// The app keeps its session in the (simulator-wide) keychain, not in its containers.
    session_in_keychain: bool,
    keychain_session: bool,
    keychain_clears: usize,
    /// Delay inside `restore_app_state` (a large snapshot).
    restore_delay: Option<Duration>,
    /// Delay inside `snapshot_app_state`.
    snapshot_delay: Option<Duration>,
    fail_snapshot: bool,
    /// The driver finds out before the snapshot that it cannot save this app.
    unsupported_app: bool,
    /// The driver refuses to look up checkpoints now.
    unsupported_scope: bool,
    /// `restore_app_state` sets `unsupported_scope`, or else `scope` to `scope_after_restore`.
    refuse_scope_after_restore: bool,
    scope_after_restore: Option<String>,
    fail_restore: bool,
    fail_keychain_clear: bool,
    /// Runs at the start of `restore_app_state`.
    on_restore: Option<Box<dyn Fn() + Send>>,
    /// Every `inputText`, in order.
    inputs: Vec<String>,
    /// `inputText: cancel` cancels this caller token.
    cancel_on_input: Option<CancellationToken>,
    /// Runs on `inputText: hook`.
    on_hook: Option<Box<dyn Fn() + Send>>,
    logins: usize,
    snapshots: usize,
    restores: usize,
    clean_launches: usize,
    relaunches: usize,
}

struct AppModel {
    platform: &'static str,
    caps: DriverCapabilities,
    m: Mutex<Model>,
}

impl AppModel {
    fn new() -> Self {
        Self::on("ios")
    }

    /// Like the real drivers, the one for Web cannot clear a keychain.
    fn on(platform: &'static str) -> Self {
        let mut caps = DriverCapabilities::with([
            DriverCapability::AccessibilityTree,
            DriverCapability::ClearState,
        ]);
        if platform != "web" {
            caps.insert(DriverCapability::ClearKeychain);
        }
        Self {
            platform,
            caps,
            m: Mutex::new(Model {
                scope: Some("mock:device-1:runtime-1".to_string()),
                ..Model::default()
            }),
        }
    }

    fn with<R>(&self, f: impl FnOnce(&mut Model) -> R) -> R {
        f(&mut self.m.lock().unwrap())
    }
}

fn screen_node(label: &str) -> UiNode {
    UiNode {
        index: 0,
        parent_index: None,
        depth: 0,
        source: "app".to_string(),
        observation_source: ObservationSource::Tree,
        element_type: "StaticText".to_string(),
        identifier: String::new(),
        label: label.to_string(),
        title: String::new(),
        value: None,
        placeholder_value: None,
        enabled: true,
        checked: false,
        selected: false,
        has_focus: false,
        hittable: true,
        is_on_screen: true,
        frame: UiRect::new(10.0, 10.0, 200.0, 40.0),
        visible_frame: None,
        css_matches: Vec::new(),
        css_only: false,
    }
}

fn simulated(operation: &str) -> deja_flow::DriverError {
    deja_flow::DriverError::Transport {
        operation: operation.to_string(),
        detail: "simulated outage".to_string(),
        transient: true,
    }
}

fn ok() -> DriverFuture<'static, ()> {
    Box::pin(async { Ok(()) })
}

impl PlatformDriver for AppModel {
    fn platform(&self) -> &'static str {
        self.platform
    }

    fn capabilities(&self) -> &DriverCapabilities {
        &self.caps
    }

    fn checkpoint_scope<'a>(
        &'a self,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, Option<String>> {
        if self.with(|m| m.unsupported_scope) {
            return Box::pin(async {
                Err(deja_flow::UnsupportedCapability {
                    platform: self.platform.to_string(),
                    capability: DriverCapability::StateCheckpoints,
                    reason: "another user is active".to_string(),
                }
                .into())
            });
        }
        let scope = self.with(|m| m.scope.clone());
        Box::pin(async move { Ok(scope) })
    }

    fn snapshot_app_state<'a>(
        &'a self,
        _app_id: &'a str,
        dest: &'a Path,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            assert!(dest.is_absolute());
            assert!(!dest.exists(), "snapshot destination must not exist yet");
            if self.with(|m| m.unsupported_app) {
                return Err(deja_flow::UnsupportedCapability {
                    platform: self.platform.to_string(),
                    capability: DriverCapability::StateCheckpoints,
                    reason: "this app cannot be saved".to_string(),
                }
                .into());
            }
            let (delay, fail) = self.with(|m| (m.snapshot_delay, m.fail_snapshot));
            if fail {
                self.with(|m| m.running = false);
                return Err(simulated("snapshot"));
            }
            if let Some(delay) = delay {
                tokio::select! {
                    _ = _cancel.cancelled() => return Err(deja_flow::DriverError::Cancelled),
                    _ = tokio::time::sleep(delay) => {}
                }
            }
            let logged_in = self.with(|m| {
                m.running = false;
                m.snapshots += 1;
                m.logged_in
            });
            fs::create_dir_all(dest)?;
            fs::write(dest.join("logged_in"), if logged_in { "1" } else { "0" })?;
            Ok(())
        })
    }

    fn restore_app_state<'a>(
        &'a self,
        _app_id: &'a str,
        src: &'a Path,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            self.with(|m| {
                if let Some(hook) = &m.on_restore {
                    hook();
                }
            });
            if let Some(delay) = self.with(|m| m.restore_delay) {
                tokio::select! {
                    _ = _cancel.cancelled() => return Err(deja_flow::DriverError::Cancelled),
                    _ = tokio::time::sleep(delay) => {}
                }
            }
            self.with(|m| {
                m.unsupported_scope |= std::mem::take(&mut m.refuse_scope_after_restore);
                if let Some(scope) = m.scope_after_restore.take() {
                    m.scope = Some(scope);
                }
            });
            if self.with(|m| m.fail_restore) {
                return Err(simulated("restore"));
            }
            let flag = fs::read_to_string(src.join("logged_in"))?;
            self.with(|m| {
                m.running = false;
                m.restores += 1;
                m.restored = true;
                m.logged_in = flag == "1";
            });
            Ok(())
        })
    }

    fn ensure_session<'a>(&'a self, _cancel: &'a CancellationToken) -> DriverFuture<'a, ()> {
        ok()
    }

    fn launch_app<'a>(
        &'a self,
        _app_id: &'a str,
        opts: &'a LaunchOptions,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        if !opts.clear_state && self.with(|m| m.fail_relaunches > 0) {
            self.with(|m| m.fail_relaunches -= 1);
            let app_id = _app_id.to_string();
            return Box::pin(async move {
                Err(deja_flow::DriverError::LaunchFailed {
                    app_id,
                    detail: "simulated crash on restored data".to_string(),
                })
            });
        }
        self.with(|m| {
            if opts.clear_keychain {
                m.keychain_session = false;
            }
            if opts.clear_state {
                m.logged_in = false;
                m.restored = false;
                m.loading_left = 0;
                m.unreadable = None;
                m.clean_launches += 1;
            } else {
                m.relaunches += 1;
                if m.forget_on_relaunch {
                    m.logged_in = false;
                }
                m.loading_left = m.loading_polls_after_relaunch;
                m.unreadable = m.unreadable_after_relaunch;
            }
            m.running = true;
            let signed_in = m.logged_in && (!m.session_in_keychain || m.keychain_session);
            m.screen = if signed_in { "Home" } else { "Login" }.to_string();
        });
        ok()
    }

    fn stop_app<'a>(&'a self, app_id: &'a str, _c: &'a CancellationToken) -> DriverFuture<'a, ()> {
        self.with(|m| m.running &= app_id == "app.other");
        ok()
    }

    fn kill_app<'a>(&'a self, app_id: &'a str, _c: &'a CancellationToken) -> DriverFuture<'a, ()> {
        self.with(|m| m.running &= app_id == "app.other");
        ok()
    }

    fn clear_state<'a>(
        &'a self,
        app_id: &'a str,
        _c: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        if app_id == "app.other" {
            return ok();
        }
        self.with(|m| {
            m.logged_in = false;
            m.running = false;
        });
        ok()
    }

    fn clear_keychain<'a>(&'a self, _c: &'a CancellationToken) -> DriverFuture<'a, ()> {
        if self.platform == "web" || self.with(|m| m.fail_keychain_clear) {
            return Box::pin(async { Err(simulated("clear_keychain")) });
        }
        self.with(|m| {
            m.keychain_session = false;
            m.keychain_clears += 1;
        });
        ok()
    }

    fn open_link<'a>(
        &'a self,
        _app_id: Option<&'a str>,
        _url: &'a str,
        _opts: &'a OpenLinkOptions,
        _c: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        ok()
    }

    fn add_media<'a>(
        &'a self,
        _p: &'a [PathBuf],
        _c: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        ok()
    }

    fn hierarchy<'a>(
        &'a self,
        _app_id: &'a str,
        _include_system_ui: bool,
        _known_hash: Option<&'a str>,
        _c: &'a CancellationToken,
    ) -> DriverFuture<'a, UiHierarchy> {
        let unreadable = self.with(|m| m.unreadable);
        if unreadable == Some(false) {
            return Box::pin(async { Err(simulated("hierarchy")) });
        }
        let label = self.with(|m| {
            m.hierarchy_apps.push(_app_id.to_string());
            if !m.running {
                "Springboard".to_string()
            } else if m.loading_left > 0 {
                m.loading_left -= 1;
                "Loading".to_string()
            } else {
                m.screen.clone()
            }
        });
        Box::pin(async move {
            let mut h = UiHierarchy {
                app_id: "app.test".to_string(),
                state: "running_foreground".to_string(),
                viewport: Some(UiSize::new(390.0, 844.0)),
                density: None,
                truncated: unreadable == Some(true),
                hierarchy_hash: String::new(),
                unchanged: false,
                nodes: vec![screen_node(&label)],
            };
            h.hierarchy_hash = h.hierarchy_hash_hex();
            Ok(h)
        })
    }

    fn tap_point<'a>(
        &'a self,
        _a: &'a str,
        _p: UiPoint,
        _c: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        ok()
    }

    fn long_press_point<'a>(
        &'a self,
        _a: &'a str,
        _p: UiPoint,
        _d: Option<u64>,
        _c: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        ok()
    }

    fn double_tap_point<'a>(
        &'a self,
        _a: &'a str,
        _p: UiPoint,
        _c: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        ok()
    }

    fn swipe<'a>(&'a self, _p: &'a SwipeParams, _c: &'a CancellationToken) -> DriverFuture<'a, ()> {
        ok()
    }

    fn input_text<'a>(
        &'a self,
        _app_id: &'a str,
        text: &'a str,
        _c: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        self.with(|m| {
            m.inputs.push(text.to_string());
            if text == "login" {
                m.logins += 1;
                m.logged_in = true;
                m.keychain_session = true;
                m.screen = "Home".to_string();
            } else if text == "break" && m.break_restored_state && m.restored {
                m.screen = "Broken".to_string();
            } else if text == "cancel"
                && let Some(token) = &m.cancel_on_input
            {
                token.cancel();
            } else if text == "hook"
                && let Some(hook) = &m.on_hook
            {
                hook();
            }
        });
        ok()
    }

    fn erase_text<'a>(
        &'a self,
        _a: &'a str,
        _n: u32,
        _c: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        ok()
    }

    fn press_key<'a>(
        &'a self,
        _a: &'a str,
        _k: &'a KeyPress,
        _c: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        ok()
    }

    fn hide_keyboard<'a>(&'a self, _a: &'a str, _c: &'a CancellationToken) -> DriverFuture<'a, ()> {
        ok()
    }

    fn back<'a>(&'a self, _a: &'a str, _c: &'a CancellationToken) -> DriverFuture<'a, ()> {
        ok()
    }

    fn take_screenshot<'a>(
        &'a self,
        _a: &'a str,
        _c: &'a CancellationToken,
    ) -> DriverFuture<'a, Vec<u8>> {
        Box::pin(async { Ok(vec![0x89, b'P', b'N', b'G']) })
    }

    fn check_app_crash<'a>(
        &'a self,
        _a: &'a str,
        _s: u64,
        _c: &'a CancellationToken,
    ) -> DriverFuture<'a, Option<DriverCrashSignal>> {
        Box::pin(async { Ok(None) })
    }

    fn shutdown<'a>(&'a self) -> DriverFuture<'a, ()> {
        ok()
    }
}

const ROOT_LAUNCH_THEN_RUN: &str = "appId: app.test\n---\n- launchApp:\n    clearState: true\n    clearKeychain: true\n- runFlow: login.yaml\n- assertVisible: Home\n";
const LOGIN_PLAIN: &str = "appId: app.test\n---\n- inputText: login\n- assertVisible: Home\n";
const ROOT_RUN_ONLY: &str = "appId: app.test\n---\n- runFlow: login.yaml\n- assertVisible: Home\n";
const LOGIN_WITH_LAUNCH: &str = "appId: app.test\n---\n- launchApp:\n    clearState: true\n    clearKeychain: true\n- inputText: login\n- assertVisible: Home\n";

struct Fixture {
    ws: TempDir,
    store: TempDir,
}

impl Fixture {
    fn new(root: &str, login: &str) -> Self {
        let ws = TempDir::new("ws");
        fs::write(ws.0.join("root.yaml"), root).expect("root");
        fs::write(ws.0.join("login.yaml"), login).expect("login");
        Self {
            ws,
            store: TempDir::new("store"),
        }
    }

    /// The hooks of a workspace `config.yaml` with this text.
    fn workspace_hooks(&self, config: &str) -> Arc<deja_flow::WorkspaceHooks> {
        fs::write(self.ws.0.join("config.yaml"), config).expect("config");
        let suite = deja_flow::Suite::plan(
            &deja_flow::SuiteOptions {
                workspace_root: &self.ws.0,
                path: &self.ws.0,
                config_file: None,
            },
            &deja_flow::TagFilter::default(),
        )
        .expect("plan");
        Arc::new(suite.hooks.expect("hooks"))
    }

    async fn run(&self, driver: &AppModel, checkpoints: bool) -> FlowExecutionOutcome {
        self.run_with(driver, checkpoints, |_| {}).await
    }

    async fn run_with(
        &self,
        driver: &AppModel,
        checkpoints: bool,
        tweak: impl FnOnce(&mut FlowExecutionConfig),
    ) -> FlowExecutionOutcome {
        self.run_until(driver, checkpoints, &CancellationToken::new(), tweak)
            .await
    }

    async fn run_until(
        &self,
        driver: &AppModel,
        checkpoints: bool,
        cancel: &CancellationToken,
        tweak: impl FnOnce(&mut FlowExecutionConfig),
    ) -> FlowExecutionOutcome {
        let mut config = FlowExecutionConfig::new(self.ws.0.clone());
        config.default_step_timeout = Duration::from_millis(800);
        if checkpoints {
            let mut settings = CheckpointSettings::new(
                self.store.0.join("checkpoints"),
                "engine-test:ios:build-1".to_string(),
            );
            settings.verify_wait = Duration::from_millis(1500);
            config.checkpoints = Some(settings);
        }
        tweak(&mut config);
        FlowExecutor::new(config)
            .execute_file(driver, &self.ws.0.join("root.yaml"), cancel)
            .await
    }
}

fn status(outcome: &FlowExecutionOutcome) -> CheckpointStatus {
    outcome
        .checkpoint
        .as_ref()
        .expect("checkpoint report")
        .status
}

fn report(outcome: &FlowExecutionOutcome) -> &CheckpointReport {
    outcome.checkpoint.as_ref().expect("checkpoint report")
}

fn reason(outcome: &FlowExecutionOutcome) -> &str {
    report(outcome).reason.as_deref().expect("reason")
}

/// The checkpointed prefix, one later step with a screenshot, and an `onFlowComplete` hook.
const WITH_HOOK: &str = "appId: app.test\nonFlowComplete:\n  - inputText: complete\n---\n- launchApp:\n    clearState: true\n    clearKeychain: true\n- runFlow: login.yaml\n- takeScreenshot: later\n- inputText: later\n- assertVisible: Home\n";

async fn create_then_hit(root: &str, login: &str) {
    let fx = Fixture::new(root, login);
    let driver = AppModel::new();

    let first = fx.run(&driver, true).await;
    assert!(first.passed, "first run failed: {:?}", first.failed_step);
    assert_eq!(status(&first), CheckpointStatus::Created);
    driver.with(|m| {
        assert_eq!(m.logins, 1);
        assert_eq!(m.snapshots, 1);
        assert_eq!(m.relaunches, 1);
    });

    let second = fx.run(&driver, true).await;
    assert!(second.passed, "second run failed: {:?}", second.failed_step);
    assert_eq!(
        status(&second),
        CheckpointStatus::Hit,
        "{:?}",
        second.checkpoint
    );
    driver.with(|m| {
        assert_eq!(m.logins, 1, "the prefix must be skipped on a hit");
        assert_eq!(m.restores, 1);
        assert_eq!(m.clean_launches, 1, "a hit relaunches without clearState");
    });
}

#[tokio::test]
async fn root_clean_launch_prefix_is_created_then_restored() {
    create_then_hit(ROOT_LAUNCH_THEN_RUN, LOGIN_PLAIN).await;
}

#[tokio::test]
async fn subflow_owned_clean_launch_prefix_is_created_then_restored() {
    create_then_hit(ROOT_RUN_ONLY, LOGIN_WITH_LAUNCH).await;
}

#[tokio::test]
async fn disabled_checkpoints_report_nothing_and_never_snapshot() {
    let fx = Fixture::new(ROOT_LAUNCH_THEN_RUN, LOGIN_PLAIN);
    let driver = AppModel::new();
    let outcome = fx.run(&driver, false).await;
    assert!(outcome.passed);
    assert!(outcome.checkpoint.is_none());
    driver.with(|m| assert_eq!(m.snapshots, 0));
}

/// The prefix already ran when a checkpoint is created, so a failure there ends the run (DEJA-94).
#[tokio::test]
async fn a_failed_creation_never_replays_the_prefix() {
    type Setup = fn(&mut Model);
    let cases: [(&str, Setup, Setup, &str, CheckpointStatus); 7] = [
        (
            "mismatch",
            |m| m.forget_on_relaunch = true,
            |_| {},
            "lands on a different screen",
            CheckpointStatus::Replayed,
        ),
        (
            "session in the keychain",
            |m| m.session_in_keychain = true,
            |_| {},
            "lands on a different screen",
            CheckpointStatus::Replayed,
        ),
        (
            "snapshot",
            |m| m.fail_snapshot = true,
            |m| m.fail_snapshot = false,
            "snapshotting app state failed",
            CheckpointStatus::Created,
        ),
        (
            "keychain",
            |m| m.fail_keychain_clear = true,
            |m| m.fail_keychain_clear = false,
            "clearing the keychain failed",
            CheckpointStatus::Created,
        ),
        (
            "relaunch",
            |m| m.fail_relaunches = 1,
            |_| {},
            "relaunching after the snapshot failed",
            CheckpointStatus::Created,
        ),
        (
            "unreadable",
            |m| m.unreadable_after_relaunch = Some(false),
            |m| m.unreadable_after_relaunch = None,
            "could not be read",
            CheckpointStatus::Created,
        ),
        (
            "truncated",
            |m| m.unreadable_after_relaunch = Some(true),
            |m| m.unreadable_after_relaunch = None,
            "could not be read",
            CheckpointStatus::Created,
        ),
    ];
    for (name, break_app, repair_app, expected_reason, next_status) in cases {
        let fx = Fixture::new(WITH_HOOK, LOGIN_PLAIN);
        let driver = AppModel::new();
        driver.with(break_app);
        let outcome = fx.run(&driver, true).await;
        assert!(!outcome.passed, "{name}");
        assert_eq!(status(&outcome), CheckpointStatus::CreateFailed, "{name}");
        assert!(!report(&outcome).invalidated, "{name}");
        assert!(
            reason(&outcome).contains(expected_reason),
            "{name}: {}",
            reason(&outcome)
        );
        let failed = outcome.failed_step.as_ref().expect("failed step");
        assert_eq!(failed.command, "checkpoint", "{name}");
        assert_eq!(failed.kind, StepFailureKind::Transport, "{name}");
        assert!(
            failed.message.contains("prefix was not replayed"),
            "{name}: {}",
            failed.message
        );
        let failure = outcome.failure.as_ref().expect("failure");
        assert_eq!(failure.category, FailureCategory::Runner, "{name}");
        assert!(!failure.repair_eligible, "{name}");
        // The prefix once, no later step, and the hook that tidies up.
        driver.with(|m| assert_eq!(m.inputs, ["login", "complete"], "{name}"));
        assert!(!fx.ws.0.join("later.png").exists(), "{name}");

        driver.with(repair_app);
        driver.with(|m| m.inputs.clear());
        let next = fx.run(&driver, true).await;
        assert!(next.passed, "{name}: {:?}", next.failed_step);
        assert_eq!(status(&next), next_status, "{name}");
        driver.with(|m| {
            assert_eq!(m.inputs, ["login", "later", "complete"], "{name}");
            assert_eq!(m.restores, 0, "{name}");
            if next_status == CheckpointStatus::Replayed {
                assert_eq!(m.snapshots, 1, "{name}: remembered as not checkpointable");
            }
        });
    }
}

#[tokio::test]
async fn a_timeout_or_cancel_during_creation_never_replays_the_prefix() {
    type Setup = fn(&mut Model);
    let setups: [Setup; 2] = [
        |m| m.snapshot_delay = Some(Duration::from_secs(60)),
        |m| m.loading_polls_after_relaunch = usize::MAX,
    ];
    for (setup, cancels) in setups.into_iter().flat_map(|s| [(s, false), (s, true)]) {
        let fx = Fixture::new(WITH_HOOK, LOGIN_PLAIN);
        let driver = AppModel::new();
        driver.with(setup);
        let cancel = CancellationToken::new();
        if cancels {
            let cancel = cancel.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(1500)).await;
                cancel.cancel();
            });
        }
        let outcome = fx
            .run_until(&driver, true, &cancel, |cfg| {
                cfg.flow_timeout = (!cancels).then_some(Duration::from_millis(1500));
                // Only the timeout or the cancel can end the wait.
                cfg.checkpoints.as_mut().expect("settings").verify_wait = Duration::from_secs(60);
            })
            .await;
        assert!(!outcome.passed);
        assert_eq!(status(&outcome), CheckpointStatus::CreateFailed);
        let failed = outcome.failed_step.as_ref().expect("failed step");
        assert_eq!(failed.command, "checkpoint");
        if cancels {
            assert_eq!(failed.kind, StepFailureKind::Cancelled);
            assert!(reason(&outcome).contains("cancelled"));
        } else {
            assert_eq!(failed.kind, StepFailureKind::Timeout);
            assert_eq!(
                outcome.failure.as_ref().map(|failure| failure.category),
                Some(FailureCategory::Timeout)
            );
            assert!(reason(&outcome).contains("flow timeout"));
        }
        driver.with(|m| assert_eq!(m.inputs, ["login"]));

        driver.with(|m| {
            m.snapshot_delay = None;
            m.loading_polls_after_relaunch = 0;
        });
        let next = fx.run(&driver, true).await;
        assert_eq!(status(&next), CheckpointStatus::Created, "not remembered");
    }
}

/// Until a restore is verified, no step of the flow has run. A failure there replays cold once, without
/// the hooks of the discarded attempt.
#[tokio::test]
async fn a_failed_restore_replays_cold_without_repeating_a_step() {
    type Setup = fn(&mut Model);
    let cases: [(&str, Setup, Setup, bool, &str); 8] = [
        (
            "mismatch",
            |m| m.forget_on_relaunch = true,
            |m| m.forget_on_relaunch = false,
            true,
            "did not land on the recorded screen",
        ),
        (
            "restore",
            |m| m.fail_restore = true,
            |m| m.fail_restore = false,
            true,
            "restoring the checkpoint failed",
        ),
        (
            "relaunch",
            |m| m.fail_relaunches = 1,
            |_| {},
            true,
            "relaunching on the restored state failed",
        ),
        (
            "keychain",
            |m| m.fail_keychain_clear = true,
            |m| m.fail_keychain_clear = false,
            false,
            "clearing the keychain failed",
        ),
        (
            "unreadable",
            |m| m.unreadable_after_relaunch = Some(false),
            |m| m.unreadable_after_relaunch = None,
            false,
            "could not be read",
        ),
        (
            "truncated",
            |m| m.unreadable_after_relaunch = Some(true),
            |m| m.unreadable_after_relaunch = None,
            false,
            "could not be read",
        ),
        (
            "restore timeout",
            |m| m.restore_delay = Some(Duration::from_secs(60)),
            |m| m.restore_delay = None,
            false,
            "flow timeout",
        ),
        (
            "verify timeout",
            |m| m.loading_polls_after_relaunch = usize::MAX,
            |m| m.loading_polls_after_relaunch = 0,
            false,
            "flow timeout",
        ),
    ];
    for (name, break_app, repair_app, invalidated, expected_reason) in cases {
        let fx = Fixture::new(WITH_HOOK, LOGIN_PLAIN);
        let hooks = fx.workspace_hooks("onFlowComplete:\n  - inputText: workspace\n");
        let driver = AppModel::new();
        let run = async |timeout: Option<Duration>| {
            fx.run_with(&driver, true, |config| {
                *config = config.clone().with_workspace_hooks(hooks.clone());
                config.app_id_override = Some("app.test".to_string());
                if timeout.is_some() {
                    config.flow_timeout = timeout;
                    config.checkpoints.as_mut().expect("settings").verify_wait =
                        Duration::from_secs(60);
                }
            })
            .await
        };
        assert_eq!(status(&run(None).await), CheckpointStatus::Created);

        driver.with(break_app);
        driver.with(|m| m.inputs.clear());
        let timeout = name
            .ends_with("timeout")
            .then_some(Duration::from_millis(1500));
        let outcome = run(timeout).await;
        assert!(outcome.passed, "{name}: {:?}", outcome.failed_step);
        assert_eq!(status(&outcome), CheckpointStatus::Replayed, "{name}");
        assert_eq!(report(&outcome).invalidated, invalidated, "{name}");
        assert!(
            reason(&outcome).contains(expected_reason),
            "{name}: {}",
            reason(&outcome)
        );
        driver.with(|m| {
            assert_eq!(
                m.inputs,
                ["login", "later", "complete", "workspace"],
                "{name}"
            );
            assert_eq!(m.snapshots, 1, "{name}: a fallback creates nothing");
        });

        driver.with(repair_app);
        let expected = if invalidated {
            CheckpointStatus::Created
        } else {
            CheckpointStatus::Hit
        };
        assert_eq!(status(&run(None).await), expected, "{name}");
    }
}

/// A step after the prefix may have side effects, so its failure ends the run (DEJA-94).
#[tokio::test]
async fn a_later_failure_is_final_and_invalidates_the_checkpoint() {
    let fx = Fixture::new(
        &WITH_HOOK.replace("inputText: later", "inputText: break"),
        LOGIN_PLAIN,
    );
    let driver = AppModel::new();
    assert_eq!(
        status(&fx.run(&driver, true).await),
        CheckpointStatus::Created
    );

    // Restored state verifies (Home after relaunch) but breaks a later step.
    driver.with(|m| {
        m.break_restored_state = true;
        m.inputs.clear();
    });
    let outcome = fx.run(&driver, true).await;
    assert!(!outcome.passed);
    let failed = outcome.failed_step.as_ref().expect("failed step");
    assert_eq!(failed.command, "assertVisible");
    assert_eq!(status(&outcome), CheckpointStatus::Hit);
    assert!(report(&outcome).invalidated);
    assert!(reason(&outcome).contains("without replaying cold"));
    driver.with(|m| {
        assert_eq!(m.inputs, ["break", "complete"], "every step runs once");
        assert_eq!(m.clean_launches, 1, "no cold replay");
    });

    let next = fx.run(&driver, true).await;
    assert!(next.passed, "{:?}", next.failed_step);
    assert_eq!(status(&next), CheckpointStatus::Created);
    assert!(!report(&next).invalidated);
}

const PNG: &[u8] = &[0x89, b'P', b'N', b'G'];

/// The checkpointed prefix, followed by `steps`.
fn root_with(steps: &str) -> String {
    format!(
        "appId: app.test\n---\n- launchApp:\n    clearState: true\n    clearKeychain: true\n- runFlow: login.yaml\n{steps}"
    )
}

#[tokio::test]
async fn a_prefix_that_compares_screenshots_always_runs() {
    let login = LOGIN_PLAIN.to_string()
        + "- repeat:\n    times: 1\n    commands:\n      - assertScreenshot:\n          path: home.png\n          optional: true\n";
    let fx = Fixture::new(&root_with("- inputText: after\n"), &login);
    fs::write(fx.ws.0.join("home.png"), PNG).expect("baseline");
    let outcome = fx.run(&AppModel::new(), true).await;
    assert_eq!(status(&outcome), CheckpointStatus::Ineligible);
    let reason = report(&outcome).reason.clone().unwrap_or_default();
    assert!(reason.contains("screenshots"), "{reason}");

    // Also in `onFlowStart`, directly and in a file.
    let compare = "- assertScreenshot: home.png\n";
    let run_file = format!("{CLEAN_LAUNCH}- runFlow: login.yaml\n");
    for (hooks, login) in [
        (format!("{CLEAN_LAUNCH}{compare}"), LOGIN_PLAIN.to_string()),
        (run_file, format!("{LOGIN_PLAIN}{compare}")),
    ] {
        let fx = Fixture::new(&root_with_hooks(&hooks, REST), &login);
        fs::write(fx.ws.0.join("home.png"), PNG).expect("baseline");
        let outcome = fx.run(&AppModel::new(), true).await;
        assert_eq!(status(&outcome), CheckpointStatus::Ineligible);
        let reason = self::reason(&outcome);
        assert!(reason.contains("screenshots"), "{reason}");
    }
}

#[tokio::test]
async fn screenshots_are_written_in_order() {
    let root = root_with("- takeScreenshot: shots/home\n- takeScreenshot: again\n");
    let fx = Fixture::new(&root, LOGIN_PLAIN);
    let files = [fx.ws.0.join("shots/home.png"), fx.ws.0.join("again.png")];
    let driver = AppModel::new();
    for expected in [CheckpointStatus::Created, CheckpointStatus::Hit] {
        fs::write(&files[1], "old").expect("existing");
        let outcome = fx.run(&driver, true).await;
        assert!(outcome.passed, "{:?}", outcome.failed_step);
        assert_eq!(status(&outcome), expected);
        assert_eq!(outcome.screenshots, files);
        for file in &files {
            assert_eq!(fs::read(file).expect("screenshot"), PNG);
        }
    }

    // MCP's private directory gets its files the same way.
    let strict = fx.ws.0.join("private");
    let outcome = fx
        .run_with(&driver, true, |config| {
            config.screenshot_dir = Some(strict.clone());
            config.screenshot_confine_to_dir = true;
            config.screenshot_no_clobber = true;
        })
        .await;
    assert!(outcome.passed, "{:?}", outcome.failed_step);
    assert_eq!(status(&outcome), CheckpointStatus::Hit);
    assert_eq!(
        outcome.screenshots,
        [strict.join("shots__home.png"), strict.join("again.png")]
    );
}

/// A write that fails cold fails at the same step in a run that uses a checkpoint.
#[tokio::test]
async fn an_unusable_screenshot_path_fails_its_step_at_once() {
    for (path, blocker) in [("home", "home.png"), ("shots/home", "shots")] {
        let fx = Fixture::new(
            &root_with(&format!(
                "- takeScreenshot: {path}\n- inputText: hook\n- assertVisible: Home\n"
            )),
            LOGIN_PLAIN,
        );
        let blocker = fx.ws.0.join(blocker);
        if path == "home" {
            fs::create_dir(&blocker).expect("directory");
        } else {
            fs::write(&blocker, "keep").expect("file");
        }
        let hook_ran = Arc::new(AtomicBool::new(false));
        let (flag, unblock) = (Arc::clone(&hook_ran), blocker.clone());
        let driver = AppModel::new();
        driver.with(|m| {
            m.on_hook = Some(Box::new(move || {
                flag.store(true, Ordering::SeqCst);
                let _ = fs::remove_dir(&unblock);
                let _ = fs::remove_file(&unblock);
            }));
        });
        let cold = fx.run(&driver, false).await;
        let outcome = fx.run(&driver, true).await;
        assert!(!cold.passed && !outcome.passed, "{path}");
        driver.with(|m| assert_eq!(m.snapshots, 1, "a checkpoint was in use"));
        let (cold, failed) = (cold.failed_step.unwrap(), outcome.failed_step.unwrap());
        assert_eq!(failed.command, "takeScreenshot", "{path}");
        assert_eq!(failed.kind, cold.kind, "{path}");
        assert!(!hook_ran.load(Ordering::SeqCst), "{path}");
        assert!(blocker.exists());
    }
}

/// Checkpoint runs write screenshots at once and through the same checks as cold runs, so a symlink that
/// stays in the workspace works.
#[cfg(unix)]
#[tokio::test]
async fn a_screenshot_is_written_by_its_own_step() {
    let fx = Fixture::new(
        &root_with("- takeScreenshot: shots/home\n- inputText: hook\n"),
        LOGIN_PLAIN,
    );
    let file = fx.ws.0.join("real/home.png");
    fs::create_dir(fx.ws.0.join("real")).expect("directory");
    std::os::unix::fs::symlink(fx.ws.0.join("real"), fx.ws.0.join("shots")).expect("symlink");
    let driver = AppModel::new();
    let seen = Arc::new(AtomicBool::new(false));
    let (flag, written) = (Arc::clone(&seen), file.clone());
    driver.with(|m| {
        m.on_hook = Some(Box::new(move || {
            flag.store(
                fs::read(&written).is_ok_and(|png| png == PNG),
                Ordering::SeqCst,
            );
        }));
    });
    for expected in [CheckpointStatus::Created, CheckpointStatus::Hit] {
        let outcome = fx.run(&driver, true).await;
        assert!(outcome.passed, "{:?}", outcome.failed_step);
        assert_eq!(status(&outcome), expected);
        assert!(seen.swap(false, Ordering::SeqCst), "written before the end");
        fs::remove_file(&file).expect("screenshot");
    }
}

#[tokio::test]
async fn a_repeated_screenshot_path_fails_without_clobbering() {
    let fx = Fixture::new(
        &root_with("- takeScreenshot: home\n- takeScreenshot: home\n"),
        LOGIN_PLAIN,
    );
    let outcome = fx
        .run_with(&AppModel::new(), true, |config| {
            config.screenshot_no_clobber = true;
        })
        .await;
    assert!(!outcome.passed);
    let message = &outcome.failed_step.expect("failed step").message;
    assert!(message.contains("refusing to overwrite"), "{message}");
}

#[tokio::test]
async fn a_later_failure_after_creation_is_final_and_invalidates_the_checkpoint() {
    let fx = Fixture::new(
        &WITH_HOOK.replace("assertVisible: Home", "assertVisible: Nowhere"),
        LOGIN_PLAIN,
    );
    let driver = AppModel::new();
    for _ in 0..2 {
        driver.with(|m| m.inputs.clear());
        let outcome = fx.run(&driver, true).await;
        assert!(!outcome.passed);
        assert_eq!(
            status(&outcome),
            CheckpointStatus::Created,
            "the checkpoint of the first run is gone"
        );
        assert!(report(&outcome).invalidated);
        assert_eq!(
            outcome.failed_step.as_ref().map(|f| f.command.as_str()),
            Some("assertVisible")
        );
        driver.with(|m| assert_eq!(m.inputs, ["login", "later", "complete"]));
    }
}

#[tokio::test]
async fn changing_the_prefix_subflow_creates_a_new_checkpoint() {
    let fx = Fixture::new(ROOT_LAUNCH_THEN_RUN, LOGIN_PLAIN);
    let driver = AppModel::new();
    assert_eq!(
        status(&fx.run(&driver, true).await),
        CheckpointStatus::Created
    );
    assert_eq!(status(&fx.run(&driver, true).await), CheckpointStatus::Hit);
    fs::write(
        fx.ws.0.join("login.yaml"),
        format!("{LOGIN_PLAIN}# changed\n"),
    )
    .expect("edit login");
    assert_eq!(
        status(&fx.run(&driver, true).await),
        CheckpointStatus::Created
    );
}

/// A checkpoint would skip or repeat what the workspace hook does before the prefix.
#[tokio::test]
async fn a_workspace_on_flow_start_hook_makes_every_flow_ineligible() {
    let fx = Fixture::new(ROOT_LAUNCH_THEN_RUN, LOGIN_PLAIN);
    let hooks = fx.workspace_hooks("onFlowStart:\n  - assertNotVisible: Nothing\n");

    let driver = AppModel::new();
    let outcome = fx
        .run_with(&driver, true, |config| {
            *config = config.clone().with_workspace_hooks(hooks);
            config.app_id_override = Some("app.test".to_string());
        })
        .await;
    assert!(outcome.passed, "{:?}", outcome.failed_step);
    assert_eq!(status(&outcome), CheckpointStatus::Ineligible);
    driver.with(|m| assert_eq!(m.snapshots, 0));
}

/// `onFlowStart` with `hooks`, then `steps`. Both are YAML lists without indentation.
fn root_with_hooks(hooks: &str, steps: &str) -> String {
    let hooks: String = hooks.lines().map(|line| format!("  {line}\n")).collect();
    format!("appId: app.test\nonFlowStart:\n{hooks}---\n{steps}")
}

const CLEAN_LAUNCH: &str = "- launchApp:\n    clearState: true\n    clearKeychain: true\n";
const REST: &str = "- inputText: rest\n- assertVisible: Home\n";

#[tokio::test]
async fn an_on_flow_start_prefix_is_created_then_restored() {
    let inline = format!("{CLEAN_LAUNCH}- inputText: login\n- assertVisible: Home\n");
    let launch_and_file = format!("{CLEAN_LAUNCH}- runFlow: login.yaml\n");
    let then_file = format!("- runFlow: login.yaml\n{REST}");
    for (name, hooks, steps, login) in [
        ("inline steps", inline.as_str(), REST, LOGIN_PLAIN),
        ("launch and file", &launch_and_file, REST, LOGIN_PLAIN),
        ("file", "- runFlow: login.yaml\n", REST, LOGIN_WITH_LAUNCH),
        ("launch, then file", CLEAN_LAUNCH, &then_file, LOGIN_PLAIN),
    ] {
        let fx = Fixture::new(&root_with_hooks(hooks, steps), login);
        let driver = AppModel::new();
        let mut assertions = Vec::new();
        for (expected, logins) in [(CheckpointStatus::Created, 1), (CheckpointStatus::Hit, 1)] {
            let outcome = fx.run(&driver, true).await;
            assert!(outcome.passed, "{name}: {:?}", outcome.failed_step);
            assert_eq!(
                status(&outcome),
                expected,
                "{name}: {:?}",
                outcome.checkpoint
            );
            assertions.push(outcome.assertions_executed);
            driver.with(|m| {
                assert_eq!(m.logins, logins, "{name}");
                assert_eq!(m.clean_launches, 1, "{name}");
            });
        }
        // The prefix runs once, and the steps after it on every run.
        driver.with(|m| assert_eq!(m.inputs, ["login", "rest", "rest"], "{name}"));
        assert_eq!(assertions[0], assertions[1] + 1, "{name}: only the login's");
    }
}

/// The hooks before the prefix and the steps after it keep their order and their place in the file.
#[tokio::test]
async fn a_failure_in_or_after_an_on_flow_start_prefix_names_its_own_line() {
    let hooks = format!("{CLEAN_LAUNCH}- inputText: login\n- assertVisible: Gone\n");
    let fx = Fixture::new(&root_with_hooks(&hooks, REST), LOGIN_PLAIN);
    let driver = AppModel::new();
    let outcome = fx.run(&driver, true).await;
    let source = outcome
        .failed_step
        .expect("failure")
        .source
        .expect("source");
    assert_eq!(source.flow_line, Some(7));
    driver.with(|m| {
        assert_eq!(m.snapshots, 0, "a prefix that fails is never saved");
        assert_eq!(m.inputs, ["login"]);
    });

    let hooks = format!("{CLEAN_LAUNCH}- inputText: login\n");
    let steps = "- inputText: rest\n- assertVisible: Gone\n";
    let fx = Fixture::new(&root_with_hooks(&hooks, steps), LOGIN_PLAIN);
    let driver = AppModel::new();
    for expected in [CheckpointStatus::Created, CheckpointStatus::Created] {
        let outcome = fx.run(&driver, true).await;
        assert!(!outcome.passed);
        assert_eq!(status(&outcome), expected);
        assert!(report(&outcome).invalidated);
        let source = outcome
            .failed_step
            .expect("failure")
            .source
            .expect("source");
        assert_eq!(source.flow_line, Some(9));
    }
    driver.with(|m| assert_eq!(m.inputs, ["login", "rest", "login", "rest"]));
}

#[tokio::test]
async fn any_edit_of_on_flow_start_creates_a_new_checkpoint() {
    let hooks = format!("{CLEAN_LAUNCH}- runFlow: login.yaml\n");
    let fx = Fixture::new(&root_with_hooks(&hooks, REST), LOGIN_PLAIN);
    let driver = AppModel::new();
    let root = |text: String| fs::write(fx.ws.0.join("root.yaml"), text).expect("root");
    let expect = async |expected| assert_eq!(status(&fx.run(&driver, true).await), expected);
    expect(CheckpointStatus::Created).await;
    expect(CheckpointStatus::Hit).await;

    // What comes after the prefix is not part of it.
    root(root_with_hooks(
        &hooks,
        &format!("- inputText: other\n{REST}"),
    ));
    expect(CheckpointStatus::Hit).await;
    // Another step, in the hook itself.
    let more = format!("{hooks}- inputText: more\n");
    root(root_with_hooks(&more, REST));
    expect(CheckpointStatus::Created).await;
    expect(CheckpointStatus::Hit).await;
    // A flow that the hook runs, and one that this flow runs.
    let nested = format!("{LOGIN_PLAIN}- runFlow: nested.yaml\n");
    fs::write(fx.ws.0.join("nested.yaml"), LOGIN_PLAIN).expect("nested");
    fs::write(fx.ws.0.join("login.yaml"), nested).expect("login");
    expect(CheckpointStatus::Created).await;
    expect(CheckpointStatus::Hit).await;
    let edited = LOGIN_PLAIN.replace("---\n", "---\n- inputText: extra\n");
    fs::write(fx.ws.0.join("nested.yaml"), edited).expect("nested");
    expect(CheckpointStatus::Created).await;
    expect(CheckpointStatus::Hit).await;
    // A variable of the flow.
    root(root_with_hooks(&more, REST).replace("onFlowStart", "env:\n  MODE: b\nonFlowStart"));
    expect(CheckpointStatus::Created).await;
}

#[tokio::test]
async fn an_on_flow_start_that_can_differ_between_runs_is_ineligible() {
    let conditional = "onFlowStart has optional or conditional steps";
    let in_file = "onFlowStart runs a flow with optional or conditional steps";
    let optional_login = format!("{LOGIN_PLAIN}- tapOn:\n    text: Skip\n    optional: true\n");
    let when_login = format!(
        "{LOGIN_PLAIN}- runFlow:\n    when:\n      visible: Skip\n    commands:\n      - back\n"
    );
    let file = "- runFlow: login.yaml\n";
    for (name, first, hooks, login, expected) in [
        (
            "optional",
            CLEAN_LAUNCH,
            "- tapOn:\n    text: Skip\n    optional: true\n",
            LOGIN_PLAIN,
            conditional,
        ),
        (
            "optional file",
            CLEAN_LAUNCH,
            "- runFlow:\n    file: login.yaml\n    optional: true\n",
            LOGIN_PLAIN,
            conditional,
        ),
        (
            "when",
            CLEAN_LAUNCH,
            "- runFlow:\n    file: login.yaml\n    when:\n      visible: Login\n",
            LOGIN_PLAIN,
            conditional,
        ),
        (
            "nested when",
            CLEAN_LAUNCH,
            "- runFlow:\n    commands:\n      - runFlow:\n          file: login.yaml\n          when:\n            visible: Login\n",
            LOGIN_PLAIN,
            conditional,
        ),
        (
            "retry",
            CLEAN_LAUNCH,
            "- retry:\n    maxRetries: 1\n    commands:\n      - inputText: login\n",
            LOGIN_PLAIN,
            conditional,
        ),
        (
            "optional in the file",
            CLEAN_LAUNCH,
            file,
            &optional_login,
            in_file,
        ),
        ("when in the file", CLEAN_LAUNCH, file, &when_login, in_file),
        (
            "script",
            CLEAN_LAUNCH,
            "- evalScript: ${output.x = 1}\n- inputText: login\n",
            LOGIN_PLAIN,
            "JavaScript",
        ),
        (
            "random",
            CLEAN_LAUNCH,
            "- inputRandomNumber\n- inputText: login\n",
            LOGIN_PLAIN,
            "random",
        ),
        (
            "screenshot",
            CLEAN_LAUNCH,
            "- takeScreenshot: s\n- inputText: login\n",
            LOGIN_PLAIN,
            "screenshots",
        ),
        (
            "another launch",
            CLEAN_LAUNCH,
            "- launchApp\n- inputText: login\n",
            LOGIN_PLAIN,
            "more than once",
        ),
        (
            "no clean launch",
            "- launchApp\n",
            "- inputText: login\n",
            LOGIN_PLAIN,
            "does not start with a clean launch",
        ),
    ] {
        let hooks = format!("{first}{hooks}");
        let steps = "- assertVisible:\n    text: Home\n    optional: true\n";
        let fx = Fixture::new(&root_with_hooks(&hooks, steps), login);
        let driver = AppModel::new();
        let outcome = fx.run(&driver, true).await;
        assert!(outcome.passed, "{name}: {:?}", outcome.failed_step);
        assert_eq!(status(&outcome), CheckpointStatus::Ineligible, "{name}");
        assert!(
            reason(&outcome).contains(expected),
            "{name}: {}",
            reason(&outcome)
        );
        driver.with(|m| assert_eq!((m.snapshots, m.restores), (0, 0), "{name}"));
    }
}

/// `clearState` also deletes the credentials there, so there is no keychain to clear.
#[tokio::test]
async fn on_android_and_web_a_clean_launch_needs_no_keychain() {
    let clean = "- launchApp:\n    clearState: true\n";
    let launch_in_file = LOGIN_WITH_LAUNCH.replace("    clearKeychain: true\n", "");
    for platform in ["android", "web"] {
        for (root, login) in [
            (
                root_with("- assertVisible: Home\n").replace("    clearKeychain: true\n", ""),
                LOGIN_PLAIN,
            ),
            (ROOT_RUN_ONLY.to_string(), launch_in_file.as_str()),
            (
                root_with_hooks(&format!("{clean}- runFlow: login.yaml\n"), REST),
                LOGIN_PLAIN,
            ),
        ] {
            let fx = Fixture::new(&root, login);
            let driver = AppModel::on(platform);
            driver.with(|m| m.fail_keychain_clear = true);
            for expected in [CheckpointStatus::Created, CheckpointStatus::Hit] {
                let outcome = fx.run(&driver, true).await;
                assert!(outcome.passed, "{platform}: {:?}", outcome.failed_step);
                assert_eq!(
                    status(&outcome),
                    expected,
                    "{platform}: {:?}",
                    outcome.checkpoint
                );
            }
            driver.with(|m| assert_eq!((m.logins, m.restores, m.keychain_clears), (1, 1, 0)));
            let entries = deja_flow::list_checkpoints(&fx.store.0.join("checkpoints")).unwrap();
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].platform.as_deref(), Some(platform));
        }
    }
}

/// A Web flow names its app with `url`.
#[tokio::test]
async fn a_subflow_can_name_the_app_of_its_clean_launch_with_url() {
    let login = "url: http://127.0.0.1:4174\n---\n- launchApp:\n    clearState: true\n- inputText: login\n- assertVisible: Home\n";
    let fx = Fixture::new(ROOT_RUN_ONLY, login);
    let driver = AppModel::on("web");
    for expected in [CheckpointStatus::Created, CheckpointStatus::Hit] {
        let outcome = fx.run(&driver, true).await;
        assert!(outcome.passed, "{:?}", outcome.failed_step);
        assert_eq!(status(&outcome), expected);
    }
    let entries = deja_flow::list_checkpoints(&fx.store.0.join("checkpoints")).unwrap();
    assert_eq!(entries[0].app_id.as_deref(), Some("http://127.0.0.1:4174"));
}

/// The driver says so before it touches the app, so the run can go on, and no step runs twice.
#[tokio::test]
async fn an_app_that_cannot_be_saved_runs_like_without_checkpoints() {
    let hooks = format!("{CLEAN_LAUNCH}- inputText: login\n");
    for root in [root_with(REST), root_with_hooks(&hooks, REST)] {
        let fx = Fixture::new(&root, LOGIN_PLAIN);
        let driver = AppModel::on("android");
        driver.with(|m| m.unsupported_app = true);
        for run in 1..=2 {
            let outcome = fx.run(&driver, true).await;
            assert!(outcome.passed, "{:?}", outcome.failed_step);
            assert_eq!(status(&outcome), CheckpointStatus::Unsupported);
            assert_eq!(reason(&outcome), "this app cannot be saved");
            driver.with(|m| {
                assert_eq!((m.logins, m.clean_launches, m.relaunches), (run, run, 0));
            });
        }
        let store = fs::read_dir(fx.store.0.join("checkpoints")).unwrap();
        assert_eq!(store.count(), 0, "nothing may be left behind");
    }
}

#[tokio::test]
async fn a_driver_that_refuses_the_lookup_never_restores() {
    let fx = Fixture::new(&root_with(REST), LOGIN_PLAIN);
    let driver = AppModel::on("android");
    assert_eq!(
        status(&fx.run(&driver, true).await),
        CheckpointStatus::Created
    );
    driver.with(|m| m.unsupported_scope = true);
    let outcome = fx.run(&driver, true).await;
    assert!(outcome.passed, "{:?}", outcome.failed_step);
    assert_eq!(status(&outcome), CheckpointStatus::Unsupported);
    assert_eq!(reason(&outcome), "another user is active");
    driver.with(|m| assert_eq!((m.logins, m.restores), (2, 0)));
}

/// Another Android user became active during the restore. A cold replay would clear the wrong app.
#[tokio::test]
async fn a_restore_on_a_changed_device_fails_the_run_and_keeps_the_checkpoint() {
    let root = root_with(REST).replacen("---", "onFlowComplete:\n  - inputText: complete\n---", 1);
    for refuses in [true, false] {
        let fx = Fixture::new(&root, LOGIN_PLAIN);
        let driver = Arc::new(AppModel::on("android"));
        let created = fx.run(&driver, true).await;
        assert_eq!(status(&created), CheckpointStatus::Created);
        let scope = driver.with(|m| m.scope.clone());
        let inputs = driver.with(|m| m.inputs.len());
        driver.with(|m| {
            m.fail_restore = true;
            m.refuse_scope_after_restore = refuses;
            m.scope_after_restore = Some("mock:device-2:runtime-1".to_string());
        });
        let outcome = fx.run(&driver, true).await;
        assert!(!outcome.passed);
        let failed = outcome.failed_step.as_ref().unwrap();
        assert_eq!(failed.command, "checkpoint");
        assert!(failed.message.contains("the flow did not start"));
        assert_eq!(status(&outcome), CheckpointStatus::Unsupported);
        assert!(!report(&outcome).invalidated);
        let expected = if refuses {
            "another user is active"
        } else {
            "the device changed"
        };
        assert!(reason(&outcome).contains(expected), "{}", reason(&outcome));
        driver.with(|m| {
            assert_eq!(m.clean_launches, 1, "no cold replay");
            assert_eq!(m.inputs.len(), inputs, "no step and no hook ran");
            m.fail_restore = false;
            m.unsupported_scope = false;
            m.scope = scope;
        });
        let outcome = fx.run(&driver, true).await;
        assert_eq!(status(&outcome), CheckpointStatus::Hit);
    }
}

/// Every level runs the next one twice, so there are 2^14 ways to the last one.
fn write_fan_out(fx: &Fixture, last: &str, env: bool) {
    const LEVELS: usize = 14;
    for level in 1..=LEVELS {
        let run_next = |letter: &str| {
            let file = format!("- runFlow:\n    file: level{}.yaml\n", level + 1);
            if env {
                format!("{file}    env:\n      WAY: ${{WAY}}{letter}\n")
            } else {
                file
            }
        };
        let steps = if level == LEVELS {
            last.to_string()
        } else {
            run_next("a") + &run_next("b")
        };
        let text = format!("appId: app.test\n---\n{steps}");
        fs::write(fx.ws.0.join(format!("level{level}.yaml")), text).unwrap();
    }
}

#[tokio::test]
async fn repeated_subflows_do_not_multiply_the_planning() {
    let branch =
        |when: &str, file: &str| format!("- runFlow:\n    when:\n      {when}\n    file: {file}\n");
    let never = "visible: Never there";
    let login = |extra: &str| format!("{LOGIN_PLAIN}{extra}");
    let keychain = "    clearKeychain: true\n";

    // The same variables: each file is checked once, and what the last one does still counts.
    for (last, expected) in [
        ("- assertVisible: Home\n", CheckpointStatus::Created),
        ("- stopApp: app.other\n", CheckpointStatus::Ineligible),
    ] {
        let fx = Fixture::new(&root_with(REST), &login(&branch(never, "level1.yaml")));
        write_fan_out(&fx, last, false);
        let driver = AppModel::new();
        let outcome = fx.run(&driver, true).await;
        assert!(outcome.passed, "{:?}", outcome.failed_step);
        assert_eq!(status(&outcome), expected, "{:?}", outcome.checkpoint);
    }

    // Different variables on every way: there is a limit.
    let fx = Fixture::new(&root_with(REST), &login(&branch(never, "level1.yaml")));
    write_fan_out(&fx, "- stopApp\n", true);
    let driver = AppModel::new();
    let outcome = fx.run(&driver, true).await;
    assert!(outcome.passed, "{:?}", outcome.failed_step);
    assert_eq!(status(&outcome), CheckpointStatus::Ineligible);
    assert!(reason(&outcome).contains("too many nested flows"));

    // A branch for another platform is not looked at.
    let android = "platform: Android";
    let fx = Fixture::new(&root_with(REST), &login(&branch(android, "level1.yaml")));
    write_fan_out(&fx, "- stopApp: app.other\n", true);
    for (platform, expected) in [
        ("ios", CheckpointStatus::Created),
        ("ios", CheckpointStatus::Hit),
    ] {
        let outcome = fx.run(&AppModel::on(platform), true).await;
        assert_eq!(status(&outcome), expected, "{:?}", outcome.checkpoint);
    }

    // The steps after the prefix of a Web flow.
    for (when, last, expected) in [
        (never, "- assertVisible: Home\n", CheckpointStatus::Created),
        (never, "- back\n", CheckpointStatus::Ineligible),
        (android, "- back\n", CheckpointStatus::Created),
    ] {
        let root = root_with(&branch(when, "level1.yaml")).replace(keychain, "");
        let fx = Fixture::new(&root, LOGIN_PLAIN);
        write_fan_out(&fx, last, true);
        let outcome = fx.run(&AppModel::on("web"), true).await;
        assert!(outcome.passed, "{:?}", outcome.failed_step);
        assert_eq!(status(&outcome), expected, "{:?}", outcome.checkpoint);
    }
}

/// Nothing else has looked at a branch that does not run, so it can be of any depth.
#[tokio::test]
async fn deep_subflows_after_a_web_prefix_are_not_followed_to_the_end() {
    let limit = deja_flow::MAX_FLOW_DEPTH;
    for (levels, expected) in [
        (limit, CheckpointStatus::Created),
        (limit + 1, CheckpointStatus::Ineligible),
        (3_000, CheckpointStatus::Ineligible),
    ] {
        let branch = "- runFlow:\n    when:\n      visible: Never there\n    file: level1.yaml\n";
        let root = root_with(branch).replace("    clearKeychain: true\n", "");
        let fx = Fixture::new(&root, LOGIN_PLAIN);
        for level in 1..=levels {
            let step = if level == levels {
                "- assertVisible: Home\n".to_string()
            } else {
                format!("- runFlow: level{}.yaml\n", level + 1)
            };
            let text = format!("appId: app.test\n---\n{step}");
            fs::write(fx.ws.0.join(format!("level{level}.yaml")), text).unwrap();
        }
        let outcome = fx.run(&AppModel::on("web"), true).await;
        assert!(outcome.passed, "{:?}", outcome.failed_step);
        assert_eq!(status(&outcome), expected, "{:?}", outcome.checkpoint);
        if expected == CheckpointStatus::Ineligible {
            assert!(reason(&outcome).contains("nested too deeply"));
        }
    }
}

#[tokio::test]
async fn a_web_subflow_that_was_checked_before_is_no_problem_at_the_depth_limit() {
    let limit = deja_flow::MAX_FLOW_DEPTH;
    // `level<limit>` is as deep as it gets, so what it runs is one too deep.
    for (is_known, expected) in [
        (true, CheckpointStatus::Created),
        (false, CheckpointStatus::Ineligible),
    ] {
        let condition = "- runFlow:\n    when:\n      visible: Never there\n    file:";
        let known = if is_known { "leaf" } else { "other" };
        let branches = format!("{condition} {known}.yaml\n{condition} level1.yaml\n");
        let root = root_with(&branches).replace("    clearKeychain: true\n", "");
        let fx = Fixture::new(&root, LOGIN_PLAIN);
        let write = |name: &str, step: &str| {
            let text = format!("appId: app.test\n---\n{step}");
            fs::write(fx.ws.0.join(format!("{name}.yaml")), text).unwrap();
        };
        for name in ["leaf", "other"] {
            write(name, "- assertVisible: Home\n");
        }
        for level in 1..=limit {
            let next = if level == limit {
                "leaf".to_string()
            } else {
                format!("level{}", level + 1)
            };
            write(
                &format!("level{level}"),
                &format!("- runFlow: {next}.yaml\n"),
            );
        }
        let outcome = fx.run(&AppModel::on("web"), true).await;
        assert!(outcome.passed, "{:?}", outcome.failed_step);
        assert_eq!(status(&outcome), expected, "{:?}", outcome.checkpoint);
    }
}

/// A hit would skip what the prefix does to the other app.
#[tokio::test]
async fn a_prefix_that_changes_another_app_is_ineligible() {
    const LOGIN_STEPS: &str = "- inputText: login\n- assertVisible: Home\n";
    let hooks = |extra: &str| {
        let steps = format!("{CLEAN_LAUNCH}{extra}{LOGIN_STEPS}");
        root_with_hooks(&steps, REST)
    };
    let with_env = |root: String| {
        root.replacen(
            "appId: app.test\n",
            "appId: app.test\nenv:\n  OTHER: app.other\n  SAME: app.test\n",
            1,
        )
    };
    let file = |header: &str, step: &str| format!("{header}\n---\n{step}{LOGIN_STEPS}");
    let run_file = root_with_hooks(&format!("{CLEAN_LAUNCH}- runFlow: login.yaml\n"), REST);
    let run_file_with_env = root_with_hooks(
        &format!(
            "{CLEAN_LAUNCH}- runFlow:\n    file: login.yaml\n    env:\n      TARGET: ${{OTHER}}\n"
        ),
        REST,
    );
    let header_of_other = "appId: app.other\n---\n- launchApp:\n    appId: app.test\n    clearState: true\n    clearKeychain: true\n- inputText: login\n- assertVisible: Home\n";
    let cases = [
        // (is it eligible, root, login.yaml)
        (
            false,
            hooks("- clearState: app.other\n"),
            LOGIN_PLAIN.to_string(),
        ),
        (
            false,
            hooks("- stopApp: app.other\n"),
            LOGIN_PLAIN.to_string(),
        ),
        (
            false,
            hooks("- killApp: app.other\n"),
            LOGIN_PLAIN.to_string(),
        ),
        (
            false,
            with_env(hooks("- stopApp: ${OTHER}\n")),
            LOGIN_PLAIN.to_string(),
        ),
        (
            false,
            hooks("- stopApp: ${UNKNOWN}\n"),
            LOGIN_PLAIN.to_string(),
        ),
        (
            false,
            hooks("- repeat:\n    times: 2\n    commands:\n      - stopApp: app.other\n"),
            LOGIN_PLAIN.to_string(),
        ),
        (
            false,
            hooks("- runFlow:\n    commands:\n      - stopApp: app.other\n"),
            LOGIN_PLAIN.to_string(),
        ),
        // The app of a file is the one in its header.
        (
            false,
            run_file.clone(),
            file("appId: app.other", "- stopApp\n"),
        ),
        (
            false,
            with_env(run_file_with_env),
            file("appId: app.test", "- stopApp: ${TARGET}\n"),
        ),
        // Without `onFlowStart` too.
        (
            false,
            root_with(REST),
            file("appId: app.test", "- clearState: app.other\n"),
        ),
        // After the file, the steps are about the app of the root flow again.
        (
            false,
            root_with_hooks("- runFlow: login.yaml\n- stopApp\n", REST)
                .replacen("app.test", "app.root", 1),
            LOGIN_WITH_LAUNCH.to_string(),
        ),
        (
            true,
            with_env(hooks("- stopApp: ${SAME}\n")),
            LOGIN_PLAIN.to_string(),
        ),
        (true, run_file, file("appId: app.test", "- stopApp\n")),
        (
            true,
            root_with_hooks("- runFlow: login.yaml\n", REST),
            header_of_other.to_string(),
        ),
    ];
    for (is_eligible, root, login) in cases {
        let fx = Fixture::new(&root, &login);
        let driver = AppModel::new();
        let outcome = fx.run(&driver, true).await;
        if is_eligible {
            // Stopping the app ends such a run before a checkpoint is due, but it was planned.
            let status = outcome.checkpoint.as_ref().map(|report| report.status);
            assert_ne!(status, Some(CheckpointStatus::Ineligible), "{root}{login}");
        } else {
            assert_eq!(
                status(&outcome),
                CheckpointStatus::Ineligible,
                "{root}{login}"
            );
            let expected = "the prefix launches, stops or clears another app";
            assert_eq!(reason(&outcome), expected);
            driver.with(|m| assert_eq!(m.snapshots, 0));
        }
    }
}

#[tokio::test]
async fn a_web_flow_that_can_go_back_after_its_prefix_replays_cold() {
    let in_file = |step: &str| format!("appId: app.test\n---\n{step}");
    let conditional = |platform: &str| {
        format!("- runFlow:\n    when:\n      platform: {platform}\n    commands:\n      - back\n")
    };
    let complete = root_with(REST).replacen("---", "onFlowComplete:\n  - back\n---", 1);
    let cases = [
        // (does it need the history, root, later.yaml)
        (true, root_with("- back\n"), String::new()),
        (true, root_with("- pressKey: BACK\n"), String::new()),
        (
            true,
            root_with("- repeat:\n    times: 2\n    commands:\n      - back\n"),
            String::new(),
        ),
        (
            true,
            root_with("- retry:\n    maxRetries: 1\n    commands:\n      - back\n"),
            String::new(),
        ),
        (true, root_with(&conditional("Web")), String::new()),
        (
            true,
            root_with("- runFlow: later.yaml\n"),
            in_file("- back\n"),
        ),
        (true, complete, String::new()),
        (
            true,
            root_with_hooks(&format!("{CLEAN_LAUNCH}- inputText: login\n"), "- back\n"),
            String::new(),
        ),
        (false, root_with(&conditional("Android")), String::new()),
        (
            false,
            root_with("- pressKey: Enter\n- runFlow: later.yaml\n"),
            in_file("- assertVisible: Home\n"),
        ),
    ];
    for (needs_history, root, later) in cases {
        for platform in ["web", "android"] {
            let root = root
                .replace("      clearKeychain: true\n", "")
                .replace("    clearKeychain: true\n", "");
            let fx = Fixture::new(&root, LOGIN_PLAIN);
            fs::write(fx.ws.0.join("later.yaml"), &later).unwrap();
            let driver = AppModel::on(platform);
            let outcome = fx.run(&driver, true).await;
            if needs_history && platform == "web" {
                assert_eq!(status(&outcome), CheckpointStatus::Ineligible, "{root}");
                assert!(reason(&outcome).contains("go back in the browser history"));
                driver.with(|m| assert_eq!(m.snapshots, 0));
            } else {
                driver.with(|m| assert_eq!(m.snapshots, 1, "{platform} {root}"));
            }
        }
    }
    // Steps of the prefix itself may go back, and hooks of the workspace count too.
    let login = LOGIN_PLAIN.replace("- assertVisible", "- back\n- assertVisible");
    let root = root_with(REST).replace("    clearKeychain: true\n", "");
    let fx = Fixture::new(&root, &login);
    let mut driver = AppModel::on("web");
    driver.caps.insert(DriverCapability::SystemBack);
    fx.run(&driver, true).await;
    driver.with(|m| assert_eq!(m.snapshots, 1));
    let hooks = fx.workspace_hooks("onFlowComplete:\n  - back\n");
    let outcome = fx
        .run_with(&driver, true, |config| {
            *config = config.clone().with_workspace_hooks(hooks);
        })
        .await;
    assert_eq!(status(&outcome), CheckpointStatus::Ineligible);
    driver.with(|m| assert_eq!(m.restores, 0));
}

/// The URL of a Web app can have a token.
#[tokio::test]
async fn manifests_never_have_more_of_a_url_than_its_origin() {
    const URL: &str = "http://ada:pa55@127.0.0.1:4174/s3cr3t/start?token=s3cr3t#s3cr3t";
    let root = root_with(REST)
        .replace("    clearKeychain: true\n", "")
        .replace("app.test", &format!("\"{URL}\""));
    for forgets in [false, true] {
        let fx = Fixture::new(&root, LOGIN_PLAIN);
        let driver = AppModel::on("web");
        // Then the checkpoint is remembered as unverifiable.
        driver.with(|m| m.forget_on_relaunch = forgets);
        fx.run(&driver, true).await;
        let store = fx.store.0.join("checkpoints");
        let entries = deja_flow::list_checkpoints(&store).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].app_id.as_deref(), Some("http://127.0.0.1:4174"));
        let manifest = store.join(&entries[0].key).join("manifest.json");
        let text = fs::read_to_string(&manifest).unwrap();
        assert!(text.contains("\"http://127.0.0.1:4174\""), "{text}");
        assert!(!text.contains("s3cr3t") && !text.contains("pa55"), "{text}");

        // An older manifest is only shown without the rest.
        fs::write(&manifest, text.replace("http://127.0.0.1:4174", URL)).unwrap();
        let entries = deja_flow::list_checkpoints(&store).unwrap();
        assert_eq!(entries[0].app_id.as_deref(), Some("http://127.0.0.1:4174"));
    }
}

#[tokio::test]
async fn ineligible_and_unsupported_flows_replay_normally() {
    let fx = Fixture::new(
        "appId: app.test\n---\n- launchApp\n- runFlow: login.yaml\n",
        LOGIN_PLAIN,
    );
    let driver = AppModel::new();
    let outcome = fx.run(&driver, true).await;
    assert!(outcome.passed);
    assert_eq!(status(&outcome), CheckpointStatus::Ineligible);

    let fx = Fixture::new(ROOT_LAUNCH_THEN_RUN, LOGIN_PLAIN);
    let driver = AppModel::new();
    driver.with(|m| m.scope = None);
    let outcome = fx.run(&driver, true).await;
    assert!(outcome.passed);
    assert_eq!(status(&outcome), CheckpointStatus::Unsupported);
    driver.with(|m| assert_eq!(m.snapshots, 0));
}

#[tokio::test]
async fn a_splash_screen_after_relaunch_still_creates_and_hits() {
    let fx = Fixture::new(ROOT_LAUNCH_THEN_RUN, LOGIN_PLAIN);
    let driver = AppModel::new();
    driver.with(|m| m.loading_polls_after_relaunch = 3);
    let first = fx.run(&driver, true).await;
    assert!(first.passed, "{:?}", first.failed_step);
    assert_eq!(
        status(&first),
        CheckpointStatus::Created,
        "{:?}",
        first.checkpoint
    );
    let second = fx.run(&driver, true).await;
    assert!(second.passed, "{:?}", second.failed_step);
    assert_eq!(
        status(&second),
        CheckpointStatus::Hit,
        "{:?}",
        second.checkpoint
    );
    driver.with(|m| assert_eq!(m.logins, 1));
}

#[tokio::test]
async fn a_subflow_relaunch_keeps_the_parent_app_target() {
    let root = "appId: app.root\n---\n- runFlow: login.yaml\n- assertVisible: Home\n";
    let fx = Fixture::new(root, LOGIN_WITH_LAUNCH);
    let driver = AppModel::new();
    for expected in [CheckpointStatus::Created, CheckpointStatus::Hit] {
        driver.with(|m| m.hierarchy_apps.clear());
        let outcome = fx.run(&driver, true).await;
        assert!(outcome.passed, "{:?}", outcome.failed_step);
        assert_eq!(status(&outcome), expected);
        driver.with(|m| {
            assert_eq!(
                m.hierarchy_apps.last().map(String::as_str),
                Some("app.root"),
                "the suffix must target the parent app like a cold run: {:?}",
                m.hierarchy_apps
            );
        });
    }
}

#[tokio::test]
async fn a_prefix_that_launches_again_is_ineligible() {
    let login = "appId: app.test\n---\n- inputText: login\n- launchApp:\n    arguments:\n      mode: b\n- assertVisible: Home\n";
    let fx = Fixture::new(ROOT_LAUNCH_THEN_RUN, login);
    let driver = AppModel::new();
    let outcome = fx.run(&driver, true).await;
    assert!(outcome.passed, "{:?}", outcome.failed_step);
    assert_eq!(status(&outcome), CheckpointStatus::Ineligible);
    driver.with(|m| assert_eq!(m.snapshots, 0));
}

#[tokio::test]
async fn a_clean_launch_without_clear_keychain_is_ineligible_and_never_touches_the_keychain() {
    let root = "appId: app.test\n---\n- launchApp:\n    clearState: true\n- runFlow: login.yaml\n- assertVisible: Home\n";
    let fx = Fixture::new(root, LOGIN_PLAIN);
    let driver = AppModel::new();
    let outcome = fx.run(&driver, true).await;
    assert!(outcome.passed, "{:?}", outcome.failed_step);
    assert_eq!(status(&outcome), CheckpointStatus::Ineligible);
    driver.with(|m| {
        assert_eq!(
            m.keychain_clears, 0,
            "checkpoints must not reset a keychain the flow keeps"
        );
        assert_eq!(m.snapshots, 0);
    });
}

#[tokio::test]
async fn steps_after_a_restored_prefix_keep_their_own_source_lines() {
    for (root, login, line) in [
        (
            "appId: app.test\n---\n- launchApp:\n    clearState: true\n    clearKeychain: true\n- runFlow: login.yaml\n- inputText: cancel\n- assertVisible: Home\n",
            LOGIN_PLAIN,
            8,
        ),
        (
            "appId: app.test\n---\n- runFlow: login.yaml\n- inputText: cancel\n- assertVisible: Home\n",
            LOGIN_WITH_LAUNCH,
            5,
        ),
    ] {
        let fx = Fixture::new(root, login);
        let driver = AppModel::new();
        assert_eq!(
            status(&fx.run(&driver, true).await),
            CheckpointStatus::Created
        );

        // A caller cancellation says nothing about the checkpoint, so it is kept.
        let cancel = CancellationToken::new();
        driver.with(|m| m.cancel_on_input = Some(cancel.clone()));
        let mut config = FlowExecutionConfig::new(fx.ws.0.clone());
        config.checkpoints = Some(CheckpointSettings::new(
            fx.store.0.join("checkpoints"),
            "engine-test:ios:build-1".to_string(),
        ));
        let outcome = FlowExecutor::new(config)
            .execute_file(&driver, &fx.ws.0.join("root.yaml"), &cancel)
            .await;
        assert_eq!(status(&outcome), CheckpointStatus::Hit);
        let failed = outcome.failed_step.expect("cancelled step");
        assert_eq!(failed.command, "assertVisible");
        let source = failed.source.expect("source");
        assert_eq!(source.flow_file.as_deref(), Some("root.yaml"));
        assert_eq!(source.flow_line, Some(line));
        assert!(!outcome.checkpoint.expect("report").invalidated);
        driver.with(|m| m.cancel_on_input = None);
        assert_eq!(status(&fx.run(&driver, true).await), CheckpointStatus::Hit);
    }
}

/// Makes a directory writable again on drop, so that it can be deleted.
#[cfg(unix)]
struct Unlock(PathBuf);

#[cfg(unix)]
fn chmod(dir: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(dir, fs::Permissions::from_mode(mode)).expect("chmod");
}

#[cfg(unix)]
impl Drop for Unlock {
    fn drop(&mut self) {
        chmod(&self.0, 0o700);
    }
}

#[cfg(unix)]
#[tokio::test]
async fn a_checkpoint_that_cannot_be_removed_is_not_reported_as_invalidated() {
    type Setup = fn(&mut Model);
    let cases: [(&str, Setup, CheckpointStatus); 3] = [
        (
            "later step",
            |m| m.break_restored_state = true,
            CheckpointStatus::Hit,
        ),
        (
            "restore",
            |m| m.fail_restore = true,
            CheckpointStatus::Replayed,
        ),
        (
            "mismatch",
            |m| m.forget_on_relaunch = true,
            CheckpointStatus::Replayed,
        ),
    ];
    for (name, break_app, expected) in cases {
        let fx = Fixture::new(
            &root_with("- inputText: break\n- assertVisible: Home\n"),
            LOGIN_PLAIN,
        );
        let driver = AppModel::new();
        assert_eq!(
            status(&fx.run(&driver, true).await),
            CheckpointStatus::Created
        );

        driver.with(break_app);
        let dir = fx.store.0.join("checkpoints");
        let unlock = Unlock(dir.clone());
        chmod(&dir, 0o500);
        if fs::write(dir.join("probe"), "").is_ok() {
            return; // root ignores permissions
        }
        chmod(&dir, 0o700);
        // A store that is read-only from the start is never used at all.
        driver.with(|m| m.on_restore = Some(Box::new(move || chmod(&dir, 0o500))));
        let outcome = fx.run(&driver, true).await;
        drop(unlock);
        assert_eq!(status(&outcome), expected, "{name}");
        assert_eq!(outcome.passed, expected == CheckpointStatus::Replayed);
        assert!(!report(&outcome).invalidated, "{name}");
        assert!(!reason(&outcome).contains("invalidated"), "{name}");
        if expected == CheckpointStatus::Hit {
            assert!(reason(&outcome).contains("could not remove the checkpoint"));
        }

        driver.with(|m| {
            m.on_restore = None;
            m.break_restored_state = false;
            m.fail_restore = false;
            m.forget_on_relaunch = false;
        });
        let next = fx.run(&driver, true).await;
        assert_eq!(status(&next), CheckpointStatus::Hit, "{name}: still there");
    }
}
