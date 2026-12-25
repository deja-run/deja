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

use deja_flow::{
    CheckpointSettings, CheckpointStatus, DriverCapabilities, DriverCapability, DriverCrashSignal,
    DriverFuture, FlowExecutionConfig, FlowExecutionOutcome, FlowExecutor, KeyPress, LaunchOptions,
    ObservationSource, OpenLinkOptions, PlatformDriver, SwipeParams, UiHierarchy, UiNode, UiPoint,
    UiRect, UiSize,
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
    caps: DriverCapabilities,
    m: Mutex<Model>,
}

impl AppModel {
    fn new() -> Self {
        Self {
            caps: DriverCapabilities::with([
                DriverCapability::AccessibilityTree,
                DriverCapability::ClearState,
                DriverCapability::ClearKeychain,
            ]),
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
    }
}

fn ok() -> DriverFuture<'static, ()> {
    Box::pin(async { Ok(()) })
}

impl PlatformDriver for AppModel {
    fn platform(&self) -> &'static str {
        "ios"
    }

    fn capabilities(&self) -> &DriverCapabilities {
        &self.caps
    }

    fn checkpoint_scope<'a>(
        &'a self,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, Option<String>> {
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
            if let Some(delay) = self.with(|m| m.restore_delay) {
                tokio::select! {
                    _ = _cancel.cancelled() => return Err(deja_flow::DriverError::Cancelled),
                    _ = tokio::time::sleep(delay) => {}
                }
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

    fn stop_app<'a>(&'a self, _app_id: &'a str, _c: &'a CancellationToken) -> DriverFuture<'a, ()> {
        self.with(|m| m.running = false);
        ok()
    }

    fn kill_app<'a>(&'a self, _app_id: &'a str, _c: &'a CancellationToken) -> DriverFuture<'a, ()> {
        self.with(|m| m.running = false);
        ok()
    }

    fn clear_state<'a>(
        &'a self,
        _app_id: &'a str,
        _c: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        self.with(|m| {
            m.logged_in = false;
            m.running = false;
        });
        ok()
    }

    fn clear_keychain<'a>(&'a self, _c: &'a CancellationToken) -> DriverFuture<'a, ()> {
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
            return Box::pin(async {
                Err(deja_flow::DriverError::Transport {
                    operation: "hierarchy".to_string(),
                    detail: "simulated outage".to_string(),
                    transient: true,
                })
            });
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

    async fn run(&self, driver: &AppModel, checkpoints: bool) -> FlowExecutionOutcome {
        self.run_with(driver, checkpoints, |_| {}).await
    }

    async fn run_with(
        &self,
        driver: &AppModel,
        checkpoints: bool,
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
            .execute_file(
                driver,
                &self.ws.0.join("root.yaml"),
                &CancellationToken::new(),
            )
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

#[tokio::test]
async fn relaunch_landing_elsewhere_replays_cold_and_is_remembered() {
    let fx = Fixture::new(ROOT_LAUNCH_THEN_RUN, LOGIN_PLAIN);
    let driver = AppModel::new();
    driver.with(|m| m.forget_on_relaunch = true);

    let first = fx.run(&driver, true).await;
    assert!(
        first.passed,
        "cold fallback must pass: {:?}",
        first.failed_step
    );
    assert_eq!(status(&first), CheckpointStatus::Replayed);
    driver.with(|m| assert_eq!(m.logins, 2, "creation attempt plus one cold replay"));

    let second = fx.run(&driver, true).await;
    assert!(second.passed);
    assert_eq!(status(&second), CheckpointStatus::Replayed);
    driver.with(|m| {
        assert_eq!(m.logins, 3, "a remembered unverifiable prefix replays once");
        assert_eq!(m.snapshots, 1, "no second creation attempt");
    });
}

#[tokio::test]
async fn verification_mismatch_on_restore_falls_back_and_passes() {
    let fx = Fixture::new(ROOT_LAUNCH_THEN_RUN, LOGIN_PLAIN);
    let driver = AppModel::new();
    assert_eq!(
        status(&fx.run(&driver, true).await),
        CheckpointStatus::Created
    );

    // The saved state no longer reproduces the screen (for example an expired session).
    driver.with(|m| m.forget_on_relaunch = true);
    let second = fx.run(&driver, true).await;
    assert!(
        second.passed,
        "fallback must pass: {:?}",
        second.failed_step
    );
    assert_eq!(status(&second), CheckpointStatus::Replayed);
    driver.with(|m| assert_eq!(m.restores, 1));
}

#[tokio::test]
async fn failure_after_restore_is_rerun_cold_and_invalidates() {
    let root = "appId: app.test\n---\n- launchApp:\n    clearState: true\n    clearKeychain: true\n- runFlow: login.yaml\n- inputText: break\n- assertVisible: Home\n";
    let fx = Fixture::new(root, LOGIN_PLAIN);
    let driver = AppModel::new();
    assert_eq!(
        status(&fx.run(&driver, true).await),
        CheckpointStatus::Created
    );
    assert_eq!(status(&fx.run(&driver, true).await), CheckpointStatus::Hit);

    // Restored state verifies (Home after relaunch) but breaks a later step.
    driver.with(|m| m.break_restored_state = true);
    let outcome = fx.run(&driver, true).await;
    assert!(
        outcome.passed,
        "the cold rerun must decide the outcome: {:?}",
        outcome.failed_step
    );
    assert_eq!(status(&outcome), CheckpointStatus::Replayed);
    assert!(
        outcome
            .checkpoint
            .as_ref()
            .and_then(|c| c.reason.as_deref())
            .is_some_and(|r| r.contains("replayed cold"))
    );

    driver.with(|m| m.break_restored_state = false);
    let next = fx.run(&driver, true).await;
    assert_eq!(
        status(&next),
        CheckpointStatus::Created,
        "the checkpoint used by the failed attempt must be invalidated"
    );
}

const PNG: &[u8] = &[0x89, b'P', b'N', b'G'];

/// The checkpointed prefix, followed by `steps`.
fn root_with(steps: &str) -> String {
    format!(
        "appId: app.test\n---\n- launchApp:\n    clearState: true\n    clearKeychain: true\n- runFlow: login.yaml\n{steps}"
    )
}

/// DEJA-95: the discarded attempt used to overwrite, and the fallback then to delete, a file that the
/// cold replay never writes.
#[tokio::test]
async fn a_discarded_attempt_never_touches_existing_screenshots() {
    let root = root_with(
        "- inputText: break\n- runFlow:\n    when:\n      visible: Broken\n    commands:\n      - takeScreenshot: shots/broken\n      - takeScreenshot: new/broken\n      - inputText: hook\n- assertVisible: Home\n",
    );
    let fx = Fixture::new(&root, LOGIN_PLAIN);
    let existing = fx.ws.0.join("shots/broken.png");
    fs::create_dir(fx.ws.0.join("shots")).expect("shots");
    fs::write(&existing, "keep").expect("existing");
    let driver = AppModel::new();
    assert_eq!(
        status(&fx.run(&driver, true).await),
        CheckpointStatus::Created
    );

    let hook_ran = Arc::new(AtomicBool::new(false));
    let (hook_flag, during) = (Arc::clone(&hook_ran), existing.clone());
    driver.with(|m| {
        m.break_restored_state = true;
        m.on_hook = Some(Box::new(move || {
            assert_eq!(fs::read(&during).expect("existing"), b"keep");
            hook_flag.store(true, Ordering::SeqCst);
        }));
    });
    let outcome = fx.run(&driver, true).await;
    assert!(outcome.passed, "{:?}", outcome.failed_step);
    assert_eq!(status(&outcome), CheckpointStatus::Replayed);
    assert!(
        hook_ran.load(Ordering::SeqCst),
        "the attempt took the screenshots"
    );
    assert_eq!(fs::read(&existing).expect("existing"), b"keep");
    assert!(!fx.ws.0.join("new").exists());
    assert!(outcome.screenshots.is_empty());
}

#[tokio::test]
async fn an_accepted_attempt_publishes_its_screenshots_in_order() {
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

/// The checks of a direct write run again when a staged screenshot is published.
#[cfg(unix)]
#[tokio::test]
async fn publishing_refuses_paths_that_became_unsafe() {
    let fx = Fixture::new(
        &root_with("- takeScreenshot: shots/home\n- inputText: hook\n"),
        LOGIN_PLAIN,
    );
    let outside = TempDir::new("outside");
    let shots = fx.ws.0.join("shots");
    let driver = AppModel::new();
    let (link, target) = (shots.clone(), outside.0.clone());
    driver.with(|m| {
        m.on_hook = Some(Box::new(move || {
            std::os::unix::fs::symlink(&target, &link).expect("symlink");
        }));
    });
    let outcome = fx.run(&driver, true).await;
    assert!(!outcome.passed);
    assert_eq!(status(&outcome), CheckpointStatus::Replayed);
    let failed = outcome.failed_step.as_ref().expect("failed step");
    assert_eq!(failed.command, "takeScreenshot");
    assert!(outcome.screenshots.is_empty());
    assert_eq!(fs::read_dir(&outside.0).expect("outside").count(), 0);

    // Without clobbering, a file that appears after the screenshot was taken stays as it is.
    fs::remove_file(&shots).expect("unlink");
    fs::create_dir(&shots).expect("shots");
    let late = shots.join("home.png");
    let hook_file = late.clone();
    driver.with(|m| {
        m.on_hook = Some(Box::new(move || {
            fs::write(&hook_file, "keep").expect("late file");
        }));
    });
    let outcome = fx
        .run_with(&driver, true, |config| config.screenshot_no_clobber = true)
        .await;
    assert!(!outcome.passed);
    assert_eq!(fs::read(&late).expect("late file"), b"keep");
}

/// A write that fails cold must fail at the same step in an attempt that only stages it, although a
/// later step makes the path usable.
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

/// The restored app takes screenshots that a cold run does not, and they cannot be saved.
#[tokio::test]
async fn screenshots_that_cannot_be_published_lead_to_a_cold_replay() {
    for (last_shots, blocks_path) in [
        // The hook puts a directory at the path after the screenshot was taken.
        ("      - takeScreenshot: blocked\n", true),
        // The first file is in the way of the second, which only shows once files are written.
        (
            "      - takeScreenshot: blocked\n      - takeScreenshot: blocked.png/inner\n",
            false,
        ),
    ] {
        let root = root_with(&format!(
            "- inputText: break\n- runFlow:\n    when:\n      visible: Broken\n    commands:\n      - takeScreenshot: existing\n      - takeScreenshot: new/broken\n{last_shots}      - inputText: hook\n- assertNotVisible: Nowhere\n"
        ));
        let fx = Fixture::new(&root, LOGIN_PLAIN);
        let existing = fx.ws.0.join("existing.png");
        let blocked = fx.ws.0.join("blocked.png");
        fs::write(&existing, "keep").expect("existing");
        let driver = AppModel::new();
        assert_eq!(
            status(&fx.run(&driver, true).await),
            CheckpointStatus::Created
        );

        let hook_ran = Arc::new(AtomicBool::new(false));
        let (flag, block) = (Arc::clone(&hook_ran), blocked.clone());
        driver.with(|m| {
            m.break_restored_state = true;
            m.on_hook = Some(Box::new(move || {
                flag.store(true, Ordering::SeqCst);
                if blocks_path {
                    fs::create_dir(&block).expect("directory");
                }
            }));
        });
        let outcome = fx.run(&driver, true).await;
        assert!(outcome.passed, "{:?}", outcome.failed_step);
        assert!(hook_ran.load(Ordering::SeqCst));
        assert_eq!(status(&outcome), CheckpointStatus::Replayed);
        let reason = outcome.checkpoint.unwrap().reason.unwrap();
        assert!(reason.contains("could not be saved"), "{reason}");
        assert!(outcome.screenshots.is_empty());
        assert_eq!(fs::read(&existing).expect("existing"), b"keep");
        assert!(!fx.ws.0.join("new").exists());
        assert_eq!(blocked.exists(), blocks_path);
    }
}

/// An attempt refuses any symlink in the path; the cold replay allows one that stays in the workspace.
#[cfg(unix)]
#[tokio::test]
async fn a_symlinked_screenshot_directory_is_left_to_the_cold_replay() {
    let fx = Fixture::new(&root_with("- takeScreenshot: shots/home\n"), LOGIN_PLAIN);
    fs::create_dir(fx.ws.0.join("real")).expect("directory");
    std::os::unix::fs::symlink(fx.ws.0.join("real"), fx.ws.0.join("shots")).expect("symlink");
    let outcome = fx.run(&AppModel::new(), true).await;
    assert!(outcome.passed, "{:?}", outcome.failed_step);
    assert_eq!(status(&outcome), CheckpointStatus::Replayed);
    assert_eq!(
        fs::read(fx.ws.0.join("real/home.png")).expect("screenshot"),
        PNG
    );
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
async fn a_genuine_failure_still_fails_after_the_cold_rerun() {
    let root = "appId: app.test\n---\n- launchApp:\n    clearState: true\n    clearKeychain: true\n- runFlow: login.yaml\n- assertVisible: Nowhere\n";
    let fx = Fixture::new(root, LOGIN_PLAIN);
    let driver = AppModel::new();
    let outcome = fx.run(&driver, true).await;
    assert!(!outcome.passed);
    assert_eq!(status(&outcome), CheckpointStatus::Replayed);
    assert_eq!(
        outcome.failed_step.as_ref().map(|f| f.command.as_str()),
        Some("assertVisible")
    );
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
    fs::write(
        fx.ws.0.join("config.yaml"),
        "onFlowStart:\n  - assertNotVisible: Nothing\n",
    )
    .expect("config");
    let root = fs::canonicalize(&fx.ws.0).expect("root");
    let suite = deja_flow::Suite::plan(
        &deja_flow::SuiteOptions {
            workspace_root: &root,
            path: &root,
            config_file: None,
        },
        &deja_flow::TagFilter::default(),
    )
    .expect("plan");
    let hooks = std::sync::Arc::new(suite.hooks.expect("hooks"));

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
async fn a_failed_relaunch_after_restore_reruns_cold_and_passes() {
    let fx = Fixture::new(ROOT_LAUNCH_THEN_RUN, LOGIN_PLAIN);
    let driver = AppModel::new();
    assert_eq!(
        status(&fx.run(&driver, true).await),
        CheckpointStatus::Created
    );
    driver.with(|m| m.fail_relaunches = 1);
    let outcome = fx.run(&driver, true).await;
    assert!(
        outcome.passed,
        "the cold rerun decides: {:?}",
        outcome.failed_step
    );
    assert_eq!(status(&outcome), CheckpointStatus::Replayed);
    driver.with(|m| assert_eq!(m.restores, 1));
}

#[tokio::test]
async fn a_genuinely_failing_flow_keeps_the_shared_checkpoint() {
    let fx = Fixture::new(ROOT_LAUNCH_THEN_RUN, LOGIN_PLAIN);
    let driver = AppModel::new();
    assert_eq!(
        status(&fx.run(&driver, true).await),
        CheckpointStatus::Created
    );

    // A sibling flow with the same prefix fails for its own reasons, also when replayed cold.
    fs::write(
        fx.ws.0.join("root.yaml"),
        "appId: app.test\n---\n- launchApp:\n    clearState: true\n    clearKeychain: true\n- runFlow: login.yaml\n- assertVisible: Nowhere\n",
    )
    .expect("failing sibling");
    let failing = fx.run(&driver, true).await;
    assert!(!failing.passed);

    fs::write(fx.ws.0.join("root.yaml"), ROOT_LAUNCH_THEN_RUN).expect("passing sibling");
    let next = fx.run(&driver, true).await;
    assert!(next.passed);
    assert_eq!(
        status(&next),
        CheckpointStatus::Hit,
        "a genuine failure must not delete the shared checkpoint"
    );
}

#[tokio::test]
async fn a_flow_timeout_during_checkpoint_work_replays_cold() {
    let fx = Fixture::new(ROOT_LAUNCH_THEN_RUN, LOGIN_PLAIN);
    let driver = AppModel::new();
    // The relaunch never reaches the recorded screen, so creation waits until the flow
    // timeout fires inside checkpoint work.
    driver.with(|m| m.loading_polls_after_relaunch = usize::MAX);
    let outcome = fx
        .run_with(&driver, true, |cfg| {
            cfg.flow_timeout = Some(Duration::from_millis(700));
        })
        .await;
    assert!(
        outcome.passed,
        "the cold replay decides: {:?}",
        outcome.failed_step
    );
    assert_eq!(status(&outcome), CheckpointStatus::Replayed);
    assert!(
        outcome
            .checkpoint
            .as_ref()
            .and_then(|c| c.reason.as_deref())
            .is_some_and(|r| r.contains("timeout")),
        "{:?}",
        outcome.checkpoint
    );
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
async fn a_flow_timeout_during_restore_replays_cold_and_keeps_the_checkpoint() {
    let fx = Fixture::new(ROOT_LAUNCH_THEN_RUN, LOGIN_PLAIN);
    let driver = AppModel::new();
    assert_eq!(
        status(&fx.run(&driver, true).await),
        CheckpointStatus::Created
    );
    driver.with(|m| m.restore_delay = Some(Duration::from_secs(5)));
    let outcome = fx
        .run_with(&driver, true, |cfg| {
            cfg.flow_timeout = Some(Duration::from_millis(500));
        })
        .await;
    assert!(
        outcome.passed,
        "the cold replay decides: {:?}",
        outcome.failed_step
    );
    assert_eq!(status(&outcome), CheckpointStatus::Replayed);
    driver.with(|m| m.restore_delay = None);
    assert_eq!(
        status(&fx.run(&driver, true).await),
        CheckpointStatus::Hit,
        "running out of time must not delete a good checkpoint"
    );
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
async fn an_unreadable_or_truncated_screen_is_inconclusive_not_unverifiable() {
    for truncated in [false, true] {
        let fx = Fixture::new(ROOT_LAUNCH_THEN_RUN, LOGIN_PLAIN);
        let driver = AppModel::new();
        driver.with(|m| m.unreadable_after_relaunch = Some(truncated));
        let first = fx.run(&driver, true).await;
        assert!(first.passed, "{:?}", first.failed_step);
        assert_eq!(
            status(&first),
            CheckpointStatus::Replayed,
            "{:?}",
            first.checkpoint
        );

        // Once the driver recovers, the prefix is still eligible (not remembered as unverifiable).
        driver.with(|m| m.unreadable_after_relaunch = None);
        assert_eq!(
            status(&fx.run(&driver, true).await),
            CheckpointStatus::Created,
            "truncated={truncated}"
        );
    }
}

#[tokio::test]
async fn an_app_with_its_session_in_the_keychain_is_never_checkpointed() {
    let fx = Fixture::new(ROOT_LAUNCH_THEN_RUN, LOGIN_PLAIN);
    let driver = AppModel::new();
    driver.with(|m| m.session_in_keychain = true);
    for _ in 0..2 {
        let outcome = fx.run(&driver, true).await;
        assert!(outcome.passed, "{:?}", outcome.failed_step);
        assert_eq!(
            status(&outcome),
            CheckpointStatus::Replayed,
            "{:?}",
            outcome.checkpoint
        );
    }
    driver.with(|m| {
        assert_eq!(
            m.restores, 0,
            "a keychain-backed session must never be restored"
        );
        assert_eq!(
            m.snapshots, 1,
            "remembered as not checkpointable after one attempt"
        );
    });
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

        // A caller cancellation is the one failure after a hit that is not replayed cold.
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
    }
}
