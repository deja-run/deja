//! Comprehensive deterministic integration tests for `deja daemon` (`DEJA-78`).
//!
//! Covers CLI subprocess lifecycle, strict `0o700`/`0o600` & symlink fail-closed security,
//! stale socket cleanup, warm pool reuse, `session_key` replacement, warm-hit context validation,
//! deterministic same-device lease serialization & cross-device concurrency, abrupt disconnect
//! eviction, idle TTL auto-shutdown, graceful `stop` & `SIGTERM` teardown, `--no-daemon` /
//! `DEJA_NO_DAEMON=1` bypass, cancel-safe `CancelRpc` framing, client-side redactor secret
//! isolation, and full lossless `PlatformDriver` RPC round-tripping.

#![cfg(unix)]

#[path = "../../deja-core/tests/support/executable.rs"]
mod executable;

use std::collections::BTreeMap;
use std::fs::{self, Permissions};
use std::os::unix::fs::{FileTypeExt, PermissionsExt, symlink};
use std::os::unix::net::UnixListener as StdUnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use executable::make_executable;

use deja_cli::commands::daemon::run_stop_with_timeouts;
use deja_cli::daemon::build_id::build_id_for_exe;
use deja_cli::daemon::client::{
    DaemonClient, DaemonDriverFactory, ensure_background_daemon_started_with_exe,
};
use deja_cli::daemon::paths::{
    DaemonMetadata, DaemonPathError, DaemonPaths, acquire_daemon_lock, bind_daemon_socket,
    connect_verified, current_uid, probe_daemon_lock_held, read_daemon_metadata,
    write_daemon_metadata,
};
use deja_cli::daemon::pool::{
    DriverPool, MAX_IDLE_WEB_SESSIONS, ReleaseIdleOutcome, WebIdleLimits,
};
use deja_cli::daemon::protocol::{ClientMessage, DriverOp, WireDriverContext};
use deja_cli::daemon::server::DaemonServer;
use deja_cli::driver_factory::{
    DoctorCheck, DoctorProbeRequest, DoctorProbes, DriverContext, DriverFactory,
    DriverFactoryError, FactoryFuture, RealDriverFactory,
};
use deja_cli::output::OutputSink;
use deja_cli::{CliDeps, run_cli_from_args};
use deja_core::{CrashSignalSource, create_redactor, fingerprint_file, provider_key_redactor};
use deja_flow::{
    ActAction, ActOutcome, ActPayload, DeviceOrientation, DriverCapabilities, DriverCapability,
    DriverCrashSignal, DriverError, DriverFuture, GeoPoint, KeyPress, LaunchOptions,
    OpenLinkOptions, PlatformDriver, Selector, SwipeParams, UiHierarchy, UiNode, UiPoint, UiRect,
    UiSize, UnsupportedCapability, VisibleContext, WaitSelectorOutcome, WaitSelectorRequest,
    wait_local,
};
use serde_json::{Value, json};
use tokio::sync::{Barrier, Notify};
use tokio_util::sync::CancellationToken;

static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

/// Short temporary daemon directory under `/tmp` guaranteed strictly `< 104` bytes on macOS.
struct ShortDaemonDir {
    path: PathBuf,
}

impl ShortDaemonDir {
    fn new(tag: &str) -> Self {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
            & 0xffff_ffff;
        let path = PathBuf::from(format!(
            "/tmp/dj-{tag}-{}-{seq}-{nanos:x}",
            std::process::id()
        ));
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ShortDaemonDir {
    fn drop(&mut self) {
        // Best-effort ensure no background daemon remains tied to this temp dir.
        let _ = deja_bin_with_daemon(&self.path)
            .args(["daemon", "stop"])
            .output();
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn deja_bin_with_daemon(daemon_dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_deja"));
    cmd.env("DEJA_DAEMON_DIR", daemon_dir)
        .env_remove("DEJA_NO_DAEMON")
        .env_remove("DEJA_DEVICE")
        .env_remove("DEJA_MAESTRO")
        .stdin(Stdio::null());
    cmd
}

// ---------------------------------------------------------------------------
// Deterministic Mock Driver & Factory for Daemon Pool Tests
// ---------------------------------------------------------------------------

type WaitBarrierHook = Arc<dyn Fn() -> PinBoxUnitFuture + Send + Sync>;
type PinBoxUnitFuture = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

#[derive(Clone)]
struct RecordedWaitCall {
    had_redactor: bool,
    had_provider_redactor: bool,
    return_hierarchy: bool,
}

#[derive(Clone)]
struct DaemonMockDriver {
    platform: &'static str,
    caps: DriverCapabilities,
    attach_count: Arc<AtomicU64>,
    shutdown_count: Arc<AtomicUsize>,
    hierarchy_calls: Arc<AtomicUsize>,
    recorded_ops: Arc<Mutex<Vec<String>>>,
    recorded_waits: Arc<Mutex<Vec<RecordedWaitCall>>>,
    hierarchy_nodes: Arc<Mutex<Vec<UiNode>>>,
    screenshot_bytes: Arc<Mutex<Vec<u8>>>,
    crash_signal: Arc<Mutex<Option<DriverCrashSignal>>>,
    /// Optional async hook invoked inside `hierarchy` (for deterministic barriers / slow cancels).
    hierarchy_hook: Option<WaitBarrierHook>,
    /// Set to `true` if `hierarchy` observed `cancel.cancelled()`.
    hierarchy_cancelled: Arc<AtomicBool>,
    /// Optional notify signalled right as `hierarchy` begins executing.
    hierarchy_entered: Option<Arc<Notify>>,
    /// If `true`, `hierarchy` blocks until `cancel.cancelled()`.
    block_hierarchy_until_cancel: Arc<AtomicBool>,
    /// Artificial `shutdown` duration in milliseconds (slow teardown tests).
    shutdown_delay_ms: Arc<AtomicU64>,
    /// Count of `shutdown` calls that ran to completion (after `shutdown_delay_ms`).
    shutdown_completed: Arc<AtomicUsize>,
    /// If `true`, typing through `act_and_observe` fails with `NoKeyboardFocus`.
    no_keyboard_focus: bool,
    can_drop_captures: bool,
    /// If `true`, resets in the background after a lease, as `WebDriver` does.
    idle_reuse_prep: bool,
}

impl DaemonMockDriver {
    fn new(platform: &'static str) -> Self {
        Self {
            platform,
            caps: DriverCapabilities::with([
                DriverCapability::AccessibilityTree,
                DriverCapability::CompoundAct,
                DriverCapability::AppCrashReports,
                DriverCapability::ClearState,
                DriverCapability::SystemBack,
            ]),
            attach_count: Arc::new(AtomicU64::new(0)),
            shutdown_count: Arc::new(AtomicUsize::new(0)),
            hierarchy_calls: Arc::new(AtomicUsize::new(0)),
            recorded_ops: Arc::new(Mutex::new(Vec::new())),
            recorded_waits: Arc::new(Mutex::new(Vec::new())),
            hierarchy_nodes: Arc::new(Mutex::new(vec![sample_node("btn_ok", "Continue")])),
            screenshot_bytes: Arc::new(Mutex::new(vec![
                0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a,
            ])),
            crash_signal: Arc::new(Mutex::new(None)),
            hierarchy_hook: None,
            hierarchy_cancelled: Arc::new(AtomicBool::new(false)),
            hierarchy_entered: None,
            block_hierarchy_until_cancel: Arc::new(AtomicBool::new(false)),
            shutdown_delay_ms: Arc::new(AtomicU64::new(0)),
            shutdown_completed: Arc::new(AtomicUsize::new(0)),
            no_keyboard_focus: false,
            can_drop_captures: true,
            idle_reuse_prep: false,
        }
    }

    fn record(&self, op: impl Into<String>) {
        self.recorded_ops.lock().unwrap().push(op.into());
    }
}

fn sample_node(id: &str, label: &str) -> UiNode {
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
        frame: UiRect::new(10.0, 20.0, 120.0, 44.0),
        ..UiNode::default()
    }
}

fn build_hierarchy(app_id: &str, nodes: Vec<UiNode>) -> UiHierarchy {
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

impl PlatformDriver for DaemonMockDriver {
    fn platform(&self) -> &'static str {
        self.platform
    }

    fn capabilities(&self) -> &DriverCapabilities {
        &self.caps
    }

    fn session_attach_count(&self) -> Option<u64> {
        Some(self.attach_count.load(Ordering::SeqCst))
    }

    fn can_drop_hierarchy_capture(&self) -> bool {
        self.can_drop_captures
    }

    fn ensure_session<'a>(&'a self, cancel: &'a CancellationToken) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(DriverError::Cancelled);
            }
            // Simulate warm driver reusing an already-attached session (`attach_count` increments
            // only on first attach, matching `IosDriver` and `WebDriver`).
            let _ = self
                .attach_count
                .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst);
            self.record("ensure_session");
            Ok(())
        })
    }

    fn launch_app<'a>(
        &'a self,
        app_id: &'a str,
        _opts: &'a LaunchOptions,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        let app_id = app_id.to_string();
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(DriverError::Cancelled);
            }
            self.record(format!("launch_app:{app_id}"));
            Ok(())
        })
    }

    fn stop_app<'a>(
        &'a self,
        app_id: &'a str,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        let app_id = app_id.to_string();
        Box::pin(async move {
            self.record(format!("stop_app:{app_id}"));
            Ok(())
        })
    }

    fn kill_app<'a>(
        &'a self,
        app_id: &'a str,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        let app_id = app_id.to_string();
        Box::pin(async move {
            self.record(format!("kill_app:{app_id}"));
            Ok(())
        })
    }

    fn clear_state<'a>(
        &'a self,
        app_id: &'a str,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        let app_id = app_id.to_string();
        Box::pin(async move {
            self.record(format!("clear_state:{app_id}"));
            Ok(())
        })
    }

    fn last_viewport<'a>(
        &'a self,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, Option<UiSize>> {
        Box::pin(async move { Ok(Some(UiSize::new(390.0, 844.0))) })
    }

    fn checkpoint_scope<'a>(
        &'a self,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, Option<String>> {
        Box::pin(async move { Ok(Some("mock:scope".to_string())) })
    }

    fn snapshot_app_state<'a>(
        &'a self,
        app_id: &'a str,
        dest: &'a Path,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        let op = format!("snapshot_app_state:{app_id}:{}", dest.display());
        Box::pin(async move {
            self.record(op);
            Ok(())
        })
    }

    fn restore_app_state<'a>(
        &'a self,
        app_id: &'a str,
        src: &'a Path,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        let op = format!("restore_app_state:{app_id}:{}", src.display());
        Box::pin(async move {
            self.record(op);
            Ok(())
        })
    }

    fn clear_keychain<'a>(&'a self, _cancel: &'a CancellationToken) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            self.record("clear_keychain");
            Ok(())
        })
    }

    fn open_link<'a>(
        &'a self,
        _app_id: Option<&'a str>,
        url: &'a str,
        _opts: &'a OpenLinkOptions,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        let url = url.to_string();
        Box::pin(async move {
            self.record(format!("open_link:{url}"));
            Ok(())
        })
    }

    fn get_clipboard<'a>(
        &'a self,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, Option<String>> {
        Box::pin(async move {
            self.record("get_clipboard");
            Ok(Some("copied\ntext".to_string()))
        })
    }

    fn set_clipboard<'a>(
        &'a self,
        text: &'a str,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        let op = format!("set_clipboard:{text}");
        Box::pin(async move {
            self.record(op);
            Ok(())
        })
    }

    fn set_location<'a>(
        &'a self,
        point: GeoPoint,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            self.record(format!(
                "set_location:{},{}",
                point.latitude, point.longitude
            ));
            Ok(())
        })
    }

    fn set_orientation<'a>(
        &'a self,
        app_id: &'a str,
        orientation: DeviceOrientation,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        let op = format!("set_orientation:{app_id}:{}", orientation.as_str());
        Box::pin(async move {
            self.record(op);
            Ok(())
        })
    }

    fn add_media<'a>(
        &'a self,
        paths: &'a [PathBuf],
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        let count = paths.len();
        Box::pin(async move {
            self.record(format!("add_media:{count}"));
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
        let app_id = app_id.to_string();
        Box::pin(async move {
            self.hierarchy_calls.fetch_add(1, Ordering::SeqCst);
            if let Some(ref entered) = self.hierarchy_entered {
                entered.notify_waiters();
            }
            if let Some(ref hook) = self.hierarchy_hook {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => {
                        self.hierarchy_cancelled.store(true, Ordering::SeqCst);
                        return Err(DriverError::Cancelled);
                    }
                    _ = hook() => {}
                }
            }
            if self.block_hierarchy_until_cancel.load(Ordering::SeqCst) {
                cancel.cancelled().await;
                self.hierarchy_cancelled.store(true, Ordering::SeqCst);
                return Err(DriverError::Cancelled);
            }
            if cancel.is_cancelled() {
                self.hierarchy_cancelled.store(true, Ordering::SeqCst);
                return Err(DriverError::Cancelled);
            }
            let nodes = self.hierarchy_nodes.lock().unwrap().clone();
            Ok(build_hierarchy(&app_id, nodes))
        })
    }

    fn tap_point<'a>(
        &'a self,
        app_id: &'a str,
        point: UiPoint,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        let app_id = app_id.to_string();
        Box::pin(async move {
            self.record(format!("tap:{app_id}:{:.0},{:.0}", point.x, point.y));
            Ok(())
        })
    }

    fn long_press_point<'a>(
        &'a self,
        app_id: &'a str,
        point: UiPoint,
        duration_ms: Option<u64>,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        let app_id = app_id.to_string();
        Box::pin(async move {
            self.record(format!(
                "long_press:{app_id}:{:.0},{:.0}:{duration_ms:?}",
                point.x, point.y
            ));
            Ok(())
        })
    }

    fn double_tap_point<'a>(
        &'a self,
        app_id: &'a str,
        point: UiPoint,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        let app_id = app_id.to_string();
        Box::pin(async move {
            self.record(format!("double_tap:{app_id}:{:.0},{:.0}", point.x, point.y));
            Ok(())
        })
    }

    fn swipe<'a>(
        &'a self,
        params: &'a SwipeParams,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        let dur = params.duration_ms;
        Box::pin(async move {
            self.record(format!("swipe:{dur}"));
            Ok(())
        })
    }

    fn input_text<'a>(
        &'a self,
        _app_id: &'a str,
        text: &'a str,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        let text = text.to_string();
        Box::pin(async move {
            self.record(format!("input_text:{text}"));
            Ok(())
        })
    }

    fn erase_text<'a>(
        &'a self,
        _app_id: &'a str,
        count: u32,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            self.record(format!("erase_text:{count}"));
            Ok(())
        })
    }

    fn press_key<'a>(
        &'a self,
        _app_id: &'a str,
        key: &'a KeyPress,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        let k = key.key.clone();
        Box::pin(async move {
            self.record(format!("press_key:{k}"));
            Ok(())
        })
    }

    fn hide_keyboard<'a>(
        &'a self,
        _app_id: &'a str,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            self.record("hide_keyboard");
            Ok(())
        })
    }

    fn back<'a>(
        &'a self,
        _app_id: &'a str,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            self.record("back");
            Ok(())
        })
    }

    fn take_screenshot<'a>(
        &'a self,
        _app_id: &'a str,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, Vec<u8>> {
        Box::pin(async move {
            self.record("take_screenshot");
            Ok(self.screenshot_bytes.lock().unwrap().clone())
        })
    }

    fn take_trace_screenshot<'a>(
        &'a self,
        _app_id: &'a str,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, Vec<u8>> {
        Box::pin(async move {
            self.record("take_trace_screenshot");
            Ok(self.screenshot_bytes.lock().unwrap().clone())
        })
    }

    fn check_app_crash<'a>(
        &'a self,
        _app_id: &'a str,
        _since_epoch_ms: u64,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, Option<DriverCrashSignal>> {
        Box::pin(async move {
            self.record("check_app_crash");
            Ok(self.crash_signal.lock().unwrap().clone())
        })
    }

    fn needs_idle_reuse_prep(&self) -> bool {
        self.idle_reuse_prep
    }

    fn prepare_idle_reuse<'a>(&'a self, _cancel: &'a CancellationToken) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(5)).await;
            Ok(())
        })
    }

    fn shutdown<'a>(&'a self) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            self.shutdown_count.fetch_add(1, Ordering::SeqCst);
            self.record("shutdown");
            let delay = self.shutdown_delay_ms.load(Ordering::SeqCst);
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            self.shutdown_completed.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
    }

    fn act_and_observe<'a>(
        &'a self,
        req: &'a ActPayload,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ActOutcome> {
        let app_id = req.app_id.clone();
        let want_h = req.return_hierarchy;
        let types_text = matches!(req.action, ActAction::InputText { .. });
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(DriverError::Cancelled);
            }
            self.record("act_and_observe");
            if types_text && self.no_keyboard_focus {
                return Err(DriverError::NoKeyboardFocus {
                    detail: "no focused text field".to_string(),
                });
            }
            let h = if want_h {
                Some(build_hierarchy(
                    &app_id,
                    self.hierarchy_nodes.lock().unwrap().clone(),
                ))
            } else {
                None
            };
            Ok(ActOutcome {
                action_ok: true,
                elapsed_ms: 3,
                hierarchy: h,
                hierarchy_error: None,
            })
        })
    }

    fn wait_for_selector<'a>(
        &'a self,
        req: &'a WaitSelectorRequest,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, WaitSelectorOutcome> {
        self.recorded_waits.lock().unwrap().push(RecordedWaitCall {
            had_redactor: req.redactor.is_some(),
            had_provider_redactor: req.provider_redactor.is_some(),
            return_hierarchy: req.return_hierarchy,
        });
        Box::pin(async move { wait_local(self, req, cancel).await })
    }
}

type ValidateWarmFn = Arc<dyn Fn(&DriverContext) -> Result<(), DriverFactoryError> + Send + Sync>;
type DriverBuilderFn = Arc<dyn Fn(&DriverContext, usize) -> DaemonMockDriver + Send + Sync>;

struct DaemonMockFactory {
    create_count: Arc<AtomicUsize>,
    created_drivers: Arc<Mutex<Vec<DaemonMockDriver>>>,
    received_contexts: Arc<Mutex<Vec<DriverContext>>>,
    builder: DriverBuilderFn,
    validate_warm: Option<ValidateWarmFn>,
}

impl DaemonMockFactory {
    fn new(builder: DriverBuilderFn) -> Arc<Self> {
        Arc::new(Self {
            create_count: Arc::new(AtomicUsize::new(0)),
            created_drivers: Arc::new(Mutex::new(Vec::new())),
            received_contexts: Arc::new(Mutex::new(Vec::new())),
            builder,
            validate_warm: None,
        })
    }

    fn with_validate_warm(builder: DriverBuilderFn, validate_warm: ValidateWarmFn) -> Arc<Self> {
        Arc::new(Self {
            create_count: Arc::new(AtomicUsize::new(0)),
            created_drivers: Arc::new(Mutex::new(Vec::new())),
            received_contexts: Arc::new(Mutex::new(Vec::new())),
            builder,
            validate_warm: Some(validate_warm),
        })
    }

    fn total_shutdowns(&self) -> usize {
        self.created_drivers
            .lock()
            .unwrap()
            .iter()
            .map(|d| d.shutdown_count.load(Ordering::SeqCst))
            .sum()
    }
}

impl DriverFactory for DaemonMockFactory {
    fn resolve_runtime<'a>(
        &'a self,
        ctx: &'a DriverContext,
        _cancel: &'a CancellationToken,
    ) -> FactoryFuture<'a, Result<Option<String>, DriverFactoryError>> {
        let rt = if ctx.platform == "web" {
            "chromium-135.0.0.0@1280x720".to_string()
        } else {
            "ios-27.2".to_string()
        };
        Box::pin(async move { Ok(Some(rt)) })
    }

    fn create<'a>(
        &'a self,
        ctx: &'a DriverContext,
        cancel: &'a CancellationToken,
    ) -> FactoryFuture<'a, Result<Box<dyn PlatformDriver>, DriverFactoryError>> {
        let ctx_clone = ctx.clone();
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(DriverFactoryError::Cancelled);
            }
            if let Some(ref v) = self.validate_warm {
                v(&ctx_clone)?;
            }
            self.received_contexts
                .lock()
                .unwrap()
                .push(ctx_clone.clone());
            let idx = self.create_count.fetch_add(1, Ordering::SeqCst);
            let driver = (self.builder)(&ctx_clone, idx);
            self.created_drivers.lock().unwrap().push(driver.clone());
            Ok(Box::new(driver) as Box<dyn PlatformDriver>)
        })
    }

    fn install_app<'a>(
        &'a self,
        _ctx: &'a DriverContext,
        _cancel: &'a CancellationToken,
    ) -> FactoryFuture<'a, Result<(), DriverFactoryError>> {
        Box::pin(async { Ok(()) })
    }

    fn validate_warm_context(&self, ctx: &DriverContext) -> Result<(), DriverFactoryError> {
        if let Some(ref v) = self.validate_warm {
            v(ctx)
        } else {
            Ok(())
        }
    }
}

struct NoopDoctorProbes;
impl DoctorProbes for NoopDoctorProbes {
    fn probe<'a>(&'a self, _req: &'a DoctorProbeRequest) -> FactoryFuture<'a, Vec<DoctorCheck>> {
        Box::pin(async { Vec::new() })
    }
}

fn sample_ctx(platform: &str, device: &str, app_id: &str) -> DriverContext {
    DriverContext {
        platform: platform.to_string(),
        device: device.to_string(),
        app_id: app_id.to_string(),
        build_path: PathBuf::from("/tmp/App.app"),
        installed_app: false,
        expected_build_fingerprint: None,
        workspace_root: PathBuf::from("/tmp/ws"),
        disable_animations: true,
        crash_report_grace_ms: 0,
        crash_report_dir: None,
        deja_home: None,
        headless: Some(true),
        screen_size: Some(json!("1280x720")),
        timeout_ms: 30_000,
        env: BTreeMap::from([("PATH".to_string(), "/usr/bin:/bin".to_string())]),
        staged_build: None,
        resolved_runtime: None,
        remote: None,
    }
}

// ===========================================================================
// 1. CLI Subprocess Lifecycle, Permissions, Stale Cleanup, Fail-Closed Security
// ===========================================================================

#[test]
fn cli_daemon_start_status_stop_lifecycle_permissions_and_idempotency() {
    let dir = ShortDaemonDir::new("life");

    // Reject `--idle-timeout 0` with exit 2.
    let zero_idle = deja_bin_with_daemon(dir.path())
        .args(["daemon", "start", "--idle-timeout", "0", "--json"])
        .output()
        .expect("spawn daemon start --idle-timeout 0");
    assert_eq!(zero_idle.status.code(), Some(2));
    let zero_json: Value = serde_json::from_slice(&zero_idle.stdout).unwrap();
    assert_eq!(zero_json["error"]["code"], "INVALID_IDLE_TIMEOUT");

    // Status before start -> not running.
    let status0 = deja_bin_with_daemon(dir.path())
        .args(["daemon", "status", "--json"])
        .output()
        .unwrap();
    assert_eq!(status0.status.code(), Some(0));
    let status0_json: Value = serde_json::from_slice(&status0.stdout).unwrap();
    assert_eq!(status0_json["running"], false);

    // Stop before start -> idempotent stopped: false.
    let stop0 = deja_bin_with_daemon(dir.path())
        .args(["daemon", "stop", "--json"])
        .output()
        .unwrap();
    assert_eq!(stop0.status.code(), Some(0));
    let stop0_json: Value = serde_json::from_slice(&stop0.stdout).unwrap();
    assert_eq!(stop0_json["stopped"], false);

    // Start background daemon.
    let start1 = deja_bin_with_daemon(dir.path())
        .args(["daemon", "start", "--idle-timeout", "60", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        start1.status.code(),
        Some(0),
        "daemon start failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&start1.stdout),
        String::from_utf8_lossy(&start1.stderr)
    );
    let start1_json: Value = serde_json::from_slice(&start1.stdout).unwrap();
    assert_eq!(start1_json["started"], true);
    assert_eq!(start1_json["alreadyRunning"], false);
    let daemon_pid = start1_json["pid"].as_u64().unwrap();
    assert!(daemon_pid > 0);
    assert_eq!(start1_json["idleTimeoutSecs"], 60);

    // Verify strict `0o700` dir and `0o600` socket/metadata/lock permissions.
    let dir_meta = fs::symlink_metadata(dir.path()).unwrap();
    assert!(!dir_meta.file_type().is_symlink() && dir_meta.is_dir());
    assert_eq!(dir_meta.permissions().mode() & 0o777, 0o700);

    let sock_meta = fs::symlink_metadata(dir.path().join("deja.sock")).unwrap();
    assert!(!sock_meta.file_type().is_symlink() && sock_meta.file_type().is_socket());
    assert_eq!(sock_meta.permissions().mode() & 0o777, 0o600);

    let json_meta = fs::symlink_metadata(dir.path().join("daemon.json")).unwrap();
    assert!(!json_meta.file_type().is_symlink() && json_meta.is_file());
    assert_eq!(json_meta.permissions().mode() & 0o777, 0o600);

    let lock_meta = fs::symlink_metadata(dir.path().join("daemon.lock")).unwrap();
    assert!(!lock_meta.file_type().is_symlink() && lock_meta.is_file());
    assert_eq!(lock_meta.permissions().mode() & 0o777, 0o600);

    // Second `deja daemon start` is idempotent with `alreadyRunning: true`.
    let start2 = deja_bin_with_daemon(dir.path())
        .args(["daemon", "start", "--json"])
        .output()
        .unwrap();
    assert_eq!(start2.status.code(), Some(0));
    let start2_json: Value = serde_json::from_slice(&start2.stdout).unwrap();
    assert_eq!(start2_json["started"], false);
    assert_eq!(start2_json["alreadyRunning"], true);
    assert_eq!(start2_json["pid"], daemon_pid);

    // Status reports running with exact PID.
    let status1 = deja_bin_with_daemon(dir.path())
        .args(["daemon", "status", "--json"])
        .output()
        .unwrap();
    assert_eq!(status1.status.code(), Some(0));
    let status1_json: Value = serde_json::from_slice(&status1.stdout).unwrap();
    assert_eq!(status1_json["running"], true);
    assert_eq!(status1_json["pid"], daemon_pid);
    assert_eq!(status1_json["activeLeases"], 0);
    assert_eq!(status1_json["pooledSessions"], 0);

    // Stop gracefully removes `deja.sock` & `daemon.json` and unlocks `daemon.lock`.
    let stop1 = deja_bin_with_daemon(dir.path())
        .args(["daemon", "stop", "--json"])
        .output()
        .unwrap();
    assert_eq!(stop1.status.code(), Some(0));
    let stop1_json: Value = serde_json::from_slice(&stop1.stdout).unwrap();
    assert_eq!(stop1_json["stopped"], true);
    assert_eq!(stop1_json["wasRunning"], true);
    assert_eq!(stop1_json["pid"], daemon_pid);
    assert!(!dir.path().join("deja.sock").exists());
    assert!(!dir.path().join("daemon.json").exists());
    let paths = DaemonPaths::from_dir(dir.path().to_path_buf()).unwrap();
    assert!(!probe_daemon_lock_held(&paths).unwrap());

    // Final status reports not running.
    let status2 = deja_bin_with_daemon(dir.path())
        .args(["daemon", "status", "--json"])
        .output()
        .unwrap();
    assert_eq!(status2.status.code(), Some(0));
    let status2_json: Value = serde_json::from_slice(&status2.stdout).unwrap();
    assert_eq!(status2_json["running"], false);
}

#[test]
fn cli_daemon_status_cleans_stale_socket_and_metadata_when_lock_unlocked() {
    let dir = ShortDaemonDir::new("stale");
    fs::create_dir_all(dir.path()).unwrap();
    fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();

    // Create a real unbound stale Unix socket (0o600) + stale `daemon.json`.
    let sock_path = dir.path().join("deja.sock");
    let listener = StdUnixListener::bind(&sock_path).unwrap();
    fs::set_permissions(&sock_path, Permissions::from_mode(0o600)).unwrap();
    drop(listener);

    let meta = DaemonMetadata {
        version: "0.1.0".to_string(),
        pid: 999_999,
        uid: current_uid().unwrap(),
        socket_path: sock_path.to_string_lossy().into_owned(),
        started_at: "2026-01-01T00:00:00Z".to_string(),
        idle_timeout_secs: 300,
        proc_start_time: None,
        build_id: None,
    };
    fs::write(
        dir.path().join("daemon.json"),
        serde_json::to_vec(&meta).unwrap(),
    )
    .unwrap();

    let out = deja_bin_with_daemon(dir.path())
        .args(["daemon", "status", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["running"], false);
    let cleaned: Vec<String> = json["cleanedStaleFiles"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert!(cleaned.contains(&"deja.sock".to_string()));
    assert!(cleaned.contains(&"daemon.json".to_string()));
    assert!(!sock_path.exists());
    assert!(!dir.path().join("daemon.json").exists());
}

/// `daemon.lock` is an `flock`, which belongs to the open file description. A `fork()` from
/// another test thread in this process briefly shares the daemon's descriptor until that child
/// `exec`s and closes its `O_CLOEXEC` copies, so the release can trail the server task by a few
/// milliseconds under parallel load. Poll with a bound instead of asserting instantly.
async fn assert_lock_released(paths: &DaemonPaths) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while probe_daemon_lock_held(paths).unwrap() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "daemon.lock still held 2s after shutdown"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn security_rejects_symlinks_and_world_readable_modes_fail_closed() {
    // 1. Symlink `daemon_dir`.
    let real_dir = ShortDaemonDir::new("sec-real");
    let link_dir = ShortDaemonDir::new("sec-link");
    fs::create_dir_all(real_dir.path()).unwrap();
    fs::set_permissions(real_dir.path(), Permissions::from_mode(0o700)).unwrap();
    symlink(real_dir.path(), link_dir.path()).unwrap();

    let out = deja_bin_with_daemon(link_dir.path())
        .args(["daemon", "status", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "symlink daemon dir must fail closed"
    );
    let err_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(err_json["error"]["code"], "DAEMON_SECURITY_ERROR");

    // 2. Overly permissive `daemon_dir` (`0o755`).
    let wide_dir = ShortDaemonDir::new("sec-755");
    fs::create_dir_all(wide_dir.path()).unwrap();
    fs::set_permissions(wide_dir.path(), Permissions::from_mode(0o755)).unwrap();
    let out_755 = deja_bin_with_daemon(wide_dir.path())
        .args(["daemon", "start", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        out_755.status.code(),
        Some(1),
        "0o755 daemon dir must fail closed"
    );

    // 3. `0o644` Unix socket fails closed on client `connect_verified` and `deja daemon status`.
    let bad_sock_dir = ShortDaemonDir::new("sec-644");
    fs::create_dir_all(bad_sock_dir.path()).unwrap();
    fs::set_permissions(bad_sock_dir.path(), Permissions::from_mode(0o700)).unwrap();
    let sock_path = bad_sock_dir.path().join("deja.sock");
    let _listener = StdUnixListener::bind(&sock_path).unwrap();
    fs::set_permissions(&sock_path, Permissions::from_mode(0o644)).unwrap();

    let paths = DaemonPaths::from_dir(bad_sock_dir.path().to_path_buf()).unwrap();
    let err = connect_verified(&paths)
        .await
        .expect_err("0o644 socket must fail closed");
    assert!(err.is_security_violation(), "unexpected error: {err}");

    let status_644 = deja_bin_with_daemon(bad_sock_dir.path())
        .args(["daemon", "status", "--json"])
        .output()
        .unwrap();
    assert_eq!(status_644.status.code(), Some(1));
    assert!(
        sock_path.exists(),
        "insecure socket must NOT be silently deleted by status"
    );

    // 4. Symlink `deja.sock` fails closed.
    let sym_sock_dir = ShortDaemonDir::new("sec-symsock");
    fs::create_dir_all(sym_sock_dir.path()).unwrap();
    fs::set_permissions(sym_sock_dir.path(), Permissions::from_mode(0o700)).unwrap();
    symlink(&sock_path, sym_sock_dir.path().join("deja.sock")).unwrap();
    let sym_paths = DaemonPaths::from_dir(sym_sock_dir.path().to_path_buf()).unwrap();
    let sym_err = connect_verified(&sym_paths)
        .await
        .expect_err("symlink socket must fail closed");
    assert!(
        sym_err.is_security_violation(),
        "unexpected error: {sym_err}"
    );
}

// ===========================================================================
// 2. Warm Pool Reuse, `session_key` Mismatch Replacement & Warm Validation
// ===========================================================================

#[tokio::test]
async fn warm_pool_reuses_driver_replaces_on_key_mismatch_and_validates_warm_context() {
    let dir = ShortDaemonDir::new("warm");
    let paths = DaemonPaths::from_dir(dir.path().to_path_buf()).unwrap();
    let factory = DaemonMockFactory::with_validate_warm(
        Arc::new(|_ctx, _idx| DaemonMockDriver::new("ios")),
        Arc::new(|ctx| {
            if ctx.app_id == "dev.deja.bad" {
                Err(DriverFactoryError::UnsupportedOrConfig(
                    "invalid appId on warm validation".to_string(),
                ))
            } else {
                Ok(())
            }
        }),
    );

    let server = DaemonServer::bind(
        paths.clone(),
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        Duration::from_secs(60),
    )
    .unwrap();
    let server_cancel = CancellationToken::new();
    let srv_handle = tokio::spawn(server.run(server_cancel.clone()));

    let daemon_factory = DaemonDriverFactory::with_daemon_dir(
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        dir.path().to_path_buf(),
        false,
    );
    let cancel = CancellationToken::new();
    let ctx1 = sample_ctx(
        "ios",
        "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        "dev.deja.app1",
    );

    // Run #1: cold create + attach.
    let d1 = daemon_factory.create(&ctx1, &cancel).await.unwrap();
    d1.ensure_session(&cancel).await.unwrap();
    d1.shutdown().await.unwrap();
    assert_eq!(factory.create_count.load(Ordering::SeqCst), 1);
    assert_eq!(
        factory.total_shutdowns(),
        0,
        "warm driver must stay alive after LeaseRelease"
    );

    // Run #2: same simulator UDID (uppercase!) + different appId -> WARM HIT (< 50 ms)!
    let ctx2 = sample_ctx(
        "ios",
        "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE",
        "dev.deja.app2",
    );
    let t0 = Instant::now();
    let d2 = daemon_factory.create(&ctx2, &cancel).await.unwrap();
    d2.ensure_session(&cancel).await.unwrap();
    let warm_attach_ms = t0.elapsed().as_millis();
    d2.shutdown().await.unwrap();
    assert!(
        warm_attach_ms < 50,
        "expected warm daemon attach < 50ms, got {warm_attach_ms}ms"
    );
    assert_eq!(factory.create_count.load(Ordering::SeqCst), 1);

    // Verify `Status` RPC reports `attachCount == 1`, `leaseCount == 2`, `leased == false`.
    let client = DaemonClient::connect(&paths).await.unwrap();
    let status = client.status(&cancel).await.unwrap();
    assert_eq!(status.pooled_sessions, 1);
    assert_eq!(status.active_leases, 0);
    assert_eq!(status.sessions[0].attach_count, Some(1));
    assert_eq!(status.sessions[0].lease_count, 2);
    assert!(!status.sessions[0].leased);

    // Warm-hit validation failure fails closed exit 2 without destroying the warm driver!
    let bad_ctx = sample_ctx(
        "ios",
        "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE",
        "dev.deja.bad",
    );
    let bad_err = daemon_factory
        .create(&bad_ctx, &cancel)
        .await
        .err()
        .expect("bad appId must fail closed on warm hit");
    assert_eq!(bad_err.exit_code(), 2);
    assert_eq!(
        factory.total_shutdowns(),
        0,
        "bad request must not evict warm driver"
    );

    // Run #3: `session_key` mismatch (`disable_animations: false`) cleanly shuts down old driver
    // and creates a replacement.
    let mut ctx3 = ctx2.clone();
    ctx3.disable_animations = false;
    let d3 = daemon_factory.create(&ctx3, &cancel).await.unwrap();
    d3.ensure_session(&cancel).await.unwrap();
    d3.shutdown().await.unwrap();
    assert_eq!(factory.create_count.load(Ordering::SeqCst), 2);
    assert_eq!(
        factory.created_drivers.lock().unwrap()[0]
            .shutdown_count
            .load(Ordering::SeqCst),
        1,
        "old incompatible driver must be shut down cleanly before replacement"
    );
    assert_eq!(
        factory.created_drivers.lock().unwrap()[1]
            .shutdown_count
            .load(Ordering::SeqCst),
        0
    );

    // RealDriverFactory::validate_warm_context also rejects invalid iOS `.app` bundle with exit 2.
    let real = RealDriverFactory;
    let err = real
        .validate_warm_context(&ctx1)
        .expect_err("missing .app bundle must fail closed");
    assert_eq!(err.exit_code(), 2);

    server_cancel.cancel();
    srv_handle.await.unwrap();
    assert_eq!(factory.total_shutdowns(), 2);
}

// ===========================================================================
// 3. Same-Device Serialization (Deterministic Notify) & Cross-Device Concurrency
// ===========================================================================

#[tokio::test]
async fn same_device_serializes_while_different_devices_and_web_viewports_run_concurrently() {
    let dir = ShortDaemonDir::new("conc");
    let paths = DaemonPaths::from_dir(dir.path().to_path_buf()).unwrap();
    let factory = DaemonMockFactory::new(Arc::new(|ctx, _| {
        let p = if ctx.platform == "web" { "web" } else { "ios" };
        DaemonMockDriver::new(p)
    }));
    let server = DaemonServer::bind(
        paths.clone(),
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        Duration::from_secs(60),
    )
    .unwrap();
    let server_cancel = CancellationToken::new();
    let srv_handle = tokio::spawn(server.run(server_cancel.clone()));

    let daemon_factory = Arc::new(DaemonDriverFactory::with_daemon_dir(
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        dir.path().to_path_buf(),
        false,
    ));
    let cancel = CancellationToken::new();

    // Part A: Same iOS device (lowercase vs uppercase UDID) serializes strictly.
    let ctx_a = sample_ctx(
        "ios",
        "11111111-2222-3333-4444-555555555555",
        "dev.deja.app",
    );
    let ctx_b = sample_ctx(
        "ios",
        "11111111-2222-3333-4444-555555555555"
            .to_uppercase()
            .as_str(),
        "dev.deja.app",
    );

    let lease_a = daemon_factory.create(&ctx_a, &cancel).await.unwrap();
    lease_a.ensure_session(&cancel).await.unwrap();

    let b_acquired = Arc::new(AtomicBool::new(false));
    let b_acquired_c = Arc::clone(&b_acquired);
    let b_started = Arc::new(Notify::new());
    let b_started_c = Arc::clone(&b_started);
    let df_b = Arc::clone(&daemon_factory);
    let cancel_b = cancel.clone();
    let task_b = tokio::spawn(async move {
        b_started_c.notify_one();
        let lease_b = df_b.create(&ctx_b, &cancel_b).await.unwrap();
        b_acquired_c.store(true, Ordering::SeqCst);
        lease_b.ensure_session(&cancel_b).await.unwrap();
        lease_b.shutdown().await.unwrap();
    });

    b_started.notified().await;
    // Wait until Client B's AcquireLease reaches the daemon (`active_leases` becomes 2 while only 1 leased).
    let status_client = DaemonClient::connect(&paths).await.unwrap();
    let wait_queued_start = Instant::now();
    loop {
        let st = status_client.status(&cancel).await.unwrap();
        if st.active_leases >= 2 {
            break;
        }
        assert!(wait_queued_start.elapsed() < Duration::from_secs(2));
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        !b_acquired.load(Ordering::SeqCst),
        "Client B must remain blocked while Client A holds the same-device lease"
    );

    // Release Client A -> Client B acquires the SAME warm driver immediately!
    lease_a.shutdown().await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), task_b)
        .await
        .expect("Client B did not finish after Client A released")
        .unwrap();
    assert!(b_acquired.load(Ordering::SeqCst));
    assert_eq!(factory.create_count.load(Ordering::SeqCst), 1);

    server_cancel.cancel();
    srv_handle.await.unwrap();

    // Part B: Different devices AND different Web viewports run concurrently (2-party Barrier!).
    let dir2 = ShortDaemonDir::new("conc2");
    let paths2 = DaemonPaths::from_dir(dir2.path().to_path_buf()).unwrap();
    let barrier = Arc::new(Barrier::new(2));
    let barrier_c = Arc::clone(&barrier);
    let factory2 = DaemonMockFactory::new(Arc::new(move |ctx, _| {
        let mut d = DaemonMockDriver::new(if ctx.platform == "web" { "web" } else { "ios" });
        let b = Arc::clone(&barrier_c);
        d.hierarchy_hook = Some(Arc::new(move || {
            let b_inner = Arc::clone(&b);
            Box::pin(async move {
                let _ = b_inner.wait().await;
            })
        }));
        d
    }));
    let server2 = DaemonServer::bind(
        paths2,
        Arc::clone(&factory2) as Arc<dyn DriverFactory>,
        Duration::from_secs(60),
    )
    .unwrap();
    let srv2_cancel = CancellationToken::new();
    let srv2_handle = tokio::spawn(server2.run(srv2_cancel.clone()));
    let df2 = Arc::new(DaemonDriverFactory::with_daemon_dir(
        Arc::clone(&factory2) as Arc<dyn DriverFactory>,
        dir2.path().to_path_buf(),
        false,
    ));

    // Two distinct Web viewports (`1280x720` vs `1440x900`) MUST pass through the 2-party barrier concurrently!
    let mut web1 = sample_ctx("web", "chromium", "http://127.0.0.1:4174");
    web1.screen_size = Some(json!("1280x720"));
    let mut web2 = sample_ctx("web", "chromium", "http://127.0.0.1:4174");
    web2.screen_size = Some(json!("1440x900"));

    let (r1, r2) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(
            async {
                let d = df2.create(&web1, &cancel).await.unwrap();
                let _ = d
                    .hierarchy(&web1.app_id, false, None, &cancel)
                    .await
                    .unwrap();
                d.shutdown().await.unwrap();
            },
            async {
                let d = df2.create(&web2, &cancel).await.unwrap();
                let _ = d
                    .hierarchy(&web2.app_id, false, None, &cancel)
                    .await
                    .unwrap();
                d.shutdown().await.unwrap();
            }
        )
    })
    .await
    .expect("distinct Web viewports must execute concurrently without deadlocking 2-party barrier");
    let _ = (r1, r2);
    assert_eq!(factory2.create_count.load(Ordering::SeqCst), 2);

    srv2_cancel.cancel();
    srv2_handle.await.unwrap();
}

// ===========================================================================
// 4. Abrupt Client Disconnect Mid-RPC Evicts Dirty Driver & Unblocks Queue
// ===========================================================================

#[tokio::test]
async fn abrupt_disconnect_mid_rpc_cancels_evicts_dirty_driver_and_unblocks_next_client() {
    let dir = ShortDaemonDir::new("abrupt");
    let paths = DaemonPaths::from_dir(dir.path().to_path_buf()).unwrap();
    let rpc_entered = Arc::new(Notify::new());
    let rpc_entered_c = Arc::clone(&rpc_entered);

    let factory = DaemonMockFactory::new(Arc::new(move |_ctx, idx| {
        let mut d = DaemonMockDriver::new("ios");
        if idx == 0 {
            d.hierarchy_entered = Some(Arc::clone(&rpc_entered_c));
            d.block_hierarchy_until_cancel.store(true, Ordering::SeqCst);
        }
        d
    }));
    let server = DaemonServer::bind(
        paths.clone(),
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        Duration::from_secs(60),
    )
    .unwrap();
    let srv_cancel = CancellationToken::new();
    let srv_handle = tokio::spawn(server.run(srv_cancel.clone()));

    let df = Arc::new(DaemonDriverFactory::with_daemon_dir(
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        dir.path().to_path_buf(),
        false,
    ));
    let cancel = CancellationToken::new();
    let ctx = sample_ctx(
        "ios",
        "aaaaaaaa-1111-2222-3333-444444444444",
        "dev.deja.app",
    );

    // Client A acquires lease and starts a blocked RPC, then drops its connection abruptly!
    let client_a = DaemonClient::connect(&paths).await.unwrap();
    let _ = client_a.acquire_lease(&ctx, &cancel).await.unwrap();
    let client_a = Arc::new(client_a);
    let client_a_rpc = Arc::clone(&client_a);
    let app_id = ctx.app_id.clone();
    let rpc_task = tokio::spawn(async move {
        let _ = client_a_rpc
            .call_rpc(
                deja_cli::daemon::protocol::DriverOp::Hierarchy {
                    app_id,
                    include_system_ui: false,
                    known_hash: None,
                },
                &CancellationToken::new(),
            )
            .await;
    });
    rpc_entered.notified().await;

    // Queue Client B behind Client A on the same device.
    let df_b = Arc::clone(&df);
    let ctx_b = ctx.clone();
    let cancel_b = cancel.clone();
    let client_b_task = tokio::spawn(async move {
        let d = df_b.create(&ctx_b, &cancel_b).await.unwrap();
        let h = d
            .hierarchy(&ctx_b.app_id, false, None, &cancel_b)
            .await
            .unwrap();
        d.shutdown().await.unwrap();
        h
    });

    // Abruptly terminate Client A's connection mid-RPC (no `LeaseRelease`).
    rpc_task.abort();
    let _ = rpc_task.await;
    drop(client_a);

    // Queued Client B MUST succeed on a fresh clean driver!
    let h = tokio::time::timeout(Duration::from_secs(3), client_b_task)
        .await
        .expect("Client B was blocked after Client A disconnected abruptly")
        .unwrap();
    assert_eq!(h.app_id, ctx.app_id);

    let drivers = factory.created_drivers.lock().unwrap().clone();
    assert_eq!(
        drivers.len(),
        2,
        "abruptly disconnected driver must be evicted and replaced"
    );
    assert!(
        drivers[0].hierarchy_cancelled.load(Ordering::SeqCst),
        "daemon must cancel active RPC token on abrupt disconnect"
    );
    assert_eq!(
        drivers[0].shutdown_count.load(Ordering::SeqCst),
        1,
        "evicted dirty driver must be shut down cleanly"
    );
    assert_eq!(
        drivers[1].shutdown_count.load(Ordering::SeqCst),
        0,
        "fresh driver for Client B stays warm after clean LeaseRelease"
    );

    srv_cancel.cancel();
    srv_handle.await.unwrap();
}

// ===========================================================================
// 5. Idle TTL Auto-Shutdown (And Non-Expiry While Leased)
// ===========================================================================

#[tokio::test]
async fn idle_ttl_does_not_expire_while_leased_then_shuts_down_all_drivers_after_release() {
    let dir = ShortDaemonDir::new("idle");
    let paths = DaemonPaths::from_dir(dir.path().to_path_buf()).unwrap();
    let factory = DaemonMockFactory::new(Arc::new(|_, _| DaemonMockDriver::new("ios")));

    let server = DaemonServer::bind(
        paths.clone(),
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        Duration::from_millis(200),
    )
    .unwrap();
    let srv_cancel = CancellationToken::new();
    let srv_handle = tokio::spawn(server.run(srv_cancel));

    let df = DaemonDriverFactory::with_daemon_dir(
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        dir.path().to_path_buf(),
        false,
    );
    let cancel = CancellationToken::new();
    let ctx = sample_ctx(
        "ios",
        "bbbbbbbb-1111-2222-3333-444444444444",
        "dev.deja.app",
    );

    // Hold lease longer than `idle_timeout` (350ms > 200ms) -> daemon MUST NOT shut down!
    let driver = df.create(&ctx, &cancel).await.unwrap();
    driver.ensure_session(&cancel).await.unwrap();
    tokio::time::sleep(Duration::from_millis(350)).await;
    let h = driver
        .hierarchy(&ctx.app_id, false, None, &cancel)
        .await
        .unwrap();
    assert_eq!(h.app_id, ctx.app_id);

    // Release lease cleanly -> idle TTL now fires and tears everything down!
    driver.shutdown().await.unwrap();

    tokio::time::timeout(Duration::from_secs(3), srv_handle)
        .await
        .expect("daemon did not auto-shutdown after idle TTL")
        .unwrap();

    assert_eq!(
        factory.total_shutdowns(),
        1,
        "all pooled drivers must be shut down on idle exit"
    );
    assert!(
        !paths.socket.exists(),
        "deja.sock must be removed on idle exit"
    );
    assert!(
        !paths.metadata.exists(),
        "daemon.json must be removed on idle exit"
    );
    // daemon.lock must be unlocked on idle exit (bounded poll; see `assert_lock_released`).
    assert_lock_released(&paths).await;
}

// ===========================================================================
// 6. Graceful `Shutdown` RPC & `SIGTERM` To Foreground Daemon Tear Down All Pooled Drivers
// ===========================================================================

#[tokio::test]
async fn shutdown_rpc_and_sigterm_tear_down_all_pooled_drivers_and_files() {
    // Part A: Shutdown RPC tears down 2 pooled drivers cleanly.
    let dir = ShortDaemonDir::new("stopall");
    let paths = DaemonPaths::from_dir(dir.path().to_path_buf()).unwrap();
    let factory = DaemonMockFactory::new(Arc::new(|_, _| DaemonMockDriver::new("ios")));
    let server = DaemonServer::bind(
        paths.clone(),
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        Duration::from_secs(60),
    )
    .unwrap();
    let srv_handle = tokio::spawn(server.run(CancellationToken::new()));

    let df = DaemonDriverFactory::with_daemon_dir(
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        dir.path().to_path_buf(),
        false,
    );
    let cancel = CancellationToken::new();
    for udid in [
        "11111111-1111-1111-1111-111111111111",
        "22222222-2222-2222-2222-222222222222",
    ] {
        let d = df
            .create(&sample_ctx("ios", udid, "dev.deja.app"), &cancel)
            .await
            .unwrap();
        d.ensure_session(&cancel).await.unwrap();
        d.shutdown().await.unwrap();
    }
    assert_eq!(factory.create_count.load(Ordering::SeqCst), 2);
    assert_eq!(factory.total_shutdowns(), 0);

    let client = DaemonClient::connect(&paths).await.unwrap();
    let stopped = client.shutdown_daemon(&cancel).await.unwrap();
    assert_eq!(stopped, 2);

    tokio::time::timeout(Duration::from_secs(3), srv_handle)
        .await
        .expect("server did not finish after Shutdown RPC")
        .unwrap();
    assert_eq!(factory.total_shutdowns(), 2);
    assert!(!paths.socket.exists());
    assert!(!paths.metadata.exists());
    assert_lock_released(&paths).await;

    // Part B: Real foreground daemon subprocess cleans up cleanly on `SIGTERM`.
    let dir_fg = ShortDaemonDir::new("sigterm");
    let paths_fg = DaemonPaths::from_dir(dir_fg.path().to_path_buf()).unwrap();
    let mut child = deja_bin_with_daemon(dir_fg.path())
        .args(["daemon", "start", "--foreground", "--idle-timeout", "60"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn foreground daemon");

    let start = Instant::now();
    loop {
        if let Ok(c) = DaemonClient::connect(&paths_fg).await
            && c.ping(&cancel).await.is_ok()
        {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "foreground daemon failed to start"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    deja_driver_ios::send_sigterm_to_pid(child.id()).expect("send SIGTERM to foreground daemon");
    let wait_start = Instant::now();
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        assert!(
            wait_start.elapsed() < Duration::from_secs(5),
            "foreground daemon hung on SIGTERM"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(status.code(), Some(143));
    assert!(!paths_fg.socket.exists());
    assert!(!paths_fg.metadata.exists());
    assert_lock_released(&paths_fg).await;
}

// ===========================================================================
// 7. `--no-daemon` and `DEJA_NO_DAEMON=1` Bypass Daemon Completely
// ===========================================================================

#[tokio::test]
async fn no_daemon_flag_and_env_bypass_daemon_completely() {
    let ws = ShortDaemonDir::new("bypass-ws");
    fs::create_dir_all(ws.path()).unwrap();
    let build = ws.path().join("App.bin");
    fs::write(&build, b"v1").unwrap();
    let _fp = fingerprint_file(ws.path(), &build).unwrap();
    fs::write(
        ws.path().join("deja.config.json"),
        json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": "dev.deja.app",
            "adapter": "maestro-ios/v1",
            "buildPath": "App.bin",
            "device": "11111111-2222-3333-4444-555555555555"
        })
        .to_string(),
    )
    .unwrap();
    fs::write(
        ws.path().join("flow.yaml"),
        "appId: dev.deja.app\n---\n- launchApp\n- assertVisible: Continue\n",
    )
    .unwrap();

    // Point `DaemonDriverFactory` at an UNSTARTED daemon dir with `auto_start: false`.
    // Any attempt to route through the daemon would fail!
    let missing_daemon = ShortDaemonDir::new("missing");
    let mock_factory = DaemonMockFactory::new(Arc::new(|_, _| DaemonMockDriver::new("ios")));
    let wrapped: Arc<dyn DriverFactory> = Arc::new(DaemonDriverFactory::with_daemon_dir(
        Arc::clone(&mock_factory) as Arc<dyn DriverFactory>,
        missing_daemon.path().to_path_buf(),
        false,
    ));

    // 1. `--no-daemon` unwraps `DaemonDriverFactory` and executes directly on `mock_factory`!
    let (sink1, buf1) = OutputSink::captured();
    let deps1 = CliDeps {
        cwd: ws.path().to_path_buf(),
        env: BTreeMap::new(),
        home_dir: None,
        output: sink1,
        driver_factory: Arc::clone(&wrapped),
        doctor_probes: Arc::new(NoopDoctorProbes),
        cancel: CancellationToken::new(),
        cancel_signal: Arc::new(AtomicU8::new(0)),
        net: None,
    };
    let code1 = run_cli_from_args(
        [
            "deja",
            "--no-daemon",
            "remember",
            "smoke",
            "--flow",
            "flow.yaml",
            "--json",
        ],
        &deps1,
    )
    .await;
    assert_eq!(code1, 0, "stderr={}", buf1.lock().unwrap().stderr);
    assert_eq!(mock_factory.create_count.load(Ordering::SeqCst), 1);
    assert_eq!(mock_factory.total_shutdowns(), 1);
    assert!(!missing_daemon.path().exists());

    // 2. `DEJA_NO_DAEMON=1` unwraps `DaemonDriverFactory` and executes directly!
    let (sink2, buf2) = OutputSink::captured();
    let deps2 = CliDeps {
        cwd: ws.path().to_path_buf(),
        env: BTreeMap::from([("DEJA_NO_DAEMON".to_string(), "1".to_string())]),
        home_dir: None,
        output: sink2,
        driver_factory: Arc::clone(&wrapped),
        doctor_probes: Arc::new(NoopDoctorProbes),
        cancel: CancellationToken::new(),
        cancel_signal: Arc::new(AtomicU8::new(0)),
        net: None,
    };
    let code2 = run_cli_from_args(["deja", "run", "smoke", "--json"], &deps2).await;
    assert_eq!(code2, 0, "stderr={}", buf2.lock().unwrap().stderr);
    assert_eq!(mock_factory.create_count.load(Ordering::SeqCst), 2);
    assert_eq!(mock_factory.total_shutdowns(), 2);
    assert!(!missing_daemon.path().exists());

    // 3. `resolve_runtime` on `DaemonDriverFactory` delegates directly without touching daemon!
    let rt = wrapped
        .resolve_runtime(
            &sample_ctx(
                "ios",
                "11111111-2222-3333-4444-555555555555",
                "dev.deja.app",
            ),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(rt.as_deref(), Some("ios-27.2"));
    assert!(!missing_daemon.path().exists());

    // 4. `deja daemon start --foreground` unwraps `DaemonDriverFactory` without recursion!
    let fg_dir = ShortDaemonDir::new("fg-unwrap");
    let fg_paths = DaemonPaths::from_dir(fg_dir.path().to_path_buf()).unwrap();
    let fg_cancel = CancellationToken::new();
    let (sink3, _buf3) = OutputSink::captured();
    let deps3 = CliDeps {
        cwd: ws.path().to_path_buf(),
        env: BTreeMap::from([(
            "DEJA_DAEMON_DIR".to_string(),
            fg_dir.path().to_string_lossy().into_owned(),
        )]),
        home_dir: None,
        output: sink3,
        // Intentionally pass wrapped `DaemonDriverFactory` pointing at the SAME dir!
        driver_factory: Arc::new(DaemonDriverFactory::with_daemon_dir(
            Arc::clone(&mock_factory) as Arc<dyn DriverFactory>,
            fg_dir.path().to_path_buf(),
            false,
        )),
        doctor_probes: Arc::new(NoopDoctorProbes),
        cancel: fg_cancel.clone(),
        cancel_signal: Arc::new(AtomicU8::new(0)),
        net: None,
    };
    let fg_task = tokio::spawn(async move {
        run_cli_from_args(
            [
                "deja",
                "daemon",
                "start",
                "--foreground",
                "--idle-timeout",
                "30",
            ],
            &deps3,
        )
        .await
    });
    let wait_t0 = Instant::now();
    loop {
        if let Ok(c) = DaemonClient::connect(&fg_paths).await
            && c.ping(&CancellationToken::new()).await.is_ok()
        {
            break;
        }
        assert!(wait_t0.elapsed() < Duration::from_secs(3));
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let client_factory = DaemonDriverFactory::with_daemon_dir(
        Arc::clone(&mock_factory) as Arc<dyn DriverFactory>,
        fg_dir.path().to_path_buf(),
        false,
    );
    let leased = client_factory
        .create(
            &sample_ctx(
                "ios",
                "99999999-2222-3333-4444-555555555555",
                "dev.deja.app",
            ),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    leased
        .ensure_session(&CancellationToken::new())
        .await
        .unwrap();
    leased.shutdown().await.unwrap();
    fg_cancel.cancel();
    assert_eq!(fg_task.await.unwrap(), 0);
}

// ===========================================================================
// 8. Cancel-Safe Dropped Future (`CancelRpc`), Secret Isolation & Full RPC Surface
// ===========================================================================

#[tokio::test]
async fn dropped_hierarchy_future_sends_cancel_rpc_without_corrupting_framing_and_isolates_secrets()
{
    let dir = ShortDaemonDir::new("cancel-sec");
    let paths = DaemonPaths::from_dir(dir.path().to_path_buf()).unwrap();
    let rpc_entered = Arc::new(Notify::new());
    let rpc_entered_c = Arc::clone(&rpc_entered);

    let factory = DaemonMockFactory::new(Arc::new(move |_ctx, _| {
        let mut d = DaemonMockDriver::new("ios");
        d.hierarchy_entered = Some(Arc::clone(&rpc_entered_c));
        *d.crash_signal.lock().unwrap() = Some(DriverCrashSignal {
            source: CrashSignalSource::CrashReport,
            report_file: Some("app.ips".to_string()),
            process: Some("App".to_string()),
            detail: Some("EXC_CRASH".to_string()),
        });
        d
    }));
    let server = DaemonServer::bind(
        paths.clone(),
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        Duration::from_secs(60),
    )
    .unwrap();
    let srv_cancel = CancellationToken::new();
    let srv_handle = tokio::spawn(server.run(srv_cancel.clone()));

    let df = DaemonDriverFactory::with_daemon_dir(
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        dir.path().to_path_buf(),
        false,
    );
    let cancel = CancellationToken::new();

    // Inject forbidden API key & fixture secret into `ctx.env` to verify strict allowlist stripping!
    let mut ctx = sample_ctx(
        "ios",
        "cccccccc-1111-2222-3333-444444444444",
        "dev.deja.app",
    );
    ctx.env.insert(
        "OPENAI_API_KEY".to_string(),
        "test-openai-secret-val".to_string(),
    );
    ctx.env.insert(
        "FIXTURE_SECRET".to_string(),
        "super-secret-password".to_string(),
    );
    ctx.env.insert(
        "DEVELOPER_DIR".to_string(),
        "/Applications/Xcode.app/Contents/Developer".to_string(),
    );

    let driver = df.create(&ctx, &cancel).await.unwrap();
    let received_ctx = factory.received_contexts.lock().unwrap()[0].clone();
    assert!(!received_ctx.env.contains_key("OPENAI_API_KEY"));
    assert!(!received_ctx.env.contains_key("FIXTURE_SECRET"));
    assert_eq!(
        received_ctx.env.get("DEVELOPER_DIR").map(String::as_str),
        Some("/Applications/Xcode.app/Contents/Developer")
    );

    let mock_ref = factory.created_drivers.lock().unwrap()[0].clone();

    // 1. Drop an in-flight `hierarchy()` future via short timeout -> `CancelRpc` sent!
    mock_ref
        .block_hierarchy_until_cancel
        .store(true, Ordering::SeqCst);
    let timed = tokio::time::timeout(
        Duration::from_millis(40),
        driver.hierarchy(&ctx.app_id, false, None, &cancel),
    )
    .await;
    assert!(
        timed.is_err(),
        "expected timeout to drop in-flight hierarchy future"
    );

    // Wait briefly until server processes `CancelRpc`, then unblock subsequent calls.
    let wait_cancel = Instant::now();
    while !mock_ref.hierarchy_cancelled.load(Ordering::SeqCst) {
        assert!(
            wait_cancel.elapsed() < Duration::from_secs(2),
            "daemon did not cancel dropped RPC"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    mock_ref
        .block_hierarchy_until_cancel
        .store(false, Ordering::SeqCst);

    // Immediately issue a fresh `hierarchy()` + full `wait_local` + EVERY `PlatformDriver` RPC on
    // the SAME `DaemonDriver` to prove NDJSON framing stayed 100% intact!
    let h = driver
        .hierarchy(&ctx.app_id, false, None, &cancel)
        .await
        .unwrap();
    assert_eq!(h.nodes[0].label, "Continue");

    let wl_outcome = wait_local(
        driver.as_ref(),
        &WaitSelectorRequest::visible(
            &ctx.app_id,
            Selector::by_text("Continue"),
            Duration::from_millis(500),
        ),
        &cancel,
    )
    .await
    .unwrap();
    assert!(wl_outcome.matched);

    // 2. Client-side redactor secret isolation on `wait_for_selector`:
    let secret_pw = "MySecretFixturePass99";
    let provider_tok = format!("{}abcdefghijklmnopqrstuvwx1234", "sk-");
    *mock_ref.hierarchy_nodes.lock().unwrap() = vec![sample_node(
        "secret_field",
        &format!("Welcome {secret_pw} token={provider_tok}"),
    )];
    let redactor = create_redactor("/tmp/ws", None, &[secret_pw.to_string()]);
    let prov_redactor = provider_key_redactor([("OPENAI_API_KEY", provider_tok.as_str())]);
    let mut wait_req = WaitSelectorRequest::visible(
        &ctx.app_id,
        Selector::by_text("NonExistentButton"),
        Duration::ZERO,
    );
    wait_req.return_hierarchy = false;
    wait_req.redactor = Some(redactor);
    wait_req.provider_redactor = Some(prov_redactor);

    let wait_out = driver.wait_for_selector(&wait_req, &cancel).await.unwrap();
    assert!(!wait_out.matched);
    assert!(
        wait_out.hierarchy.is_none(),
        "must strip hierarchy when caller requested return_hierarchy = false"
    );
    let summary = wait_out.visible_context.format_summary();
    assert!(
        !summary.contains(secret_pw) && !summary.contains(&provider_tok),
        "client-side redactor must scrub VisibleContext without transmitting secrets: {summary}"
    );
    assert_ne!(wait_out.visible_context, VisibleContext::default());
    let server_wait = mock_ref.recorded_waits.lock().unwrap()[0].clone();
    assert!(
        !server_wait.had_redactor,
        "redactor must NEVER be sent over daemon IPC"
    );
    assert!(
        !server_wait.had_provider_redactor,
        "provider redactor must NEVER be sent over daemon IPC"
    );
    assert!(
        server_wait.return_hierarchy,
        "client must request hierarchy to recompute VisibleContext locally"
    );

    // 3. Exercise remaining `PlatformDriver` RPCs losslessly over IPC.
    driver.ensure_session(&cancel).await.unwrap();
    driver
        .launch_app(&ctx.app_id, &LaunchOptions::default(), &cancel)
        .await
        .unwrap();
    driver.stop_app(&ctx.app_id, &cancel).await.unwrap();
    driver.kill_app(&ctx.app_id, &cancel).await.unwrap();
    driver.clear_state(&ctx.app_id, &cancel).await.unwrap();
    driver.clear_keychain(&cancel).await.unwrap();
    assert_eq!(
        driver.last_viewport(&cancel).await.unwrap(),
        Some(UiSize::new(390.0, 844.0))
    );
    assert_eq!(
        driver.checkpoint_scope(&cancel).await.unwrap().as_deref(),
        Some("mock:scope")
    );
    driver
        .snapshot_app_state(&ctx.app_id, Path::new("/abs/ckpt"), &cancel)
        .await
        .unwrap();
    driver
        .restore_app_state(&ctx.app_id, Path::new("/abs/ckpt"), &cancel)
        .await
        .unwrap();
    assert!(matches!(
        driver
            .snapshot_app_state(&ctx.app_id, Path::new("rel/ckpt"), &cancel)
            .await,
        Err(DriverError::InvalidArgument(_))
    ));
    assert!(matches!(
        driver
            .restore_app_state(&ctx.app_id, Path::new("rel/ckpt"), &cancel)
            .await,
        Err(DriverError::InvalidArgument(_))
    ));
    {
        let ops = mock_ref.recorded_ops.lock().unwrap();
        assert!(ops.contains(&format!("snapshot_app_state:{}:/abs/ckpt", ctx.app_id)));
        assert!(ops.contains(&format!("restore_app_state:{}:/abs/ckpt", ctx.app_id)));
        assert!(
            !ops.iter().any(|o| o.contains("rel/ckpt")),
            "relative paths must be rejected before reaching the daemon driver"
        );
    }
    driver
        .open_link(
            Some(&ctx.app_id),
            "https://example.com",
            &OpenLinkOptions::default(),
            &cancel,
        )
        .await
        .unwrap();
    assert_eq!(
        driver.get_clipboard(&cancel).await.unwrap().as_deref(),
        Some("copied\ntext")
    );
    driver.set_clipboard("a b", &cancel).await.unwrap();
    driver
        .set_location(GeoPoint::new(1.5, -2.0).unwrap(), &cancel)
        .await
        .unwrap();
    driver
        .set_orientation(&ctx.app_id, DeviceOrientation::LandscapeLeft, &cancel)
        .await
        .unwrap();
    // The mock has no airplane mode: its refusal crosses the wire unchanged.
    assert!(matches!(
        driver.set_airplane_mode(Some(true), &cancel).await,
        Err(DriverError::Unsupported(UnsupportedCapability {
            capability: DriverCapability::AirplaneMode,
            ..
        }))
    ));
    {
        let ops = mock_ref.recorded_ops.lock().unwrap();
        for op in [
            "get_clipboard".to_string(),
            "set_clipboard:a b".to_string(),
            "set_location:1.5,-2".to_string(),
            format!("set_orientation:{}:LANDSCAPE_LEFT", ctx.app_id),
        ] {
            assert!(ops.contains(&op), "missing {op}");
        }
    }
    driver
        .add_media(&[PathBuf::from("/tmp/img.png")], &cancel)
        .await
        .unwrap();
    driver
        .tap_point(&ctx.app_id, UiPoint::new(10.0, 20.0), &cancel)
        .await
        .unwrap();
    driver
        .long_press_point(&ctx.app_id, UiPoint::new(10.0, 20.0), Some(500), &cancel)
        .await
        .unwrap();
    driver
        .double_tap_point(&ctx.app_id, UiPoint::new(10.0, 20.0), &cancel)
        .await
        .unwrap();
    driver
        .swipe(
            &SwipeParams {
                app_id: ctx.app_id.clone(),
                start: UiPoint::new(10.0, 200.0),
                end: UiPoint::new(10.0, 50.0),
                duration_ms: 250,
                hold_duration_ms: None,
            },
            &cancel,
        )
        .await
        .unwrap();
    driver
        .input_text(&ctx.app_id, "hello", &cancel)
        .await
        .unwrap();
    driver.erase_text(&ctx.app_id, 3, &cancel).await.unwrap();
    driver
        .press_key(&ctx.app_id, &KeyPress::single("Enter"), &cancel)
        .await
        .unwrap();
    driver.hide_keyboard(&ctx.app_id, &cancel).await.unwrap();
    driver.back(&ctx.app_id, &cancel).await.unwrap();

    let png = driver.take_screenshot(&ctx.app_id, &cancel).await.unwrap();
    assert_eq!(png, vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]);
    let trace_png = driver
        .take_trace_screenshot(&ctx.app_id, &cancel)
        .await
        .unwrap();
    assert_eq!(
        trace_png,
        vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]
    );

    let crash = driver
        .check_app_crash(&ctx.app_id, 1000, &cancel)
        .await
        .unwrap();
    assert_eq!(
        crash.as_ref().and_then(|c| c.report_file.as_deref()),
        Some("app.ips")
    );

    let act_out = driver
        .act_and_observe(
            &ActPayload {
                app_id: ctx.app_id.clone(),
                action: ActAction::Tap { x: 25.0, y: 35.0 },
                post_action_delay_ms: None,
                return_hierarchy: true,
                include_system_ui: false,
                known_hash: None,
            },
            &cancel,
        )
        .await
        .unwrap();
    assert!(act_out.action_ok);
    assert!(act_out.hierarchy.is_some());

    // Clean shutdown releases lease while keeping driver warm (`shutdown_count == 0`).
    driver.shutdown().await.unwrap();
    assert_eq!(mock_ref.shutdown_count.load(Ordering::SeqCst), 0);

    srv_cancel.cancel();
    srv_handle.await.unwrap();
    assert_eq!(mock_ref.shutdown_count.load(Ordering::SeqCst), 1);
}

// ===========================================================================
// 9. Codex Round 1 Regression Tests (Findings 1 through 10)
// ===========================================================================

#[tokio::test]
async fn regression_r1_f1_mcp_releases_daemon_lease_after_tool_call_while_staying_idle() {
    use deja_mcp::{McpBoxFuture, McpDriverContext, McpDriverFactory, McpServerConfig};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    struct TestMcpBridge {
        inner: Arc<dyn DriverFactory>,
        cancel: CancellationToken,
    }

    impl TestMcpBridge {
        fn to_ctx(ctx: &McpDriverContext) -> DriverContext {
            DriverContext {
                platform: ctx.platform.clone(),
                device: ctx.device.clone(),
                app_id: ctx.app_id.clone(),
                build_path: ctx.build_path.clone(),
                installed_app: false,
                expected_build_fingerprint: ctx.expected_build_fingerprint.clone(),
                workspace_root: ctx.workspace_root.clone(),
                disable_animations: ctx.disable_animations,
                crash_report_grace_ms: ctx.crash_report_grace_ms,
                crash_report_dir: ctx.crash_report_dir.clone(),
                deja_home: None,
                headless: ctx.headless,
                screen_size: ctx.screen_size.clone(),
                timeout_ms: ctx.timeout_ms,
                env: ctx.env.clone(),
                staged_build: None,
                resolved_runtime: ctx.resolved_runtime.clone(),
                remote: None,
            }
        }
    }

    impl McpDriverFactory for TestMcpBridge {
        fn resolve_runtime<'a>(
            &'a self,
            ctx: &'a McpDriverContext,
            cancel: &'a CancellationToken,
        ) -> McpBoxFuture<'a, Result<Option<String>, DriverError>> {
            let dc = Self::to_ctx(ctx);
            let inner = Arc::clone(&self.inner);
            Box::pin(async move {
                inner
                    .resolve_runtime(&dc, cancel)
                    .await
                    .map_err(|e| DriverError::InvalidArgument(e.to_string()))
            })
        }

        fn install_app<'a>(
            &'a self,
            ctx: &'a McpDriverContext,
            cancel: &'a CancellationToken,
        ) -> McpBoxFuture<'a, Result<(), DriverError>> {
            let dc = Self::to_ctx(ctx);
            let inner = Arc::clone(&self.inner);
            Box::pin(async move {
                inner
                    .install_app(&dc, cancel)
                    .await
                    .map_err(|e| DriverError::InvalidArgument(e.to_string()))
            })
        }

        fn create_driver<'a>(
            &'a self,
            ctx: &'a McpDriverContext,
        ) -> McpBoxFuture<'a, Result<Box<dyn PlatformDriver>, DriverError>> {
            let dc = Self::to_ctx(ctx);
            let inner = Arc::clone(&self.inner);
            let cancel = self.cancel.child_token();
            Box::pin(async move {
                inner
                    .create(&dc, &cancel)
                    .await
                    .map_err(|e| DriverError::InvalidArgument(e.to_string()))
            })
        }
    }

    let dir = ShortDaemonDir::new("r1-mcp");
    let paths = DaemonPaths::from_dir(dir.path().to_path_buf()).unwrap();
    let ws = ShortDaemonDir::new("r1-mcp-ws");
    fs::create_dir_all(ws.path()).unwrap();
    let build = ws.path().join("App.bin");
    fs::write(&build, b"v1").unwrap();

    let mock_factory = DaemonMockFactory::new(Arc::new(|_, _| DaemonMockDriver::new("ios")));
    let server = DaemonServer::bind(
        paths.clone(),
        Arc::clone(&mock_factory) as Arc<dyn DriverFactory>,
        Duration::from_secs(60),
    )
    .unwrap();
    let srv_cancel = CancellationToken::new();
    let srv_handle = tokio::spawn(server.run(srv_cancel.clone()));

    let daemon_factory: Arc<dyn DriverFactory> = Arc::new(DaemonDriverFactory::with_daemon_dir(
        Arc::clone(&mock_factory) as Arc<dyn DriverFactory>,
        dir.path().to_path_buf(),
        false,
    ));

    let mcp_cancel = CancellationToken::new();
    let (mut client_to_srv, srv_stdin) = tokio::io::duplex(64 * 1024);
    let (srv_stdout, client_from_srv) = tokio::io::duplex(64 * 1024);
    let mut client_reader = BufReader::new(client_from_srv);

    let mcp_cfg = McpServerConfig {
        workspace_root: ws.path().to_path_buf(),
        canonical_workspace_root: fs::canonicalize(ws.path()).unwrap(),
        home_dir: None,
        store_id: None,
        platform: "ios".to_string(),
        app_id: "dev.deja.app".to_string(),
        adapter: Some("maestro-ios/v1".to_string()),
        browser: None,
        build_path: Some(build.clone()),
        device: Some("11111111-2222-3333-4444-555555555555".to_string()),
        manifest_path: None,
        flows_dir: None,
        timeout_ms: 30_000,
        verification_timeout_ms: 30_000,
        retries: 0,
        crash_report_grace_ms: 0,
        crash_report_dir: None,
        disable_animations: true,
        stale_build: None,
        action_fail_fast_min_wait_ms: None,
        env: BTreeMap::new(),
        process_env: BTreeMap::from([("PATH".to_string(), "/usr/bin:/bin".to_string())]),
        forbidden_values: Vec::new(),
        mcp_explore: false,
        explore_backend_available: false,
        headless: None,
        screen_size: None,
        script_http: Arc::new(deja_flow::NoScriptHttp),
        commands: Arc::new(deja_mcp::NoCommandRunner),
    };

    let bridge: Arc<dyn McpDriverFactory> = Arc::new(TestMcpBridge {
        inner: Arc::clone(&daemon_factory),
        cancel: mcp_cancel.clone(),
    });
    let mcp_task = tokio::spawn(deja_mcp::serve(
        srv_stdin,
        srv_stdout,
        mcp_cfg,
        bridge,
        mcp_cancel.clone(),
    ));

    // Initialize MCP and run `deja_exec_batch`.
    client_to_srv
        .write_all(
            format!(
                "{}\n{}\n{}\n",
                json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}),
                json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
                json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"deja_exec_batch","arguments":{"steps":[{"launchApp":"dev.deja.app"},{"assertVisible":"Continue"}]}}})
            )
            .as_bytes(),
        )
        .await
        .unwrap();

    let mut line = String::new();
    client_reader.read_line(&mut line).await.unwrap(); // init response
    line.clear();
    client_reader.read_line(&mut line).await.unwrap(); // deja_exec_batch response
    let batch_resp: Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(batch_resp["result"]["isError"], false);

    // Keep MCP server OPEN & IDLE! Daemon MUST show `activeLeases == 0` and warm pooled driver!
    let status_client = DaemonClient::connect(&paths).await.unwrap();
    let status = status_client
        .status(&CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(
        status.active_leases, 0,
        "idle MCP server must release daemon lease immediately after tool call"
    );
    assert_eq!(status.pooled_sessions, 1);
    assert_eq!(status.sessions[0].attach_count, Some(1));
    assert!(!status.sessions[0].leased);

    // A separate CLI client (`deja run`) IMMEDIATELY acquires the SAME warm driver without blocking!
    let cli_ctx = sample_ctx(
        "ios",
        "11111111-2222-3333-4444-555555555555",
        "dev.deja.app",
    );
    let cli_driver = tokio::time::timeout(
        Duration::from_secs(2),
        daemon_factory.create(&cli_ctx, &CancellationToken::new()),
    )
    .await
    .expect("parallel CLI client must not block behind idle MCP server")
    .unwrap();
    cli_driver
        .ensure_session(&CancellationToken::new())
        .await
        .unwrap();
    cli_driver.shutdown().await.unwrap();

    let status2 = status_client
        .status(&CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(status2.sessions[0].attach_count, Some(1));
    assert_eq!(status2.sessions[0].lease_count, 2);
    assert_eq!(mock_factory.create_count.load(Ordering::SeqCst), 1);

    drop(client_to_srv);
    mcp_cancel.cancel();
    let _ = mcp_task.await;
    srv_cancel.cancel();
    srv_handle.await.unwrap();
}

#[tokio::test]
async fn regression_r1_f2_f3_uncooperative_lock_holder_refuses_unverified_sigterm_and_exits_failure()
 {
    let dir = ShortDaemonDir::new("r1-stop-fail");
    let paths = DaemonPaths::from_dir(dir.path().to_path_buf()).unwrap();

    // Hold `daemon.lock` in-process (the test binary itself is NOT `deja daemon --foreground`!)
    // and write `daemon.json` with a forged/mismatched `procStartTime`.
    let _held_lock = acquire_daemon_lock(&paths).unwrap().expect("acquire lock");
    let forged_meta = DaemonMetadata {
        version: "0.1.0".to_string(),
        pid: std::process::id(),
        uid: current_uid().unwrap(),
        socket_path: paths.socket.to_string_lossy().into_owned(),
        started_at: "2026-01-01T00:00:00Z".to_string(),
        idle_timeout_secs: 300,
        proc_start_time: Some("Mon Jan 01 00:00:00 1990".to_string()),
        build_id: None,
    };
    write_daemon_metadata(&paths, &forged_meta).unwrap();

    let (sink, buf) = OutputSink::captured();
    let deps = CliDeps {
        cwd: std::env::current_dir().unwrap(),
        env: BTreeMap::from([(
            "DEJA_DAEMON_DIR".to_string(),
            dir.path().to_string_lossy().into_owned(),
        )]),
        home_dir: None,
        output: sink,
        driver_factory: Arc::new(RealDriverFactory),
        doctor_probes: Arc::new(NoopDoctorProbes),
        cancel: CancellationToken::new(),
        cancel_signal: Arc::new(AtomicU8::new(0)),
        net: None,
    };

    // Must NOT send SIGTERM to our own test process, and MUST exit 1 with `stopped: false`!
    let code = run_stop_with_timeouts(
        true,
        &deps,
        Duration::from_millis(80),
        Duration::from_millis(80),
        Duration::from_millis(80),
    )
    .await;
    assert_eq!(code, 1, "unconfirmed daemon stop must exit non-zero");
    let out: Value = serde_json::from_str(&buf.lock().unwrap().stdout).unwrap();
    assert_eq!(out["stopped"], false);
    assert_eq!(out["error"]["code"], "DAEMON_STOP_FAILED");
    assert!(
        out["error"]["message"]
            .as_str()
            .unwrap()
            .contains("refused"),
        "expected process-identity verification refusal, got: {out}"
    );
}

#[tokio::test]
async fn regression_r1_f4_concurrent_starters_wait_for_lock_winner_to_publish_socket() {
    let dir = ShortDaemonDir::new("r1-race");
    let paths = DaemonPaths::from_dir(dir.path().to_path_buf()).unwrap();
    let exe = PathBuf::from(env!("CARGO_BIN_EXE_deja"));
    let env = BTreeMap::from([(
        "DEJA_DAEMON_DIR".to_string(),
        dir.path().to_string_lossy().into_owned(),
    )]);

    // Part A: Simulate a winner holding `daemon.lock` for 150ms BEFORE starting the real daemon
    // while another caller runs `ensure_background_daemon_started_with_exe`: the caller's spawned
    // child loses `daemon.lock` and exits immediately, yet the caller MUST keep polling while
    // `daemon.lock` is held and connect cleanly once the winner publishes `deja.sock`!
    let pre_lock = acquire_daemon_lock(&paths).unwrap().expect("pre-lock");
    let paths_winner = paths.clone();
    let srv_cancel = CancellationToken::new();
    let srv_cancel_c = srv_cancel.clone();
    // Hashed now: once the lock is free, the caller's respawned child could take it.
    let build_id = build_id_for_exe(&exe);
    let winner_task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(180)).await;
        drop(pre_lock);
        let mock = DaemonMockFactory::new(Arc::new(|_, _| DaemonMockDriver::new("ios")));
        let server = DaemonServer::bind_with_build_id(
            paths_winner,
            mock as Arc<dyn DriverFactory>,
            Duration::from_secs(60),
            build_id,
        )
        .unwrap();
        server.run(srv_cancel_c).await;
    });

    let info = ensure_background_daemon_started_with_exe(
        &paths,
        &env,
        60,
        &exe,
        Duration::from_secs(5),
        &CancellationToken::new(),
    )
    .await
    .expect("starter must wait while another winner holds daemon.lock");
    assert_eq!(info.pid, std::process::id());
    assert!(info.already_running);

    srv_cancel.cancel();
    winner_task.await.unwrap();

    // Part B: Two real concurrent callers racing against an empty `DEJA_DAEMON_DIR` both succeed!
    let dir2 = ShortDaemonDir::new("r1-race2");
    let paths2 = DaemonPaths::from_dir(dir2.path().to_path_buf()).unwrap();
    let env2 = BTreeMap::from([(
        "DEJA_DAEMON_DIR".to_string(),
        dir2.path().to_string_lossy().into_owned(),
    )]);
    let c = CancellationToken::new();
    let (r1, r2) = tokio::join!(
        ensure_background_daemon_started_with_exe(
            &paths2,
            &env2,
            60,
            &exe,
            Duration::from_secs(5),
            &c
        ),
        ensure_background_daemon_started_with_exe(
            &paths2,
            &env2,
            60,
            &exe,
            Duration::from_secs(5),
            &c
        ),
    );
    let i1 = r1.expect("concurrent starter 1 must succeed");
    let i2 = r2.expect("concurrent starter 2 must succeed");
    assert_eq!(i1.pid, i2.pid);

    // Verify `daemon.json` carries `procStartTime`.
    let meta = read_daemon_metadata(&paths2).unwrap();
    assert!(
        meta.proc_start_time
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty()),
        "daemon.json must record procStartTime"
    );

    let stop = deja_bin_with_daemon(dir2.path())
        .args(["daemon", "stop", "--json"])
        .output()
        .unwrap();
    assert_eq!(stop.status.code(), Some(0));
}

#[tokio::test]
async fn regression_r1_f8_web_runtime_upgrade_invalidates_and_evicts_stale_warm_browser() {
    let dir = ShortDaemonDir::new("r1-web-upg");
    let paths = DaemonPaths::from_dir(dir.path().to_path_buf()).unwrap();
    let factory = DaemonMockFactory::new(Arc::new(|_, _| DaemonMockDriver::new("web")));
    let server = DaemonServer::bind(
        paths.clone(),
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        Duration::from_secs(60),
    )
    .unwrap();
    let srv_cancel = CancellationToken::new();
    let srv_handle = tokio::spawn(server.run(srv_cancel.clone()));

    let df = DaemonDriverFactory::with_daemon_dir(
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        dir.path().to_path_buf(),
        false,
    );
    let cancel = CancellationToken::new();

    // Run #1 with Chromium 158.
    let mut ctx_v1 = sample_ctx("web", "chromium", "http://127.0.0.1:4174");
    ctx_v1.resolved_runtime = Some("chromium-158.0.0.1@1280x720".to_string());
    let d1 = df.create(&ctx_v1, &cancel).await.unwrap();
    d1.ensure_session(&cancel).await.unwrap();
    d1.shutdown().await.unwrap();
    assert_eq!(factory.create_count.load(Ordering::SeqCst), 1);

    // Run #2 with SAME Chromium 158 -> warm hit!
    let d2 = df.create(&ctx_v1, &cancel).await.unwrap();
    d2.ensure_session(&cancel).await.unwrap();
    d2.shutdown().await.unwrap();
    assert_eq!(factory.create_count.load(Ordering::SeqCst), 1);
    assert_eq!(factory.total_shutdowns(), 0);

    // Run #3 after in-place Chromium upgrade to 159 -> MUST evict v158 & spawn fresh v159!
    let mut ctx_v2 = ctx_v1.clone();
    ctx_v2.resolved_runtime = Some("chromium-159.0.0.2@1280x720".to_string());
    let d3 = df.create(&ctx_v2, &cancel).await.unwrap();
    d3.ensure_session(&cancel).await.unwrap();
    d3.shutdown().await.unwrap();

    assert_eq!(factory.create_count.load(Ordering::SeqCst), 2);
    assert_eq!(
        factory.created_drivers.lock().unwrap()[0]
            .shutdown_count
            .load(Ordering::SeqCst),
        1,
        "stale Chromium v158 warm driver must be shut down on runtime upgrade"
    );
    let status = DaemonClient::connect(&paths)
        .await
        .unwrap()
        .status(&cancel)
        .await
        .unwrap();
    assert_eq!(
        status.pooled_sessions, 1,
        "upgraded browser must replace stale slot rather than leaking an extra pooled session"
    );

    srv_cancel.cancel();
    srv_handle.await.unwrap();
}

#[test]
fn regression_r1_f9_daemon_uses_stable_owned_tmpdir_and_survives_caller_tmpdir_deletion() {
    let dir = ShortDaemonDir::new("r1-tmp");
    let ephemeral_tmp = ShortDaemonDir::new("r1-ephem");
    fs::create_dir_all(ephemeral_tmp.path()).unwrap();

    // Client 1 starts daemon with a short-lived ephemeral `TMPDIR`.
    let start = deja_bin_with_daemon(dir.path())
        .env("TMPDIR", ephemeral_tmp.path())
        .args(["daemon", "start", "--idle-timeout", "60", "--json"])
        .output()
        .unwrap();
    assert_eq!(start.status.code(), Some(0));

    // The daemon's `TMPDIR` is its own private `0o700` daemon directory (no `tmp/` subdirectory,
    // which keeps Chromium's singleton socket path short).
    let dir_meta = fs::symlink_metadata(dir.path()).expect("daemon dir must exist");
    assert!(dir_meta.is_dir() && !dir_meta.file_type().is_symlink());
    assert_eq!(dir_meta.permissions().mode() & 0o777, 0o700);
    assert!(!dir.path().join("tmp").exists());

    // Delete Client 1's ephemeral `TMPDIR` completely.
    fs::remove_dir_all(ephemeral_tmp.path()).unwrap();
    assert!(!ephemeral_tmp.path().exists());

    // Client 2 queries daemon status cleanly after the starter's `TMPDIR` is gone.
    let status = deja_bin_with_daemon(dir.path())
        .args(["daemon", "status", "--json"])
        .output()
        .unwrap();
    assert_eq!(status.status.code(), Some(0));
    let status_json: Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status_json["running"], true);

    // `deja daemon stop` still succeeds; nothing outside the daemon's own files is removed.
    let stop = deja_bin_with_daemon(dir.path())
        .args(["daemon", "stop", "--json"])
        .output()
        .unwrap();
    assert_eq!(stop.status.code(), Some(0));
    assert!(dir.path().is_dir());
}

#[tokio::test]
async fn regression_deja78_auto_start_respawns_after_old_daemon_releases_lock_mid_startup() {
    // An old daemon draining after `daemon stop` / idle TTL has already unlinked `deja.sock` but
    // still holds `daemon.lock`. A starter racing it must not fail once that lock is released
    // without a server: its own child exited only because the lock was held, so it respawns.
    let dir = ShortDaemonDir::new("d78-drain");
    let paths = DaemonPaths::from_dir(dir.path().to_path_buf()).unwrap();
    let exe = PathBuf::from(env!("CARGO_BIN_EXE_deja"));
    let env = BTreeMap::from([(
        "DEJA_DAEMON_DIR".to_string(),
        dir.path().to_string_lossy().into_owned(),
    )]);

    let draining_lock = acquire_daemon_lock(&paths).unwrap().expect("draining lock");
    let release = tokio::spawn(async move {
        // Long enough for the starter's own child to start, see the held lock and exit.
        tokio::time::sleep(Duration::from_millis(1_500)).await;
        drop(draining_lock);
    });

    let info = ensure_background_daemon_started_with_exe(
        &paths,
        &env,
        60,
        &exe,
        Duration::from_secs(5),
        &CancellationToken::new(),
    )
    .await
    .expect("starter must respawn once the draining daemon releases daemon.lock");
    release.await.unwrap();
    assert_ne!(info.pid, std::process::id());

    let client = DaemonClient::connect(&paths).await.unwrap();
    client
        .shutdown_daemon(&CancellationToken::new())
        .await
        .unwrap();
    assert_lock_released(&paths).await;
}

#[tokio::test]
async fn regression_r2_f5_daemon_binds_when_published_socket_path_is_at_the_limit() {
    // Path validation accepts `deja.sock` up to 103 bytes, so the temporary bind name must not be
    // longer than `deja.sock`, or startup fails for an accepted directory.
    let base = ShortDaemonDir::new("r2-len");
    let suffix = "/deja.sock";
    let base_len = base.path().as_os_str().len();
    let pad = 103 - suffix.len() - base_len - 1;
    let long_dir = base.path().join("p".repeat(pad));
    let paths = DaemonPaths::from_dir(long_dir.clone()).unwrap();
    assert_eq!(paths.socket.as_os_str().len(), 103);
    std::fs::create_dir_all(base.path()).unwrap();
    std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o700)).unwrap();

    let mock = DaemonMockFactory::new(Arc::new(|_, _| DaemonMockDriver::new("ios")));
    let server = DaemonServer::bind(
        paths.clone(),
        mock as Arc<dyn DriverFactory>,
        Duration::from_secs(60),
    )
    .expect("daemon must bind when the published socket path is within the limit");
    let cancel = CancellationToken::new();
    let cancel_c = cancel.clone();
    let srv = tokio::spawn(async move { server.run(cancel_c).await });
    let client = DaemonClient::connect(&paths).await.unwrap();
    client.ping(&CancellationToken::new()).await.unwrap();
    cancel.cancel();
    srv.await.unwrap();
}

#[test]
fn regression_r3_f1_daemon_stop_never_deletes_preexisting_tmp_contents() {
    // A private daemon directory may already contain a `tmp/` subdirectory with the user's files.
    // The daemon uses its own directory as `TMPDIR` and never deletes recursively, so start/stop
    // must leave everything that predates it in place.
    let dir = ShortDaemonDir::new("r3-tmp");
    let tmp = dir.path().join("tmp");
    fs::create_dir_all(&tmp).unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o700)).unwrap();
    let keep = tmp.join("preexisting.txt");
    fs::write(&keep, b"user data").unwrap();

    let start = deja_bin_with_daemon(dir.path())
        .args(["daemon", "start"])
        .output()
        .unwrap();
    assert!(start.status.success(), "start failed: {start:?}");
    let stop = deja_bin_with_daemon(dir.path())
        .args(["daemon", "stop"])
        .output()
        .unwrap();
    assert!(stop.status.success(), "stop failed: {stop:?}");

    assert_eq!(fs::read(&keep).unwrap(), b"user data");
    let leftovers: Vec<_> = fs::read_dir(&tmp)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.file_name())
        .collect();
    assert_eq!(leftovers, vec![std::ffi::OsString::from("preexisting.txt")]);
}

#[tokio::test]
async fn deja89_release_idle_device_frees_only_unleased_slots() {
    // A `--no-daemon` run that finds the simulator held by an idle pooled driver asks the daemon
    // to release it; a device that is mid-lease must never be torn down.
    let dir = ShortDaemonDir::new("d89-rel");
    let paths = DaemonPaths::from_dir(dir.path().to_path_buf()).unwrap();
    let factory = DaemonMockFactory::new(Arc::new(|_, _| DaemonMockDriver::new("ios")));
    let server = DaemonServer::bind(
        paths.clone(),
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        Duration::from_secs(60),
    )
    .unwrap();
    let srv_cancel = CancellationToken::new();
    let srv_handle = tokio::spawn(server.run(srv_cancel.clone()));
    let df = DaemonDriverFactory::with_daemon_dir(
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        dir.path().to_path_buf(),
        false,
    );
    let cancel = CancellationToken::new();
    let device = "cccccccc-1111-2222-3333-444444444444";
    let ctx = sample_ctx("ios", device, "dev.deja.app");
    let control = DaemonClient::connect(&paths).await.unwrap();

    // Nothing pooled yet.
    assert_eq!(
        control
            .release_idle_device("ios", device, &cancel)
            .await
            .unwrap(),
        ReleaseIdleOutcome::NotPooled
    );

    // Leased: refused without touching the driver.
    let driver = df.create(&ctx, &cancel).await.unwrap();
    driver.ensure_session(&cancel).await.unwrap();
    assert_eq!(
        control
            .release_idle_device("ios", &device.to_ascii_uppercase(), &cancel)
            .await
            .unwrap(),
        ReleaseIdleOutcome::Busy
    );
    assert_eq!(factory.total_shutdowns(), 0);

    // Idle after a clean lease release: shut down, and the next lease cold-creates a new driver.
    driver.shutdown().await.unwrap();
    assert_eq!(
        control
            .release_idle_device("ios", device, &cancel)
            .await
            .unwrap(),
        ReleaseIdleOutcome::Released
    );
    assert_eq!(factory.total_shutdowns(), 1);
    let status = control.status(&cancel).await.unwrap();
    assert_eq!(status.pooled_sessions, 0);

    let again = df.create(&ctx, &cancel).await.unwrap();
    again.ensure_session(&cancel).await.unwrap();
    assert_eq!(factory.create_count.load(Ordering::SeqCst), 2);
    again.shutdown().await.unwrap();

    srv_cancel.cancel();
    srv_handle.await.unwrap();
}

#[tokio::test]
async fn deja120_release_idle_device_frees_an_idle_android_device() {
    let factory = DaemonMockFactory::new(Arc::new(|_, _| DaemonMockDriver::new("android")));
    let pool = DriverPool::new(Arc::clone(&factory) as Arc<dyn DriverFactory>);
    let cancel = CancellationToken::new();
    let (used, other) = ("emulator-5554", "emulator-5556");
    let lease = pool
        .acquire_lease(&sample_ctx("android", used, "dev.deja.app"), &cancel)
        .await
        .unwrap();
    let release = async |device| pool.release_idle_device("android", device).await;

    assert_eq!(release(used).await, ReleaseIdleOutcome::Busy);
    assert_eq!(factory.total_shutdowns(), 0);
    lease.release_clean().await;
    assert_eq!(release(other).await, ReleaseIdleOutcome::NotPooled);
    assert_eq!(factory.total_shutdowns(), 0);
    assert_eq!(release(used).await, ReleaseIdleOutcome::Released);
    assert_eq!(factory.total_shutdowns(), 1);
    assert_eq!(release(used).await, ReleaseIdleOutcome::NotPooled);
}

/// Two ADB servers each have an `emulator-5554`. Releasing one never touches the other.
#[tokio::test]
async fn regression_deja120_r1_release_only_affects_the_emulator_of_that_adb_server() {
    let factory = DaemonMockFactory::new(Arc::new(|_, _| DaemonMockDriver::new("android")));
    let pool = DriverPool::new(Arc::clone(&factory) as Arc<dyn DriverFactory>);
    let cancel = CancellationToken::new();
    let serial = "emulator-5554";
    let default_server = sample_ctx("android", serial, "dev.deja.app");
    let mut other_server = default_server.clone();
    other_server
        .env
        .insert("ANDROID_ADB_SERVER_PORT".to_string(), "5038".to_string());
    let release = async |ctx: &DriverContext| {
        let key = deja_driver_android::resolve_device_lock_key(serial, &ctx.env, &cancel).await;
        pool.release_idle_device("android", &key.unwrap()).await
    };

    let lease = pool.acquire_lease(&other_server, &cancel).await.unwrap();
    lease.release_clean().await;
    assert_eq!(
        release(&default_server).await,
        ReleaseIdleOutcome::NotPooled
    );
    assert_eq!(factory.total_shutdowns(), 0);

    // The daemon can use both at once.
    let lease = pool.acquire_lease(&default_server, &cancel).await.unwrap();
    assert_eq!(factory.total_shutdowns(), 0);
    assert_eq!(release(&other_server).await, ReleaseIdleOutcome::Released);
    assert_eq!(release(&default_server).await, ReleaseIdleOutcome::Busy);
    assert_eq!(factory.total_shutdowns(), 1);
    lease.release_clean().await;
}

#[tokio::test]
async fn deja89_r1_busy_release_leaves_every_matching_slot_intact() {
    // Two Web configurations share device `chromium` but use separate slots. Releases need one slot
    // per device, so Web always reports Busy and no driver is ever shut down.
    let dir = ShortDaemonDir::new("d89-busy");
    let paths = DaemonPaths::from_dir(dir.path().to_path_buf()).unwrap();
    let factory = DaemonMockFactory::new(Arc::new(|_, _| DaemonMockDriver::new("web")));
    let server = DaemonServer::bind(
        paths.clone(),
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        Duration::from_secs(60),
    )
    .unwrap();
    let srv_cancel = CancellationToken::new();
    let srv_handle = tokio::spawn(server.run(srv_cancel.clone()));
    let df = DaemonDriverFactory::with_daemon_dir(
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        dir.path().to_path_buf(),
        false,
    );
    let cancel = CancellationToken::new();
    let ctx_a = sample_ctx("web", "chromium", "http://127.0.0.1:4174");
    let mut ctx_b = ctx_a.clone();
    ctx_b.screen_size = Some(json!("390x844"));

    let idle = df.create(&ctx_a, &cancel).await.unwrap();
    idle.ensure_session(&cancel).await.unwrap();
    idle.shutdown().await.unwrap();
    let leased = df.create(&ctx_b, &cancel).await.unwrap();
    leased.ensure_session(&cancel).await.unwrap();

    let control = DaemonClient::connect(&paths).await.unwrap();
    assert_eq!(
        control
            .release_idle_device("web", "chromium", &cancel)
            .await
            .unwrap(),
        ReleaseIdleOutcome::Busy
    );
    assert_eq!(factory.total_shutdowns(), 0, "Busy must change nothing");
    assert_eq!(control.status(&cancel).await.unwrap().pooled_sessions, 2);

    // Swap which slot is leased so the idle one sorts both before and after the leased one.
    leased.shutdown().await.unwrap();
    let leased_a = df.create(&ctx_a, &cancel).await.unwrap();
    leased_a.ensure_session(&cancel).await.unwrap();
    assert_eq!(
        control
            .release_idle_device("web", "chromium", &cancel)
            .await
            .unwrap(),
        ReleaseIdleOutcome::Busy
    );
    assert_eq!(factory.total_shutdowns(), 0, "Busy must change nothing");
    assert_eq!(control.status(&cancel).await.unwrap().pooled_sessions, 2);

    leased_a.shutdown().await.unwrap();
    srv_cancel.cancel();
    srv_handle.await.unwrap();
}

#[tokio::test]
async fn deja89_r1_daemon_shutdown_waits_for_in_flight_release_teardown() {
    // A slow release teardown (longer than shutdown's 5s slot wait plus its 1s handler grace)
    // must still finish before the daemon reports stopped and releases its lock.
    let dir = ShortDaemonDir::new("d89-slow");
    let paths = DaemonPaths::from_dir(dir.path().to_path_buf()).unwrap();
    let factory = DaemonMockFactory::new(Arc::new(|_, _| DaemonMockDriver::new("ios")));
    let server = DaemonServer::bind(
        paths.clone(),
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        Duration::from_secs(60),
    )
    .unwrap();
    let srv_handle = tokio::spawn(server.run(CancellationToken::new()));
    let df = DaemonDriverFactory::with_daemon_dir(
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        dir.path().to_path_buf(),
        false,
    );
    let cancel = CancellationToken::new();
    let device = "dddddddd-1111-2222-3333-444444444444";
    let ctx = sample_ctx("ios", device, "dev.deja.app");
    let driver = df.create(&ctx, &cancel).await.unwrap();
    driver.ensure_session(&cancel).await.unwrap();
    driver.shutdown().await.unwrap();
    let pooled = factory.created_drivers.lock().unwrap()[0].clone();
    pooled.shutdown_delay_ms.store(6_500, Ordering::SeqCst);

    let paths_r = paths.clone();
    let release = tokio::spawn(async move {
        let c = DaemonClient::connect(&paths_r).await.unwrap();
        c.release_idle_device("ios", device, &CancellationToken::new())
            .await
    });
    // Let the release start its teardown, then stop the daemon.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let stopper = DaemonClient::connect(&paths).await.unwrap();
    let _ = stopper.shutdown_daemon(&CancellationToken::new()).await;
    tokio::time::timeout(Duration::from_secs(20), srv_handle)
        .await
        .expect("daemon did not stop")
        .unwrap();
    assert_eq!(
        pooled.shutdown_completed.load(Ordering::SeqCst),
        1,
        "the released driver must finish its teardown before the daemon stops"
    );
    let _ = release.await;
}

#[tokio::test]
async fn deja89_r3_idle_ttl_waits_for_in_flight_release() {
    // A release accepted just before the idle deadline must keep the daemon (and any other warm
    // devices) alive until its teardown finishes.
    let dir = ShortDaemonDir::new("d89-ttl");
    let paths = DaemonPaths::from_dir(dir.path().to_path_buf()).unwrap();
    let factory = DaemonMockFactory::new(Arc::new(|_, _| DaemonMockDriver::new("ios")));
    let server = DaemonServer::bind(
        paths.clone(),
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        Duration::from_millis(400),
    )
    .unwrap();
    let srv_handle = tokio::spawn(server.run(CancellationToken::new()));
    let df = DaemonDriverFactory::with_daemon_dir(
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        dir.path().to_path_buf(),
        false,
    );
    let cancel = CancellationToken::new();
    let device = "eeeeeeee-1111-2222-3333-444444444444";
    let ctx = sample_ctx("ios", device, "dev.deja.app");
    let d = df.create(&ctx, &cancel).await.unwrap();
    d.ensure_session(&cancel).await.unwrap();
    d.shutdown().await.unwrap();
    let pooled = factory.created_drivers.lock().unwrap()[0].clone();
    pooled.shutdown_delay_ms.store(1_500, Ordering::SeqCst);

    let control = DaemonClient::connect(&paths).await.unwrap();
    let release = tokio::spawn(async move {
        control
            .release_idle_device("ios", device, &CancellationToken::new())
            .await
    });
    // Well past the 400ms idle TTL, the release is still tearing down: the daemon must be up.
    tokio::time::sleep(Duration::from_millis(900)).await;
    assert_eq!(pooled.shutdown_completed.load(Ordering::SeqCst), 0);
    // Idle shutdown would unlink the socket and stop every other warm device at this point.
    let probe = DaemonClient::connect(&paths)
        .await
        .expect("idle TTL must not start shutdown during a release");
    let status = probe.status(&CancellationToken::new()).await.unwrap();
    assert!(status.running);

    assert_eq!(
        release.await.unwrap().unwrap(),
        ReleaseIdleOutcome::Released
    );
    assert_eq!(pooled.shutdown_completed.load(Ordering::SeqCst), 1);
    tokio::time::timeout(Duration::from_secs(5), srv_handle)
        .await
        .expect("idle TTL must fire once the release is done")
        .unwrap();
}

#[tokio::test]
async fn deja89_r3_cancelled_control_request_closes_the_connection() {
    // After a cancelled release, its late reply must never be read as the answer to a later
    // request on the same connection.
    let dir = ShortDaemonDir::new("d89-cxl");
    let paths = DaemonPaths::from_dir(dir.path().to_path_buf()).unwrap();
    let factory = DaemonMockFactory::new(Arc::new(|_, _| DaemonMockDriver::new("ios")));
    let server = DaemonServer::bind(
        paths.clone(),
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        Duration::from_secs(60),
    )
    .unwrap();
    let srv_cancel = CancellationToken::new();
    let srv_handle = tokio::spawn(server.run(srv_cancel.clone()));
    let df = DaemonDriverFactory::with_daemon_dir(
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        dir.path().to_path_buf(),
        false,
    );
    let cancel = CancellationToken::new();
    let device = "ffffffff-1111-2222-3333-444444444444";
    let ctx = sample_ctx("ios", device, "dev.deja.app");
    let d = df.create(&ctx, &cancel).await.unwrap();
    d.ensure_session(&cancel).await.unwrap();
    d.shutdown().await.unwrap();
    factory.created_drivers.lock().unwrap()[0]
        .shutdown_delay_ms
        .store(800, Ordering::SeqCst);

    let control = DaemonClient::connect(&paths).await.unwrap();
    let release_cancel = CancellationToken::new();
    let rc = release_cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        rc.cancel();
    });
    let res = control
        .release_idle_device("ios", device, &release_cancel)
        .await;
    assert!(matches!(res, Err(DriverError::Cancelled)), "{res:?}");
    // Wait past the teardown so the stale reply would have arrived.
    tokio::time::sleep(Duration::from_millis(1_000)).await;
    let status = control.status(&CancellationToken::new()).await;
    assert!(
        matches!(status, Err(DriverError::SessionClosed(_))),
        "a cancelled control request must close the connection, got {status:?}"
    );

    srv_cancel.cancel();
    srv_handle.await.unwrap();
}

// ===========================================================================
// DEJA-83 / DEJA-99: diagnostics keep their meaning across daemon IPC
// ===========================================================================

#[tokio::test]
async fn deja83_daemon_client_ranks_similar_ids_first_when_rebuilding_visible_context() {
    let dir = ShortDaemonDir::new("d83-rank");
    let paths = DaemonPaths::from_dir(dir.path().to_path_buf()).unwrap();
    let secret = "TabSecret4242";

    // 56 feed rows, then a bottom tab bar in document order: 60 nodes.
    let mut nodes: Vec<UiNode> = (0..56)
        .map(|i| sample_node(&format!("post.{i}"), &format!("Post {i}")))
        .collect();
    for name in ["home", "search", "inbox", "profile"] {
        nodes.push(sample_node(&format!("tab.{name}"), ""));
    }
    nodes[59].label = format!("Hi {secret}");
    nodes[59].title = String::new();
    for (i, node) in nodes.iter_mut().enumerate() {
        node.index = i;
    }
    let factory = DaemonMockFactory::new(Arc::new(move |_, _| {
        let d = DaemonMockDriver::new("ios");
        *d.hierarchy_nodes.lock().unwrap() = nodes.clone();
        d
    }));
    let server = DaemonServer::bind(
        paths,
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        Duration::from_secs(60),
    )
    .unwrap();
    let srv_cancel = CancellationToken::new();
    let srv_handle = tokio::spawn(server.run(srv_cancel.clone()));
    let df = DaemonDriverFactory::with_daemon_dir(
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        dir.path().to_path_buf(),
        false,
    );
    let cancel = CancellationToken::new();
    let ctx = sample_ctx(
        "ios",
        "83838383-1111-2222-3333-444444444444",
        "dev.deja.app",
    );
    let driver = df.create(&ctx, &cancel).await.unwrap();

    let mut req =
        WaitSelectorRequest::visible(&ctx.app_id, Selector::by_id("tab.feed"), Duration::ZERO);
    // A redactor makes the client rebuild the context from the returned hierarchy.
    req.redactor = Some(create_redactor("/tmp/ws", None, &[secret.to_string()]));
    let out = driver.wait_for_selector(&req, &cancel).await.unwrap();
    assert!(!out.matched);
    let items = out.visible_context.items();
    for name in ["tab.home", "tab.search", "tab.inbox", "tab.profile"] {
        assert!(
            items[..5].iter().any(|item| item == name),
            "{name} must be listed first: {items:?}"
        );
    }
    assert_eq!(items.len(), VisibleContext::DEFAULT_LIMIT);
    assert!(out.visible_context.is_truncated());
    assert!(items.iter().any(|item| item == "post.0"));
    assert!(!items.iter().any(|item| item.contains(secret)), "{items:?}");

    driver.shutdown().await.unwrap();
    srv_cancel.cancel();
    srv_handle.await.unwrap();
}

#[tokio::test]
async fn deja99_missing_keyboard_focus_survives_the_daemon_and_reaches_the_report() {
    let dir = ShortDaemonDir::new("d99-focus");
    let paths = DaemonPaths::from_dir(dir.path().to_path_buf()).unwrap();
    let ws = ShortDaemonDir::new("d99-focus-ws");
    fs::create_dir_all(ws.path().join("flows")).unwrap();
    fs::write(ws.path().join("App.bin"), b"v1").unwrap();
    fs::write(
        ws.path().join("flows/type.yaml"),
        "appId: dev.deja.app\n---\n- launchApp\n- inputText: hello\n",
    )
    .unwrap();
    fs::write(
        ws.path().join("deja.config.json"),
        json!({
            "workspaceRoot": ".",
            "platform": "ios",
            "appId": "dev.deja.app",
            "adapter": "maestro-ios/v1",
            "buildPath": "App.bin",
            "device": "99999999-1111-2222-3333-444444444444"
        })
        .to_string(),
    )
    .unwrap();

    let factory = DaemonMockFactory::new(Arc::new(|_, _| {
        let mut d = DaemonMockDriver::new("ios");
        d.no_keyboard_focus = true;
        d
    }));
    let server = DaemonServer::bind(
        paths,
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        Duration::from_secs(60),
    )
    .unwrap();
    let srv_cancel = CancellationToken::new();
    let srv_handle = tokio::spawn(server.run(srv_cancel.clone()));

    let (sink, captured) = OutputSink::captured();
    let deps = CliDeps {
        cwd: fs::canonicalize(ws.path()).unwrap(),
        env: BTreeMap::new(),
        home_dir: None,
        output: sink,
        driver_factory: Arc::new(DaemonDriverFactory::with_daemon_dir(
            Arc::clone(&factory) as Arc<dyn DriverFactory>,
            dir.path().to_path_buf(),
            false,
        )),
        doctor_probes: Arc::new(NoopDoctorProbes),
        cancel: CancellationToken::new(),
        cancel_signal: Arc::new(AtomicU8::new(0)),
        net: None,
    };
    let code = run_cli_from_args(
        [
            "deja",
            "remember",
            "type",
            "--flow",
            "flows/type.yaml",
            "--json",
        ],
        &deps,
    )
    .await;
    let out = captured.lock().unwrap().clone();
    assert_eq!(code, 1, "{out:?}");
    let rep: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(rep["outcome"], "failed");
    assert_eq!(rep["failure"]["category"], "unknown");
    assert_eq!(rep["failure"]["repairEligible"], false);
    assert_eq!(rep["failedStep"]["kind"], "no_keyboard_focus");
    assert_eq!(rep["failedStep"]["flowFile"], "flows/type.yaml");
    assert_eq!(rep["failedStep"]["flowLine"], 4);

    // The error came from the pooled driver and left it warm.
    let pooled = factory.created_drivers.lock().unwrap()[0].clone();
    assert!(
        pooled
            .recorded_ops
            .lock()
            .unwrap()
            .contains(&"act_and_observe".to_string())
    );
    assert_eq!(pooled.shutdown_count.load(Ordering::SeqCst), 0);

    srv_cancel.cancel();
    srv_handle.await.unwrap();
}

#[tokio::test]
async fn deja99_clients_that_predate_no_keyboard_focus_get_a_transport_error() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let dir = ShortDaemonDir::new("d99-old");
    let paths = DaemonPaths::from_dir(dir.path().to_path_buf()).unwrap();
    let factory = DaemonMockFactory::new(Arc::new(|_, _| {
        let mut d = DaemonMockDriver::new("ios");
        d.no_keyboard_focus = true;
        d
    }));
    let server = DaemonServer::bind(
        paths.clone(),
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        Duration::from_secs(60),
    )
    .unwrap();
    let srv_cancel = CancellationToken::new();
    let srv_handle = tokio::spawn(server.run(srv_cancel.clone()));

    let ctx = sample_ctx(
        "ios",
        "99999999-1111-2222-3333-444444444445",
        "dev.deja.app",
    );
    let req = ActPayload {
        app_id: "dev.deja.app".to_string(),
        action: ActAction::InputText {
            text: "hello".to_string(),
        },
        post_action_delay_ms: None,
        return_hierarchy: false,
        include_system_ui: false,
        known_hash: None,
    };

    // An older client's exact frames: `AcquireLease` without the new fields.
    let mut acquire = serde_json::to_value(ClientMessage::AcquireLease {
        ctx: WireDriverContext::from_driver_context(&ctx),
        session_key: "old".to_string(),
        supports_no_keyboard_focus: true,
        supports_tree_busy: true,
    })
    .unwrap();
    assert_eq!(
        acquire
            .as_object_mut()
            .unwrap()
            .remove("supports_no_keyboard_focus"),
        Some(json!(true))
    );
    assert_eq!(
        acquire
            .as_object_mut()
            .unwrap()
            .remove("supports_tree_busy"),
        Some(json!(true))
    );
    let (read, mut write) = tokio::net::UnixStream::connect(&paths.socket)
        .await
        .unwrap()
        .into_split();
    let mut replies = BufReader::new(read).lines();
    write
        .write_all(format!("{acquire}\n").as_bytes())
        .await
        .unwrap();
    let lease: Value = serde_json::from_str(&replies.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(lease["type"], "leaseAcquired", "{lease}");
    // The connection stays usable, so a second RPC gets the same answer.
    for id in [1, 2] {
        let rpc = serde_json::to_value(ClientMessage::Rpc {
            id,
            op: DriverOp::ActAndObserve { req: req.clone() },
        })
        .unwrap();
        write
            .write_all(format!("{rpc}\n").as_bytes())
            .await
            .unwrap();
        let reply: Value =
            serde_json::from_str(&replies.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(
            reply,
            json!({
                "type": "rpcResult",
                "id": id,
                "result": {
                    "status": "err",
                    "error": {
                        "kind": "transport",
                        "operation": "inputText",
                        "detail": "no focused text field",
                        "transient": false
                    }
                }
            })
        );
    }
    let release = serde_json::to_value(ClientMessage::LeaseRelease).unwrap();
    write
        .write_all(format!("{release}\n").as_bytes())
        .await
        .unwrap();
    let released: Value =
        serde_json::from_str(&replies.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(released["type"], "leaseReleased");

    // A current client gets the typed error from the same daemon.
    let cancel = CancellationToken::new();
    let current = DaemonDriverFactory::with_daemon_dir(
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        dir.path().to_path_buf(),
        false,
    )
    .create(&ctx, &cancel)
    .await
    .unwrap();
    let err = current
        .act_and_observe(&req, &cancel)
        .await
        .expect_err("typing fails");
    assert!(
        matches!(&err, DriverError::NoKeyboardFocus { detail } if detail == "no focused text field"),
        "{err:?}"
    );
    current.shutdown().await.unwrap();

    srv_cancel.cancel();
    srv_handle.await.unwrap();
}

// ---------------------------------------------------------------------------
// Daemons left over from another build
// ---------------------------------------------------------------------------

const OTHER_BUILD: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// An in-process daemon that claims to run another build, for `ios` leases.
struct OtherBuildDaemon {
    dir: ShortDaemonDir,
    paths: DaemonPaths,
    env: BTreeMap<String, String>,
    factory: Arc<DaemonMockFactory>,
    stop: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl OtherBuildDaemon {
    fn start(tag: &str, build_id: Option<&str>) -> Self {
        let dir = ShortDaemonDir::new(tag);
        let paths = DaemonPaths::from_dir(dir.path().to_path_buf()).unwrap();
        let factory = DaemonMockFactory::new(Arc::new(|_, _| DaemonMockDriver::new("ios")));
        let server = DaemonServer::bind_with_build_id(
            paths.clone(),
            Arc::clone(&factory) as Arc<dyn DriverFactory>,
            Duration::from_secs(60),
            build_id.map(str::to_string),
        )
        .unwrap();
        let env = BTreeMap::from([(
            "DEJA_DAEMON_DIR".to_string(),
            dir.path().to_string_lossy().into_owned(),
        )]);
        let stop = CancellationToken::new();
        let task = tokio::spawn(server.run(stop.clone()));
        Self {
            dir,
            paths,
            env,
            factory,
            stop,
            task,
        }
    }

    fn lessee(&self, auto_start: bool) -> DaemonDriverFactory {
        DaemonDriverFactory::with_daemon_dir(
            Arc::clone(&self.factory) as Arc<dyn DriverFactory>,
            self.dir.path().to_path_buf(),
            auto_start,
        )
    }
}

async fn start_deja_daemon(
    paths: &DaemonPaths,
    env: &BTreeMap<String, String>,
) -> Result<deja_cli::daemon::client::StartedDaemonInfo, DaemonPathError> {
    ensure_background_daemon_started_with_exe(
        paths,
        env,
        60,
        Path::new(env!("CARGO_BIN_EXE_deja")),
        Duration::from_secs(10),
        &CancellationToken::new(),
    )
    .await
}

#[tokio::test]
async fn daemon_of_the_same_build_is_reused() {
    let dir = ShortDaemonDir::new("bid-same");
    let paths = DaemonPaths::from_dir(dir.path().to_path_buf()).unwrap();
    let env = BTreeMap::new();
    let first = start_deja_daemon(&paths, &env).await.unwrap();
    assert!(first.started);
    let second = start_deja_daemon(&paths, &env).await.unwrap();
    assert!(second.already_running);
    assert_eq!(second.pid, first.pid);

    let expected = build_id_for_exe(Path::new(env!("CARGO_BIN_EXE_deja")));
    assert!(expected.is_some());
    let client = DaemonClient::connect(&paths).await.unwrap();
    assert_eq!(client.metadata().build_id, expected);
    let ping = client.ping(&CancellationToken::new()).await.unwrap();
    assert_eq!(ping.build_id, expected);
    assert_eq!(ping.active_leases, Some(0));
}

#[tokio::test]
async fn idle_daemon_of_another_build_is_replaced() {
    let old = OtherBuildDaemon::start("bid-idle", Some(OTHER_BUILD));
    // Leave a warm driver behind: replacing the daemon must shut it down.
    let cancel = CancellationToken::new();
    let ctx = sample_ctx(
        "ios",
        "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE",
        "dev.deja.app",
    );
    let driver = old.lessee(false).create(&ctx, &cancel).await.unwrap();
    driver.shutdown().await.unwrap();
    drop(driver);

    let info = start_deja_daemon(&old.paths, &old.env).await.unwrap();
    assert!(info.started, "{info:?}");
    assert_ne!(info.pid, std::process::id());
    old.task.await.unwrap();
    assert_eq!(old.factory.total_shutdowns(), 1);

    let client = DaemonClient::connect(&old.paths).await.unwrap();
    let ping = client.ping(&cancel).await.unwrap();
    assert_eq!(ping.pid, info.pid);
    assert_eq!(
        ping.build_id,
        build_id_for_exe(Path::new(env!("CARGO_BIN_EXE_deja")))
    );
}

#[tokio::test]
async fn daemon_with_an_unknown_build_id_is_reused() {
    // It has our version and reports leases, but could not hash its executable.
    let old = OtherBuildDaemon::start("bid-none", None);
    let info = start_deja_daemon(&old.paths, &old.env).await.unwrap();
    assert!(info.already_running);
    assert_eq!(info.pid, std::process::id());
    old.stop.cancel();
    old.task.await.unwrap();
}

/// Permissions that let a program run but not be read must not restart the daemon on every run.
#[tokio::test]
async fn unreadable_executable_keeps_its_warm_daemon() {
    let dir = ShortDaemonDir::new("bid-noread");
    let paths = DaemonPaths::from_dir(dir.path().join("d")).unwrap();
    fs::create_dir(dir.path()).unwrap();
    let exe = dir.path().join("deja");
    fs::copy(env!("CARGO_BIN_EXE_deja"), &exe).unwrap();
    fs::set_permissions(&exe, Permissions::from_mode(0o111)).unwrap();

    let start = || async {
        let (env, cancel) = (BTreeMap::new(), CancellationToken::new());
        ensure_background_daemon_started_with_exe(
            &paths,
            &env,
            60,
            &exe,
            Duration::from_secs(10),
            &cancel,
        )
        .await
        .unwrap()
    };
    let first = start().await;
    assert!(first.started);
    let second = start().await;
    let stopped = deja_bin_with_daemon(&paths.dir)
        .args(["daemon", "stop"])
        .output()
        .unwrap();
    assert!(stopped.status.success(), "{stopped:?}");
    assert!(second.already_running);
    assert_eq!(second.pid, first.pid);
}

/// A daemon of another build that starts between our check and our own daemon's start wins the lock.
#[tokio::test]
async fn competing_daemon_of_another_build_is_not_accepted() {
    let dir = ShortDaemonDir::new("bid-race");
    fs::create_dir(dir.path()).unwrap();
    let paths = DaemonPaths::from_dir(dir.path().join("d")).unwrap();
    let spawned = dir.path().join("spawned");
    let exe = dir.path().join("deja");
    fs::write(
        &exe,
        format!("#!/bin/sh\n: > '{}'\nexec sleep 3\n", spawned.display()),
    )
    .unwrap();
    make_executable(&exe);

    let stop = CancellationToken::new();
    let competitor = async {
        while !spawned.exists() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let factory = DaemonMockFactory::new(Arc::new(|_, _| DaemonMockDriver::new("ios")));
        let server = DaemonServer::bind_with_build_id(
            paths.clone(),
            factory as Arc<dyn DriverFactory>,
            Duration::from_secs(60),
            Some(OTHER_BUILD.to_string()),
        )
        .unwrap();
        let task = tokio::spawn(server.run(stop.clone()));
        // Wrapped so that `join!` does not look like it should wait for the server.
        (task,)
    };
    let (env, cancel) = (BTreeMap::new(), CancellationToken::new());
    let (result, (server,)) = tokio::join!(
        ensure_background_daemon_started_with_exe(
            &paths,
            &env,
            60,
            &exe,
            Duration::from_secs(10),
            &cancel,
        ),
        competitor,
    );
    assert!(
        matches!(
            result,
            Err(DaemonPathError::OtherBuildDaemon { pid, .. }) if pid == std::process::id()
        ),
        "{result:?}"
    );
    assert!(!server.is_finished(), "the competitor keeps running");
    stop.cancel();
    server.await.unwrap();
}

#[tokio::test]
async fn busy_daemon_of_another_build_is_left_alone() {
    let old = OtherBuildDaemon::start("bid-busy", Some(OTHER_BUILD));
    let cancel = CancellationToken::new();
    let ctx = sample_ctx(
        "ios",
        "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE",
        "dev.deja.app",
    );
    let in_flight = old.lessee(false).create(&ctx, &cancel).await.unwrap();

    let err = start_deja_daemon(&old.paths, &old.env).await.unwrap_err();
    assert!(
        matches!(
            err,
            DaemonPathError::StaleDaemonBusy { pid, active_leases: 1, .. } if pid == std::process::id()
        ),
        "{err:?}"
    );

    // Another caller runs without the daemon instead of failing or queueing behind it.
    let other = sample_ctx(
        "ios",
        "11111111-2222-3333-4444-555555555555",
        "dev.deja.app",
    );
    let direct = old.lessee(true).create(&other, &cancel).await.unwrap();
    assert!(!direct.is_daemon_backed());

    assert!(in_flight.is_daemon_backed());
    in_flight
        .stop_app("dev.deja.app", &cancel)
        .await
        .expect("the running session is undisturbed");
    assert_eq!(old.factory.total_shutdowns(), 0);

    // Once the session ends, the daemon is replaced.
    in_flight.shutdown().await.unwrap();
    drop(in_flight);
    let info = start_deja_daemon(&old.paths, &old.env).await.unwrap();
    assert_ne!(info.pid, std::process::id());
    old.task.await.unwrap();
}

#[tokio::test]
async fn deja101_daemon_driver_reports_whether_captures_can_be_dropped() {
    let dir = ShortDaemonDir::new("drop-cap");
    let paths = DaemonPaths::from_dir(dir.path().to_path_buf()).unwrap();
    let factory = DaemonMockFactory::new(Arc::new(|ctx, _| {
        let mut driver = DaemonMockDriver::new("ios");
        driver.can_drop_captures = ctx.app_id == "dev.deja.droppable";
        driver
    })) as Arc<dyn DriverFactory>;
    let server = DaemonServer::bind(paths, Arc::clone(&factory), Duration::from_secs(60)).unwrap();
    let stop = CancellationToken::new();
    let server = tokio::spawn(server.run(stop.clone()));
    let client = DaemonDriverFactory::with_daemon_dir(factory, dir.path().to_path_buf(), false);
    for (device, app_id, can_drop) in [
        (
            "aaaaaaaa-1111-2222-3333-444444444444",
            "dev.deja.droppable",
            true,
        ),
        (
            "bbbbbbbb-1111-2222-3333-444444444444",
            "dev.deja.app",
            false,
        ),
    ] {
        let driver = client
            .create(
                &sample_ctx("ios", device, app_id),
                &CancellationToken::new(),
            )
            .await
            .unwrap();
        assert!(driver.is_daemon_backed());
        assert_eq!(driver.can_drop_hierarchy_capture(), can_drop, "{app_id}");
        driver.shutdown().await.unwrap();
    }
    stop.cancel();
    server.await.unwrap();
}

/// Speaks only `ping`, as sent by daemons that predate build IDs: `Pong` has no lease count. Asking
/// it to stop would be a race with other clients, so any other message fails the test.
async fn serve_legacy_daemon(listener: tokio::net::UnixListener) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    loop {
        let (stream, _) = listener.accept().await.unwrap();
        let (read, mut write) = stream.into_split();
        let mut lines = BufReader::new(read).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let msg: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(msg["type"], "ping", "unexpected message");
            let pong = json!({"type": "pong", "version": "0.1.0", "pid": std::process::id()});
            write
                .write_all(format!("{pong}\n").as_bytes())
                .await
                .unwrap();
        }
    }
}

#[tokio::test]
async fn daemon_that_predates_build_ids_is_never_stopped() {
    let dir = ShortDaemonDir::new("bid-old");
    let paths = DaemonPaths::from_dir(dir.path().to_path_buf()).unwrap();
    let _lock = acquire_daemon_lock(&paths).unwrap().expect("lock");
    let listener = bind_daemon_socket(&paths).unwrap();
    fs::write(
        &paths.metadata,
        json!({
            "version": "0.1.0", "pid": std::process::id(), "uid": current_uid().unwrap(),
            "socketPath": paths.socket.to_string_lossy(), "startedAt": "2026-01-01T00:00:00Z",
            "idleTimeoutSecs": 60,
        })
        .to_string(),
    )
    .unwrap();
    fs::set_permissions(&paths.metadata, Permissions::from_mode(0o600)).unwrap();
    let legacy = tokio::spawn(serve_legacy_daemon(listener));

    // `deja daemon start` says what to do.
    let daemon_dir = dir.path().to_path_buf();
    let out = tokio::task::spawn_blocking(move || {
        deja_bin_with_daemon(&daemon_dir)
            .args(["daemon", "start", "--json"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let error: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(error["error"]["code"], "DAEMON_BUILD_MISMATCH");
    let message = error["error"]["message"].as_str().unwrap();
    assert!(message.contains("deja daemon stop"), "{message}");

    // A run uses the device directly.
    let direct = DaemonDriverFactory::with_daemon_dir(
        DaemonMockFactory::new(Arc::new(|_, _| DaemonMockDriver::new("ios")))
            as Arc<dyn DriverFactory>,
        dir.path().to_path_buf(),
        true,
    )
    .create(
        &sample_ctx(
            "ios",
            "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE",
            "dev.deja.app",
        ),
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    assert!(!direct.is_daemon_backed());

    assert!(
        !legacy.is_finished(),
        "still running and never asked to stop"
    );
    legacy.abort();
    let _ = legacy.await;
}

// ---------------------------------------------------------------------------
// DEJA-90: idle browsers are limited
// ---------------------------------------------------------------------------

/// A Web context with its own browser per `width`.
fn web_ctx(width: u32) -> DriverContext {
    let mut ctx = sample_ctx("web", "chromium", "http://127.0.0.1:4174");
    ctx.screen_size = Some(json!(format!("{width}x720")));
    ctx
}

/// A pool of mock drivers, and which of them were shut down, by order of creation.
struct LimitedPool {
    pool: Arc<DriverPool>,
    factory: Arc<DaemonMockFactory>,
}

impl LimitedPool {
    fn new(limits: WebIdleLimits, idle_reuse_prep: bool) -> Self {
        let factory = DaemonMockFactory::new(Arc::new(move |ctx, _| {
            let mut driver =
                DaemonMockDriver::new(if ctx.platform == "web" { "web" } else { "ios" });
            driver.idle_reuse_prep = idle_reuse_prep;
            driver
        }));
        let pool = DriverPool::with_web_idle_limits(
            Arc::clone(&factory) as Arc<dyn DriverFactory>,
            limits,
        );
        Self { pool, factory }
    }

    async fn lease(&self, ctx: &DriverContext) -> deja_cli::daemon::pool::LeaseGuard {
        let cancel = CancellationToken::new();
        self.pool.acquire_lease(ctx, &cancel).await.unwrap()
    }

    async fn use_once(&self, ctx: &DriverContext) {
        self.lease(ctx).await.release_clean().await;
    }

    fn shut_down(&self) -> Vec<usize> {
        let drivers = self.factory.created_drivers.lock().unwrap();
        (0..drivers.len())
            .filter(|&at| drivers[at].shutdown_completed.load(Ordering::SeqCst) > 0)
            .collect()
    }

    async fn wait_for_shut_down(&self, expected: &[usize]) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while self.shut_down() != expected && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(self.shut_down(), expected);
    }
}

#[tokio::test]
async fn deja90_least_recently_used_idle_browsers_are_evicted_above_the_limit() {
    for idle_reuse_prep in [false, true] {
        let limits = WebIdleLimits {
            max_sessions: 2,
            ttl: Duration::from_secs(3600),
        };
        let limited = LimitedPool::new(limits, idle_reuse_prep);
        let ios = sample_ctx(
            "ios",
            "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE",
            "dev.deja.app",
        );
        // 0 is idle and 1 in use, both longer than any other, but neither may be evicted.
        limited.use_once(&ios).await;
        let active = limited.lease(&web_ctx(1000)).await;

        limited.use_once(&web_ctx(1002)).await;
        limited.use_once(&web_ctx(1003)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(limited.shut_down().is_empty(), "at the limit");

        // Using 2 again makes 3 the least recently used one.
        limited.use_once(&web_ctx(1002)).await;
        limited.use_once(&web_ctx(1004)).await;
        limited.wait_for_shut_down(&[3]).await;

        // Its next user gets a new browser, and 2 has to go.
        let again = limited.lease(&web_ctx(1003)).await;
        assert!(!again.warm_hit());
        assert_eq!(limited.shut_down(), [3], "leases do not count");
        again.release_clean().await;
        limited.wait_for_shut_down(&[2, 3]).await;

        assert!(limited.lease(&web_ctx(1004)).await.warm_hit());
        active.release_clean().await;
        assert!(limited.lease(&ios).await.warm_hit());
    }
}

#[tokio::test]
async fn deja90_browsers_idle_past_their_ttl_are_evicted() {
    let limits = WebIdleLimits {
        max_sessions: 10,
        ttl: Duration::from_millis(200),
    };
    let limited = LimitedPool::new(limits, false);
    let ios = sample_ctx(
        "ios",
        "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE",
        "dev.deja.app",
    );
    limited.use_once(&ios).await;
    let active = limited.lease(&web_ctx(1001)).await;
    limited.use_once(&web_ctx(1002)).await;
    assert_eq!(limited.pool.evict_idle_web_sessions(), 0);

    tokio::time::sleep(Duration::from_millis(250)).await;
    let idle_before = limited.pool.idle_elapsed();
    assert_eq!(limited.pool.evict_idle_web_sessions(), 1);
    assert!(
        limited.pool.idle_elapsed() >= idle_before,
        "an eviction must not keep the daemon alive"
    );
    limited.wait_for_shut_down(&[2]).await;
    assert_eq!(limited.pool.evict_idle_web_sessions(), 0);
    active.release_clean().await;
}

#[tokio::test]
async fn deja90_shutdown_waits_for_an_eviction_and_the_evicted_slot_stays_locked() {
    let limits = WebIdleLimits {
        max_sessions: 0,
        ttl: Duration::from_secs(3600),
    };
    let limited = LimitedPool::new(limits, false);
    let lease = limited.lease(&web_ctx(1000)).await;
    limited.factory.created_drivers.lock().unwrap()[0]
        .shutdown_delay_ms
        .store(300, Ordering::SeqCst);
    lease.release_clean().await;
    assert!(
        limited.shut_down().is_empty(),
        "teardown runs in the background"
    );

    // A new lease of the same browser settings starts only when the old browser is gone.
    let next = limited.lease(&web_ctx(1000)).await;
    assert!(!next.warm_hit());
    assert_eq!(limited.shut_down(), [0]);

    limited.factory.created_drivers.lock().unwrap()[1]
        .shutdown_delay_ms
        .store(300, Ordering::SeqCst);
    next.release_clean().await;
    limited.pool.shutdown_all_drivers().await;
    assert_eq!(limited.shut_down(), [0, 1]);
}

/// Waits for the teardown tasks, which give a slot up last.
async fn wait_for_slot_count(pool: &DriverPool, expected: usize) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while pool.slot_count() != expected && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(pool.slot_count(), expected);
}

#[tokio::test]
async fn deja90_slots_of_evicted_browsers_are_reclaimed() {
    for idle_reuse_prep in [false, true] {
        let limited = LimitedPool::new(WebIdleLimits::default(), idle_reuse_prep);
        for width in 1000..1025 {
            limited.use_once(&web_ctx(width)).await;
        }
        wait_for_slot_count(&limited.pool, MAX_IDLE_WEB_SESSIONS).await;
        // Those that are left are the warm ones.
        for width in 1025 - MAX_IDLE_WEB_SESSIONS as u32..1025 {
            assert!(limited.lease(&web_ctx(width)).await.warm_hit(), "{width}");
        }
        // Those leases were dropped without a clean release, which ends their browsers.
        wait_for_slot_count(&limited.pool, 0).await;
    }
}

#[tokio::test]
async fn deja90_failed_dirty_and_cancelled_leases_leave_no_slot() {
    let factory = DaemonMockFactory::with_validate_warm(
        Arc::new(|_, _| DaemonMockDriver::new("web")),
        Arc::new(|ctx| match ctx.app_id.as_str() {
            "bad" => Err(DriverFactoryError::UnsupportedOrConfig("bad".to_string())),
            _ => Ok(()),
        }),
    );
    let pool = DriverPool::new(Arc::clone(&factory) as Arc<dyn DriverFactory>);
    let cancel = CancellationToken::new();

    let mut bad = web_ctx(1000);
    bad.app_id = "bad".to_string();
    assert!(pool.acquire_lease(&bad, &cancel).await.is_err());
    assert_eq!(pool.slot_count(), 0);

    let lease = pool.acquire_lease(&web_ctx(1001), &cancel).await.unwrap();
    lease.evict_dirty().await;
    assert_eq!(pool.slot_count(), 0);

    // A waiter that gives up must not take the slot away from the lease.
    let lease = pool.acquire_lease(&web_ctx(1002), &cancel).await.unwrap();
    let stop = CancellationToken::new();
    let ctx = web_ctx(1002);
    let (waiter, ()) = tokio::join!(pool.acquire_lease(&ctx, &stop), async {
        tokio::time::sleep(Duration::from_millis(20)).await;
        stop.cancel();
    });
    assert!(waiter.is_err());
    assert_eq!(pool.slot_count(), 1);
    drop(lease);
    assert_eq!(pool.slot_count(), 0);

    // Simulators too, once released.
    let device = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE";
    let ctx = sample_ctx("ios", device, "dev.deja.app");
    let lease = pool.acquire_lease(&ctx, &cancel).await.unwrap();
    lease.release_clean().await;
    assert_eq!(pool.slot_count(), 1);
    assert_eq!(
        pool.release_idle_device("ios", device).await,
        ReleaseIdleOutcome::Released
    );
    wait_for_slot_count(&pool, 0).await;
}

#[tokio::test]
async fn deja90_a_leased_or_awaited_slot_is_never_removed() {
    let limits = WebIdleLimits {
        max_sessions: 0,
        ttl: Duration::ZERO,
    };
    let limited = LimitedPool::new(limits, false);
    let first = limited.lease(&web_ctx(1000)).await;
    limited.factory.created_drivers.lock().unwrap()[0]
        .shutdown_delay_ms
        .store(100, Ordering::SeqCst);

    // Leased.
    for width in 1001..1005 {
        limited.use_once(&web_ctx(width)).await;
    }
    assert_eq!(limited.pool.evict_idle_web_sessions(), 0);
    wait_for_slot_count(&limited.pool, 1).await;

    // Awaited, while the lease ends and while its browser is being evicted.
    let pool = Arc::clone(&limited.pool);
    let waiter = tokio::spawn(async move {
        pool.acquire_lease(&web_ctx(1000), &CancellationToken::new())
            .await
            .unwrap()
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    first.release_clean().await;
    assert_eq!(limited.pool.slot_count(), 1);
    let second = waiter.await.unwrap();
    assert_eq!(limited.pool.slot_count(), 1);

    // Still the slot that everyone gets: another lease has to wait for it.
    let cancel = CancellationToken::new();
    let ctx = web_ctx(1000);
    let third = limited.pool.acquire_lease(&ctx, &cancel);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), third)
            .await
            .is_err(),
        "two leases of the same browser settings at once"
    );
    second.release_clean().await;
    wait_for_slot_count(&limited.pool, 0).await;
}

/// Leases, evictions and removals of the same few slots at once never let two clients in together.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deja90_removing_slots_keeps_leases_exclusive() {
    let limits = WebIdleLimits {
        max_sessions: 1,
        ttl: Duration::from_secs(3600),
    };
    let limited = LimitedPool::new(limits, false);
    let in_use: Arc<Vec<AtomicUsize>> = Arc::new((0..3).map(|_| AtomicUsize::new(0)).collect());
    let mut clients = tokio::task::JoinSet::new();
    for client in 0..8_usize {
        let (pool, in_use) = (Arc::clone(&limited.pool), Arc::clone(&in_use));
        clients.spawn(async move {
            for round in 0..60 {
                let at = (client + round) % in_use.len();
                let lease = pool
                    .acquire_lease(&web_ctx(1000 + at as u32), &CancellationToken::new())
                    .await
                    .unwrap();
                assert_eq!(in_use[at].fetch_add(1, Ordering::SeqCst), 0);
                tokio::task::yield_now().await;
                in_use[at].fetch_sub(1, Ordering::SeqCst);
                match round % 3 {
                    0 => lease.evict_dirty().await,
                    _ => lease.release_clean().await,
                }
            }
        });
    }
    while let Some(done) = clients.join_next().await {
        done.unwrap();
    }
    limited.pool.evict_idle_web_sessions();
    let deadline = Instant::now() + Duration::from_secs(5);
    while limited.pool.slot_count() > 1 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(limited.pool.slot_count() <= 1);
}

/// The daemon as a whole stays in use, so only the slot's own TTL can end the idle browser.
#[tokio::test]
async fn deja90_busy_daemon_evicts_browsers_past_the_idle_timeout_and_above_the_limit() {
    let dir = ShortDaemonDir::new("d90-ttl");
    let paths = DaemonPaths::from_dir(dir.path().to_path_buf()).unwrap();
    let factory = DaemonMockFactory::new(Arc::new(|_, _| DaemonMockDriver::new("web")));
    let server = DaemonServer::bind(
        paths.clone(),
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        Duration::from_secs(1),
    )
    .unwrap();
    let stop = CancellationToken::new();
    let task = tokio::spawn(server.run(stop.clone()));
    let client = DaemonDriverFactory::with_daemon_dir(
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        dir.path().to_path_buf(),
        false,
    );
    let cancel = CancellationToken::new();
    let active = client.create(&web_ctx(1000), &cancel).await.unwrap();
    for at in 1..=MAX_IDLE_WEB_SESSIONS as u32 + 1 {
        let idle = client.create(&web_ctx(1000 + at), &cancel).await.unwrap();
        idle.shutdown().await.unwrap();
    }

    let control = DaemonClient::connect(&paths).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let status = control.status(&cancel).await.unwrap();
        assert!(status.pooled_sessions >= 1, "the leased browser is gone");
        if status.pooled_sessions == 1 {
            assert!(status.sessions[0].leased);
            break;
        }
        assert!(Instant::now() < deadline, "{status:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    active.ensure_session(&cancel).await.unwrap();
    active.shutdown().await.unwrap();
    stop.cancel();
    task.await.unwrap();
}

// ---------------------------------------------------------------------------
// DEJA-91: files, environment and temporary directory of the daemon
// ---------------------------------------------------------------------------

#[tokio::test]
async fn deja91_files_that_no_daemon_wrote_are_never_deleted() {
    let foreign_json = r#"{"version": "1.0", "name": "someone else's settings"}"#;
    for (name, content) in [
        ("deja.tmp", "notes"),
        ("deja.sock", "notes"),
        ("daemon.json", "notes"),
        ("daemon.json", foreign_json),
        ("daemon.json", ""),
    ] {
        let dir = ShortDaemonDir::new("d91-keep");
        let paths = DaemonPaths::from_dir(dir.path().to_path_buf()).unwrap();
        fs::create_dir(dir.path()).unwrap();
        fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
        let file = dir.path().join(name);
        fs::write(&file, content).unwrap();
        // A real leftover next to it.
        let stale_socket = dir.path().join("deja.sock");
        if name != "deja.sock" {
            drop(StdUnixListener::bind(&stale_socket).unwrap());
            fs::set_permissions(&stale_socket, Permissions::from_mode(0o600)).unwrap();
        }

        let factory = DaemonMockFactory::new(Arc::new(|_, _| DaemonMockDriver::new("ios")));
        let err = DaemonServer::bind(
            paths.clone(),
            factory as Arc<dyn DriverFactory>,
            Duration::from_secs(60),
        )
        .err()
        .expect("must not start");
        assert!(err.to_string().contains(name), "{name}: {err}");
        for command in ["start", "status", "stop"] {
            let out = deja_bin_with_daemon(dir.path())
                .args(["daemon", command, "--json"])
                .output()
                .unwrap();
            // Only a starting daemon uses `deja.tmp`.
            if name == "deja.tmp" && command != "start" {
                assert_eq!(out.status.code(), Some(0), "{command}: {out:?}");
                continue;
            }
            assert_eq!(out.status.code(), Some(1), "{name} {command}: {out:?}");
            let error: Value = serde_json::from_slice(&out.stdout).unwrap();
            let message = error["error"]["message"].as_str().unwrap();
            assert!(message.contains(name), "{name} {command}: {message}");
            assert!(stale_socket.exists(), "{name} {command}: partly cleaned up");
        }
        assert_eq!(fs::read_to_string(&file).unwrap(), content, "{name}");
    }
}

#[tokio::test]
async fn deja91_leftovers_of_a_killed_daemon_are_replaced() {
    let dir = ShortDaemonDir::new("d91-stale");
    let paths = DaemonPaths::from_dir(dir.path().to_path_buf()).unwrap();
    let lock = acquire_daemon_lock(&paths).unwrap().expect("lock");
    for name in ["deja.tmp", "deja.sock"] {
        drop(StdUnixListener::bind(dir.path().join(name)).unwrap());
    }
    fs::set_permissions(&paths.socket, Permissions::from_mode(0o600)).unwrap();
    let meta = DaemonMetadata {
        version: "0.1.0".to_string(),
        pid: 999_999,
        uid: current_uid().unwrap(),
        socket_path: paths.socket.to_string_lossy().into_owned(),
        started_at: "2026-01-01T00:00:00Z".to_string(),
        idle_timeout_secs: 300,
        proc_start_time: None,
        build_id: None,
    };
    write_daemon_metadata(&paths, &meta).unwrap();
    drop(lock);

    let info = start_deja_daemon(&paths, &BTreeMap::new()).await.unwrap();
    assert!(info.started);
    assert!(!dir.path().join("deja.tmp").exists());
    assert_eq!(read_daemon_metadata(&paths).unwrap().pid, info.pid);
}

#[tokio::test]
async fn deja91_every_caller_sends_its_own_deja_home() {
    let dir = ShortDaemonDir::new("d91-home");
    let paths = DaemonPaths::from_dir(dir.path().to_path_buf()).unwrap();
    let factory = DaemonMockFactory::new(Arc::new(|_, _| DaemonMockDriver::new("ios")));
    let server = DaemonServer::bind(
        paths,
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        Duration::from_secs(60),
    )
    .unwrap();
    let stop = CancellationToken::new();
    let task = tokio::spawn(server.run(stop.clone()));
    let client = DaemonDriverFactory::with_daemon_dir(
        Arc::clone(&factory) as Arc<dyn DriverFactory>,
        dir.path().to_path_buf(),
        false,
    );
    let mut with_home = sample_ctx(
        "ios",
        "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE",
        "dev.deja.app",
    );
    with_home
        .env
        .insert("DEJA_HOME".to_string(), "/caller/a".to_string());
    // The second caller has no `DEJA_HOME`, so it must get its default, not that of the daemon.
    let mut without_home = with_home.clone();
    without_home.env.remove("DEJA_HOME");
    for ctx in [&with_home, &without_home] {
        let driver = client.create(ctx, &CancellationToken::new()).await.unwrap();
        driver.shutdown().await.unwrap();
    }
    stop.cancel();
    task.await.unwrap();

    let homes: Vec<_> = factory
        .received_contexts
        .lock()
        .unwrap()
        .iter()
        .map(|ctx| ctx.deja_home.clone())
        .collect();
    let default_home = deja_driver_ios::resolve_deja_home(None).unwrap();
    assert_eq!(
        homes,
        [Some(PathBuf::from("/caller/a")), Some(default_home)]
    );
}

/// Chromium binds `$TMPDIR/.org.chromium.Chromium.XXXXXX/SingletonSocket`, which does not fit below the
/// longest daemon directories.
#[tokio::test]
async fn deja91_long_daemon_directories_give_browsers_a_short_temp_dir() {
    let base = ShortDaemonDir::new("d91-tmp");
    fs::create_dir(base.path()).unwrap();
    let chrome = base.path().join("chrome.sh");
    let seen = base.path().join("seen");
    fs::write(
        &chrome,
        format!(
            "#!/bin/sh\n[ \"$1\" = --version ] && {{ echo 'Chromium 158.0.0.1'; exit 0; }}\n\
             printf '%s\\n' \"$TMPDIR\" \"$@\" > '{seen}.new'\n\
             ls -ld \"$TMPDIR\" >> '{seen}.new'\n\
             mkdir \"$TMPDIR/.org.chromium.Chromium.abcdef\"\n\
             mv '{seen}.new' '{seen}'\nexit 3\n",
            seen = seen.display()
        ),
    )
    .unwrap();
    make_executable(&chrome);

    let dir_len = 90 - base.path().as_os_str().len() - 1;
    for (dir, long) in [
        (base.path().join("d".repeat(dir_len)), true),
        (base.path().join("d"), false),
    ] {
        let paths = DaemonPaths::from_dir(dir.clone()).unwrap();
        start_deja_daemon(&paths, &BTreeMap::new()).await.unwrap();
        let client = DaemonDriverFactory::with_daemon_dir(
            Arc::new(RealDriverFactory) as Arc<dyn DriverFactory>,
            dir.clone(),
            false,
        );
        let mut ctx = web_ctx(1280);
        ctx.env.insert(
            "DEJA_CHROME".to_string(),
            chrome.to_string_lossy().into_owned(),
        );
        // A client cannot choose the directory.
        ctx.env.insert(
            "DEJA_BROWSER_TEMP_DIR".to_string(),
            base.path().to_string_lossy().into_owned(),
        );
        let cancel = CancellationToken::new();
        let driver = client.create(&ctx, &cancel).await.unwrap();
        driver
            .ensure_session(&cancel)
            .await
            .expect_err("the mock browser exits");
        let seen_text = fs::read_to_string(&seen).unwrap();
        fs::remove_file(&seen).unwrap();
        let temp_dir = PathBuf::from(seen_text.lines().next().unwrap());
        assert!(
            seen_text.contains(&format!("--user-data-dir={}/", temp_dir.display())),
            "{seen_text}"
        );
        if long {
            assert_eq!(temp_dir.parent(), Some(Path::new("/tmp")));
            assert!(temp_dir.as_os_str().len() <= 57, "{}", temp_dir.display());
            assert!(seen_text.contains("drwx------"), "{seen_text}");
            assert!(temp_dir.is_dir());
        } else {
            assert_eq!(temp_dir, dir);
        }
        drop(driver);

        let stopped = deja_bin_with_daemon(&dir)
            .args(["daemon", "stop"])
            .output()
            .unwrap();
        assert!(stopped.status.success(), "{stopped:?}");
        assert_eq!(temp_dir.exists(), !long, "{}", temp_dir.display());
    }
}
