//! Production iOS Simulator [`PlatformDriver`] implementation (`IosDriver`, `DEJA-64`).
//!
//! Combines `xcrun simctl` lifecycle management, warm `DejaXCTestRunner` XCUITest HTTP sessions
//! (reused across sequential flows with 0 ms re-attach), compound `/act` and `/waitForSelector`,
//! and native `.ips` crash report detection (`DEJA-46`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Mutex as StdMutex, MutexGuard as StdMutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use deja_core::{LaunchArgumentValue, provider_key_redactor, redact_combined};
use deja_flow::{
    ActAction, ActOutcome, ActPayload, DeviceOrientation, DriverCapabilities, DriverCapability,
    DriverCrashSignal, DriverError, DriverFuture, GeoPoint, KeyPress, LaunchOptions,
    ObservationSource, OpenLinkOptions, PlatformDriver, SwipeParams, TreeAccess, TreeBusyBreaker,
    TreeBusyConfig, TreeBusyKind, UiHierarchy, UiNode, UiPoint, UiRect, UiSize, VisibleContext,
    WaitSelectorOutcome, WaitSelectorRequest, build_visible_context_for_target,
    recheck_last_capture, wait_local,
};
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::client::{
    ActKind, ActRequest, AgentClient, HierarchyNode, HierarchyResponse, KeyRequest,
    OrientationRequest, SwipeRequest, TapRequest, TextMatchMode, TypeRequest,
    WaitForSelectorRequest, WarmupRequest,
};
use crate::crash::{
    CrashSearchOptions, default_crash_report_dir, find_crash_report, find_crash_report_with_grace,
};
use crate::error::{IosDriverError, Result};
#[cfg(test)]
use crate::process::acquire_simulator_lock_in_dir;
use crate::process::{SimulatorLockGuard, acquire_simulator_lock, validate_udid};
use crate::runner::{IosRunnerConfig, IosRunnerSession};
use crate::simctl::{
    ClearStateTargets, ReduceMotionState, Simctl, SimctlEnv, clear_state_targets_sync,
    map_privacy_permission, plan_restore_copies, run_restore_copies, snapshot_state_targets,
    validate_launch_inputs, validate_open_link_url,
};

/// What [`validate_key_press`] calls the key that goes back in the app.
const BACK_KEY: &str = "back";
/// Fast enough for the gesture that goes back from the left edge.
const BACK_SWIPE_MS: u64 = 250;
const LINK_VERIFY_TIMEOUT: Duration = Duration::from_secs(5);
const LINK_VERIFY_POLL: Duration = Duration::from_millis(250);
const SPRINGBOARD_BUNDLE_ID: &str = "com.apple.springboard";
/// [`UiNode::source`] of what the system shows. The app has `app`.
const SPRINGBOARD_SOURCE: &str = "springboard";
const MAX_KEY_BATCH: u32 = 100;
const MAX_SERVER_WARMUP_MS: u64 = 60_000;
const DEFAULT_LONG_PRESS_MS: u64 = 1_000;
const MAX_SERVER_WAIT_TIMEOUT: Duration = Duration::from_secs(60);
const SERVER_WAIT_GRACE_MS: u64 = 250;
const ZERO_TIMEOUT_SINGLE_PROBE_CAP: Duration = Duration::from_secs(10);
const MAX_SERVER_POST_ACTION_DELAY_MS: u64 = 5_000;
const KEYBOARD_DISMISS_VERIFY_TIMEOUT: Duration = Duration::from_millis(500);
const REDUCE_MOTION_READ_TIMEOUT: Duration = Duration::from_secs(5);
const REDUCE_MOTION_RESTORE_TIMEOUT: Duration = Duration::from_secs(2);

static SCREENSHOT_NONCE: AtomicU64 = AtomicU64::new(0);

/// Configuration for [`IosDriver`].
#[derive(Debug, Clone)]
pub struct IosDriverConfig {
    pub udid: String,
    pub deja_home: Option<PathBuf>,
    pub env: SimctlEnv,
    pub startup_timeout: Duration,
    pub request_timeout: Duration,
    pub app_launch_timeout: Duration,
    pub crash_report_dir: Option<PathBuf>,
    pub crash_report_grace: Duration,
    pub auto_boot_simulator: bool,
    /// When `true` (default), configures simulator `ReduceMotionEnabled = 1` on attach and
    /// advertises [`DriverCapability::DisableAnimations`]. Set to `false` to opt out.
    pub disable_animations: bool,
    /// When consecutive `409` and timed-out captures open the tree-busy circuit breaker.
    pub tree_busy: TreeBusyConfig,
}

impl IosDriverConfig {
    pub fn new(udid: impl Into<String>) -> Self {
        Self {
            udid: udid.into(),
            deja_home: None,
            env: SimctlEnv::default(),
            startup_timeout: Duration::from_secs(60),
            request_timeout: Duration::from_secs(30),
            app_launch_timeout: Duration::from_secs(15),
            crash_report_dir: default_crash_report_dir(),
            crash_report_grace: Duration::from_secs(2),
            auto_boot_simulator: true,
            disable_animations: true,
            tree_busy: TreeBusyConfig::default(),
        }
    }

    /// Configures whether simulator Reduce Motion (`ReduceMotionEnabled`) is enabled on attach.
    #[must_use]
    pub fn with_disable_animations(mut self, enabled: bool) -> Self {
        self.disable_animations = enabled;
        self
    }
}

#[derive(Debug, Clone)]
struct SessionHandle {
    client: AgentClient,
    /// Set synchronously if an in-flight RPC on this session is dropped/aborted (e.g., via an
    /// outer `tokio::time::timeout`), forcing teardown before the runner can ever be reused.
    dirty: Arc<AtomicBool>,
}

impl SessionHandle {
    fn is_dirty(&self) -> bool {
        self.dirty.load(Ordering::SeqCst)
    }

    fn mark_dirty(&self) {
        self.dirty.store(true, Ordering::SeqCst);
    }
}

/// RAII guard for an in-flight `busyLock`-acquiring XCTest HTTP RPC.
///
/// Disarmed only when the RPC completes cleanly; if the future is dropped early (for example when
/// `deja-flow`'s local selector loop drops `driver.hierarchy(...)` on timeout), `Drop`
/// synchronously marks the session dirty so the next driver call tears down and recycles the
/// runner instead of hitting a stale `409 Conflict`.
struct InFlightRpcGuard {
    dirty: Arc<AtomicBool>,
    armed: bool,
}

impl InFlightRpcGuard {
    fn new(dirty: Arc<AtomicBool>) -> Self {
        Self { dirty, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for InFlightRpcGuard {
    fn drop(&mut self) {
        if self.armed {
            self.dirty.store(true, Ordering::SeqCst);
        }
    }
}

#[derive(Debug)]
enum SessionState {
    Detached,
    Stopping,
    Runner {
        session: Box<IosRunnerSession>,
        dirty: Arc<AtomicBool>,
    },
    #[cfg(test)]
    Mock {
        client: AgentClient,
        dirty: Arc<AtomicBool>,
        teardown_delay: Duration,
        teardown_done: Option<Arc<AtomicBool>>,
        sim_lock: Option<Arc<SimulatorLockGuard>>,
    },
}

impl SessionState {
    fn handle(&self) -> Option<SessionHandle> {
        match self {
            Self::Detached | Self::Stopping => None,
            Self::Runner { session, dirty } => Some(SessionHandle {
                client: session.client().clone(),
                dirty: Arc::clone(dirty),
            }),
            #[cfg(test)]
            Self::Mock { client, dirty, .. } => Some(SessionHandle {
                client: client.clone(),
                dirty: Arc::clone(dirty),
            }),
        }
    }
}

/// Ensures `SessionState::Stopping` transitions to `SessionState::Detached` only AFTER the taken
/// session finishes shutting down (or is synchronously dropped on cancellation), while still under
/// the `lifecycle` lock.
struct ResetStoppingGuard<'a> {
    session: &'a StdMutex<SessionState>,
}

impl Drop for ResetStoppingGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self
            .session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if matches!(*guard, SessionState::Stopping) {
            *guard = SessionState::Detached;
        }
    }
}

enum RunnerScreenshotOutcome {
    Captured(Vec<u8>),
    Fallback { timed_out: bool },
}

/// The simulator lock a live session holds. Clone it before [`teardown_session`] to keep the simulator
/// owned while its settings are restored.
fn session_sim_lock(state: &SessionState) -> Option<Arc<SimulatorLockGuard>> {
    match state {
        SessionState::Runner { session, .. } => session.sim_lock(),
        SessionState::Detached | SessionState::Stopping => None,
        #[cfg(test)]
        SessionState::Mock { sim_lock, .. } => sim_lock.clone(),
    }
}

/// Dropping the returned future mid-flight still stops the runner: `ManagedXcodebuild::drop` kills it
/// synchronously before this future's drop returns.
async fn teardown_session(taken: SessionState) -> Result<()> {
    match taken {
        SessionState::Runner { session, .. } => session.shutdown().await,
        SessionState::Detached | SessionState::Stopping => Ok(()),
        #[cfg(test)]
        SessionState::Mock {
            teardown_delay,
            teardown_done,
            ..
        } => {
            // Like `ManagedXcodebuild`, the mock runner also stops when this future is dropped.
            let _stopped = MockRunnerStop(teardown_done);
            if !teardown_delay.is_zero() {
                tokio::time::sleep(teardown_delay).await;
            }
            Ok(())
        }
    }
}

/// Reports a mock runner as stopped, on normal teardown and on drop alike.
#[cfg(test)]
struct MockRunnerStop(Option<Arc<AtomicBool>>);

#[cfg(test)]
impl Drop for MockRunnerStop {
    fn drop(&mut self) {
        if let Some(flag) = self.0.take() {
            flag.store(true, Ordering::SeqCst);
        }
    }
}

/// Restores Reduce Motion after a session ends, even if the future ending it is dropped (for example
/// by an outer `tokio::time::timeout`).
///
/// Declare it before starting or stopping the runner: a dropped future drops its awaited teardown
/// first, which kills the runner, and only then this guard, which restores Reduce Motion and finally
/// releases `sim_lock`. [`Self::finish`] and [`Self::disarm`] turn the fallback off.
struct ReduceMotionRestoreGuard<'a> {
    driver: &'a IosDriver,
    sim_lock: Option<Arc<SimulatorLockGuard>>,
    armed: bool,
}

impl<'a> ReduceMotionRestoreGuard<'a> {
    fn new(driver: &'a IosDriver, sim_lock: Option<Arc<SimulatorLockGuard>>) -> Self {
        Self {
            driver,
            sim_lock,
            armed: true,
        }
    }

    /// Restores on the normal path, then releases this guard's hold on the simulator lock.
    async fn finish(mut self) {
        self.driver
            .restore_prior_reduce_motion_locked(self.sim_lock.is_some())
            .await;
        self.armed = false;
    }

    /// Leaves Reduce Motion as it is: the session started and now owns the restore.
    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for ReduceMotionRestoreGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.driver
                .restore_prior_reduce_motion_blocking(self.sim_lock.is_some());
        }
    }
}

/// RAII guard for a blocking state-wipe worker launched by [`IosDriver`].
///
/// If the async future is dropped before the worker exits (for example by an outer timeout),
/// `Drop` synchronously signals cooperative cancellation AND stores the live `JoinHandle` in
/// `IosDriver::pending_wipe` so subsequent driver operations and `shutdown` wait for the worker
/// to finish before mutating state or releasing simulator ownership.
struct ActiveWipeGuard<'a> {
    cancel_flag: Arc<AtomicBool>,
    slot: &'a StdMutex<Option<tokio::task::JoinHandle<()>>>,
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for ActiveWipeGuard<'_> {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            self.cancel_flag.store(true, Ordering::SeqCst);
            let mut guard = self
                .slot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *guard = Some(handle);
        }
    }
}

/// Restores a taken `pending_wipe` handle back into `IosDriver::pending_wipe` if the caller
/// awaiting it is itself dropped before the worker exits.
struct RestorePendingWipeGuard<'a> {
    slot: &'a StdMutex<Option<tokio::task::JoinHandle<()>>>,
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for RestorePendingWipeGuard<'_> {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            let mut guard = self
                .slot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *guard = Some(handle);
        }
    }
}

#[cfg(test)]
#[derive(Clone)]
struct ClearStateTestHook(Arc<dyn Fn(&AtomicBool) + Send + Sync>);

#[cfg(test)]
impl std::fmt::Debug for ClearStateTestHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ClearStateTestHook(..)")
    }
}

/// A file in a directory of its own that only this user can open. Both are gone when this is dropped.
pub(crate) struct TempFileGuard {
    dir: PathBuf,
    path: PathBuf,
}

impl TempFileGuard {
    pub(crate) fn new(prefix: &str, ext: &str) -> std::io::Result<Self> {
        let nonce = SCREENSHOT_NONCE.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "deja-ios-{prefix}-{}-{nanos}-{nonce}",
            std::process::id()
        ));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(&dir)?;
        let path = dir.join(format!("{prefix}.{ext}"));
        Ok(Self { dir, path })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Guards destructive simulator operations (`simctl terminate/clear_state/keychain/privacy/
/// addmedia/openurl/launch`) so they only execute while this driver holds exclusive simulator
/// ownership — either through its active runner session or via a temporary per-UDID
/// [`SimulatorLockGuard`] when detached.
struct SimulatorOwnershipLease<'a> {
    // Dropped before `_lifecycle` so the temporary simulator lock is released before any waiting
    // `ensure_session` or `shutdown` acquires `lifecycle`. Shared via `Arc` with any spawned
    // blocking state-wipe worker so an aborted future cannot release the OS lock early.
    temp_lock: Option<Arc<SimulatorLockGuard>>,
    _lifecycle: tokio::sync::MutexGuard<'a, ()>,
}

/// Production iOS Simulator [`PlatformDriver`].
#[derive(Debug)]
pub struct IosDriver {
    udid: String,
    config: IosDriverConfig,
    simctl: Simctl,
    capabilities: DriverCapabilities,
    /// Short-held synchronous slot for fast-path `SessionHandle` cloning (never held across `.await`).
    session: StdMutex<SessionState>,
    /// Unfinished blocking state-wipe worker handed off on future drop so subsequent operations
    /// and shutdown await its exit before proceeding or releasing simulator ownership.
    pending_wipe: StdMutex<Option<tokio::task::JoinHandle<()>>>,
    /// Reduce Motion as it was before this driver turned it on. Kept across runner re-attaches and
    /// cleared only once `shutdown` has restored it.
    prior_reduce_motion: StdMutex<Option<ReduceMotionState>>,
    /// Serializes runner startup, dead-session invalidation teardown, detached simulator ownership
    /// leases, and explicit `shutdown` so a replacement runner never races teardown or lock release.
    lifecycle: AsyncMutex<()>,
    attach_count: AtomicU64,
    runner_pid: AtomicU32,
    tree_busy: TreeBusyBreaker,
    /// See [`PlatformDriver::last_viewport`].
    viewport: StdMutex<Option<UiSize>>,
    /// Set by `set_orientation` until the next fresh hierarchy updates `viewport` to the rotated
    /// axes. Preserves `viewport` for `simctl` dual-display selection (which accepts swapped axes)
    /// while forcing orientation-sensitive in-process trace captures to fall back until refreshed.
    viewport_orientation_stale: AtomicBool,
    #[cfg(test)]
    max_server_post_action_delay_ms: u64,
    #[cfg(test)]
    simulator_locks_dir: Option<PathBuf>,
    #[cfg(test)]
    keyboard_dismiss_verify_timeout: Duration,
    #[cfg(test)]
    on_clear_state_worker: Option<ClearStateTestHook>,
}

impl IosDriver {
    /// Creates a new [`IosDriver`] bound to a validated simulator UDID.
    ///
    /// Does not spawn `xcodebuild` until [`PlatformDriver::ensure_session`] (or an RPC requiring
    /// the companion runner) is called.
    pub fn new(config: IosDriverConfig) -> Result<Self> {
        let udid = validate_udid(&config.udid)?;
        let simctl = Simctl::with_env(config.env.clone());
        let capabilities = ios_capabilities(config.disable_animations);
        let tree_busy = TreeBusyBreaker::new(config.tree_busy);
        Ok(Self {
            udid,
            config,
            simctl,
            capabilities,
            session: StdMutex::new(SessionState::Detached),
            pending_wipe: StdMutex::new(None),
            prior_reduce_motion: StdMutex::new(None),
            lifecycle: AsyncMutex::new(()),
            attach_count: AtomicU64::new(0),
            runner_pid: AtomicU32::new(0),
            tree_busy,
            viewport: StdMutex::new(None),
            viewport_orientation_stale: AtomicBool::new(false),
            #[cfg(test)]
            max_server_post_action_delay_ms: MAX_SERVER_POST_ACTION_DELAY_MS,
            #[cfg(test)]
            simulator_locks_dir: None,
            #[cfg(test)]
            keyboard_dismiss_verify_timeout: KEYBOARD_DISMISS_VERIFY_TIMEOUT,
            #[cfg(test)]
            on_clear_state_worker: None,
        })
    }

    #[cfg(test)]
    pub(crate) fn with_mock_client_for_tests(
        config: IosDriverConfig,
        client: AgentClient,
    ) -> Result<Self> {
        Self::with_mock_client_and_teardown_for_tests(config, client, Duration::ZERO, None)
    }

    #[cfg(test)]
    pub(crate) fn with_mock_client_and_teardown_for_tests(
        config: IosDriverConfig,
        client: AgentClient,
        teardown_delay: Duration,
        teardown_done: Option<Arc<AtomicBool>>,
    ) -> Result<Self> {
        let driver = Self::new(config)?;
        driver.attach_count.store(1, Ordering::SeqCst);
        let mut guard = driver.lock_session();
        *guard = SessionState::Mock {
            client,
            dirty: Arc::new(AtomicBool::new(false)),
            teardown_delay,
            teardown_done,
            sim_lock: None,
        };
        drop(guard);
        Ok(driver)
    }

    fn lock_session(&self) -> StdMutexGuard<'_, SessionState> {
        self.session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn max_server_post_action_delay_ms(&self) -> u64 {
        #[cfg(test)]
        {
            self.max_server_post_action_delay_ms
        }
        #[cfg(not(test))]
        {
            MAX_SERVER_POST_ACTION_DELAY_MS
        }
    }

    #[cfg(test)]
    pub(crate) fn has_active_session(&self) -> bool {
        matches!(
            *self.lock_session(),
            SessionState::Runner { .. } | SessionState::Mock { .. }
        )
    }

    #[cfg(test)]
    pub(crate) fn is_detached(&self) -> bool {
        matches!(*self.lock_session(), SessionState::Detached)
    }

    #[cfg(test)]
    pub(crate) fn session_needs_quiesce(&self) -> bool {
        self.lock_session()
            .handle()
            .is_some_and(|handle| handle.is_dirty())
    }

    /// Canonical uppercase simulator UDID.
    pub fn udid(&self) -> &str {
        &self.udid
    }

    /// Returns the underlying `xcrun simctl` helper configured with this driver's environment.
    pub fn simctl(&self) -> &Simctl {
        &self.simctl
    }

    /// Number of times this driver started/attached a `DejaXCTestRunner` session.
    pub fn attach_count(&self) -> u64 {
        self.attach_count.load(Ordering::SeqCst)
    }

    /// Last observed companion runner PID (if an active runner session has reported one).
    pub fn runner_pid(&self) -> Option<u32> {
        let pid = self.runner_pid.load(Ordering::SeqCst);
        (pid != 0).then_some(pid)
    }

    /// Queries `xcrun simctl list devices -j` and returns this simulator's normalized iOS runtime
    /// version (for example `"ios-27.2"`).
    pub async fn runtime_version(&self) -> Result<String> {
        self.simctl.device_runtime_version(&self.udid).await
    }

    async fn await_pending_wipe_locked(&self) {
        let pending = {
            let mut guard = self
                .pending_wipe
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.take()
        };
        if let Some(handle) = pending {
            let mut restore = RestorePendingWipeGuard {
                slot: &self.pending_wipe,
                handle: Some(handle),
            };
            if let Some(h) = restore.handle.as_mut() {
                let _ = h.await;
            }
            restore.handle = None;
        }
    }

    async fn ensure_session_handle(
        &self,
        cancel: &CancellationToken,
    ) -> std::result::Result<SessionHandle, DriverError> {
        if cancel.is_cancelled() {
            return Err(DriverError::Cancelled);
        }

        // Fast path: clone existing clean session handle under the short synchronous lock and
        // probe `/health` without blocking on `lifecycle`. If an earlier RPC future was dropped
        // mid-flight (`is_dirty()`), fall through to tear down and recycle the runner.
        let existing_handle = self.lock_session().handle();
        if let Some(ref handle) = existing_handle
            && !handle.is_dirty()
        {
            let health_res = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(DriverError::Cancelled),
                res = handle.client.health() => res,
            };
            match health_res {
                Ok(h) if h.status == "ok" => {
                    if !handle.is_dirty() {
                        self.runner_pid.store(h.pid, Ordering::SeqCst);
                        return Ok(handle.clone());
                    }
                }
                Ok(h) => {
                    debug!(
                        udid = %self.udid,
                        status = %h.status,
                        "warm DejaXCTestRunner reported non-ok health; recycling session"
                    );
                }
                Err(err) => {
                    debug!(
                        udid = %self.udid,
                        error = %err,
                        "warm DejaXCTestRunner health probe failed; recycling session"
                    );
                }
            }
        }

        // Slow path: serialize teardown and startup behind `lifecycle` so concurrent callers wait
        // for any in-progress runner shutdown, aborted state wipe, and simulator-lock release
        // before starting a replacement.
        let _lifecycle = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(DriverError::Cancelled),
            guard = self.lifecycle.lock() => guard,
        };
        if cancel.is_cancelled() {
            return Err(DriverError::Cancelled);
        }

        self.await_pending_wipe_locked().await;
        if cancel.is_cancelled() {
            return Err(DriverError::Cancelled);
        }

        let startup_started = Instant::now();
        let startup_deadline = tokio::time::Instant::now() + self.config.startup_timeout;

        // Re-check under `lifecycle` in case a sibling caller already started a clean session
        // or recycled the unhealthy one.
        let current_handle = self.lock_session().handle();
        if let Some(handle) = current_handle {
            let same_unhealthy = existing_handle
                .as_ref()
                .is_some_and(|prev| prev.client.base_url() == handle.client.base_url());
            if !same_unhealthy && !handle.is_dirty() {
                let health_res = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Err(DriverError::Cancelled),
                    res = handle.client.health() => res,
                };
                if let Ok(h) = health_res
                    && h.status == "ok"
                    && !handle.is_dirty()
                {
                    self.runner_pid.store(h.pid, Ordering::SeqCst);
                    return Ok(handle);
                }
            }
            self.invalidate_session_locked(handle.client.base_url())
                .await;
        }

        // One lock covers boot, Reduce Motion setup, and the runner session that takes it over, so
        // no other Déjà process can claim the simulator in between.
        let sim_lock = Arc::new(
            self.acquire_temp_simulator_lock()
                .map_err(|err| map_ios_err("ensure_session", err))?,
        );
        let restore = ReduceMotionRestoreGuard::new(self, Some(Arc::clone(&sim_lock)));
        let session = match self
            .start_session_locked(&sim_lock, startup_started, startup_deadline, cancel)
            .await
        {
            Ok(session) => session,
            Err(err) => {
                // Any runner is already shut down; undo the simulator setup before unlocking.
                restore.finish().await;
                return Err(err);
            }
        };

        let dirty = Arc::new(AtomicBool::new(false));
        let handle = SessionHandle {
            client: session.client().clone(),
            dirty: Arc::clone(&dirty),
        };
        let pid = session.agent_pid().unwrap_or(0);
        self.runner_pid.store(pid, Ordering::SeqCst);
        self.attach_count.fetch_add(1, Ordering::SeqCst);

        let previous = {
            let mut guard = self.lock_session();
            std::mem::replace(
                &mut *guard,
                SessionState::Runner {
                    session: Box::new(session),
                    dirty,
                },
            )
        };
        restore.disarm();
        let _ = teardown_session(previous).await;

        Ok(handle)
    }

    /// Boots and configures the simulator, then starts a runner session that shares `sim_lock`.
    /// Call with `lifecycle` held. On error, Reduce Motion may still be on, so the caller must
    /// restore it before releasing `sim_lock`.
    async fn start_session_locked(
        &self,
        sim_lock: &Arc<SimulatorLockGuard>,
        startup_started: Instant,
        startup_deadline: tokio::time::Instant,
        cancel: &CancellationToken,
    ) -> std::result::Result<IosRunnerSession, DriverError> {
        if self.config.auto_boot_simulator {
            let boot_outcome = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(DriverError::Cancelled),
                timed = tokio::time::timeout_at(
                    startup_deadline,
                    self.simctl.ensure_booted(&self.udid),
                ) => timed,
            };
            match boot_outcome {
                Ok(Ok(())) => {}
                Ok(Err(err)) => return Err(map_ios_err("ensure_booted", err)),
                Err(_) => {
                    return Err(DriverError::Timeout {
                        operation: "ensure_booted".to_string(),
                        elapsed_ms: startup_started.elapsed().as_millis() as u64,
                        detail: format!(
                            "timed out after {}ms waiting for simulator boot (`xcrun simctl bootstatus -b`)",
                            self.config.startup_timeout.as_millis()
                        ),
                    });
                }
            }
        }

        if self.config.disable_animations {
            let already_on = self
                .record_prior_reduce_motion_locked(startup_deadline, cancel)
                .await?;
            if !already_on {
                let motion_outcome = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Err(DriverError::Cancelled),
                    timed = tokio::time::timeout_at(
                        startup_deadline,
                        self.simctl.set_reduce_motion(&self.udid, true),
                    ) => timed,
                };
                match motion_outcome {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => return Err(map_ios_err("set_reduce_motion", err)),
                    Err(_) => {
                        return Err(DriverError::Timeout {
                            operation: "set_reduce_motion".to_string(),
                            elapsed_ms: startup_started.elapsed().as_millis() as u64,
                            detail: format!(
                                "timed out after {}ms configuring simulator ReduceMotionEnabled",
                                self.config.startup_timeout.as_millis()
                            ),
                        });
                    }
                }
            }
        }

        let remaining_startup =
            startup_deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining_startup.is_zero() {
            return Err(DriverError::Timeout {
                operation: "ensure_session".to_string(),
                elapsed_ms: startup_started.elapsed().as_millis() as u64,
                detail: format!(
                    "startup timeout ({}ms) exhausted before launching DejaXCTestRunner",
                    self.config.startup_timeout.as_millis()
                ),
            });
        }

        let runner_cfg = IosRunnerConfig {
            udid: self.udid.clone(),
            deja_home: self.config.deja_home.clone(),
            env: self.config.env.clone(),
            startup_timeout: remaining_startup,
            request_timeout: self.config.request_timeout,
        };
        IosRunnerSession::start_with_lock(runner_cfg, Arc::clone(sim_lock), cancel.clone())
            .await
            .map_err(|err| map_ios_err("ensure_session", err))
    }

    fn lock_prior_reduce_motion(&self) -> StdMutexGuard<'_, Option<ReduceMotionState>> {
        self.prior_reduce_motion
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Records Reduce Motion before this driver first turns it on. Call with `lifecycle` and the
    /// simulator lock held.
    ///
    /// Returns `Ok(true)` ONLY when a fresh read just confirmed `ReduceMotionState::On`, allowing
    /// the caller to skip a redundant `defaults write ... -int 1`. Skipped while a value is already
    /// recorded (returning `Ok(false)` so the caller still enforces `1`): after a failed restore the
    /// simulator still has the `1` this driver wrote, which must not replace the original value. An
    /// unreadable value is left unrecorded, so `shutdown` never writes a guess.
    async fn record_prior_reduce_motion_locked(
        &self,
        startup_deadline: tokio::time::Instant,
        cancel: &CancellationToken,
    ) -> std::result::Result<bool, DriverError> {
        if self.lock_prior_reduce_motion().is_some() {
            return Ok(false);
        }
        let deadline =
            startup_deadline.min(tokio::time::Instant::now() + REDUCE_MOTION_READ_TIMEOUT);
        let read = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(DriverError::Cancelled),
            timed = tokio::time::timeout_at(
                deadline,
                self.simctl.read_reduce_motion(&self.udid),
            ) => timed,
        };
        match read {
            Ok(Ok(state)) => {
                *self.lock_prior_reduce_motion() = Some(state);
                Ok(state == ReduceMotionState::On)
            }
            Ok(Err(err)) => {
                warn!(
                    udid = %self.udid,
                    error = %err,
                    "could not read Reduce Motion; it will stay on after this session"
                );
                Ok(false)
            }
            Err(_) => {
                warn!(
                    udid = %self.udid,
                    "timed out reading Reduce Motion; it will stay on after this session"
                );
                Ok(false)
            }
        }
    }

    /// Puts Reduce Motion back to its recorded value, keeping the record if that fails so a later
    /// attach, invalidation, or `shutdown` can retry. Never fails the caller. Call with `lifecycle`
    /// held, after any runner is stopped; `lock_held` says whether the caller holds the simulator lock.
    async fn restore_prior_reduce_motion_locked(&self, lock_held: bool) {
        let Some(prior) = *self.lock_prior_reduce_motion() else {
            return;
        };
        let _temp_lock = if lock_held || prior == ReduceMotionState::On {
            None
        } else {
            match self.acquire_temp_simulator_lock() {
                Ok(lock) => Some(lock),
                Err(err) => {
                    warn!(
                        udid = %self.udid,
                        error = %err,
                        "could not lock the simulator; skipped restoring Reduce Motion"
                    );
                    return;
                }
            }
        };
        let restored = tokio::time::timeout(
            REDUCE_MOTION_RESTORE_TIMEOUT,
            self.simctl.restore_reduce_motion(&self.udid, prior),
        )
        .await;
        match restored {
            Ok(Ok(())) => *self.lock_prior_reduce_motion() = None,
            Ok(Err(err)) => warn!(
                udid = %self.udid,
                error = %err,
                "could not restore Reduce Motion"
            ),
            Err(_) => warn!(udid = %self.udid, "timed out restoring Reduce Motion"),
        }
    }

    /// [`Self::restore_prior_reduce_motion_locked`] for `Drop`, where nothing can be awaited. Runs on
    /// its own thread and runtime, so it works with or without a surrounding Tokio runtime, and blocks
    /// for at most [`REDUCE_MOTION_RESTORE_TIMEOUT`] plus process cleanup.
    fn restore_prior_reduce_motion_blocking(&self, lock_held: bool) {
        if self.lock_prior_reduce_motion().is_none() {
            return;
        }
        let restored = std::thread::scope(|scope| {
            std::thread::Builder::new()
                .name("deja-ios-motion-restore".to_string())
                .spawn_scoped(scope, || {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()?;
                    runtime.block_on(self.restore_prior_reduce_motion_locked(lock_held));
                    Ok::<(), std::io::Error>(())
                })
                .and_then(|worker| {
                    worker
                        .join()
                        .unwrap_or_else(|_| Err(std::io::Error::other("restore thread panicked")))
                })
        });
        if let Err(err) = restored {
            warn!(
                udid = %self.udid,
                error = %err,
                "could not restore Reduce Motion while dropping the session"
            );
        }
    }

    async fn get_handle_or_start(
        &self,
        cancel: &CancellationToken,
    ) -> std::result::Result<SessionHandle, DriverError> {
        if cancel.is_cancelled() {
            return Err(DriverError::Cancelled);
        }
        if let Some(handle) = self.lock_session().handle()
            && !handle.is_dirty()
        {
            return Ok(handle);
        }
        self.ensure_session_handle(cancel).await
    }

    async fn invalidate_session_if_matching(&self, base_url: &str) {
        let _lifecycle = self.lifecycle.lock().await;
        self.await_pending_wipe_locked().await;
        self.invalidate_session_locked(base_url).await;
    }

    async fn invalidate_session_locked(&self, base_url: &str) {
        self.await_pending_wipe_locked().await;
        // Declared before `taken` so that, if this future is dropped, the runner is torn down before
        // `Detached` is published.
        let _reset_guard = ResetStoppingGuard {
            session: &self.session,
        };
        let taken = {
            let mut guard = self.lock_session();
            let matches = guard
                .handle()
                .is_some_and(|handle| handle.client.base_url() == base_url);
            if matches {
                self.runner_pid.store(0, Ordering::SeqCst);
                Some(std::mem::replace(&mut *guard, SessionState::Stopping))
            } else {
                None
            }
        };
        if let Some(old) = taken {
            // Stop the runner first, so an interrupted action cannot keep typing during the restore,
            // but keep the simulator locked until the restore ends.
            let restore = ReduceMotionRestoreGuard::new(self, session_sim_lock(&old));
            let _ = teardown_session(old).await;
            restore.finish().await;
        }
    }

    fn acquire_temp_simulator_lock(&self) -> Result<SimulatorLockGuard> {
        #[cfg(test)]
        if let Some(ref locks_dir) = self.simulator_locks_dir {
            return acquire_simulator_lock_in_dir(locks_dir, &self.udid);
        }
        acquire_simulator_lock(&self.udid)
    }

    async fn acquire_simulator_ownership(
        &self,
        operation: &str,
        cancel: &CancellationToken,
    ) -> std::result::Result<SimulatorOwnershipLease<'_>, DriverError> {
        if cancel.is_cancelled() {
            return Err(DriverError::Cancelled);
        }
        let lifecycle_guard = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(DriverError::Cancelled),
            guard = self.lifecycle.lock() => guard,
        };
        if cancel.is_cancelled() {
            return Err(DriverError::Cancelled);
        }

        // Never start a mutating simulator operation while an earlier aborted state wipe is still
        // winding down.
        self.await_pending_wipe_locked().await;
        if cancel.is_cancelled() {
            return Err(DriverError::Cancelled);
        }

        // If an active session was marked dirty by a dropped in-flight RPC, tear it down first so
        // we never treat a dirty runner as healthy ownership.
        let existing_handle = self.lock_session().handle();
        if let Some(handle) = existing_handle
            && handle.is_dirty()
        {
            self.invalidate_session_locked(handle.client.base_url())
                .await;
            if cancel.is_cancelled() {
                return Err(DriverError::Cancelled);
            }
        }

        let already_owned = self.lock_session().handle().is_some();
        let temp_lock = if already_owned {
            None
        } else {
            Some(Arc::new(
                self.acquire_temp_simulator_lock()
                    .map_err(|err| map_ios_err(operation, err))?,
            ))
        };
        Ok(SimulatorOwnershipLease {
            temp_lock,
            _lifecycle: lifecycle_guard,
        })
    }

    /// Executes a path-confined `clear_state` wipe while holding `lease`, keeping simulator
    /// ownership alive across the blocking worker thread even if the async future is dropped
    /// mid-wipe (e.g., by an outer timeout).
    async fn run_clear_state_with_lease(
        &self,
        bundle_id: &str,
        lease: &SimulatorOwnershipLease<'_>,
        cancel: &CancellationToken,
    ) -> std::result::Result<(), DriverError> {
        let targets = self
            .simctl
            .prepare_clear_state_targets(&self.udid, bundle_id, cancel)
            .await
            .map_err(|err| map_ios_err("clear_state", err))?;
        self.wipe_targets_with_lease(targets, lease, cancel).await
    }

    /// Wipes already-resolved `targets` on a blocking worker bound to `lease` (see
    /// [`Self::run_clear_state_with_lease`]).
    async fn wipe_targets_with_lease(
        &self,
        targets: ClearStateTargets,
        lease: &SimulatorOwnershipLease<'_>,
        cancel: &CancellationToken,
    ) -> std::result::Result<(), DriverError> {
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let flag_for_worker = Arc::clone(&cancel_flag);
        // Keep the temporary OS simulator lock alive inside the blocking worker thread until the
        // wipe actually exits, even if the async future is dropped mid-wipe.
        let worker_lock = lease.temp_lock.clone();
        #[cfg(test)]
        let test_hook = self.on_clear_state_worker.clone();

        let (tx, rx) = tokio::sync::oneshot::channel();
        let handle = tokio::task::spawn_blocking(move || {
            let _lock_guard = worker_lock;
            #[cfg(test)]
            if let Some(hook) = test_hook {
                (hook.0)(&flag_for_worker);
            }
            let res = clear_state_targets_sync(&targets, &flag_for_worker);
            let _ = tx.send(res);
        });

        let mut wipe_guard = ActiveWipeGuard {
            cancel_flag,
            slot: &self.pending_wipe,
            handle: Some(handle),
        };

        let cancelled = {
            let handle_ref = wipe_guard.handle.as_mut().expect("active wipe handle");
            tokio::select! {
                biased;
                _ = cancel.cancelled() => true,
                res = handle_ref => {
                    wipe_guard.handle = None;
                    res.map_err(|err| DriverError::Io(std::io::Error::other(err.to_string())))?;
                    false
                }
            }
        };

        if cancelled {
            wipe_guard.cancel_flag.store(true, Ordering::SeqCst);
            if let Some(h) = wipe_guard.handle.as_mut() {
                let _ = h.await;
            }
            wipe_guard.handle = None;
            return Err(DriverError::Cancelled);
        }

        let worker_res = rx
            .await
            .map_err(|_| DriverError::Io(std::io::Error::other("clear_state worker dropped")))?;
        worker_res.map_err(|err| map_ios_err("clear_state", err))
    }

    fn keyboard_dismiss_verify_timeout(&self) -> Duration {
        #[cfg(test)]
        {
            self.keyboard_dismiss_verify_timeout
        }
        #[cfg(not(test))]
        {
            KEYBOARD_DISMISS_VERIFY_TIMEOUT
        }
    }

    /// Counts a capture that XCTest did not finish. `Err` once the breaker is open.
    fn record_tree_busy(
        &self,
        kind: TreeBusyKind,
        operation: &str,
        reason: &str,
    ) -> std::result::Result<(), DriverError> {
        match self.tree_busy.record_busy(kind) {
            Some(open) => Err(open.into_error(operation, reason)),
            None => Ok(()),
        }
    }

    fn remember_viewport(&self, tree: &HierarchyResponse) {
        if !tree.unchanged
            && let Some(size) = extract_viewport(&tree.nodes)
        {
            *self.viewport.lock().unwrap_or_else(|p| p.into_inner()) = Some(size);
            self.viewport_orientation_stale
                .store(false, Ordering::SeqCst);
        }
    }

    /// Refuses at once while the tree-busy breaker is open.
    fn admit_tree_capture(
        &self,
        operation: &str,
    ) -> std::result::Result<TreeAccess<'_>, DriverError> {
        self.tree_busy.admit().map_err(|open| {
            open.into_error(operation, "waiting for the screen to become readable again")
        })
    }

    async fn call_agent<T, Fut>(
        &self,
        handle: &SessionHandle,
        operation: &str,
        fut: Fut,
        cancel: &CancellationToken,
    ) -> std::result::Result<T, DriverError>
    where
        Fut: Future<Output = Result<T>>,
    {
        self.call_agent_with_timeout(handle, operation, fut, None, cancel)
            .await
    }

    async fn call_agent_with_timeout<T, Fut>(
        &self,
        handle: &SessionHandle,
        operation: &str,
        fut: Fut,
        local_timeout: Option<Duration>,
        cancel: &CancellationToken,
    ) -> std::result::Result<T, DriverError>
    where
        Fut: Future<Output = Result<T>>,
    {
        if cancel.is_cancelled() {
            return Err(DriverError::Cancelled);
        }
        let started = Instant::now();
        let mut rpc_guard = InFlightRpcGuard::new(Arc::clone(&handle.dirty));
        let outcome = match local_timeout {
            None => tokio::select! {
                biased;
                _ = cancel.cancelled() => None,
                res = fut => Some(Ok(res)),
            },
            Some(limit) => tokio::select! {
                biased;
                _ = cancel.cancelled() => None,
                timed = tokio::time::timeout(limit, fut) => Some(timed),
            },
        };

        // If cancellation or a local deadline interrupted an in-flight XCTest RPC, immediately
        // mark dirty and quiesce/invalidate the runner before returning so the next caller never
        // hits a stale `busyLock` 409 or suffers late UI mutations from the interrupted request.
        let res = match outcome {
            None => {
                handle.mark_dirty();
                self.invalidate_session_if_matching(handle.client.base_url())
                    .await;
                return Err(DriverError::Cancelled);
            }
            Some(Err(_)) => {
                handle.mark_dirty();
                self.invalidate_session_if_matching(handle.client.base_url())
                    .await;
                if is_tree_capture(operation) {
                    // A server-side wait can also overrun because the element came late.
                    let kind = if operation == "hierarchy" {
                        TreeBusyKind::Timeout
                    } else {
                        TreeBusyKind::Refused
                    };
                    self.record_tree_busy(kind, operation, "no answer before the deadline")?;
                }
                return Err(DriverError::Transport {
                    operation: operation.to_string(),
                    detail: format!(
                        "runner RPC `{operation}` exceeded local {}ms deadline; invalidated runner session",
                        local_timeout.map_or(0, |d| d.as_millis() as u64)
                    ),
                    transient: true,
                });
            }
            Some(Ok(res)) => res,
        };

        match res {
            Ok(val) => {
                rpc_guard.disarm();
                match operation {
                    "hierarchy" => self.tree_busy.reset(),
                    // Whether it saw a tree is up to its caller.
                    "wait_for_selector" => {}
                    _ => self.tree_busy.expect_new_screen(),
                }
                Ok(val)
            }
            Err(err) => {
                if is_dead_session_error(&err) {
                    handle.mark_dirty();
                    self.invalidate_session_if_matching(handle.client.base_url())
                        .await;
                    return Err(DriverError::Transport {
                        operation: operation.to_string(),
                        detail: err.to_string(),
                        transient: false,
                    });
                }
                if is_reqwest_timeout_error(&err) {
                    handle.mark_dirty();
                    self.invalidate_session_if_matching(handle.client.base_url())
                        .await;
                    if is_tree_capture(operation) {
                        let kind = TreeBusyKind::Timeout;
                        self.record_tree_busy(kind, operation, "the capture timed out")?;
                    }
                } else {
                    rpc_guard.disarm();
                    if is_tree_capture(operation)
                        && let IosDriverError::AgentHttpStatus {
                            status: 409,
                            ref body,
                            ..
                        } = err
                    {
                        self.record_tree_busy(TreeBusyKind::Refused, operation, body)?;
                    }
                }
                Err(map_agent_err(
                    operation,
                    started.elapsed().as_millis() as u64,
                    err,
                ))
            }
        }
    }

    async fn send_key_batches(
        &self,
        handle: &SessionHandle,
        app_id: &str,
        key: &str,
        modifiers: &[String],
        total_count: u32,
        cancel: &CancellationToken,
    ) -> std::result::Result<(), DriverError> {
        let mut remaining = total_count;
        while remaining > 0 {
            let batch = remaining.min(MAX_KEY_BATCH);
            let req = KeyRequest {
                app_id: app_id.to_string(),
                key: key.to_string(),
                modifiers: modifiers.to_vec(),
                count: Some(batch),
            };
            let resp = self
                .call_agent(handle, "press_key", handle.client.press_key(&req), cancel)
                .await?;
            if !resp.ok {
                return Err(DriverError::Transport {
                    operation: "press_key".to_string(),
                    detail: format!("agent returned ok=false for key `{key}`"),
                    transient: false,
                });
            }
            remaining -= batch;
        }
        Ok(())
    }

    /// Confirms that the app may open a link, if iOS asks, and waits until the app is in front.
    ///
    /// iOS decides with the associated domains of the app where a web link opens, so it can still end up
    /// in Safari. This is no error, because the option asks for the app without promising it. The next
    /// steps of the flow show whether the right screen opened.
    async fn confirm_opened_link(
        &self,
        app_id: &str,
        cancel: &CancellationToken,
    ) -> std::result::Result<(), DriverError> {
        let deadline = tokio::time::Instant::now() + LINK_VERIFY_TIMEOUT;
        // Also the end of each request, since a single one can take longer than all of this may.
        let deadline = Some(deadline);
        let is_over = || deadline.is_some_and(|end| tokio::time::Instant::now() >= end);
        // The question can appear a moment after the app was still in front.
        let mut in_front = 0;
        while !is_over() {
            let screen = match self
                .read_hierarchy(app_id, true, None, deadline, cancel)
                .await
            {
                Ok(screen) => screen,
                Err(DriverError::Cancelled) => return Err(DriverError::Cancelled),
                Err(err) => {
                    warn!(error = %err, "could not check whether the app opened the link");
                    return Ok(());
                }
            };
            if let Some(point) = find_open_in_app_button(&screen.nodes) {
                let tapped = self
                    .tap_before(SPRINGBOARD_BUNDLE_ID, point, deadline, cancel)
                    .await;
                match tapped {
                    Err(DriverError::Cancelled) => return Err(DriverError::Cancelled),
                    Err(_) if is_over() => break,
                    tapped => tapped?,
                }
                in_front = 0;
            } else if screen.state == "running_foreground" {
                in_front += 1;
                if in_front == 2 {
                    return Ok(());
                }
            } else {
                in_front = 0;
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(DriverError::Cancelled),
                _ = tokio::time::sleep(LINK_VERIFY_POLL) => {}
            }
        }
        warn!("the link opened in another app; check the associated domains of the app under test");
        Ok(())
    }

    /// [`PlatformDriver::hierarchy`] whose request ends at `deadline` at the latest.
    async fn read_hierarchy(
        &self,
        app_id: &str,
        include_system_ui: bool,
        known_hash: Option<&str>,
        deadline: Option<tokio::time::Instant>,
        cancel: &CancellationToken,
    ) -> std::result::Result<UiHierarchy, DriverError> {
        let access = self.admit_tree_capture("hierarchy")?;
        let probe_limit =
            matches!(access, TreeAccess::Probe(_)).then(|| self.tree_busy.config().probe_timeout);
        let handle = self.get_handle_or_start(cancel).await?;
        let time_limit = [probe_limit, time_left(deadline)]
            .into_iter()
            .flatten()
            .min();
        let resp = self
            .call_agent_with_timeout(
                &handle,
                "hierarchy",
                handle
                    .client
                    .hierarchy_with_known_hash(app_id, include_system_ui, known_hash),
                time_limit,
                cancel,
            )
            .await?;
        self.remember_viewport(&resp);
        Ok(hierarchy_response_to_ui(&resp))
    }

    /// [`PlatformDriver::tap_point`] whose request ends at `deadline` at the latest.
    async fn tap_before(
        &self,
        app_id: &str,
        point: UiPoint,
        deadline: Option<tokio::time::Instant>,
        cancel: &CancellationToken,
    ) -> std::result::Result<(), DriverError> {
        validate_point(point)?;
        let handle = self.get_handle_or_start(cancel).await?;
        let req = TapRequest {
            app_id: app_id.to_string(),
            x: point.x,
            y: point.y,
            count: Some(1),
            duration_ms: None,
        };
        let resp = self
            .call_agent_with_timeout(
                &handle,
                "tap_point",
                handle.client.tap(&req),
                time_left(deadline),
                cancel,
            )
            .await?;
        if !resp.ok {
            return Err(DriverError::Transport {
                operation: "tap_point".to_string(),
                detail: "agent returned ok=false".to_string(),
                transient: false,
            });
        }
        Ok(())
    }

    async fn observe_post_action(
        &self,
        req: &ActPayload,
        started: Instant,
        cancel: &CancellationToken,
    ) -> std::result::Result<ActOutcome, DriverError> {
        if let Some(delay_ms) = req.post_action_delay_ms
            && delay_ms > 0
        {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(DriverError::Cancelled),
                _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
            }
        }

        let (hierarchy, hierarchy_error) = if req.return_hierarchy {
            match self
                .hierarchy(
                    &req.app_id,
                    req.include_system_ui,
                    req.known_hash.as_deref(),
                    cancel,
                )
                .await
            {
                Ok(h) => (Some(h), None),
                Err(DriverError::Cancelled) => return Err(DriverError::Cancelled),
                Err(err) => (None, Some(err.to_string())),
            }
        } else {
            (None, None)
        };

        Ok(ActOutcome {
            action_ok: true,
            elapsed_ms: started.elapsed().as_millis() as u64,
            hierarchy,
            hierarchy_error,
        })
    }

    async fn scan_crash_immediate(
        &self,
        app_id: &str,
        since_ms: u64,
        until_ms: u64,
    ) -> std::result::Result<Option<DriverCrashSignal>, DriverError> {
        let Some(crash_dir) = self.config.crash_report_dir.clone() else {
            return Ok(None);
        };
        let opts = CrashSearchOptions {
            directory: crash_dir,
            app_id: app_id.to_string(),
            device_udid: Some(self.udid.clone()),
            since_ms,
            until_ms: until_ms.max(since_ms),
        };
        tokio::task::spawn_blocking(move || find_crash_report(&opts))
            .await
            .map_err(|err| DriverError::Io(std::io::Error::other(err.to_string())))?
            .map_err(|err| map_ios_err("check_app_crash", err))
    }

    async fn scan_crash_with_grace(
        &self,
        app_id: &str,
        since_ms: u64,
        until_ms: u64,
        grace: Duration,
        cancel: &CancellationToken,
    ) -> std::result::Result<Option<DriverCrashSignal>, DriverError> {
        let Some(crash_dir) = self.config.crash_report_dir.clone() else {
            return Ok(None);
        };
        let opts = CrashSearchOptions {
            directory: crash_dir,
            app_id: app_id.to_string(),
            device_udid: Some(self.udid.clone()),
            since_ms,
            until_ms: until_ms.max(since_ms),
        };
        find_crash_report_with_grace(&opts, grace, cancel)
            .await
            .map_err(|err| map_ios_err("check_app_crash", err))
    }

    async fn server_wait_for_selector(
        &self,
        req: &WaitSelectorRequest,
        cancel: &CancellationToken,
    ) -> std::result::Result<WaitSelectorOutcome, DriverError> {
        let started = Instant::now();
        let guard = match self.admit_tree_capture("wait_for_selector")? {
            TreeAccess::Normal => return self.server_wait_once(req, None, cancel).await,
            TreeAccess::Probe(guard) => guard,
        };
        let probe = self.tree_busy.config().probe_timeout;
        let mut first = req.clone();
        first.timeout = req.timeout.min(probe_wait(probe));
        first.return_hierarchy = true;
        let mut outcome = self.server_wait_once(&first, Some(probe), cancel).await?;
        drop(guard);
        // The capture can end after the time of the probe, but in that of the caller. It may show the element
        // already, and another one of such a screen is slow.
        let remaining = req.timeout.saturating_sub(started.elapsed());
        if !remaining.is_zero() {
            recheck_last_capture(&first, self.platform(), &mut outcome);
        }
        if !req.return_hierarchy {
            outcome.hierarchy = None;
        }
        if outcome.matched || first.timeout == req.timeout || remaining.is_zero() {
            return Ok(outcome);
        }
        // The tree is readable again, so the element gets the rest of its time.
        let polls = outcome.polls;
        first.timeout = remaining;
        first.return_hierarchy = req.return_hierarchy;
        outcome = self.server_wait_once(&first, None, cancel).await?;
        outcome.polls = outcome.polls.saturating_add(polls);
        outcome.elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        Ok(outcome)
    }

    /// One `/waitForSelector` request, which must be answered within `limit`.
    async fn server_wait_once(
        &self,
        req: &WaitSelectorRequest,
        limit: Option<Duration>,
        cancel: &CancellationToken,
    ) -> std::result::Result<WaitSelectorOutcome, DriverError> {
        let handle = self.get_handle_or_start(cancel).await?;
        let timeout_ms = u64::try_from(req.timeout.as_millis()).unwrap_or(60_000);
        let wire_req = WaitForSelectorRequest {
            app_id: req.app_id.clone(),
            identifier: req.selector.id.clone(),
            text: req.selector.text.clone(),
            text_match: req.selector.text.as_ref().map(|_| TextMatchMode::Exact),
            not_visible: Some(req.not_visible),
            wait_stable: Some(req.wait_stable),
            stable_polls: req.wait_stable.then_some(req.stable_polls as u32),
            timeout_ms: Some(timeout_ms),
            include_system_ui: Some(req.include_system_ui),
            return_hierarchy: Some(req.return_hierarchy),
        };

        let rpc_timeout = if timeout_ms > 0 {
            Duration::from_millis(timeout_ms.saturating_add(SERVER_WAIT_GRACE_MS))
        } else {
            self.config
                .request_timeout
                .min(ZERO_TIMEOUT_SINGLE_PROBE_CAP)
        };
        let rpc_timeout = limit.map_or(rpc_timeout, |limit| rpc_timeout.min(limit));

        let resp = self
            .call_agent_with_timeout(
                &handle,
                "wait_for_selector",
                handle.client.wait_for_selector(&wire_req),
                Some(rpc_timeout),
                cancel,
            )
            .await?;

        if let Some(tree) = &resp.hierarchy {
            self.remember_viewport(tree);
        }
        let ui_hierarchy = resp.hierarchy.as_ref().map(hierarchy_response_to_ui);
        let matched_node = resp.node.as_ref().map(hierarchy_node_to_ui_node);
        // Prefer building VisibleContext from the raw `ui_hierarchy` whenever present so exact
        // redaction always runs on raw node strings before whitespace collapsing; fall back to
        // `resp.visible_sample` (which Swift also sends raw/uncollapsed) only when no hierarchy
        // was returned.
        let visible_context = if resp.matched {
            VisibleContext::default()
        } else if let Some(ref h) = ui_hierarchy {
            build_visible_context_for_target(
                &h.nodes,
                &req.selector,
                req.redactor.as_ref(),
                req.provider_redactor.as_ref(),
                VisibleContext::DEFAULT_LIMIT,
            )
        } else if !resp.visible_sample.is_empty() {
            scrub_visible_sample(
                &resp.visible_sample,
                req.redactor.as_ref(),
                req.provider_redactor.as_ref(),
            )
        } else {
            VisibleContext::default()
        };

        let obtained_fresh =
            resp.matched || !resp.hierarchy_hash.is_empty() || ui_hierarchy.is_some();
        if !resp.matched && !obtained_fresh {
            self.record_tree_busy(
                TreeBusyKind::Refused,
                "wait_for_selector",
                "server-side waitForSelector captured no readable UI hierarchy snapshot",
            )?;
            return Err(DriverError::Transport {
                operation: "wait_for_selector".to_string(),
                detail: format!(
                    "server-side waitForSelector completed {} poll(s) without capturing a readable UI hierarchy snapshot",
                    resp.polls
                ),
                // Another try can read it, and OCR can stand in: see `is_unreadable_tree`.
                transient: true,
            });
        }
        self.tree_busy.reset();
        let settled_early = !req.timeout.is_zero()
            && resp.matched
            && Duration::from_millis(resp.elapsed_ms) < req.timeout;

        Ok(WaitSelectorOutcome {
            matched: resp.matched,
            elapsed_ms: resp.elapsed_ms,
            polls: resp.polls,
            settled_early,
            obtained_fresh_observation: obtained_fresh,
            hierarchy_hash: resp.hierarchy_hash,
            matched_node,
            visible_context,
            hierarchy: if req.return_hierarchy {
                ui_hierarchy
            } else {
                None
            },
        })
    }

    async fn try_runner_screenshot(
        &self,
        handle: &SessionHandle,
        viewport: UiSize,
        cancel: &CancellationToken,
    ) -> std::result::Result<RunnerScreenshotOutcome, DriverError> {
        // Leave >=2.0 s of the 3.0 s `CAPTURE_TIMEOUT` budget for `simctl` fallback (~380 ms).
        const RUNNER_SCREENSHOT_TIMEOUT: Duration = Duration::from_millis(1_000);

        if cancel.is_cancelled() {
            return Err(DriverError::Cancelled);
        }
        let mut rpc_guard = InFlightRpcGuard::new(Arc::clone(&handle.dirty));
        let outcome = tokio::select! {
            biased;
            _ = cancel.cancelled() => None,
            timed = tokio::time::timeout(
                RUNNER_SCREENSHOT_TIMEOUT,
                handle.client.screenshot_validated(),
            ) => Some(timed),
        };

        // Never await runner teardown inside trace capture: teardown can take up to 1.5 s and
        // releases the simulator lock before fallback `simctl` runs. Leaving `handle.dirty = true`
        // preserves simulator ownership during fallback; on a timeout we probe `/health` right
        // after `simctl` finishes to clear `dirty` if the read-only screenshot drained cleanly.
        let res = match outcome {
            None => {
                handle.mark_dirty();
                return Err(DriverError::Cancelled);
            }
            Some(Err(_)) => {
                handle.mark_dirty();
                debug!(
                    udid = %self.udid,
                    "in-process trace screenshot timed out; marked session dirty and falling back to simctl"
                );
                return Ok(RunnerScreenshotOutcome::Fallback { timed_out: true });
            }
            Some(Ok(res)) => res,
        };

        match res {
            Ok((bytes, pixels)) => {
                rpc_guard.disarm();
                if crate::simctl::display_matches_viewport_exact_orientation(pixels, viewport) {
                    return Ok(RunnerScreenshotOutcome::Captured(bytes));
                }
                debug!(
                    udid = %self.udid,
                    ?pixels,
                    viewport_w = viewport.width,
                    viewport_h = viewport.height,
                    "in-process trace screenshot dimensions/orientation did not match viewport; falling back to simctl"
                );
                Ok(RunnerScreenshotOutcome::Fallback { timed_out: false })
            }
            Err(err) => {
                let timed_out = is_reqwest_timeout_error(&err);
                if is_dead_session_error(&err) || timed_out {
                    handle.mark_dirty();
                } else {
                    rpc_guard.disarm();
                }
                debug!(
                    udid = %self.udid,
                    error = %err,
                    "in-process trace screenshot unavailable; falling back to simctl"
                );
                Ok(RunnerScreenshotOutcome::Fallback { timed_out })
            }
        }
    }

    async fn clear_dirty_if_runner_idle(
        &self,
        handle: &SessionHandle,
        remaining_budget: Duration,
        cancel: &CancellationToken,
    ) {
        const MAX_IDLE_PROBE_TIMEOUT: Duration = Duration::from_millis(250);
        const MIN_IDLE_PROBE_BUDGET: Duration = Duration::from_millis(20);
        let probe_timeout = remaining_budget.min(MAX_IDLE_PROBE_TIMEOUT);
        if probe_timeout < MIN_IDLE_PROBE_BUDGET || !handle.is_dirty() || cancel.is_cancelled() {
            return;
        }
        let probe = tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            res = tokio::time::timeout(probe_timeout, handle.client.health()) => res,
        };
        if let Ok(Ok(health)) = probe
            && health.status == "ok"
            && health.busy == Some(false)
        {
            handle.dirty.store(false, Ordering::SeqCst);
            debug!(
                udid = %self.udid,
                "runner finished slow trace screenshot and is idle; keeping warm session"
            );
        }
    }

    async fn take_simctl_screenshot(
        &self,
        viewport: Option<UiSize>,
        cancel: &CancellationToken,
    ) -> std::result::Result<Vec<u8>, DriverError> {
        if cancel.is_cancelled() {
            return Err(DriverError::Cancelled);
        }
        // `simctl` can only write a file: some versions take `-` for a file name, and refuse
        // `/dev/stdout`.
        let guard = TempFileGuard::new("screenshot", "png")?;
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(DriverError::Cancelled),
            res = self.simctl.screenshot_for_viewport(&self.udid, guard.path(), viewport) => {
                res.map_err(|err| map_ios_err("take_screenshot", err))
            }
        }
    }
}

impl Drop for IosDriver {
    /// Covers a driver dropped with Reduce Motion still on: `shutdown` never ran, timed out before it
    /// took the session, or could not restore. Same order: stop the runner, restore, unlock.
    fn drop(&mut self) {
        if self.lock_prior_reduce_motion().is_none() {
            return;
        }
        let session = std::mem::replace(&mut *self.lock_session(), SessionState::Detached);
        let sim_lock = session_sim_lock(&session);
        drop(session);
        self.restore_prior_reduce_motion_blocking(sim_lock.is_some());
    }
}

impl PlatformDriver for IosDriver {
    fn platform(&self) -> &'static str {
        "ios"
    }

    fn capabilities(&self) -> &DriverCapabilities {
        &self.capabilities
    }

    fn session_attach_count(&self) -> Option<u64> {
        Some(self.attach_count())
    }

    /// Dropping an in-flight RPC leaves the session dirty, so the next action would have to recycle
    /// the runner first. `request_timeout` bounds every capture instead.
    fn can_drop_hierarchy_capture(&self) -> bool {
        false
    }

    fn ensure_session<'a>(&'a self, cancel: &'a CancellationToken) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            let _ = self.ensure_session_handle(cancel).await?;
            // Whoever starts something new gets to look once.
            self.tree_busy.expect_new_screen();
            Ok(())
        })
    }

    fn launch_app<'a>(
        &'a self,
        app_id: &'a str,
        opts: &'a LaunchOptions,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(DriverError::Cancelled);
            }

            // Preserve Maestro's default `all: allow` permission grant when `permissions` is
            // omitted (`None`); an explicit empty map (`Some({})`) applies no permission changes.
            let default_permissions: BTreeMap<String, String>;
            let effective_permissions: &BTreeMap<String, String> = match &opts.permissions {
                None => {
                    default_permissions =
                        BTreeMap::from([("all".to_string(), "allow".to_string())]);
                    &default_permissions
                }
                Some(explicit) => explicit,
            };

            // Validate the entire launch specification (permissions, bundle ID, argument keys/values,
            // and env keys/values) BEFORE touching runner/simulator state.
            for (service, action) in effective_permissions {
                map_privacy_permission(service, action)
                    .map_err(|err| DriverError::InvalidArgument(err.to_string()))?;
            }
            let mut formatted_args = BTreeMap::new();
            for (key, value) in &opts.arguments {
                let formatted = format_launch_argument_value(value)
                    .map_err(|err| DriverError::InvalidArgument(err.to_string()))?;
                formatted_args.insert(key.clone(), formatted);
            }
            let bundle_id = validate_launch_inputs(app_id, &formatted_args, &opts.env)
                .map_err(|err| DriverError::InvalidArgument(err.to_string()))?;

            let handle = self.ensure_session_handle(cancel).await?;
            self.tree_busy.reset();
            *self.viewport.lock().unwrap_or_else(|p| p.into_inner()) = None;

            // Hold simulator ownership across all pre-launch and `simctl launch` mutations so a
            // concurrent `shutdown()` cannot release the simulator lock mid-launch.
            let ownership_lease = self
                .acquire_simulator_ownership("launch_app", cancel)
                .await?;

            if opts.clear_state {
                // Keep simulator ownership bound to the blocking wipe worker even if the caller
                // drops this future mid-wipe.
                self.run_clear_state_with_lease(&bundle_id, &ownership_lease, cancel)
                    .await?;
            } else if opts.stop_app {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Err(DriverError::Cancelled),
                    res = self.simctl.terminate_app(&self.udid, &bundle_id) => {
                        res.map_err(|err| map_ios_err("terminate_app", err))?;
                    }
                }
            }

            if opts.clear_keychain {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Err(DriverError::Cancelled),
                    res = self.simctl.clear_keychain(&self.udid) => {
                        res.map_err(|err| map_ios_err("clear_keychain", err))?;
                    }
                }
            }

            if !effective_permissions.is_empty() {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Err(DriverError::Cancelled),
                    res = self.simctl.set_permissions(&self.udid, &bundle_id, effective_permissions) => {
                        res.map_err(|err| map_ios_err("set_permissions", err))?;
                    }
                }
            }

            let launch_started_epoch_ms = now_epoch_ms();
            let deadline = tokio::time::Instant::now() + self.config.app_launch_timeout;
            let launch_timed = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(DriverError::Cancelled),
                timed = tokio::time::timeout_at(
                    deadline,
                    self.simctl.launch_app(&self.udid, &bundle_id, &formatted_args, &opts.env),
                ) => timed,
            };
            // Release the lifecycle ownership lease before entering `/warmup` so cancel/timeout
            // invalidation inside the warmup loop can acquire `self.lifecycle` cleanly.
            drop(ownership_lease);

            match launch_timed {
                Ok(Ok(_pid)) => {}
                Ok(Err(err)) => {
                    return Err(match err {
                        IosDriverError::InvalidArgument(_)
                        | IosDriverError::InvalidBundleId(_)
                        | IosDriverError::InvalidUdid(_) => {
                            DriverError::InvalidArgument(err.to_string())
                        }
                        other => DriverError::LaunchFailed {
                            app_id: bundle_id.clone(),
                            detail: other.to_string(),
                        },
                    });
                }
                Err(_) => {
                    if let Some(sig) = self
                        .scan_crash_with_grace(
                            &bundle_id,
                            launch_started_epoch_ms,
                            now_epoch_ms(),
                            self.config.crash_report_grace,
                            cancel,
                        )
                        .await?
                    {
                        return Err(DriverError::AppCrashed(sig));
                    }
                    return Err(DriverError::LaunchFailed {
                        app_id: bundle_id,
                        detail: format!(
                            "timed out after {}ms waiting for `xcrun simctl launch`",
                            self.config.app_launch_timeout.as_millis()
                        ),
                    });
                }
            }

            let mut last_detail = "app did not reach running_foreground".to_string();

            loop {
                if cancel.is_cancelled() {
                    return Err(DriverError::Cancelled);
                }

                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    break;
                }
                // Pass the full remaining launch budget (up to Swift's 60 s `/warmup` cap) so
                // slow simulator AX snapshots within `app_launch_timeout` are never discarded
                // by an artificial 1.8 s sub-chunk timeout.
                let request_ms = u64::try_from(remaining.as_millis())
                    .unwrap_or(MAX_SERVER_WARMUP_MS)
                    .min(MAX_SERVER_WARMUP_MS);
                let warmup_req = WarmupRequest {
                    app_id: bundle_id.clone(),
                    timeout_ms: Some(request_ms),
                    include_system_ui: Some(false),
                    // Its tree tells the size of the screen, and may be the only one that can be read.
                    return_hierarchy: Some(true),
                };

                let mut rpc_guard = InFlightRpcGuard::new(Arc::clone(&handle.dirty));
                let outcome = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => None,
                    timed = tokio::time::timeout(remaining, handle.client.warmup(&warmup_req)) => Some(timed),
                };

                let res = match outcome {
                    None => {
                        handle.mark_dirty();
                        self.invalidate_session_if_matching(handle.client.base_url())
                            .await;
                        return Err(DriverError::Cancelled);
                    }
                    Some(Err(_)) => {
                        handle.mark_dirty();
                        self.invalidate_session_if_matching(handle.client.base_url())
                            .await;
                        last_detail = format!(
                            "warmup HTTP request exceeded remaining launch budget ({}ms)",
                            remaining.as_millis()
                        );
                        break;
                    }
                    Some(Ok(res)) => res,
                };

                match res {
                    Ok(resp) if resp.ok && resp.state == "running_foreground" => {
                        rpc_guard.disarm();
                        if let Some(tree) = &resp.hierarchy {
                            self.remember_viewport(tree);
                        }
                        return Ok(());
                    }
                    Ok(resp) if resp.state == "not_running" => {
                        rpc_guard.disarm();
                        if let Some(sig) = self
                            .scan_crash_with_grace(
                                &bundle_id,
                                launch_started_epoch_ms,
                                now_epoch_ms(),
                                self.config.crash_report_grace,
                                cancel,
                            )
                            .await?
                        {
                            return Err(DriverError::AppCrashed(sig));
                        }
                        return Err(DriverError::LaunchFailed {
                            app_id: bundle_id,
                            detail: format!(
                                "app exited before reaching foreground (state={})",
                                resp.state
                            ),
                        });
                    }
                    Ok(resp) => {
                        rpc_guard.disarm();
                        last_detail = format!("app state was `{}` (ok={})", resp.state, resp.ok);
                        let sleep_for = Duration::from_millis(50)
                            .min(deadline.saturating_duration_since(tokio::time::Instant::now()));
                        if sleep_for.is_zero() {
                            break;
                        }
                        tokio::select! {
                            biased;
                            _ = cancel.cancelled() => return Err(DriverError::Cancelled),
                            _ = tokio::time::sleep(sleep_for) => {}
                        }
                    }
                    Err(IosDriverError::AgentHttpStatus { status: 409, .. }) => {
                        rpc_guard.disarm();
                        let sleep_for = Duration::from_millis(50)
                            .min(deadline.saturating_duration_since(tokio::time::Instant::now()));
                        if !sleep_for.is_zero() {
                            tokio::select! {
                                biased;
                                _ = cancel.cancelled() => return Err(DriverError::Cancelled),
                                _ = tokio::time::sleep(sleep_for) => {}
                            }
                        }
                        last_detail = "companion runner busy (HTTP 409) during warmup".to_string();
                    }
                    Err(IosDriverError::AgentHttpStatus {
                        status: 500, body, ..
                    }) => {
                        rpc_guard.disarm();
                        if body.contains("not_running")
                            && let Some(sig) = self
                                .scan_crash_immediate(
                                    &bundle_id,
                                    launch_started_epoch_ms,
                                    now_epoch_ms(),
                                )
                                .await?
                        {
                            return Err(DriverError::AppCrashed(sig));
                        }
                        last_detail = body;
                        let sleep_for = Duration::from_millis(50)
                            .min(deadline.saturating_duration_since(tokio::time::Instant::now()));
                        if sleep_for.is_zero() {
                            break;
                        }
                        tokio::select! {
                            biased;
                            _ = cancel.cancelled() => return Err(DriverError::Cancelled),
                            _ = tokio::time::sleep(sleep_for) => {}
                        }
                    }
                    Err(err) => {
                        if is_dead_session_error(&err) || is_reqwest_timeout_error(&err) {
                            handle.mark_dirty();
                            self.invalidate_session_if_matching(handle.client.base_url())
                                .await;
                            return Err(DriverError::Transport {
                                operation: "launch_app_warmup".to_string(),
                                detail: err.to_string(),
                                transient: false,
                            });
                        }
                        rpc_guard.disarm();
                        return Err(DriverError::LaunchFailed {
                            app_id: bundle_id,
                            detail: err.to_string(),
                        });
                    }
                }
            }

            if let Some(sig) = self
                .scan_crash_with_grace(
                    &bundle_id,
                    launch_started_epoch_ms,
                    now_epoch_ms(),
                    self.config.crash_report_grace,
                    cancel,
                )
                .await?
            {
                return Err(DriverError::AppCrashed(sig));
            }

            Err(DriverError::LaunchFailed {
                app_id: bundle_id,
                detail: format!(
                    "timed out after {}ms waiting for app warmup: {last_detail}",
                    self.config.app_launch_timeout.as_millis()
                ),
            })
        })
    }

    fn stop_app<'a>(
        &'a self,
        app_id: &'a str,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(DriverError::Cancelled);
            }
            let _lease = self.acquire_simulator_ownership("stop_app", cancel).await?;
            tokio::select! {
                biased;
                _ = cancel.cancelled() => Err(DriverError::Cancelled),
                res = self.simctl.terminate_app(&self.udid, app_id) => {
                    res.map_err(|err| map_ios_err("stop_app", err))
                }
            }
        })
    }

    fn kill_app<'a>(
        &'a self,
        app_id: &'a str,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(DriverError::Cancelled);
            }
            let _lease = self.acquire_simulator_ownership("kill_app", cancel).await?;
            tokio::select! {
                biased;
                _ = cancel.cancelled() => Err(DriverError::Cancelled),
                res = self.simctl.terminate_app(&self.udid, app_id) => {
                    res.map_err(|err| map_ios_err("kill_app", err))
                }
            }
        })
    }

    fn clear_state<'a>(
        &'a self,
        app_id: &'a str,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(DriverError::Cancelled);
            }
            let lease = self
                .acquire_simulator_ownership("clear_state", cancel)
                .await?;
            // Keep simulator ownership bound to the blocking worker until it exits, even if this
            // future is dropped early by an outer timeout.
            self.run_clear_state_with_lease(app_id, &lease, cancel)
                .await
        })
    }

    fn checkpoint_scope<'a>(
        &'a self,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, Option<String>> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(DriverError::Cancelled);
            }
            let runtime = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(DriverError::Cancelled),
                res = self.runtime_version() => {
                    res.map_err(|err| map_ios_err("checkpoint_scope", err))?
                }
            };
            Ok(Some(format!("ios:{}:{runtime}", self.udid)))
        })
    }

    fn snapshot_app_state<'a>(
        &'a self,
        app_id: &'a str,
        dest: &'a Path,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(DriverError::Cancelled);
            }
            let _lease = self
                .acquire_simulator_ownership("snapshot_app_state", cancel)
                .await?;
            let targets = self
                .simctl
                .prepare_clear_state_targets(&self.udid, app_id, cancel)
                .await
                .map_err(|err| map_ios_err("snapshot_app_state", err))?;
            snapshot_state_targets(&targets, dest, cancel)
                .await
                .map_err(|err| map_ios_err("snapshot_app_state", err))
        })
    }

    fn restore_app_state<'a>(
        &'a self,
        app_id: &'a str,
        src: &'a Path,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(DriverError::Cancelled);
            }
            let lease = self
                .acquire_simulator_ownership("restore_app_state", cancel)
                .await?;
            // Re-resolve containers now (paths change on reinstall) and validate the snapshot
            // before wiping anything, so an incompatible snapshot leaves app state untouched.
            let targets = self
                .simctl
                .prepare_clear_state_targets(&self.udid, app_id, cancel)
                .await
                .map_err(|err| map_ios_err("restore_app_state", err))?;
            let copies = plan_restore_copies(&targets, src)
                .map_err(|err| map_ios_err("restore_app_state", err))?;
            self.wipe_targets_with_lease(targets, &lease, cancel)
                .await?;
            run_restore_copies(&copies, cancel)
                .await
                .map_err(|err| map_ios_err("restore_app_state", err))
        })
    }

    fn clear_keychain<'a>(&'a self, cancel: &'a CancellationToken) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(DriverError::Cancelled);
            }
            let _lease = self
                .acquire_simulator_ownership("clear_keychain", cancel)
                .await?;
            tokio::select! {
                biased;
                _ = cancel.cancelled() => Err(DriverError::Cancelled),
                res = self.simctl.clear_keychain(&self.udid) => {
                    res.map_err(|err| map_ios_err("clear_keychain", err))
                }
            }
        })
    }

    fn open_link<'a>(
        &'a self,
        app_id: Option<&'a str>,
        url: &'a str,
        opts: &'a OpenLinkOptions,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(DriverError::Cancelled);
            }
            let validated_url = validate_open_link_url(url)
                .map_err(|err| DriverError::InvalidArgument(err.to_string()))?;

            if opts.browser == Some(true) {
                let parsed = reqwest::Url::parse(&validated_url)
                    .map_err(|err| DriverError::InvalidArgument(err.to_string()))?;
                let scheme = parsed.scheme();
                if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
                    return Err(DriverError::InvalidArgument(format!(
                        "openLink with `browser: true` requires an http or https URL on iOS, got `{scheme}`"
                    )));
                }
            }

            let lease = self
                .acquire_simulator_ownership("open_link", cancel)
                .await?;

            tokio::select! {
                biased;
                _ = cancel.cancelled() => Err(DriverError::Cancelled),
                res = self.simctl.open_link(&self.udid, &validated_url) => {
                    res.map_err(|err| match err {
                        IosDriverError::InvalidArgument(_) | IosDriverError::InvalidUdid(_) => {
                            DriverError::InvalidArgument(err.to_string())
                        }
                        other => DriverError::NavigationFailed {
                            target: validated_url,
                            detail: other.to_string(),
                        },
                    })
                }
            }?;
            // The runner may have to start for this, which needs the simulator.
            drop(lease);
            match app_id {
                Some(app_id) if opts.auto_verify == Some(true) && opts.browser != Some(true) => {
                    self.confirm_opened_link(app_id, cancel).await
                }
                _ => Ok(()),
            }
        })
    }

    fn get_clipboard<'a>(
        &'a self,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, Option<String>> {
        Box::pin(async move {
            let _lease = self
                .acquire_simulator_ownership("get_clipboard", cancel)
                .await?;
            tokio::select! {
                biased;
                _ = cancel.cancelled() => Err(DriverError::Cancelled),
                res = self.simctl.get_clipboard(&self.udid) => {
                    res.map_err(|err| map_ios_err("get_clipboard", err))
                }
            }
        })
    }

    fn set_clipboard<'a>(
        &'a self,
        text: &'a str,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            let _lease = self
                .acquire_simulator_ownership("set_clipboard", cancel)
                .await?;
            tokio::select! {
                biased;
                _ = cancel.cancelled() => Err(DriverError::Cancelled),
                res = self.simctl.set_clipboard(&self.udid, text) => {
                    res.map_err(|err| map_ios_err("set_clipboard", err))
                }
            }
        })
    }

    fn set_location<'a>(
        &'a self,
        point: GeoPoint,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            let _lease = self
                .acquire_simulator_ownership("set_location", cancel)
                .await?;
            tokio::select! {
                biased;
                _ = cancel.cancelled() => Err(DriverError::Cancelled),
                res = self.simctl.set_location(&self.udid, point.latitude, point.longitude) => {
                    res.map_err(|err| map_ios_err("set_location", err))
                }
            }
        })
    }

    fn set_orientation<'a>(
        &'a self,
        _app_id: &'a str,
        orientation: DeviceOrientation,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            let handle = self.get_handle_or_start(cancel).await?;
            let req = OrientationRequest {
                orientation: orientation.as_str().to_string(),
            };
            let resp = self
                .call_agent(
                    &handle,
                    "set_orientation",
                    handle.client.set_orientation(&req),
                    cancel,
                )
                .await?;
            if !resp.ok {
                return Err(DriverError::Transport {
                    operation: "set_orientation".to_string(),
                    detail: "agent returned ok=false".to_string(),
                    transient: false,
                });
            }
            // Keep `viewport` intact so `simctl` dual-display selection (which accepts swapped
            // axes) retains its display hint, while invalidating the orientation-sensitive
            // in-process trace fast path until the next fresh hierarchy refreshes the axes.
            self.viewport_orientation_stale
                .store(true, Ordering::SeqCst);
            Ok(())
        })
    }

    fn add_media<'a>(
        &'a self,
        paths: &'a [PathBuf],
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(DriverError::Cancelled);
            }
            let _lease = self
                .acquire_simulator_ownership("add_media", cancel)
                .await?;
            tokio::select! {
                biased;
                _ = cancel.cancelled() => Err(DriverError::Cancelled),
                res = self.simctl.add_media(&self.udid, paths) => {
                    res.map_err(|err| map_ios_err("add_media", err))
                }
            }
        })
    }

    fn hierarchy<'a>(
        &'a self,
        app_id: &'a str,
        include_system_ui: bool,
        known_hash: Option<&'a str>,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, UiHierarchy> {
        Box::pin(self.read_hierarchy(app_id, include_system_ui, known_hash, None, cancel))
    }

    fn last_viewport<'a>(
        &'a self,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, Option<UiSize>> {
        let size = *self.viewport.lock().unwrap_or_else(|p| p.into_inner());
        Box::pin(async move { Ok(size) })
    }

    fn tap_point<'a>(
        &'a self,
        app_id: &'a str,
        point: UiPoint,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(self.tap_before(app_id, point, None, cancel))
    }

    fn long_press_point<'a>(
        &'a self,
        app_id: &'a str,
        point: UiPoint,
        duration_ms: Option<u64>,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            validate_point(point)?;
            let handle = self.get_handle_or_start(cancel).await?;
            let req = TapRequest {
                app_id: app_id.to_string(),
                x: point.x,
                y: point.y,
                count: Some(1),
                duration_ms: Some(duration_ms.unwrap_or(DEFAULT_LONG_PRESS_MS).max(1)),
            };
            let resp = self
                .call_agent(&handle, "long_press_point", handle.client.tap(&req), cancel)
                .await?;
            if !resp.ok {
                return Err(DriverError::Transport {
                    operation: "long_press_point".to_string(),
                    detail: "agent returned ok=false".to_string(),
                    transient: false,
                });
            }
            Ok(())
        })
    }

    fn double_tap_point<'a>(
        &'a self,
        app_id: &'a str,
        point: UiPoint,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            validate_point(point)?;
            let handle = self.get_handle_or_start(cancel).await?;
            let req = TapRequest {
                app_id: app_id.to_string(),
                x: point.x,
                y: point.y,
                count: Some(2),
                duration_ms: None,
            };
            let resp = self
                .call_agent(&handle, "double_tap_point", handle.client.tap(&req), cancel)
                .await?;
            if !resp.ok {
                return Err(DriverError::Transport {
                    operation: "double_tap_point".to_string(),
                    detail: "agent returned ok=false".to_string(),
                    transient: false,
                });
            }
            Ok(())
        })
    }

    fn swipe<'a>(
        &'a self,
        params: &'a SwipeParams,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            validate_point(params.start)?;
            validate_point(params.end)?;
            let handle = self.get_handle_or_start(cancel).await?;
            let req = SwipeRequest {
                app_id: params.app_id.clone(),
                start_x: params.start.x,
                start_y: params.start.y,
                end_x: params.end.x,
                end_y: params.end.y,
                duration_ms: Some(params.duration_ms),
                hold_duration_ms: params.hold_duration_ms,
            };
            let resp = self
                .call_agent(&handle, "swipe", handle.client.swipe(&req), cancel)
                .await?;
            if !resp.ok {
                return Err(DriverError::Transport {
                    operation: "swipe".to_string(),
                    detail: "agent returned ok=false".to_string(),
                    transient: false,
                });
            }
            Ok(())
        })
    }

    fn input_text<'a>(
        &'a self,
        app_id: &'a str,
        text: &'a str,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            let handle = self.get_handle_or_start(cancel).await?;
            let req = TypeRequest {
                app_id: app_id.to_string(),
                text: text.to_string(),
                settle_keyboard: Some(true),
            };
            let resp = self
                .call_agent(&handle, "input_text", handle.client.type_text(&req), cancel)
                .await?;
            if !resp.ok {
                return Err(DriverError::Transport {
                    operation: "input_text".to_string(),
                    detail: "agent returned ok=false".to_string(),
                    transient: false,
                });
            }
            Ok(())
        })
    }

    fn erase_text<'a>(
        &'a self,
        app_id: &'a str,
        count: u32,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(DriverError::Cancelled);
            }
            if count == 0 {
                return Ok(());
            }
            let handle = self.get_handle_or_start(cancel).await?;
            self.send_key_batches(&handle, app_id, "delete", &[], count, cancel)
                .await
        })
    }

    fn press_key<'a>(
        &'a self,
        app_id: &'a str,
        key: &'a KeyPress,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(DriverError::Cancelled);
            }
            let (normalized, modifiers) = validate_key_press(&key.key, &key.modifiers)?;
            if normalized == BACK_KEY {
                for _ in 0..key.count {
                    self.back(app_id, cancel).await?;
                }
                return Ok(());
            }
            if key.count == 0 {
                return Ok(());
            }
            let handle = self.get_handle_or_start(cancel).await?;
            self.send_key_batches(&handle, app_id, &normalized, &modifiers, key.count, cancel)
                .await
        })
    }

    fn hide_keyboard<'a>(
        &'a self,
        app_id: &'a str,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            let tree = self.hierarchy(app_id, true, None, cancel).await?;
            if !has_visible_keyboard(&tree.nodes) {
                return Ok(());
            }
            let Some(dismiss_point) = find_keyboard_dismiss_target(&tree.nodes) else {
                return Err(DriverError::Transport {
                    operation: "hide_keyboard".to_string(),
                    detail: "visible iOS keyboard has no safe non-submitting dismissal button; refusing to press Return".to_string(),
                    transient: false,
                });
            };
            self.tap_point(app_id, dismiss_point, cancel).await?;

            // Re-check hierarchy to verify the keyboard actually dismissed (allowing a brief
            // animation settle window before failing closed).
            let deadline = tokio::time::Instant::now() + self.keyboard_dismiss_verify_timeout();
            let mut delay = Duration::from_millis(40);
            loop {
                let post = self.hierarchy(app_id, true, None, cancel).await?;
                if !has_visible_keyboard(&post.nodes) {
                    return Ok(());
                }
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    return Err(DriverError::Transport {
                        operation: "hide_keyboard".to_string(),
                        detail: "tapped keyboard dismissal button, but the iOS keyboard remained visible".to_string(),
                        transient: false,
                    });
                }
                let sleep_for = delay.min(remaining);
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Err(DriverError::Cancelled),
                    _ = tokio::time::sleep(sleep_for) => {}
                }
                delay = (delay * 2).min(Duration::from_millis(120));
            }
        })
    }

    fn back<'a>(&'a self, app_id: &'a str, cancel: &'a CancellationToken) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            let screen = self.hierarchy(app_id, false, None, cancel).await?;
            if let Some(point) = find_back_button(&screen.nodes) {
                return self.tap_point(app_id, point, cancel).await;
            }
            // Does nothing on the first screen of an app, like the gesture of a user.
            let Some(viewport) = screen.viewport else {
                return Err(DriverError::Transport {
                    operation: "back".to_string(),
                    detail: "the screen of the app has no size, so there is no edge to swipe from"
                        .to_string(),
                    transient: true,
                });
            };
            let y = viewport.height / 2.0;
            let swipe = SwipeParams {
                app_id: app_id.to_string(),
                start: UiPoint::new(1.0, y),
                end: UiPoint::new(viewport.width * 0.8, y),
                duration_ms: BACK_SWIPE_MS,
                hold_duration_ms: None,
            };
            self.swipe(&swipe, cancel).await
        })
    }

    fn take_screenshot<'a>(
        &'a self,
        _app_id: &'a str,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, Vec<u8>> {
        Box::pin(async move {
            // Only the size seen last: reading the tree here would lose the screenshots of a dead or
            // hung app.
            let viewport = *self.viewport.lock().unwrap_or_else(|p| p.into_inner());
            self.take_simctl_screenshot(viewport, cancel).await
        })
    }

    fn take_trace_screenshot<'a>(
        &'a self,
        _app_id: &'a str,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, Vec<u8>> {
        Box::pin(async move {
            // Keep total work (including the optional post-fallback `/health` probe) safely inside
            // `deja_flow::CAPTURE_TIMEOUT` (3.0 s) so a slow probe never discards an already
            // captured `simctl` fallback PNG.
            const IDLE_PROBE_SOFT_DEADLINE: Duration = Duration::from_millis(2_500);
            let started = Instant::now();
            if cancel.is_cancelled() {
                return Err(DriverError::Cancelled);
            }
            // Only the size seen last: reading the tree here would lose the screenshots of a dead or
            // hung app.
            let viewport = *self.viewport.lock().unwrap_or_else(|p| p.into_inner());

            // Fast path for `--trace` only: use an already-attached clean runner (`GET /screenshot`)
            // when the last observed viewport is known, avoiding `xcrun simctl io` subprocess
            // overhead on every traced step. Keep `take_screenshot` on `simctl` for explicit
            // `takeScreenshot`, `assertScreenshot`, `deja shots`, OCR, and failure evidence.
            let live_handle = self.lock_session().handle().filter(|h| !h.is_dirty());
            let mut timed_out_handle: Option<SessionHandle> = None;
            if !self.viewport_orientation_stale.load(Ordering::SeqCst)
                && let Some(vp) = viewport.filter(|size| size.is_positive())
                && let Some(handle) = live_handle
            {
                match self.try_runner_screenshot(&handle, vp, cancel).await? {
                    RunnerScreenshotOutcome::Captured(bytes) => return Ok(bytes),
                    RunnerScreenshotOutcome::Fallback { timed_out } => {
                        if timed_out {
                            timed_out_handle = Some(handle);
                        }
                    }
                }
            }

            let bytes = self.take_simctl_screenshot(viewport, cancel).await?;
            if let Some(handle) = timed_out_handle {
                let remaining = IDLE_PROBE_SOFT_DEADLINE.saturating_sub(started.elapsed());
                self.clear_dirty_if_runner_idle(&handle, remaining, cancel)
                    .await;
            }
            Ok(bytes)
        })
    }

    fn check_app_crash<'a>(
        &'a self,
        app_id: &'a str,
        since_epoch_ms: u64,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, Option<DriverCrashSignal>> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(DriverError::Cancelled);
            }
            let now_ms = now_epoch_ms();

            // 1. Fast immediate scan without sleeping.
            if let Some(sig) = self
                .scan_crash_immediate(app_id, since_epoch_ms, now_ms)
                .await?
            {
                return Ok(Some(sig));
            }

            // 2. If a clean runner session is live, probe `/appState`: when the app is still
            //    alive, skip the grace window completely (0 ms penalty on normal assertion
            //    failures). If the runner was marked dirty by a dropped RPC, tear it down first.
            let existing_handle = self.lock_session().handle();
            if let Some(handle) = existing_handle {
                if handle.is_dirty() {
                    self.invalidate_session_if_matching(handle.client.base_url())
                        .await;
                } else {
                    let probe_timeout = Duration::from_secs(2).min(self.config.request_timeout);
                    let mut rpc_guard = InFlightRpcGuard::new(Arc::clone(&handle.dirty));
                    let probe_outcome = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => None,
                        timed = tokio::time::timeout(probe_timeout, handle.client.app_state(app_id)) => Some(timed),
                    };
                    match probe_outcome {
                        None => {
                            handle.mark_dirty();
                            self.invalidate_session_if_matching(handle.client.base_url())
                                .await;
                            return Err(DriverError::Cancelled);
                        }
                        Some(Err(_)) => {
                            handle.mark_dirty();
                            self.invalidate_session_if_matching(handle.client.base_url())
                                .await;
                        }
                        Some(Ok(Ok(state))) if is_app_alive_state(&state.state) => {
                            rpc_guard.disarm();
                            return Ok(None);
                        }
                        Some(Ok(Err(ref err)))
                            if is_dead_session_error(err) || is_reqwest_timeout_error(err) =>
                        {
                            handle.mark_dirty();
                            self.invalidate_session_if_matching(handle.client.base_url())
                                .await;
                        }
                        Some(Ok(_)) => {
                            rpc_guard.disarm();
                        }
                    }
                }
            }

            // 3. App is `not_running`/`unknown` (or `/appState` could not confirm liveness):
            //    capture a fresh timestamp AFTER the `/appState` probe so reports written
            //    throughout the full `crash_report_grace` period are included.
            let grace_start_ms = now_epoch_ms();
            self.scan_crash_with_grace(
                app_id,
                since_epoch_ms,
                grace_start_ms,
                self.config.crash_report_grace,
                cancel,
            )
            .await
        })
    }

    fn shutdown<'a>(&'a self) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            let _lifecycle = self.lifecycle.lock().await;
            // Wait for any aborted blocking state-wipe worker to exit BEFORE tearing down the
            // runner session and releasing the simulator advisory lock.
            self.await_pending_wipe_locked().await;
            // Declared before `taken` so that, if this future is dropped, the runner is torn down
            // before `Detached` is published.
            let _reset_guard = ResetStoppingGuard {
                session: &self.session,
            };
            let taken = {
                let mut guard = self.lock_session();
                self.runner_pid.store(0, Ordering::SeqCst);
                if matches!(*guard, SessionState::Detached) {
                    SessionState::Detached
                } else {
                    std::mem::replace(&mut *guard, SessionState::Stopping)
                }
            };
            // Same order as `invalidate_session_locked`: stop the runner, then restore while the
            // simulator is still locked.
            let restore = ReduceMotionRestoreGuard::new(self, session_sim_lock(&taken));
            let teardown_res = teardown_session(taken).await;
            restore.finish().await;
            teardown_res.map_err(|err| map_ios_err("shutdown", err))
        })
    }

    fn act_and_observe<'a>(
        &'a self,
        req: &'a ActPayload,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ActOutcome> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(DriverError::Cancelled);
            }
            let started = Instant::now();

            // `DejaXCTestRunner`'s `/act` clamps `postActionDelayMs` at 5,000 ms. For longer
            // delays, run the primitive action, wait the full duration locally (racing `cancel`),
            // and then capture the post-action hierarchy so long delays are never silently truncated.
            if req
                .post_action_delay_ms
                .is_some_and(|ms| ms > self.max_server_post_action_delay_ms())
            {
                match &req.action {
                    ActAction::Tap { x, y } => {
                        self.tap_point(&req.app_id, UiPoint::new(*x, *y), cancel)
                            .await?;
                    }
                    ActAction::LongPress { x, y, duration_ms } => {
                        self.long_press_point(
                            &req.app_id,
                            UiPoint::new(*x, *y),
                            *duration_ms,
                            cancel,
                        )
                        .await?;
                    }
                    ActAction::DoubleTap { x, y } => {
                        self.double_tap_point(&req.app_id, UiPoint::new(*x, *y), cancel)
                            .await?;
                    }
                    ActAction::Swipe {
                        start,
                        end,
                        duration_ms,
                        hold_duration_ms,
                    } => {
                        let params = SwipeParams {
                            app_id: req.app_id.clone(),
                            start: *start,
                            end: *end,
                            duration_ms: *duration_ms,
                            hold_duration_ms: *hold_duration_ms,
                        };
                        self.swipe(&params, cancel).await?;
                    }
                    ActAction::InputText { text } => {
                        self.input_text(&req.app_id, text, cancel).await?;
                    }
                    ActAction::EraseText { count } => {
                        self.erase_text(&req.app_id, *count, cancel).await?;
                    }
                    ActAction::PressKey {
                        key,
                        modifiers,
                        count,
                    } => {
                        let kp = KeyPress {
                            key: key.clone(),
                            modifiers: modifiers.clone(),
                            count: *count,
                        };
                        self.press_key(&req.app_id, &kp, cancel).await?;
                    }
                    ActAction::HideKeyboard => {
                        self.hide_keyboard(&req.app_id, cancel).await?;
                    }
                    ActAction::Back => self.back(&req.app_id, cancel).await?,
                }
                return self.observe_post_action(req, started, cancel).await;
            }

            let act_kind = match &req.action {
                ActAction::Back => {
                    self.back(&req.app_id, cancel).await?;
                    return self.observe_post_action(req, started, cancel).await;
                }
                ActAction::HideKeyboard => {
                    self.hide_keyboard(&req.app_id, cancel).await?;
                    return self.observe_post_action(req, started, cancel).await;
                }
                ActAction::Tap { x, y } => {
                    validate_point(UiPoint::new(*x, *y))?;
                    ActKind::Tap {
                        x: *x,
                        y: *y,
                        count: Some(1),
                        duration_ms: None,
                    }
                }
                ActAction::LongPress { x, y, duration_ms } => {
                    validate_point(UiPoint::new(*x, *y))?;
                    ActKind::Tap {
                        x: *x,
                        y: *y,
                        count: Some(1),
                        duration_ms: Some(duration_ms.unwrap_or(DEFAULT_LONG_PRESS_MS).max(1)),
                    }
                }
                ActAction::DoubleTap { x, y } => {
                    validate_point(UiPoint::new(*x, *y))?;
                    ActKind::Tap {
                        x: *x,
                        y: *y,
                        count: Some(2),
                        duration_ms: None,
                    }
                }
                ActAction::Swipe {
                    start,
                    end,
                    duration_ms,
                    hold_duration_ms,
                } => {
                    validate_point(*start)?;
                    validate_point(*end)?;
                    ActKind::Swipe {
                        start_x: start.x,
                        start_y: start.y,
                        end_x: end.x,
                        end_y: end.y,
                        duration_ms: Some(*duration_ms),
                        hold_duration_ms: *hold_duration_ms,
                    }
                }
                ActAction::InputText { text } => ActKind::Type {
                    text: text.clone(),
                    settle_keyboard: Some(true),
                },
                ActAction::EraseText { count } => {
                    if *count == 0 {
                        return self.observe_post_action(req, started, cancel).await;
                    }
                    let handle = self.get_handle_or_start(cancel).await?;
                    let mut remaining = *count;
                    if remaining > MAX_KEY_BATCH {
                        let pre_count = remaining - ((remaining - 1) % MAX_KEY_BATCH + 1);
                        self.send_key_batches(
                            &handle,
                            &req.app_id,
                            "delete",
                            &[],
                            pre_count,
                            cancel,
                        )
                        .await?;
                        remaining -= pre_count;
                    }
                    ActKind::Key {
                        key: "delete".to_string(),
                        modifiers: Vec::new(),
                        count: Some(remaining),
                    }
                }
                ActAction::PressKey {
                    key,
                    modifiers,
                    count,
                } => {
                    let (normalized, modifiers) = validate_key_press(key, modifiers)?;
                    if normalized == BACK_KEY {
                        for _ in 0..*count {
                            self.back(&req.app_id, cancel).await?;
                        }
                        return self.observe_post_action(req, started, cancel).await;
                    }
                    if *count == 0 {
                        return self.observe_post_action(req, started, cancel).await;
                    }
                    let handle = self.get_handle_or_start(cancel).await?;
                    let mut remaining = *count;
                    if remaining > MAX_KEY_BATCH {
                        let pre_count = remaining - ((remaining - 1) % MAX_KEY_BATCH + 1);
                        self.send_key_batches(
                            &handle,
                            &req.app_id,
                            &normalized,
                            &modifiers,
                            pre_count,
                            cancel,
                        )
                        .await?;
                        remaining -= pre_count;
                    }
                    ActKind::Key {
                        key: normalized,
                        modifiers,
                        count: Some(remaining),
                    }
                }
            };

            let handle = self.get_handle_or_start(cancel).await?;
            // The action itself needs no tree, so it must not wait for one that nobody could read so far.
            let skips_tree = req.return_hierarchy && !self.tree_busy.is_closed();
            let wire_req = ActRequest {
                app_id: req.app_id.clone(),
                kind: act_kind,
                post_action_delay_ms: req.post_action_delay_ms,
                return_hierarchy: Some(req.return_hierarchy && !skips_tree),
                include_system_ui: Some(req.include_system_ui),
                known_hash: req.known_hash.clone(),
            };
            let resp = self
                .call_agent(
                    &handle,
                    "act_and_observe",
                    handle.client.act(&wire_req),
                    cancel,
                )
                .await?;
            let mut hierarchy_error = resp.hierarchy_error;
            if resp.hierarchy.is_some() {
                self.tree_busy.reset();
            } else if hierarchy_error.is_some() {
                // Only counted: the action is done. An error here would call it failed, and could repeat it.
                let _ = self.record_tree_busy(
                    TreeBusyKind::Refused,
                    "act_and_observe",
                    "no post-action hierarchy",
                );
            }
            if skips_tree {
                hierarchy_error.get_or_insert_with(|| SKIPPED_TREE.to_string());
            }
            Ok(ActOutcome {
                action_ok: resp.ok,
                elapsed_ms: if resp.elapsed_ms > 0 {
                    resp.elapsed_ms
                } else {
                    started.elapsed().as_millis() as u64
                },
                hierarchy: resp.hierarchy.as_ref().map(hierarchy_response_to_ui),
                hierarchy_error,
            })
        })
    }

    fn wait_for_selector<'a>(
        &'a self,
        req: &'a WaitSelectorRequest,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, WaitSelectorOutcome> {
        Box::pin(async move {
            let use_server_wait = req.selector.is_simple_literal_for_server_wait()
                && req.timeout <= MAX_SERVER_WAIT_TIMEOUT
                && req.fail_fast_on_settle_polls.is_none()
                && (!req.wait_stable || (2..=10).contains(&req.stable_polls));

            if use_server_wait {
                self.server_wait_for_selector(req, cancel).await
            } else {
                wait_local(self, req, cancel).await
            }
        })
    }
}

/// Capabilities genuinely supported by [`IosDriver`].
///
/// iOS has no system Back button, but [`IosDriver`] goes back in the app for it. Advertises [`DriverCapability::DisableAnimations`]
/// when `disable_animations` is enabled (the default).
fn ios_capabilities(disable_animations: bool) -> DriverCapabilities {
    let mut caps = vec![
        DriverCapability::AccessibilityTree,
        DriverCapability::SystemBack,
        DriverCapability::ClearState,
        DriverCapability::ClearKeychain,
        DriverCapability::CompoundAct,
        DriverCapability::ServerSideWait,
        DriverCapability::HierarchyHashShortCircuit,
        DriverCapability::HoldScroll,
        DriverCapability::AppCrashReports,
    ];
    if disable_animations {
        caps.push(DriverCapability::DisableAnimations);
    }
    DriverCapabilities::with(caps)
}

/// Derives platform-neutral `checked` state for XCTest checkable controls (`Switch`, `CheckBox`,
/// `Toggle`, `RadioButton`, and their `XCUIElementType*` forms) from `node.value`.
fn derive_checked_state(element_type: &str, value: Option<&str>) -> bool {
    let checkable = matches!(
        element_type.trim().to_ascii_lowercase().as_str(),
        "switch"
            | "checkbox"
            | "toggle"
            | "radiobutton"
            | "xcuielementtypeswitch"
            | "xcuielementtypecheckbox"
            | "xcuielementtypetoggle"
            | "xcuielementtyperadiobutton"
    );
    if !checkable {
        return false;
    }
    let Some(raw) = value else {
        return false;
    };
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "on"
    )
}

/// Converts a `DejaXCTestRunner` [`HierarchyNode`] into a platform-neutral [`UiNode`].
#[must_use]
pub fn hierarchy_node_to_ui_node(node: &HierarchyNode) -> UiNode {
    UiNode {
        index: node.index,
        parent_index: node.parent_index,
        depth: node.depth,
        source: node.source.clone(),
        observation_source: ObservationSource::Tree,
        element_type: node.element_type.clone(),
        identifier: node.identifier.clone(),
        label: node.label.clone(),
        title: node.title.clone(),
        value: node.value.clone(),
        placeholder_value: node.placeholder_value.clone(),
        enabled: node.enabled,
        checked: derive_checked_state(&node.element_type, node.value.as_deref()),
        selected: node.selected,
        has_focus: node.has_focus,
        hittable: node.hittable,
        is_on_screen: node.effective_is_on_screen(),
        frame: UiRect::new(
            node.frame.x,
            node.frame.y,
            node.frame.width,
            node.frame.height,
        ),
        visible_frame: None,
        css_matches: Vec::new(),
        css_only: false,
    }
}

/// Converts a `DejaXCTestRunner` [`HierarchyResponse`] into a platform-neutral [`UiHierarchy`].
///
/// Extracts `viewport` from the first positive `Application` node (`source == "app"` preferred,
/// else any `Application`, else `depth == 0`) and returns `None` when `resp.unchanged == true`.
#[must_use]
pub fn hierarchy_response_to_ui(resp: &HierarchyResponse) -> UiHierarchy {
    let viewport = if resp.unchanged {
        None
    } else {
        extract_viewport(&resp.nodes)
    };
    let nodes = resp.nodes.iter().map(hierarchy_node_to_ui_node).collect();
    UiHierarchy {
        app_id: resp.app_id.clone(),
        state: resp.state.clone(),
        viewport,
        density: None,
        truncated: resp.truncated,
        hierarchy_hash: resp.hierarchy_hash.clone(),
        unchanged: resp.unchanged,
        nodes,
    }
}

/// Formats a [`LaunchArgumentValue`] into a CLI string argument for `xcrun simctl launch`.
pub fn format_launch_argument_value(value: &LaunchArgumentValue) -> Result<String> {
    match value {
        LaunchArgumentValue::String(s) => Ok(s.clone()),
        LaunchArgumentValue::Bool(b) => Ok(if *b { "true" } else { "false" }.to_string()),
        LaunchArgumentValue::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(i.to_string())
            } else if let Some(u) = n.as_u64() {
                Ok(u.to_string())
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return Err(IosDriverError::InvalidArgument(
                        "launch argument number must be finite".to_string(),
                    ));
                }
                Ok(deja_core::js_number_to_string(f))
            } else {
                Ok(n.to_string())
            }
        }
    }
}

fn extract_viewport(nodes: &[HierarchyNode]) -> Option<UiSize> {
    let positive_size = |n: &HierarchyNode| -> Option<UiSize> {
        let size = UiSize::new(n.frame.width, n.frame.height);
        size.is_positive().then_some(size)
    };
    nodes
        .iter()
        .filter(|n| n.element_type == "Application" && n.source == "app")
        .find_map(positive_size)
        .or_else(|| {
            nodes
                .iter()
                .filter(|n| n.element_type == "Application")
                .find_map(positive_size)
        })
        .or_else(|| {
            nodes
                .iter()
                .filter(|n| n.depth == 0 && n.source == "app")
                .find_map(positive_size)
        })
        .or_else(|| {
            nodes
                .iter()
                .filter(|n| n.depth == 0)
                .find_map(positive_size)
        })
}

fn has_visible_keyboard(nodes: &[UiNode]) -> bool {
    nodes
        .iter()
        .any(|n| n.element_type.eq_ignore_ascii_case("Keyboard") && n.is_on_screen)
}

fn find_keyboard_dismiss_target(nodes: &[UiNode]) -> Option<UiPoint> {
    let keyboard_ids: HashSet<usize> = nodes
        .iter()
        .filter(|n| n.element_type.eq_ignore_ascii_case("Keyboard") && n.is_on_screen)
        .map(|n| n.index)
        .collect();
    if keyboard_ids.is_empty() {
        return None;
    }

    let parent_by_id: HashMap<usize, Option<usize>> =
        nodes.iter().map(|n| (n.index, n.parent_index)).collect();

    let is_in_keyboard = |node_idx: usize| -> bool {
        let mut visited = HashSet::new();
        visited.insert(node_idx);
        let mut cursor = parent_by_id.get(&node_idx).copied().flatten();
        while let Some(parent) = cursor {
            if keyboard_ids.contains(&parent) {
                return true;
            }
            if !visited.insert(parent) {
                break;
            }
            cursor = parent_by_id.get(&parent).copied().flatten();
        }
        false
    };

    let matches_dismiss_label = |raw: &str| -> bool {
        matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "hide keyboard" | "dismiss keyboard" | "keyboard dismiss" | "dismiss"
        )
    };
    let is_submitting_label = |raw: &str| -> bool {
        matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "return"
                | "enter"
                | "done"
                | "search"
                | "go"
                | "send"
                | "join"
                | "route"
                | "next"
                | "continue"
        )
    };

    let mut fallback: Option<UiPoint> = None;
    for node in nodes {
        if !node.is_on_screen || !node.enabled || node.frame.is_empty() {
            continue;
        }
        if !is_in_keyboard(node.index) {
            continue;
        }
        if is_submitting_label(&node.identifier)
            || is_submitting_label(&node.label)
            || is_submitting_label(&node.title)
        {
            continue;
        }
        let is_dismiss = matches_dismiss_label(&node.identifier)
            || matches_dismiss_label(&node.label)
            || matches_dismiss_label(&node.title);
        if !is_dismiss {
            continue;
        }
        let pt = node.frame.center();
        if node.hittable {
            return Some(pt);
        }
        if fallback.is_none() {
            fallback = Some(pt);
        }
    }
    fallback
}

/// Whether `node` or an element around it has the type `element_type`.
/// The node and everything around it, from the inside out.
fn with_ancestors<'a>(nodes: &'a [UiNode], node: &'a UiNode) -> impl Iterator<Item = &'a UiNode> {
    std::iter::successors(Some(node), |node| {
        let parent = node.parent_index?;
        nodes.iter().find(|other| other.index == parent)
    })
    // A broken tree must not loop.
    .take(nodes.len())
}

fn is_inside(nodes: &[UiNode], node: &UiNode, element_type: &str) -> bool {
    with_ancestors(nodes, node).any(|node| node.element_type.eq_ignore_ascii_case(element_type))
}

fn alert_around<'a>(nodes: &'a [UiNode], node: &'a UiNode) -> Option<&'a UiNode> {
    with_ancestors(nodes, node).find(|node| node.element_type.eq_ignore_ascii_case("Alert"))
}

/// Whether the alert, or a text in it, is the question `Open in "Shop"?`.
fn asks_to_open_an_app(nodes: &[UiNode], alert: &UiNode) -> bool {
    nodes
        .iter()
        .filter(|node| node.label.starts_with("Open in ") && node.label.ends_with('?'))
        .any(|node| with_ancestors(nodes, node).any(|outer| outer.index == alert.index))
}

fn is_tappable_button(node: &UiNode) -> bool {
    node.element_type.eq_ignore_ascii_case("Button")
        && node.enabled
        && node.hittable
        && node.is_on_screen
}

/// The button of the navigation bar that goes back. UIKit gives it the identifier `BackButton`, whatever
/// its text, which is often the title of the screen before.
fn find_back_button(nodes: &[UiNode]) -> Option<UiPoint> {
    nodes
        .iter()
        // The one that is drawn last is on top.
        .rev()
        .filter(|node| is_tappable_button(node) && is_inside(nodes, node, "NavigationBar"))
        .find(|node| node.identifier == "BackButton" || node.label.eq_ignore_ascii_case("Back"))
        .map(|node| node.frame.center())
}

/// The confirming button of the alert "Open in <App>?", which iOS shows for links with a scheme of an
/// app. It is only known in English. An alert of the app itself, or another one of the system, can have a
/// button "Open" too, and is left alone.
fn find_open_in_app_button(nodes: &[UiNode]) -> Option<UiPoint> {
    nodes
        .iter()
        .find(|node| {
            is_tappable_button(node)
                && node.label == "Open"
                && node.source == SPRINGBOARD_SOURCE
                && alert_around(nodes, node).is_some_and(|alert| asks_to_open_an_app(nodes, alert))
        })
        .map(|node| node.frame.center())
}

fn validate_point(point: UiPoint) -> std::result::Result<(), DriverError> {
    if !point.x.is_finite() || !point.y.is_finite() || point.x < 0.0 || point.y < 0.0 {
        return Err(DriverError::InvalidArgument(format!(
            "coordinates must be finite non-negative numbers, got ({}, {})",
            point.x, point.y
        )));
    }
    Ok(())
}

/// The key as the runner knows it, or [`BACK_KEY`], and the modifiers as the runner knows them.
fn validate_key_press(
    key: &str,
    modifiers: &[String],
) -> std::result::Result<(String, Vec<String>), DriverError> {
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return Err(DriverError::InvalidArgument(
            "press_key requires a non-empty key name".to_string(),
        ));
    }
    let modifiers = modifiers
        .iter()
        .map(|name| {
            let canonical = match name.trim().to_ascii_lowercase().as_str() {
                "cmd" | "command" | "meta" | "super" => "command",
                "ctrl" | "control" => "control",
                "alt" | "option" => "option",
                "shift" => "shift",
                _ => {
                    return Err(DriverError::InvalidArgument(format!(
                        "unsupported key modifier `{name}` (expected Cmd, Ctrl, Alt or Shift)"
                    )));
                }
            };
            Ok(canonical.to_string())
        })
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let is_button = ["back", "home"]
        .iter()
        .any(|button| trimmed.eq_ignore_ascii_case(button));
    if is_button && !modifiers.is_empty() {
        return Err(DriverError::InvalidArgument(format!(
            "pressKey `{trimmed}` does not accept keyboard modifiers"
        )));
    }
    let normalized = match trimmed.to_ascii_lowercase().as_str() {
        "back" => BACK_KEY.to_string(),
        "forward delete" => "forward_delete".to_string(),
        "page up" => "page_up".to_string(),
        "page down" => "page_down".to_string(),
        "up arrow" => "uparrow".to_string(),
        "down arrow" => "downarrow".to_string(),
        "left arrow" => "leftarrow".to_string(),
        "right arrow" => "rightarrow".to_string(),
        _ => trimmed.to_string(),
    };
    Ok((normalized, modifiers))
}

fn is_app_alive_state(state: &str) -> bool {
    matches!(
        state,
        "running_foreground" | "running_background" | "running_background_suspended"
    )
}

/// Whether the runner has to read the accessibility tree for `operation`.
fn is_tree_capture(operation: &str) -> bool {
    matches!(operation, "hierarchy" | "wait_for_selector")
}

fn time_left(deadline: Option<tokio::time::Instant>) -> Option<Duration> {
    deadline.map(|end| end.saturating_duration_since(tokio::time::Instant::now()))
}

/// Why an action has no hierarchy while the tree-busy breaker is not closed.
const SKIPPED_TREE: &str =
    "not read after the action, because the last captures of the accessibility tree failed";

/// How long the agent may wait when it has to answer within `limit`. The rest is for the answer: a healthy
/// screen without the element must not look like a busy one.
fn probe_wait(limit: Duration) -> Duration {
    limit.saturating_sub(Duration::from_millis(SERVER_WAIT_GRACE_MS).min(limit / 2))
}

fn is_dead_session_error(err: &IosDriverError) -> bool {
    match err {
        IosDriverError::Http { source, .. } => !source.is_timeout(),
        IosDriverError::AgentHttpStatus { status: 503, .. } => true,
        _ => false,
    }
}

fn is_reqwest_timeout_error(err: &IosDriverError) -> bool {
    matches!(err, IosDriverError::Http { source, .. } if source.is_timeout())
}

fn map_agent_err(operation: &str, elapsed_ms: u64, err: IosDriverError) -> DriverError {
    match err {
        IosDriverError::Cancelled => DriverError::Cancelled,
        IosDriverError::AgentHttpStatus {
            status: 409,
            endpoint,
            body,
        } => DriverError::Transport {
            operation: operation.to_string(),
            detail: format!("runner busy on `{endpoint}` (HTTP 409): {body}"),
            transient: true,
        },
        IosDriverError::AgentHttpStatus {
            status: 400,
            endpoint,
            body,
        } => {
            DriverError::InvalidArgument(format!("agent rejected `{endpoint}` (HTTP 400): {body}"))
        }
        IosDriverError::Http { endpoint, source } if source.is_timeout() => DriverError::Timeout {
            operation: operation.to_string(),
            elapsed_ms,
            detail: format!("HTTP timeout calling `{endpoint}`: {source}"),
        },
        other => map_ios_err(operation, other),
    }
}

fn map_ios_err(operation: &str, err: IosDriverError) -> DriverError {
    match err {
        IosDriverError::Cancelled => DriverError::Cancelled,
        IosDriverError::NoKeyboardFocus { message, .. } => {
            DriverError::NoKeyboardFocus { detail: message }
        }
        IosDriverError::InvalidUdid(_)
        | IosDriverError::InvalidBundleId(_)
        | IosDriverError::InvalidPath(_)
        | IosDriverError::InvalidArgument(_)
        | IosDriverError::UnsupportedPlatform(_) => DriverError::InvalidArgument(err.to_string()),
        IosDriverError::Timeout(detail) => DriverError::Timeout {
            operation: operation.to_string(),
            elapsed_ms: 0,
            detail,
        },
        IosDriverError::Io { source, .. } => DriverError::Io(source),
        other => DriverError::Transport {
            operation: operation.to_string(),
            detail: other.to_string(),
            transient: false,
        },
    }
}

fn scrub_visible_sample(
    sample: &[String],
    redactor: Option<&deja_core::Redactor>,
    provider_redactor: Option<&deja_core::ProviderKeyRedactor>,
) -> VisibleContext {
    let default_provider = provider_key_redactor(std::iter::empty::<(&str, &str)>());
    let provider = provider_redactor.unwrap_or(&default_provider);

    let scrubbed: Vec<String> = sample
        .iter()
        .map(|item| match redactor {
            Some(redactor) => redact_combined(redactor, provider, item),
            None => provider.redact(item),
        })
        .collect();

    VisibleContext::from_candidates(
        scrubbed.iter().map(String::as_str),
        VisibleContext::DEFAULT_LIMIT,
    )
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::{
        IosDriver, IosDriverConfig, format_launch_argument_value, hierarchy_response_to_ui,
    };
    use crate::client::{AgentClient, ElementFrame, HierarchyNode, HierarchyResponse};
    use deja_core::{
        CrashSignalSource, LaunchArgumentValue, create_redactor, provider_key_redactor,
    };
    use deja_flow::{
        ActAction, ActPayload, DeviceOrientation, DriverCapability, DriverError, KeyPress,
        ObservationSource, OpenLinkOptions, PlatformDriver, Selector, SwipeParams, UiPoint, UiSize,
        WaitSelectorRequest,
    };
    use serde_json::{Value, json};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex as StdMutex};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_util::sync::CancellationToken;

    const TEST_UDID: &str = "BA555783-AC7E-46E3-B749-34F9499B2C2B";
    const TEST_TOKEN: &str = "0123456789abcdef0123456789abcdef";

    #[derive(Debug, Clone)]
    struct RecordedRequest {
        method: String,
        target: String,
        body: Option<Value>,
    }

    type Responder = Arc<dyn Fn(&RecordedRequest) -> (u16, String) + Send + Sync>;
    type AsyncResponder = Arc<
        dyn Fn(
                RecordedRequest,
            )
                -> std::pin::Pin<Box<dyn std::future::Future<Output = (u16, String)> + Send>>
            + Send
            + Sync,
    >;
    type RawAsyncResponder = Arc<
        dyn Fn(
                RecordedRequest,
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = (u16, &'static str, Vec<u8>)> + Send>,
            > + Send
            + Sync,
    >;

    struct MockAgent {
        port: u16,
        requests: Arc<StdMutex<Vec<RecordedRequest>>>,
        handle: tokio::task::JoinHandle<()>,
    }

    impl MockAgent {
        async fn start(responder: Responder) -> Self {
            Self::start_async(Arc::new(move |req| {
                let res = responder(&req);
                Box::pin(async move { res })
            }))
            .await
        }

        async fn start_raw(responder: RawAsyncResponder) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind mock agent");
            let port = listener.local_addr().expect("mock addr").port();
            let requests = Arc::new(StdMutex::new(Vec::new()));
            let reqs_clone = Arc::clone(&requests);

            let handle = tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    let reqs = Arc::clone(&reqs_clone);
                    let resp_fn = Arc::clone(&responder);
                    tokio::spawn(async move {
                        let Some(raw) = read_http_request(&mut stream).await else {
                            return;
                        };
                        let recorded = parse_http_request(&raw);
                        reqs.lock().unwrap().push(recorded.clone());
                        let (status, content_type, body) = resp_fn(recorded).await;
                        let status_text = match status {
                            200 => "OK",
                            400 => "Bad Request",
                            404 => "Not Found",
                            409 => "Conflict",
                            500 => "Internal Server Error",
                            501 => "Not Implemented",
                            503 => "Service Unavailable",
                            _ => "Status",
                        };
                        let header = format!(
                            "HTTP/1.1 {status} {status_text}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(header.as_bytes()).await;
                        let _ = stream.write_all(&body).await;
                    });
                }
            });

            Self {
                port,
                requests,
                handle,
            }
        }

        async fn start_async(responder: AsyncResponder) -> Self {
            Self::start_raw(Arc::new(move |req| {
                let fut = responder(req);
                Box::pin(async move {
                    let (status, body) = fut.await;
                    (status, "application/json", body.into_bytes())
                })
            }))
            .await
        }

        fn client(&self) -> AgentClient {
            self.client_with_timeout(Duration::from_secs(5))
        }

        fn client_with_timeout(&self, timeout: Duration) -> AgentClient {
            AgentClient::new(self.port, TEST_TOKEN.to_string(), timeout).expect("mock client")
        }

        fn recorded(&self) -> Vec<RecordedRequest> {
            self.requests.lock().unwrap().clone()
        }
    }

    impl Drop for MockAgent {
        fn drop(&mut self) {
            self.handle.abort();
        }
    }

    async fn read_http_request(stream: &mut tokio::net::TcpStream) -> Option<Vec<u8>> {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut header_end = None;
        let mut content_len = 0usize;

        loop {
            let n = stream.read(&mut chunk).await.ok()?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if header_end.is_none()
                && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
            {
                let end = pos + 4;
                header_end = Some(end);
                let headers_str = String::from_utf8_lossy(&buf[..pos]);
                for line in headers_str.lines().skip(1) {
                    if let Some((k, v)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse::<usize>().unwrap_or(0);
                    }
                }
            }
            if let Some(end) = header_end
                && buf.len() >= end + content_len
            {
                break;
            }
        }
        if buf.is_empty() { None } else { Some(buf) }
    }

    fn parse_http_request(raw: &[u8]) -> RecordedRequest {
        let header_end = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .unwrap_or(raw.len());
        let header_str = String::from_utf8_lossy(&raw[..header_end]);
        let request_line = header_str.lines().next().unwrap_or("");
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or("").to_string();
        let target = parts.next().unwrap_or("").to_string();
        let body_start = (header_end + 4).min(raw.len());
        let body_bytes = &raw[body_start..];
        let body = if body_bytes.is_empty() {
            None
        } else {
            serde_json::from_slice(body_bytes).ok()
        };
        RecordedRequest {
            method,
            target,
            body,
        }
    }

    fn sample_hierarchy_node(
        index: usize,
        element_type: &str,
        id: &str,
        label: &str,
    ) -> HierarchyNode {
        HierarchyNode {
            index,
            parent_index: (index > 0).then_some(0),
            depth: usize::from(index > 0),
            source: "app".to_string(),
            element_type: element_type.to_string(),
            identifier: id.to_string(),
            label: label.to_string(),
            title: String::new(),
            value: None,
            placeholder_value: None,
            enabled: true,
            selected: false,
            has_focus: false,
            hittable: true,
            is_on_screen: Some(true),
            frame: ElementFrame {
                x: 0.0,
                y: 0.0,
                width: 393.0,
                height: 852.0,
            },
        }
    }

    fn unique_temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "deja-driver-ios-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn capabilities_and_platform_contract() {
        let driver = IosDriver::new(IosDriverConfig::new(TEST_UDID)).expect("new driver");
        assert_eq!(driver.platform(), "ios");
        assert_eq!(driver.udid(), TEST_UDID);
        assert_eq!(driver.attach_count(), 0);

        let caps = driver.capabilities();
        for expected in [
            DriverCapability::AccessibilityTree,
            DriverCapability::ClearState,
            DriverCapability::ClearKeychain,
            DriverCapability::CompoundAct,
            DriverCapability::ServerSideWait,
            DriverCapability::HierarchyHashShortCircuit,
            DriverCapability::HoldScroll,
            DriverCapability::AppCrashReports,
            DriverCapability::DisableAnimations,
            DriverCapability::SystemBack,
        ] {
            assert!(caps.supports(expected), "missing capability {expected}");
        }

        let opt_out =
            IosDriver::new(IosDriverConfig::new(TEST_UDID).with_disable_animations(false))
                .expect("opt-out driver");
        assert!(
            !opt_out
                .capabilities()
                .supports(DriverCapability::DisableAnimations)
        );
    }

    #[test]
    fn hierarchy_conversion_extracts_viewport_and_maps_nodes() {
        let mut disabled_onscreen = sample_hierarchy_node(1, "Button", "btn_disabled", "Disabled");
        disabled_onscreen.enabled = false;
        disabled_onscreen.hittable = false;
        disabled_onscreen.is_on_screen = Some(true);

        let resp = HierarchyResponse {
            app_id: "dev.deja.ios.checkout".to_string(),
            state: "running_foreground".to_string(),
            state_code: 4,
            truncated: false,
            hierarchy_hash: "0123456789abcdef".to_string(),
            unchanged: false,
            node_count: 2,
            nodes: vec![
                sample_hierarchy_node(0, "Application", "", "DejaFixture"),
                disabled_onscreen,
            ],
        };
        let ui = hierarchy_response_to_ui(&resp);
        assert_eq!(ui.viewport, Some(UiSize::new(393.0, 852.0)));
        assert_eq!(ui.nodes.len(), 2);
        assert_eq!(ui.nodes[1].observation_source, ObservationSource::Tree);
        assert!(!ui.nodes[1].checked);
        assert!(ui.nodes[1].is_on_screen);
        assert!(!ui.nodes[1].hittable);

        let unchanged_resp = HierarchyResponse {
            unchanged: true,
            nodes: Vec::new(),
            node_count: 0,
            ..resp
        };
        assert_eq!(hierarchy_response_to_ui(&unchanged_resp).viewport, None);
    }

    #[test]
    fn formats_launch_argument_scalars() {
        assert_eq!(
            format_launch_argument_value(&LaunchArgumentValue::String("WC-2027".into())).unwrap(),
            "WC-2027"
        );
        assert_eq!(
            format_launch_argument_value(&LaunchArgumentValue::Bool(true)).unwrap(),
            "true"
        );
        assert_eq!(
            format_launch_argument_value(&LaunchArgumentValue::Bool(false)).unwrap(),
            "false"
        );
        assert_eq!(
            format_launch_argument_value(&LaunchArgumentValue::Number(
                serde_json::Number::from_f64(1.5).unwrap()
            ))
            .unwrap(),
            "1.5"
        );
        assert_eq!(
            format_launch_argument_value(&LaunchArgumentValue::Number(
                serde_json::Number::from_f64(10.0).unwrap()
            ))
            .unwrap(),
            "10"
        );
    }

    /// Answers `/hierarchy` with `nodes`, each with its parent and frame, and everything else with `ok`.
    fn screen_responder(state: &'static str, nodes: Vec<HierarchyNode>) -> Responder {
        Arc::new(move |request| {
            let body = if request.target.starts_with("/hierarchy") {
                serde_json::json!({
                    "appId": "dev.deja.ios.checkout", "state": state, "stateCode": 4,
                    "truncated": false, "hierarchyHash": "0123456789abcdef", "unchanged": false,
                    "nodeCount": nodes.len(), "nodes": nodes,
                })
                .to_string()
            } else {
                r#"{"ok":true}"#.to_string()
            };
            (200, body)
        })
    }

    fn placed(mut node: HierarchyNode, parent: usize, x: f64, width: f64) -> HierarchyNode {
        node.parent_index = Some(parent);
        node.frame = ElementFrame {
            x,
            y: 60.0,
            width,
            height: 40.0,
        };
        node
    }

    #[tokio::test]
    async fn back_taps_the_back_button_or_swipes_from_the_edge() {
        let cancel = CancellationToken::new();
        let app = "dev.deja.ios.checkout";
        let screen = |back: HierarchyNode| {
            vec![
                sample_hierarchy_node(0, "Application", "", "Shop"),
                sample_hierarchy_node(1, "NavigationBar", "Order", ""),
                placed(back, 1, 10.0, 80.0),
                // Not in the bar, so not the button that goes back.
                placed(
                    sample_hierarchy_node(3, "Button", "", "Back"),
                    0,
                    200.0,
                    40.0,
                ),
            ]
        };
        let titled = sample_hierarchy_node(2, "Button", "BackButton", "Orders");
        let named = sample_hierarchy_node(2, "Button", "", "Back");
        let cancel_button = sample_hierarchy_node(2, "Button", "", "Cancel");
        let mut disabled = titled.clone();
        disabled.enabled = false;
        for (button, taps) in [
            (titled, true),
            (named, true),
            (cancel_button, false),
            (disabled, false),
        ] {
            let mock =
                MockAgent::start(screen_responder("running_foreground", screen(button))).await;
            let driver = IosDriver::with_mock_client_for_tests(
                IosDriverConfig::new(TEST_UDID),
                mock.client(),
            )
            .expect("driver");
            let act = ActPayload {
                app_id: app.to_string(),
                action: ActAction::Back,
                post_action_delay_ms: None,
                return_hierarchy: false,
                include_system_ui: false,
                known_hash: None,
            };
            driver.back(app, &cancel).await.unwrap();
            driver
                .press_key(app, &KeyPress::single("Back"), &cancel)
                .await
                .unwrap();
            assert!(
                driver
                    .act_and_observe(&act, &cancel)
                    .await
                    .unwrap()
                    .action_ok
            );

            let sent: Vec<RecordedRequest> = mock.requests.lock().unwrap().clone();
            let gestures: Vec<serde_json::Value> = sent
                .iter()
                .filter(|request| !request.target.starts_with("/hierarchy"))
                .map(|request| request.body.clone().unwrap())
                .collect();
            assert_eq!(gestures.len(), 3, "{sent:?}");
            for gesture in gestures {
                if taps {
                    assert_eq!((&gesture["x"], &gesture["y"]), (&50.0.into(), &80.0.into()));
                } else {
                    assert_eq!(gesture["startX"], 1.0);
                    assert!(gesture["endX"].as_f64().unwrap() > 300.0);
                    assert_eq!(gesture["startY"], gesture["endY"]);
                }
            }
        }
    }

    #[tokio::test]
    async fn key_chords_reach_the_runner_with_its_names_of_the_modifiers() {
        let mock = MockAgent::start(Arc::new(|_| (200, r#"{"ok":true}"#.to_string()))).await;
        let driver =
            IosDriver::with_mock_client_for_tests(IosDriverConfig::new(TEST_UDID), mock.client())
                .expect("driver");
        let cancel = CancellationToken::new();
        let app = "dev.deja.ios.checkout";
        let press = KeyPress {
            key: "Tab".to_string(),
            modifiers: ["Cmd", "ALT", "ctrl", "shift"].map(String::from).to_vec(),
            count: 2,
        };
        driver.press_key(app, &press, &cancel).await.unwrap();
        let act = ActPayload {
            app_id: app.to_string(),
            action: ActAction::PressKey {
                key: "a".to_string(),
                modifiers: vec!["Meta".to_string()],
                count: 1,
            },
            post_action_delay_ms: None,
            return_hierarchy: false,
            include_system_ui: false,
            known_hash: None,
        };
        let _ = driver.act_and_observe(&act, &cancel).await;
        let bodies: Vec<serde_json::Value> = mock
            .requests
            .lock()
            .unwrap()
            .iter()
            .map(|request| request.body.clone().unwrap())
            .collect();
        assert_eq!(bodies[0]["key"], "Tab");
        assert_eq!(bodies[0]["count"], 2);
        assert_eq!(
            bodies[0]["modifiers"],
            serde_json::json!(["command", "option", "control", "shift"])
        );
        assert!(
            bodies[1].to_string().contains(r#""modifiers":["command"]"#),
            "{}",
            bodies[1]
        );
    }

    #[tokio::test]
    async fn a_verified_link_is_confirmed_and_waited_for() {
        let cancel = CancellationToken::new();
        let app = "dev.deja.ios.checkout";
        let run = async |state, nodes| {
            let mock = MockAgent::start(screen_responder(state, nodes)).await;
            let driver = IosDriver::with_mock_client_for_tests(
                IosDriverConfig::new(TEST_UDID),
                mock.client(),
            )
            .expect("driver");
            // The app that never comes to the front would take the whole time limit.
            let checked = tokio::time::timeout(
                Duration::from_millis(700),
                driver.confirm_opened_link(app, &cancel),
            );
            assert!(matches!(checked.await, Ok(Ok(())) | Err(_)));
            mock.requests.lock().unwrap().clone()
        };
        let in_front = run(
            "running_foreground",
            vec![sample_hierarchy_node(0, "Application", "", "Shop")],
        )
        .await;
        assert_eq!(in_front.len(), 2, "{in_front:?}");

        let alert = |source: &str, title: &str| -> Vec<HierarchyNode> {
            let mut nodes = vec![
                sample_hierarchy_node(0, "Application", "", ""),
                sample_hierarchy_node(1, "Alert", "", ""),
                placed(
                    sample_hierarchy_node(2, "Button", "", "Cancel"),
                    1,
                    0.0,
                    100.0,
                ),
                placed(
                    sample_hierarchy_node(3, "Button", "", "Open"),
                    1,
                    100.0,
                    100.0,
                ),
                placed(
                    sample_hierarchy_node(4, "StaticText", "", title),
                    1,
                    0.0,
                    200.0,
                ),
            ];
            for node in &mut nodes {
                node.source = source.to_string();
            }
            nodes
        };
        let question = "Open in \u{201c}Shop\u{201d}?";
        // The app itself can ask the same, and the system can ask something else.
        for (state, source, title) in [
            ("running_foreground", "app", question),
            ("running_background", "app", question),
            ("running_background", "springboard", "Open the settings?"),
        ] {
            let requests = run(state, alert(source, title)).await;
            assert!(requests.len() >= 2, "{requests:?}");
            assert!(
                requests.iter().all(|request| request
                    .body
                    .as_ref()
                    .is_none_or(|body| body.get("x").is_none())),
                "{requests:?}"
            );
        }

        let asked = run("running_background", alert("springboard", question)).await;
        let tap: serde_json::Value = asked[1].body.clone().unwrap();
        assert_eq!(tap["appId"], super::SPRINGBOARD_BUNDLE_ID);
        assert_eq!(tap["x"], 150.0);
    }

    #[tokio::test]
    async fn key_validation_and_open_link_options_fail_closed() {
        let mock = MockAgent::start(Arc::new(|_| (200, r#"{"ok":true}"#.to_string()))).await;
        let driver =
            IosDriver::with_mock_client_for_tests(IosDriverConfig::new(TEST_UDID), mock.client())
                .expect("driver");
        let cancel = CancellationToken::new();

        // Unknown modifiers, and modifiers on what is no key -> InvalidArgument
        for (key, modifier) in [("a", "hyper"), ("Back", "cmd"), ("home", "shift")] {
            let press = KeyPress {
                key: key.to_string(),
                modifiers: vec![modifier.to_string()],
                count: 1,
            };
            let refused = driver
                .press_key("dev.deja.ios.checkout", &press, &cancel)
                .await;
            assert!(
                matches!(refused, Err(DriverError::InvalidArgument(_))),
                "{modifier}+{key}: {refused:?}"
            );
        }

        // openLink browser: true with custom scheme -> InvalidArgument
        assert!(matches!(
            driver
                .open_link(
                    None,
                    "myapp://checkout",
                    &OpenLinkOptions {
                        auto_verify: None,
                        browser: Some(true),
                    },
                    &cancel
                )
                .await,
            Err(DriverError::InvalidArgument(_))
        ));

        // Zero-count erase_text / press_key make ZERO HTTP calls.
        driver
            .erase_text("dev.deja.ios.checkout", 0, &cancel)
            .await
            .expect("zero erase");
        driver
            .press_key(
                "dev.deja.ios.checkout",
                &KeyPress {
                    key: "return".to_string(),
                    modifiers: Vec::new(),
                    count: 0,
                },
                &cancel,
            )
            .await
            .expect("zero key");
        assert!(mock.recorded().is_empty());
    }

    #[tokio::test]
    async fn set_orientation_posts_the_name_and_reports_refusals() {
        let mock = MockAgent::start(Arc::new(|req| {
            let name = req
                .body
                .as_ref()
                .map(|body| body["orientation"].clone())
                .unwrap_or_default();
            if req.target != "/orientation" {
                (404, r#"{"error":"not found"}"#.to_string())
            } else if name == "UPSIDE_DOWN" {
                (400, r#"{"error":"no such orientation"}"#.to_string())
            } else {
                (200, r#"{"ok":true}"#.to_string())
            }
        }))
        .await;
        let driver =
            IosDriver::with_mock_client_for_tests(IosDriverConfig::new(TEST_UDID), mock.client())
                .expect("driver");
        let cancel = CancellationToken::new();
        let app = "dev.deja.ios.checkout";
        driver
            .set_orientation(app, DeviceOrientation::LandscapeLeft, &cancel)
            .await
            .expect("rotate");
        assert_eq!(
            mock.recorded()[0].body,
            Some(json!({ "orientation": "LANDSCAPE_LEFT" }))
        );
        assert!(
            driver
                .set_orientation(app, DeviceOrientation::UpsideDown, &cancel)
                .await
                .is_err()
        );
        assert!(matches!(
            driver.set_airplane_mode(None, &cancel).await,
            Err(DriverError::Unsupported(_))
        ));
        cancel.cancel();
        assert!(matches!(
            driver.set_clipboard("text", &cancel).await,
            Err(DriverError::Cancelled)
        ));
    }

    #[tokio::test]
    async fn erase_text_and_act_and_observe_chunk_over_100_and_preserve_partial_success() {
        let mock = MockAgent::start(Arc::new(|req| {
            if req.target == "/key" {
                (200, r#"{"ok":true}"#.to_string())
            } else if req.target == "/act" {
                let kind = req
                    .body
                    .as_ref()
                    .and_then(|b| b.get("action"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if kind == "tap" {
                    (
                        200,
                        json!({
                            "ok": true,
                            "elapsedMs": 12,
                            "hierarchyError": "AX snapshot transient failure"
                        })
                        .to_string(),
                    )
                } else {
                    (200, json!({"ok": true, "elapsedMs": 15}).to_string())
                }
            } else {
                (404, r#"{"error":"not found"}"#.to_string())
            }
        }))
        .await;

        let driver =
            IosDriver::with_mock_client_for_tests(IosDriverConfig::new(TEST_UDID), mock.client())
                .expect("driver");
        let cancel = CancellationToken::new();

        // 250 erases -> 100, 100, 50.
        driver
            .erase_text("dev.deja.ios.checkout", 250, &cancel)
            .await
            .expect("chunked erase");
        let counts: Vec<u64> = mock
            .recorded()
            .iter()
            .filter(|r| r.target == "/key")
            .map(|r| r.body.as_ref().unwrap()["count"].as_u64().unwrap())
            .collect();
        assert_eq!(counts, vec![100, 100, 50]);

        // Compound act_and_observe with 250 erases -> 2x /key (100, 100) + 1x /act (50).
        let act_outcome = driver
            .act_and_observe(
                &ActPayload {
                    app_id: "dev.deja.ios.checkout".to_string(),
                    action: ActAction::EraseText { count: 250 },
                    post_action_delay_ms: None,
                    return_hierarchy: false,
                    include_system_ui: false,
                    known_hash: None,
                },
                &cancel,
            )
            .await
            .expect("compound chunked erase");
        assert!(act_outcome.action_ok);
        let last_act = mock
            .recorded()
            .into_iter()
            .rev()
            .find(|r| r.target == "/act")
            .expect("final /act call");
        assert_eq!(last_act.body.as_ref().unwrap()["count"], json!(50));

        // Partial success on /act preserves `action_ok: true` and `hierarchy_error`.
        let partial = driver
            .act_and_observe(
                &ActPayload {
                    app_id: "dev.deja.ios.checkout".to_string(),
                    action: ActAction::LongPress {
                        x: 50.0,
                        y: 60.0,
                        duration_ms: None,
                    },
                    post_action_delay_ms: None,
                    return_hierarchy: true,
                    include_system_ui: false,
                    known_hash: None,
                },
                &cancel,
            )
            .await
            .expect("partial success");
        assert!(partial.action_ok);
        assert!(partial.hierarchy.is_none());
        assert_eq!(
            partial.hierarchy_error.as_deref(),
            Some("AX snapshot transient failure")
        );
        let lp_req = mock
            .recorded()
            .into_iter()
            .rev()
            .find(|r| r.target == "/act")
            .unwrap();
        assert_eq!(lp_req.body.as_ref().unwrap()["durationMs"], json!(1000));
    }

    #[tokio::test]
    async fn hide_keyboard_noop_dismiss_key_and_never_submits_return() {
        let mode = Arc::new(StdMutex::new(0u8));
        let mode_clone = Arc::clone(&mode);

        let make_keyboard = || HierarchyNode {
            index: 1,
            parent_index: Some(0),
            depth: 1,
            source: "app".into(),
            element_type: "Keyboard".into(),
            identifier: String::new(),
            label: String::new(),
            title: String::new(),
            value: None,
            placeholder_value: None,
            enabled: true,
            selected: false,
            has_focus: false,
            hittable: true,
            is_on_screen: Some(true),
            frame: ElementFrame {
                x: 0.0,
                y: 500.0,
                width: 393.0,
                height: 300.0,
            },
        };
        let make_key = |index: usize, id: &str, label: &str, x: f64| HierarchyNode {
            index,
            parent_index: Some(1),
            depth: 2,
            source: "app".into(),
            element_type: "Button".into(),
            identifier: id.into(),
            label: label.into(),
            title: String::new(),
            value: None,
            placeholder_value: None,
            enabled: true,
            selected: false,
            has_focus: false,
            hittable: true,
            is_on_screen: Some(true),
            frame: ElementFrame {
                x,
                y: 740.0,
                width: 60.0,
                height: 40.0,
            },
        };

        let mock = MockAgent::start(Arc::new(move |req| {
            if req.target == "/tap" {
                let mut m = mode_clone.lock().unwrap();
                // Mode 1 simulates a successful keyboard dismissal after tapping the dismiss key.
                // Mode 3 leaves the keyboard visible after tapping to test verification failure.
                if *m == 1 {
                    *m = 0;
                }
                return (200, r#"{"ok":true}"#.to_string());
            }
            if req.target.starts_with("/hierarchy") {
                let m = *mode_clone.lock().unwrap();
                let nodes = match m {
                    0 => vec![sample_hierarchy_node(0, "Application", "", "App")],
                    1 | 3 => vec![
                        sample_hierarchy_node(0, "Application", "", "App"),
                        make_keyboard(),
                        make_key(2, "Hide keyboard", "Hide keyboard", 320.0),
                    ],
                    _ => vec![
                        sample_hierarchy_node(0, "Application", "", "App"),
                        make_keyboard(),
                        make_key(2, "Return", "Return", 320.0),
                        make_key(3, "Return", "Done", 250.0),
                        make_key(4, "Done", "Done", 210.0),
                        make_key(5, "Hide", "Hide", 170.0),
                        make_key(6, "Search", "Search", 130.0),
                        make_key(7, "Send", "Send", 90.0),
                    ],
                };
                let resp = HierarchyResponse {
                    app_id: "dev.deja.ios.checkout".into(),
                    state: "running_foreground".into(),
                    state_code: 4,
                    truncated: false,
                    hierarchy_hash: "0123456789abcdef".into(),
                    unchanged: false,
                    node_count: nodes.len(),
                    nodes,
                };
                (200, serde_json::to_string(&resp).unwrap())
            } else {
                (200, r#"{"ok":true}"#.to_string())
            }
        }))
        .await;

        let mut driver =
            IosDriver::with_mock_client_for_tests(IosDriverConfig::new(TEST_UDID), mock.client())
                .expect("driver");
        driver.keyboard_dismiss_verify_timeout = Duration::from_millis(80);
        let cancel = CancellationToken::new();

        // Mode 0: no keyboard -> no tap/key call.
        driver
            .hide_keyboard("dev.deja.ios.checkout", &cancel)
            .await
            .expect("noop hide keyboard");
        assert!(
            mock.recorded()
                .iter()
                .all(|r| r.target.starts_with("/hierarchy"))
        );

        // Mode 1: explicit Hide keyboard key -> taps center (350, 760) and verifies dismissal.
        *mode.lock().unwrap() = 1;
        driver
            .hide_keyboard("dev.deja.ios.checkout", &cancel)
            .await
            .expect("tap hide keyboard");
        let tap = mock
            .recorded()
            .into_iter()
            .find(|r| r.target == "/tap")
            .expect("expected /tap on dismiss key");
        assert_eq!(tap.body.as_ref().unwrap()["x"], json!(350.0));
        assert_eq!(tap.body.as_ref().unwrap()["y"], json!(760.0));
        assert!(
            !mock.recorded().iter().any(|r| r.target == "/key"),
            "hide_keyboard must never send /key"
        );

        // Mode 2: keyboard with only submitting keys (Return, Return/Done, Search, Send) ->
        // must fail closed without tapping any submitting key or pressing Return.
        let taps_before_mode2 = mock
            .recorded()
            .iter()
            .filter(|r| r.target == "/tap")
            .count();
        *mode.lock().unwrap() = 2;
        match driver.hide_keyboard("dev.deja.ios.checkout", &cancel).await {
            Err(DriverError::Transport {
                operation,
                transient: false,
                detail,
            }) => {
                assert_eq!(operation, "hide_keyboard");
                assert!(detail.contains("dismiss"), "unexpected detail: {detail}");
            }
            other => panic!("expected fail-closed hide_keyboard error, got {other:?}"),
        }
        assert_eq!(
            mock.recorded()
                .iter()
                .filter(|r| r.target == "/tap")
                .count(),
            taps_before_mode2,
            "must not tap submitting keys"
        );
        assert!(
            !mock.recorded().iter().any(|r| r.target == "/key"),
            "must never fall back to Return /key"
        );

        // Mode 3: safe dismiss button tapped, but keyboard remains visible -> fails verification.
        *mode.lock().unwrap() = 3;
        match driver.hide_keyboard("dev.deja.ios.checkout", &cancel).await {
            Err(DriverError::Transport {
                operation,
                transient: false,
                detail,
            }) => {
                assert_eq!(operation, "hide_keyboard");
                assert!(
                    detail.contains("remained visible"),
                    "unexpected detail: {detail}"
                );
            }
            other => panic!("expected verification failure error, got {other:?}"),
        }
        assert!(
            !mock.recorded().iter().any(|r| r.target == "/key"),
            "verification failure must never fall back to Return /key"
        );
    }

    #[tokio::test]
    async fn wait_for_selector_routes_simple_to_server_with_exact_and_scrubs_visible_sample() {
        let synthetic_provider_key = ["sk", "-1234567890abcdefghijklmnop"].concat();
        let mock_key = synthetic_provider_key.clone();
        let mock = MockAgent::start(Arc::new(move |req| {
            if req.target == "/waitForSelector" {
                (
                    200,
                    json!({
                        "matched": false,
                        "elapsedMs": 55,
                        "polls": 3,
                        "hierarchyHash": "0123456789abcdef",
                        "visibleSample": [
                            "Order confirmed",
                            format!("token={mock_key}"),
                            "secret=my-super-secret-value"
                        ]
                    })
                    .to_string(),
                )
            } else if req.target.starts_with("/hierarchy") {
                (
                    200,
                    json!({
                        "appId": "dev.deja.ios.checkout",
                        "state": "running_foreground",
                        "stateCode": 4,
                        "truncated": false,
                        "hierarchyHash": "0123456789abcdef",
                        "unchanged": false,
                        "nodeCount": 1,
                        "nodes": [sample_hierarchy_node(0, "Application", "root", "hello.world")]
                    })
                    .to_string(),
                )
            } else {
                (404, "{}".to_string())
            }
        }))
        .await;

        let driver =
            IosDriver::with_mock_client_for_tests(IosDriverConfig::new(TEST_UDID), mock.client())
                .expect("driver");
        let cancel = CancellationToken::new();

        // 1. Simple literal with `fail_fast_on_settle_polls: None` -> server `/waitForSelector` with `textMatch: "exact"`.
        let mut req = WaitSelectorRequest::visible(
            "dev.deja.ios.checkout",
            Selector::by_text("Order confirmed"),
            Duration::from_secs(2),
        );
        req.redactor = Some(create_redactor(
            "/tmp/ws",
            None,
            &["my-super-secret-value".to_string()],
        ));
        req.provider_redactor = Some(provider_key_redactor(std::iter::empty::<(&str, &str)>()));

        let outcome = driver
            .wait_for_selector(&req, &cancel)
            .await
            .expect("server wait");
        assert!(!outcome.matched);
        let joined = outcome.visible_context.format_summary();
        assert!(joined.contains("Order confirmed"), "got: {joined}");
        assert!(
            !joined.contains(&synthetic_provider_key),
            "provider key leaked: {joined}"
        );
        assert!(
            !joined.contains("my-super-secret-value"),
            "redacted secret leaked: {joined}"
        );
        let server_req = mock
            .recorded()
            .into_iter()
            .find(|r| r.method == "POST" && r.target == "/waitForSelector")
            .expect("must use POST /waitForSelector");
        assert_eq!(
            server_req.body.as_ref().unwrap()["textMatch"],
            json!("exact")
        );

        // 2. Regex selector OR `fail_fast_on_settle_polls: Some(3)` -> local `wait_local` via `/hierarchy`.
        let mut local_req = WaitSelectorRequest::visible(
            "dev.deja.ios.checkout",
            Selector::by_text("hello.world"),
            Duration::from_millis(200),
        );
        local_req.fail_fast_on_settle_polls = Some(3);
        let local_outcome = driver
            .wait_for_selector(&local_req, &cancel)
            .await
            .expect("local wait");
        assert!(local_outcome.matched);
        assert!(
            mock.recorded()
                .iter()
                .any(|r| r.target.starts_with("/hierarchy"))
        );
    }

    #[tokio::test]
    async fn maps_409_to_transient_and_dead_connection_invalidates_session() {
        let mock = MockAgent::start(Arc::new(|_| {
            (409, r#"{"error":"runner busy"}"#.to_string())
        }))
        .await;
        let driver =
            IosDriver::with_mock_client_for_tests(IosDriverConfig::new(TEST_UDID), mock.client())
                .expect("driver");
        let cancel = CancellationToken::new();

        match driver
            .tap_point("dev.deja.ios.checkout", UiPoint::new(10.0, 20.0), &cancel)
            .await
        {
            Err(DriverError::Transport {
                transient: true, ..
            }) => {}
            other => panic!("expected transient Transport for 409, got {other:?}"),
        }
        assert!(
            driver.has_active_session(),
            "409 busy must NOT invalidate active session"
        );

        // Dead listener: bind ephemeral port and drop listener immediately so connect refuses.
        let dead_port = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap().port()
        };
        let dead_client =
            AgentClient::new(dead_port, TEST_TOKEN.to_string(), Duration::from_secs(2)).unwrap();
        let dead_driver =
            IosDriver::with_mock_client_for_tests(IosDriverConfig::new(TEST_UDID), dead_client)
                .unwrap();
        assert!(dead_driver.has_active_session());

        match dead_driver
            .swipe(
                &SwipeParams {
                    app_id: "dev.deja.ios.checkout".into(),
                    start: UiPoint::new(10.0, 20.0),
                    end: UiPoint::new(10.0, 100.0),
                    duration_ms: 200,
                    hold_duration_ms: None,
                },
                &cancel,
            )
            .await
        {
            Err(DriverError::Transport {
                transient: false, ..
            }) => {}
            other => panic!("expected non-transient Transport for dead session, got {other:?}"),
        }
        assert!(
            !dead_driver.has_active_session(),
            "dead HTTP connection must clear active session"
        );
    }

    #[tokio::test]
    async fn check_app_crash_skips_grace_when_alive_and_detects_when_not_running() {
        let app_state = Arc::new(StdMutex::new("running_foreground".to_string()));
        let state_clone = Arc::clone(&app_state);
        let mock = MockAgent::start(Arc::new(move |req| {
            if req.target.starts_with("/appState") {
                let s = state_clone.lock().unwrap().clone();
                let code = if s == "running_foreground" { 4 } else { 1 };
                (
                    200,
                    json!({
                        "appId": "dev.deja.ios.checkout",
                        "state": s,
                        "stateCode": code
                    })
                    .to_string(),
                )
            } else {
                (404, "{}".to_string())
            }
        }))
        .await;

        let crash_dir = unique_temp_dir("crash-check");
        let mut cfg = IosDriverConfig::new(TEST_UDID);
        cfg.crash_report_dir = Some(crash_dir.clone());
        cfg.crash_report_grace = Duration::from_secs(2);
        let driver = IosDriver::with_mock_client_for_tests(cfg, mock.client()).expect("driver");
        let cancel = CancellationToken::new();
        let since = super::now_epoch_ms().saturating_sub(1_000);

        // 1. App alive -> returns Ok(None) immediately with 0 ms grace sleep!
        let t0 = Instant::now();
        let alive_res = driver
            .check_app_crash("dev.deja.ios.checkout", since, &cancel)
            .await
            .expect("alive crash check");
        assert!(alive_res.is_none());
        assert!(
            t0.elapsed() < Duration::from_millis(500),
            "alive app must skip 2s grace sleep (took {:?})",
            t0.elapsed()
        );

        // 2. App not_running -> polls through grace and finds delayed .ips report.
        *app_state.lock().unwrap() = "not_running".to_string();
        let dir_for_writer = crash_dir.clone();
        let writer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(120)).await;
            let content = format!(
                "{{\"app_name\":\"DejaFixture\",\"bundleID\":\"dev.deja.ios.checkout\"}}\n{{\"procName\":\"DejaFixture\",\"procPath\":\"/sim/Library/Developer/CoreSimulator/Devices/{TEST_UDID}/data/Containers/Bundle/Application/11111111-2222-3333-4444-555555555555/DejaFixture.app/DejaFixture\"}}\n"
            );
            std::fs::write(dir_for_writer.join("DejaFixture-late.ips"), content).unwrap();
        });

        let crashed = driver
            .check_app_crash("dev.deja.ios.checkout", since, &cancel)
            .await
            .expect("crashed check")
            .expect("must detect delayed crash report");
        writer.await.unwrap();
        assert_eq!(crashed.source, CrashSignalSource::CrashReport);
        assert_eq!(crashed.report_file.as_deref(), Some("DejaFixture-late.ips"));
        assert_eq!(crashed.process.as_deref(), Some("DejaFixture"));

        let _ = std::fs::remove_dir_all(&crash_dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn launch_app_crash_and_timeout_and_simctl_operations_with_stub_xcrun() {
        use deja_flow::{FlowExecutionConfig, FlowExecutor, LaunchOptions};
        use std::collections::BTreeMap;
        use std::ffi::OsString;

        let root = unique_temp_dir("stub-xcrun");
        let bin_dir = root.join("bin");
        let log_file = root.join("xcrun.log");
        let crash_dir = root.join("crashes");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&crash_dir).unwrap();

        let media_file = root.join("sample.jpg");
        std::fs::write(&media_file, b"jpeg-bytes").unwrap();

        let xcrun_path = bin_dir.join("xcrun");
        let script = format!(
            r#"#!/bin/sh
echo "$@" >> "{log}"
if [ "$1" = "simctl" ] && [ "$2" = "io" ] && [ "$4" = "screenshot" ]; then
  printf '\211PNG\r\n\032\nFAKEPNGPAYLOAD' > "$6"
  exit 0
fi
if [ "$1" = "simctl" ] && [ "$2" = "launch" ]; then
  echo "dev.deja.ios.checkout: 4242"
  exit 0
fi
if [ "$1" = "simctl" ] && [ "$2" = "openurl" ] && [ "$4" = "failscheme://boom" ]; then
  echo "invalid url open" >&2
  exit 1
fi
exit 0
"#,
            log = log_file.display()
        );
        std::fs::write(&xcrun_path, script).unwrap();
        crate::test_executable::make_executable(&xcrun_path);

        let warmup_mode = Arc::new(StdMutex::new(0u8));
        let warmup_mode_clone = Arc::clone(&warmup_mode);
        let app_exited = Arc::new(AtomicBool::new(false));
        let app_exited_clone = Arc::clone(&app_exited);
        let mock = MockAgent::start(Arc::new(move |req| {
            if req.target == "/health" {
                (
                    200,
                    json!({
                        "status": "ok",
                        "agent": "DejaXCTestRunner",
                        "version": "1",
                        "pid": 7777
                    })
                    .to_string(),
                )
            } else if req.target == "/warmup" {
                let mode = *warmup_mode_clone.lock().unwrap();
                app_exited_clone.store(mode == 1, Ordering::SeqCst);
                match mode {
                    0 => (
                        200,
                        json!({
                            "ok": true,
                            "appId": "dev.deja.ios.checkout",
                            "state": "running_foreground",
                            "stateCode": 4,
                            "elapsedMs": 10,
                            "nodeCount": 2,
                            "hierarchy": {
                                "appId": "dev.deja.ios.checkout",
                                "state": "running_foreground",
                                "stateCode": 4,
                                "truncated": false,
                                "unchanged": false,
                                "nodeCount": 1,
                                "hierarchyHash": "28940cf4aa2f4599",
                                "nodes": [sample_hierarchy_node(0, "Application", "", "Shop")],
                            }
                        })
                        .to_string(),
                    ),
                    1 => (
                        200,
                        json!({
                            "ok": false,
                            "appId": "dev.deja.ios.checkout",
                            "state": "not_running",
                            "stateCode": 1,
                            "elapsedMs": 10,
                            "nodeCount": 0
                        })
                        .to_string(),
                    ),
                    _ => (
                        500,
                        r#"{"error":"warmup timed out: app state is running_background"}"#
                            .to_string(),
                    ),
                }
            } else if req.target == "/waitForSelector" {
                (
                    200,
                    json!({
                        "matched": true,
                        "elapsedMs": 5,
                        "polls": 1,
                        "hierarchyHash": "0123456789abcdef",
                        "node": sample_hierarchy_node(1, "StaticText", "screen_login", "Déjà iOS Shop"),
                        "visibleSample": []
                    })
                    .to_string(),
                )
            } else {
                (200, r#"{"ok":true}"#.to_string())
            }
        }))
        .await;

        let mut cfg = IosDriverConfig::new(TEST_UDID);
        cfg.env.env_path = Some(OsString::from(bin_dir.as_os_str()));
        cfg.crash_report_dir = Some(crash_dir.clone());
        cfg.crash_report_grace = Duration::from_millis(120);
        cfg.app_launch_timeout = Duration::from_millis(200);
        let driver = IosDriver::with_mock_client_for_tests(cfg, mock.client()).expect("driver");
        let cancel = CancellationToken::new();

        // 1. launch_app happy path with permissions, clear_keychain, and launch arguments.
        let mut perms = BTreeMap::new();
        perms.insert("all".to_string(), "deny".to_string());
        perms.insert("photos_add".to_string(), "allow".to_string());
        let mut args = BTreeMap::new();
        args.insert(
            "DEJA_FIXTURE_ORDER".to_string(),
            LaunchArgumentValue::String("WC-2027".to_string()),
        );
        args.insert("FLAG".to_string(), LaunchArgumentValue::Bool(true));
        let launch_opts = LaunchOptions {
            clear_state: false,
            clear_keychain: true,
            stop_app: true,
            permissions: Some(perms),
            arguments: args,
            env: BTreeMap::new(),
        };
        driver
            .launch_app("dev.deja.ios.checkout", &launch_opts, &cancel)
            .await
            .expect("launch_app should succeed");
        assert_eq!(driver.runner_pid(), Some(7777));
        let warmup = mock.recorded().into_iter().find(|r| r.target == "/warmup");
        assert_eq!(warmup.unwrap().body.unwrap()["returnHierarchy"], true);
        assert_eq!(
            driver.last_viewport(&cancel).await.unwrap(),
            Some(UiSize::new(393.0, 852.0)),
            "known before any step looks at the tree"
        );

        let logged = std::fs::read_to_string(&log_file).unwrap();
        assert!(logged.contains(&format!(
            "simctl terminate {TEST_UDID} dev.deja.ios.checkout"
        )));
        assert!(logged.contains(&format!("simctl keychain {TEST_UDID} reset")));
        assert!(logged.contains(&format!(
            "simctl privacy {TEST_UDID} revoke all dev.deja.ios.checkout"
        )));
        assert!(logged.contains(&format!(
            "simctl privacy {TEST_UDID} grant photos-add dev.deja.ios.checkout"
        )));
        assert!(logged.contains("-DEJA_FIXTURE_ORDER WC-2027"));
        assert!(logged.contains("-FLAG true"));

        // 2. Screenshot capture returns valid PNG bytes.
        let png = driver
            .take_screenshot("dev.deja.ios.checkout", &cancel)
            .await
            .expect("screenshot");
        assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
        let logged = std::fs::read_to_string(&log_file).unwrap();
        let file = logged
            .lines()
            .find_map(|call| call.split_once("--type=png "))
            .map(|(_, path)| std::path::Path::new(path))
            .expect("simctl got a path");
        assert!(!file.exists() && !file.parent().unwrap().exists());

        // 3. add_media, open_link success + open_link failure -> NavigationFailed.
        driver
            .add_media(std::slice::from_ref(&media_file), &cancel)
            .await
            .expect("add_media");
        driver
            .open_link(
                None,
                "https://example.com/cart",
                &OpenLinkOptions {
                    auto_verify: None,
                    browser: Some(true),
                },
                &cancel,
            )
            .await
            .expect("open_link https");
        assert!(matches!(
            driver
                .open_link(
                    None,
                    "failscheme://boom",
                    &OpenLinkOptions::default(),
                    &cancel
                )
                .await,
            Err(DriverError::NavigationFailed { .. })
        ));

        // 4. launch_app crash detection via .ips when warmup sees not_running.
        *warmup_mode.lock().unwrap() = 1;
        let crash_dir_for_writer = crash_dir.clone();
        let crash_writer = tokio::spawn(async move {
            // Only reports written after the launch count, so wait until it has happened.
            while !app_exited.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let ips_body = format!(
                "{{\"app_name\":\"DejaFixture\",\"bundleID\":\"dev.deja.ios.checkout\"}}\n{{\"procName\":\"DejaFixture\",\"procPath\":\"/var/mobile/Library/Developer/CoreSimulator/Devices/{TEST_UDID}/data/Containers/Bundle/Application/11111111-2222-3333-4444-555555555555/DejaFixture.app/DejaFixture\"}}\n"
            );
            std::fs::write(crash_dir_for_writer.join("launch-crash.ips"), ips_body).unwrap();
        });
        match driver
            .launch_app("dev.deja.ios.checkout", &LaunchOptions::default(), &cancel)
            .await
        {
            Err(DriverError::AppCrashed(sig)) => {
                assert_eq!(sig.report_file.as_deref(), Some("launch-crash.ips"));
            }
            other => panic!("expected AppCrashed on launch crash, got {other:?}"),
        }
        crash_writer.await.unwrap();

        // 5. launch_app timeout without .ips -> LaunchFailed.
        let _ = std::fs::remove_file(crash_dir.join("launch-crash.ips"));
        *warmup_mode.lock().unwrap() = 2;
        assert!(matches!(
            driver
                .launch_app("dev.deja.ios.checkout", &LaunchOptions::default(), &cancel)
                .await,
            Err(DriverError::LaunchFailed { .. })
        ));

        // 6. FlowExecutor integration against IosDriver (ensure_session reuse + launchApp + assertVisible).
        *warmup_mode.lock().unwrap() = 0;
        let executor = FlowExecutor::new(FlowExecutionConfig::new(root.clone()));
        let outcome = executor
            .execute_yaml(
                &driver,
                "appId: dev.deja.ios.checkout\n---\n- launchApp\n- assertVisible: Déjà iOS Shop\n",
                &cancel,
            )
            .await;
        assert!(
            outcome.passed,
            "mock flow failed: {:?}",
            outcome.failed_step
        );
        assert_eq!(outcome.assertions_executed, 1);
        assert_eq!(driver.attach_count(), 1);

        driver.shutdown().await.expect("shutdown");
        assert!(!driver.has_active_session());
        assert!(driver.is_detached());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_screenshot_of_several_displays_takes_the_one_of_the_last_viewport() {
        let root = unique_temp_dir("dual-display");
        let bin_dir = root.join("bin");
        let log_file = root.join("xcrun.log");
        let hang = root.join("hang");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let xcrun = bin_dir.join("xcrun");
        let script = format!(
            r#"#!/bin/sh
echo "$5 $6" >> "{log}"
case "$6" in
  --display=*)
    if [ -e "{hang}" ]; then exec /bin/sleep 60; fi
    printf '\211PNG\r\n\032\n%s' "$6" > "$7"
    exit 0 ;;
esac
/bin/cat >&2 <<'EOF'
An error was encountered processing the command (domain=NSPOSIXErrorDomain, code=22):
Cannot choose between 2 displays. Specify one with --display:
    --display=3  LCD-1 (primary-1) 2007x2853
    --display=1  LCD (primary) 1398x2034
Invalid argument
EOF
exit 22
"#,
            log = log_file.display(),
            hang = hang.display(),
        );
        std::fs::write(&xcrun, script).unwrap();
        crate::test_executable::make_executable(&xcrun);

        let mut cfg = IosDriverConfig::new(TEST_UDID);
        cfg.env.env_path = Some(bin_dir.into_os_string());
        let cancel = CancellationToken::new();

        for (viewport, display) in [
            (None, "--display=1"),
            (Some((669.0, 951.0)), "--display=3"),
            (Some((466.0, 678.0)), "--display=1"),
        ] {
            let mut app = sample_hierarchy_node(0, "Application", "", "Shop");
            if let Some((width, height)) = viewport {
                app.frame.width = width;
                app.frame.height = height;
            }
            let mock = MockAgent::start(screen_responder("running_foreground", vec![app])).await;
            let driver = IosDriver::with_mock_client_for_tests(cfg.clone(), mock.client()).unwrap();
            if viewport.is_some() {
                let tree = driver.hierarchy("dev.deja.app", false, None, &cancel).await;
                tree.expect("hierarchy");
            }
            let requests = mock.recorded().len();
            let png = driver.take_screenshot("dev.deja.app", &cancel).await;
            let expected = [b"\x89PNG\r\n\x1a\n", display.as_bytes()].concat();
            assert_eq!(png.unwrap(), expected, "{viewport:?}");
            assert_eq!(
                mock.recorded().len(),
                requests,
                "a screenshot must not call the runner on a dead or hung app"
            );
        }

        // Cancelling also ends the second attempt.
        let driver = IosDriver::new(cfg).unwrap();
        std::fs::write(&hang, "").unwrap();
        std::fs::remove_file(&log_file).unwrap();
        let wait_for_retry = async {
            while !std::fs::read_to_string(&log_file).is_ok_and(|log| log.contains("--display=1")) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            cancel.cancel();
        };
        let (res, ()) = tokio::time::timeout(Duration::from_secs(30), async {
            tokio::join!(
                driver.take_screenshot("dev.deja.app", &cancel),
                wait_for_retry
            )
        })
        .await
        .expect("cancelled in time");
        assert!(matches!(res, Err(DriverError::Cancelled)), "{res:?}");
        let _ = std::fs::remove_dir_all(&root);
    }

    fn valid_png_with_dimensions(width: u32, height: u32) -> Vec<u8> {
        let rgba = vec![180u8; (width as usize) * (height as usize) * 4];
        deja_flow::Pixels::from_rgba(width as usize, height as usize, rgba)
            .expect("valid pixel buffer")
            .encode()
            .expect("encode valid png")
    }

    fn truncated_ihdr_png(width: u32, height: u32) -> Vec<u8> {
        let mut png = Vec::with_capacity(24);
        png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&width.to_be_bytes());
        png.extend_from_slice(&height.to_be_bytes());
        png
    }

    fn hierarchy_json(width: f64, height: f64, hash: &str) -> String {
        let mut app = sample_hierarchy_node(0, "Application", "", "App");
        app.frame.width = width;
        app.frame.height = height;
        serde_json::json!({
            "appId": "dev.deja.app",
            "state": "running_foreground",
            "stateCode": 4,
            "truncated": false,
            "hierarchyHash": hash,
            "unchanged": false,
            "nodeCount": 1,
            "nodes": [app]
        })
        .to_string()
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn take_trace_screenshot_uses_live_runner_and_falls_back_to_simctl_safely() {
        let root = std::env::temp_dir().join(format!(
            "deja-ios-runner-shot-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let bin_dir = root.join("bin");
        let locks_dir = root.join("locks");
        let simctl_hits = root.join("simctl-hits.log");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&locks_dir).unwrap();
        let xcrun = bin_dir.join("xcrun");
        let script = format!(
            "#!/bin/sh\n\
             echo \"$*\" >> \"{hits}\"\n\
             for arg in \"$@\"; do out=\"$arg\"; done\n\
             printf '\\211PNG\\r\\n\\032\\nsimctl-fallback' > \"$out\"\n",
            hits = simctl_hits.display(),
        );
        std::fs::write(&xcrun, script).unwrap();
        crate::test_executable::make_executable(&xcrun);

        let mut cfg = IosDriverConfig::new(TEST_UDID);
        cfg.env.env_path = Some(bin_dir.into_os_string());
        let cancel = CancellationToken::new();

        // 1. Live runner returns a valid decodable PNG matching exact viewport orientation ->
        //    `take_trace_screenshot` skips simctl, while `take_screenshot` still uses simctl.
        let runner_png = valid_png_with_dimensions(201, 437); // 1x matches 201x437 viewport
        let runner_png_clone = runner_png.clone();
        let h_portrait = hierarchy_json(201.0, 437.0, "1111111111111111");
        let mock = MockAgent::start_raw(Arc::new(move |req| {
            let png = runner_png_clone.clone();
            let h = h_portrait.clone();
            Box::pin(async move {
                if req.target == "/screenshot" {
                    (200, "image/png", png)
                } else if req.target.starts_with("/hierarchy") {
                    (200, "application/json", h.into_bytes())
                } else if req.target == "/orientation" {
                    (200, "application/json", br#"{"ok":true}"#.to_vec())
                } else {
                    (
                        404,
                        "application/json",
                        br#"{"error":"not found"}"#.to_vec(),
                    )
                }
            })
        }))
        .await;
        let driver = IosDriver::with_mock_client_for_tests(cfg.clone(), mock.client()).unwrap();

        // Before any hierarchy sets a viewport, `take_trace_screenshot` falls back to simctl.
        let before_vp = driver
            .take_trace_screenshot("dev.deja.app", &cancel)
            .await
            .expect("viewport=None fallback");
        assert_eq!(before_vp, b"\x89PNG\r\n\x1a\nsimctl-fallback");
        let _ = std::fs::remove_file(&simctl_hits);

        driver
            .hierarchy("dev.deja.app", false, None, &cancel)
            .await
            .expect("hierarchy");
        let got = driver
            .take_trace_screenshot("dev.deja.app", &cancel)
            .await
            .expect("in-process trace screenshot");
        assert_eq!(got, runner_png);
        assert!(
            !simctl_hits.exists(),
            "simctl should not run when runner trace screenshot succeeds"
        );
        assert!(driver.has_active_session());
        assert!(!driver.session_needs_quiesce());

        // `take_screenshot` stays on `simctl` even when the runner is warm and viewport matches.
        let explicit = driver
            .take_screenshot("dev.deja.app", &cancel)
            .await
            .expect("explicit simctl screenshot");
        assert_eq!(explicit, b"\x89PNG\r\n\x1a\nsimctl-fallback");
        assert!(simctl_hits.exists());
        let _ = std::fs::remove_file(&simctl_hits);

        // `set_orientation` preserves cached `viewport` (so `simctl` keeps its dual-display hint)
        // while forcing orientation-sensitive trace shots to fall back until the next hierarchy.
        driver
            .set_orientation("dev.deja.app", DeviceOrientation::LandscapeLeft, &cancel)
            .await
            .expect("set_orientation");
        assert_eq!(
            driver.last_viewport(&cancel).await.unwrap(),
            Some(UiSize::new(201.0, 437.0))
        );
        let after_rotate = driver
            .take_trace_screenshot("dev.deja.app", &cancel)
            .await
            .expect("post-rotation fallback");
        assert_eq!(after_rotate, b"\x89PNG\r\n\x1a\nsimctl-fallback");
        assert!(simctl_hits.exists());
        let _ = std::fs::remove_file(&simctl_hits);

        // Next fresh hierarchy clears the stale-orientation flag so the fast path resumes.
        driver
            .hierarchy("dev.deja.app", false, None, &cancel)
            .await
            .expect("post-rotation hierarchy");
        let after_refresh = driver
            .take_trace_screenshot("dev.deja.app", &cancel)
            .await
            .expect("fast path resumed");
        assert_eq!(after_refresh, runner_png);
        assert!(!simctl_hits.exists());

        // 2. Swapped orientation (landscape PNG vs portrait viewport) falls back to simctl.
        let swapped_png = valid_png_with_dimensions(437, 201);
        let swapped_mock = MockAgent::start_raw(Arc::new(move |req| {
            let png = swapped_png.clone();
            let h = hierarchy_json(201.0, 437.0, "2222222222222222");
            Box::pin(async move {
                if req.target == "/screenshot" {
                    (200, "image/png", png)
                } else {
                    (200, "application/json", h.into_bytes())
                }
            })
        }))
        .await;
        let driver =
            IosDriver::with_mock_client_for_tests(cfg.clone(), swapped_mock.client()).unwrap();
        driver
            .hierarchy("dev.deja.app", false, None, &cancel)
            .await
            .expect("hierarchy");
        let got = driver
            .take_trace_screenshot("dev.deja.app", &cancel)
            .await
            .expect("swapped orientation fallback");
        assert_eq!(got, b"\x89PNG\r\n\x1a\nsimctl-fallback");
        assert!(driver.has_active_session());
        assert!(!driver.session_needs_quiesce());

        // 3. Truncated 24-byte IHDR-only PNG and corrupted IEND CRC are rejected and fall back
        //    cleanly without dirtying the session.
        let mut bad_iend_png = valid_png_with_dimensions(201, 437);
        let last_idx = bad_iend_png.len() - 1;
        bad_iend_png[last_idx] ^= 0x01;
        for bad_png in [truncated_ihdr_png(201, 437), bad_iend_png] {
            let bad_mock = MockAgent::start_raw(Arc::new(move |req| {
                let png = bad_png.clone();
                let h = hierarchy_json(201.0, 437.0, "3333333333333333");
                Box::pin(async move {
                    if req.target == "/screenshot" {
                        (200, "image/png", png)
                    } else {
                        (200, "application/json", h.into_bytes())
                    }
                })
            }))
            .await;
            let driver =
                IosDriver::with_mock_client_for_tests(cfg.clone(), bad_mock.client()).unwrap();
            driver
                .hierarchy("dev.deja.app", false, None, &cancel)
                .await
                .expect("hierarchy");
            let got = driver
                .take_trace_screenshot("dev.deja.app", &cancel)
                .await
                .expect("malformed png fallback");
            assert_eq!(got, b"\x89PNG\r\n\x1a\nsimctl-fallback");
            assert!(driver.has_active_session());
            assert!(!driver.session_needs_quiesce());
        }

        // 4. Multi-display 501 from runner falls back while keeping session warm and clean.
        let multi_mock = MockAgent::start_raw(Arc::new(move |req| {
            let h = hierarchy_json(201.0, 437.0, "4444444444444444");
            Box::pin(async move {
                if req.target == "/screenshot" {
                    (
                        501,
                        "application/json",
                        br#"{"error":"multi-display","errorCode":"multi_display"}"#.to_vec(),
                    )
                } else {
                    (200, "application/json", h.into_bytes())
                }
            })
        }))
        .await;
        let driver =
            IosDriver::with_mock_client_for_tests(cfg.clone(), multi_mock.client()).unwrap();
        driver
            .hierarchy("dev.deja.app", false, None, &cancel)
            .await
            .expect("hierarchy");
        let got = driver
            .take_trace_screenshot("dev.deja.app", &cancel)
            .await
            .expect("501 fallback");
        assert_eq!(got, b"\x89PNG\r\n\x1a\nsimctl-fallback");
        assert!(driver.has_active_session());
        assert!(!driver.session_needs_quiesce());

        // 5a. Slow `/screenshot` that finishes draining while `simctl` runs (`/health` reports
        //     `busy: false`) falls back cleanly AND keeps the healthy runner warm (no cold restart).
        let drained_mock = MockAgent::start_raw(Arc::new(move |req| {
            let h = hierarchy_json(201.0, 437.0, "5050505050505050");
            Box::pin(async move {
                if req.target == "/screenshot" {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    (200, "image/png", valid_png_with_dimensions(201, 437))
                } else if req.target == "/health" {
                    (
                        200,
                        "application/json",
                        br#"{"status":"ok","agent":"DejaXCTestRunner","version":"1","pid":42,"busy":false}"#
                            .to_vec(),
                    )
                } else {
                    (200, "application/json", h.into_bytes())
                }
            })
        }))
        .await;
        let driver =
            IosDriver::with_mock_client_for_tests(cfg.clone(), drained_mock.client()).unwrap();
        driver
            .hierarchy("dev.deja.app", false, None, &cancel)
            .await
            .expect("hierarchy");
        let got = tokio::time::timeout(
            deja_flow::CAPTURE_TIMEOUT,
            driver.take_trace_screenshot("dev.deja.app", &cancel),
        )
        .await
        .expect("slow drained screenshot must finish fallback inside CAPTURE_TIMEOUT")
        .expect("simctl fallback after slow screenshot");
        assert_eq!(got, b"\x89PNG\r\n\x1a\nsimctl-fallback");
        assert!(
            !driver.session_needs_quiesce(),
            "healthy idle runner after fallback must not be cold-restarted"
        );

        // 5a-ii. When almost no capture budget remains, the optional idle probe is skipped
        //        immediately and the session stays dirty rather than risking a CAPTURE_TIMEOUT.
        let low_budget_handle = driver.lock_session().handle().unwrap();
        low_budget_handle.mark_dirty();
        driver
            .clear_dirty_if_runner_idle(&low_budget_handle, Duration::from_millis(5), &cancel)
            .await;
        assert!(
            driver.session_needs_quiesce(),
            "idle probe must skip when remaining capture budget is below threshold"
        );

        // 5b. Hung `/screenshot` (5 s delay, `/health` reports `busy: true`) times out at ~1.0 s,
        //     stays well inside the 3.0 s `CAPTURE_TIMEOUT`, keeps the simulator lock held across
        //     fallback, keeps the session dirty without dropping ownership, and quiesces on teardown.
        let slow_mock = MockAgent::start_raw(Arc::new(move |req| {
            let h = hierarchy_json(201.0, 437.0, "5555555555555555");
            Box::pin(async move {
                if req.target == "/screenshot" {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    (200, "image/png", valid_png_with_dimensions(201, 437))
                } else if req.target == "/health" {
                    (
                        200,
                        "application/json",
                        br#"{"status":"ok","agent":"DejaXCTestRunner","version":"1","pid":42,"busy":true}"#
                            .to_vec(),
                    )
                } else {
                    (200, "application/json", h.into_bytes())
                }
            })
        }))
        .await;
        let sim_lock =
            Arc::new(crate::acquire_simulator_lock_in_dir(&locks_dir, TEST_UDID).unwrap());
        let teardown_done = Arc::new(AtomicBool::new(false));
        let mut driver = IosDriver::with_mock_client_and_teardown_for_tests(
            cfg.clone(),
            slow_mock.client(),
            Duration::from_millis(50),
            Some(Arc::clone(&teardown_done)),
        )
        .unwrap();
        driver.simulator_locks_dir = Some(locks_dir.clone());
        {
            let mut guard = driver.lock_session();
            if let super::SessionState::Mock {
                sim_lock: ref mut slot,
                ..
            } = *guard
            {
                *slot = Some(sim_lock);
            }
        }
        driver
            .hierarchy("dev.deja.app", false, None, &cancel)
            .await
            .expect("hierarchy");
        let got = tokio::time::timeout(
            deja_flow::CAPTURE_TIMEOUT,
            driver.take_trace_screenshot("dev.deja.app", &cancel),
        )
        .await
        .expect("timed-out runner screenshot must finish fallback well inside CAPTURE_TIMEOUT")
        .expect("simctl fallback after runner timeout");
        assert_eq!(got, b"\x89PNG\r\n\x1a\nsimctl-fallback");
        assert!(
            driver.session_needs_quiesce(),
            "timed-out runner screenshot must mark session dirty"
        );
        assert!(
            !teardown_done.load(Ordering::SeqCst),
            "fallback must not block on runner teardown"
        );
        assert!(
            matches!(
                crate::acquire_simulator_lock_in_dir(&locks_dir, TEST_UDID),
                Err(crate::IosDriverError::SimulatorBusy { .. })
            ),
            "simulator lock must remain held across trace screenshot timeout and fallback"
        );
        driver.shutdown().await.expect("shutdown dirty session");
        assert!(teardown_done.load(Ordering::SeqCst));
        assert!(crate::acquire_simulator_lock_in_dir(&locks_dir, TEST_UDID).is_ok());

        // 6. Dead runner (closed socket) marks session dirty and still falls back to simctl.
        let dead_mock = MockAgent::start_raw(Arc::new(move |req| {
            let h = hierarchy_json(201.0, 437.0, "6666666666666666");
            Box::pin(async move {
                if req.target.starts_with("/hierarchy") {
                    (200, "application/json", h.into_bytes())
                } else {
                    (200, "image/png", valid_png_with_dimensions(201, 437))
                }
            })
        }))
        .await;
        let driver =
            IosDriver::with_mock_client_for_tests(cfg.clone(), dead_mock.client()).unwrap();
        driver
            .hierarchy("dev.deja.app", false, None, &cancel)
            .await
            .expect("hierarchy");
        drop(dead_mock);
        let got = driver
            .take_trace_screenshot("dev.deja.app", &cancel)
            .await
            .expect("dead runner fallback");
        assert_eq!(got, b"\x89PNG\r\n\x1a\nsimctl-fallback");
        assert!(driver.session_needs_quiesce());

        // 7. Detached driver never starts a runner; goes directly to simctl.
        let detached = IosDriver::new(cfg.clone()).unwrap();
        let got = detached
            .take_trace_screenshot("dev.deja.app", &cancel)
            .await
            .expect("detached simctl screenshot");
        assert_eq!(got, b"\x89PNG\r\n\x1a\nsimctl-fallback");
        assert!(detached.is_detached());

        // 8. Cancellation mid-screenshot returns promptly and marks session dirty.
        let cancel_mock = MockAgent::start_raw(Arc::new(move |req| {
            let h = hierarchy_json(201.0, 437.0, "7777777777777777");
            Box::pin(async move {
                if req.target == "/screenshot" {
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    (200, "image/png", valid_png_with_dimensions(201, 437))
                } else {
                    (200, "application/json", h.into_bytes())
                }
            })
        }))
        .await;
        let driver = IosDriver::with_mock_client_for_tests(cfg, cancel_mock.client()).unwrap();
        driver
            .hierarchy("dev.deja.app", false, None, &cancel)
            .await
            .expect("hierarchy");
        let shot_cancel = CancellationToken::new();
        let cancel_trigger = shot_cancel.clone();
        let trigger = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            cancel_trigger.cancel();
        });
        let res = driver
            .take_trace_screenshot("dev.deja.app", &shot_cancel)
            .await;
        trigger.await.unwrap();
        assert!(matches!(res, Err(DriverError::Cancelled)), "{res:?}");
        assert!(driver.session_needs_quiesce());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn hierarchy_node_derives_checked_state_for_checkable_controls_only() {
        use super::hierarchy_node_to_ui_node;

        for element_type in [
            "Switch",
            "CheckBox",
            "Toggle",
            "RadioButton",
            "XCUIElementTypeSwitch",
            "XCUIElementTypeCheckBox",
            "XCUIElementTypeToggle",
            "XCUIElementTypeRadioButton",
        ] {
            for truthy in ["1", "true", "TRUE", "on", "ON"] {
                let mut node = sample_hierarchy_node(1, element_type, "ctrl", "Ctrl");
                node.value = Some(truthy.to_string());
                assert!(
                    hierarchy_node_to_ui_node(&node).checked,
                    "expected checked=true for {element_type} value={truthy:?}"
                );
            }
            for falsy in [Some("0"), Some("false"), Some("off"), Some(""), None] {
                let mut node = sample_hierarchy_node(1, element_type, "ctrl", "Ctrl");
                node.value = falsy.map(str::to_string);
                assert!(
                    !hierarchy_node_to_ui_node(&node).checked,
                    "expected checked=false for {element_type} value={falsy:?}"
                );
            }
        }

        for non_checkable in ["TextField", "StaticText", "Button", "Application"] {
            let mut node = sample_hierarchy_node(1, non_checkable, "x", "X");
            node.value = Some("1".to_string());
            assert!(
                !hierarchy_node_to_ui_node(&node).checked,
                "non-checkable {non_checkable} must stay checked=false"
            );
        }
    }

    #[tokio::test]
    async fn server_wait_without_any_hierarchy_capture_returns_transport_and_classifies_runner() {
        use deja_core::FailureCategory;
        use deja_flow::{FlowExecutionConfig, FlowExecutor};

        let mock = MockAgent::start(Arc::new(|req| {
            if req.target == "/health" {
                (
                    200,
                    json!({
                        "status": "ok",
                        "agent": "DejaXCTestRunner",
                        "version": "1",
                        "pid": 1234
                    })
                    .to_string(),
                )
            } else if req.target == "/waitForSelector" {
                (
                    200,
                    json!({
                        "matched": false,
                        "elapsedMs": 150,
                        "polls": 4,
                        "hierarchyHash": "",
                        "visibleSample": []
                    })
                    .to_string(),
                )
            } else {
                (500, r#"{"error":"AX snapshot failure"}"#.to_string())
            }
        }))
        .await;

        let driver =
            IosDriver::with_mock_client_for_tests(IosDriverConfig::new(TEST_UDID), mock.client())
                .expect("driver");
        let cancel = CancellationToken::new();

        let req = WaitSelectorRequest::visible(
            "dev.deja.ios.checkout",
            Selector::by_text("Order confirmed"),
            Duration::from_millis(200),
        );
        assert!(matches!(
            driver.wait_for_selector(&req, &cancel).await,
            Err(DriverError::Transport {
                transient: true,
                ..
            })
        ));

        let ws = unique_temp_dir("wait-capture-err");
        let mut flow_cfg = FlowExecutionConfig::new(ws.clone());
        flow_cfg.default_step_timeout = Duration::from_millis(200);
        let outcome = FlowExecutor::new(flow_cfg)
            .execute_yaml(
                &driver,
                "appId: dev.deja.ios.checkout\n---\n- assertVisible: Order confirmed\n",
                &cancel,
            )
            .await;
        assert!(!outcome.passed);
        assert_eq!(
            outcome.failure.as_ref().map(|f| f.category),
            Some(FailureCategory::Runner),
            "empty-capture server wait must classify as Runner, not ProductAssertion"
        );
        let _ = std::fs::remove_dir_all(&ws);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn launch_app_validates_all_inputs_before_mutating_simulator_state() {
        use deja_flow::LaunchOptions;
        use std::collections::BTreeMap;
        use std::ffi::OsString;

        let root = unique_temp_dir("launch-prevalidate");
        let bin_dir = root.join("bin");
        let log_file = root.join("xcrun.log");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let xcrun_path = bin_dir.join("xcrun");
        std::fs::write(
            &xcrun_path,
            format!(
                "#!/bin/sh\necho \"$@\" >> \"{}\"\nexit 0\n",
                log_file.display()
            ),
        )
        .unwrap();
        crate::test_executable::make_executable(&xcrun_path);

        let mock = MockAgent::start(Arc::new(|_| (200, r#"{"ok":true}"#.to_string()))).await;
        let mut cfg = IosDriverConfig::new(TEST_UDID);
        cfg.env.env_path = Some(OsString::from(bin_dir.as_os_str()));
        let driver = IosDriver::with_mock_client_for_tests(cfg, mock.client()).expect("driver");
        let cancel = CancellationToken::new();

        let base_opts = LaunchOptions {
            clear_state: true,
            clear_keychain: true,
            stop_app: true,
            permissions: Some(BTreeMap::new()),
            arguments: BTreeMap::new(),
            env: BTreeMap::new(),
        };

        // 1. Invalid env key.
        let mut bad_env_key = base_opts.clone();
        bad_env_key
            .env
            .insert("BAD-KEY".to_string(), "val".to_string());
        assert!(matches!(
            driver
                .launch_app("dev.deja.ios.checkout", &bad_env_key, &cancel)
                .await,
            Err(DriverError::InvalidArgument(_))
        ));

        // 2. NUL in env value.
        let mut bad_env_val = base_opts.clone();
        bad_env_val
            .env
            .insert("GOOD_KEY".to_string(), "bad\0val".to_string());
        assert!(matches!(
            driver
                .launch_app("dev.deja.ios.checkout", &bad_env_val, &cancel)
                .await,
            Err(DriverError::InvalidArgument(_))
        ));

        // 3. Bare `--` launch arg key.
        let mut bad_arg_key = base_opts.clone();
        bad_arg_key
            .arguments
            .insert("--".to_string(), LaunchArgumentValue::String("x".into()));
        assert!(matches!(
            driver
                .launch_app("dev.deja.ios.checkout", &bad_arg_key, &cancel)
                .await,
            Err(DriverError::InvalidArgument(_))
        ));

        // 4. NUL in launch arg value.
        let mut bad_arg_val = base_opts.clone();
        bad_arg_val.arguments.insert(
            "DEJA_ARG".to_string(),
            LaunchArgumentValue::String("a\0b".into()),
        );
        assert!(matches!(
            driver
                .launch_app("dev.deja.ios.checkout", &bad_arg_val, &cancel)
                .await,
            Err(DriverError::InvalidArgument(_))
        ));

        // 5. Invalid bundle ID.
        assert!(matches!(
            driver.launch_app("notabundle", &base_opts, &cancel).await,
            Err(DriverError::InvalidArgument(_))
        ));

        assert!(
            !log_file.exists(),
            "no simctl terminate/clear_state/keychain/privacy commands may run on invalid launch inputs"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn clear_state_cancellation_awaits_blocking_wipe_before_returning() {
        use std::ffi::OsString;

        let root = unique_temp_dir("clear-state-cancel");
        let bin_dir = root.join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();

        let container = root
            .join("CoreSimulator")
            .join("Devices")
            .join(TEST_UDID)
            .join("data")
            .join("Containers")
            .join("Data")
            .join("Application")
            .join("44444444-2222-3333-4444-555555555555");
        let docs = container.join("Documents");
        for d in 0..20 {
            let sub = docs.join(format!("dir-{d:02}"));
            std::fs::create_dir_all(&sub).unwrap();
            for f in 0..25 {
                std::fs::write(sub.join(format!("f-{f:02}.txt")), b"payload").unwrap();
            }
        }

        let xcrun_path = bin_dir.join("xcrun");
        std::fs::write(
            &xcrun_path,
            format!(
                "#!/bin/sh\nif [ \"$2\" = \"get_app_container\" ] && [ \"$5\" = \"data\" ]; then\n  echo \"{}\"\nfi\nexit 0\n",
                container.display()
            ),
        )
        .unwrap();
        crate::test_executable::make_executable(&xcrun_path);

        let mut cfg = IosDriverConfig::new(TEST_UDID);
        cfg.env.env_path = Some(OsString::from(bin_dir.as_os_str()));
        let mut driver = IosDriver::new(cfg).expect("driver");
        driver.simulator_locks_dir = Some(root.join("locks"));

        let cancel = CancellationToken::new();
        let cancel_trigger = cancel.clone();
        let canceller = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(2)).await;
            cancel_trigger.cancel();
        });

        let res = driver.clear_state("dev.deja.ios.checkout", &cancel).await;
        canceller.await.unwrap();
        assert!(
            matches!(res, Err(DriverError::Cancelled) | Ok(())),
            "unexpected clear_state result: {res:?}"
        );

        // Immediately after `clear_state` returns, no background wipe task may keep deleting files.
        let count_entries = |dir: &std::path::Path| -> usize {
            let mut total = 0usize;
            if let Ok(rd) = std::fs::read_dir(dir) {
                for entry in rd.flatten() {
                    total += 1;
                    if let Ok(sub) = std::fs::read_dir(entry.path()) {
                        total += sub.count();
                    }
                }
            }
            total
        };
        let count_at_return = count_entries(&docs);
        tokio::time::sleep(Duration::from_millis(80)).await;
        let count_later = count_entries(&docs);
        assert_eq!(
            count_at_return, count_later,
            "blocking wipe continued deleting files after clear_state returned"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn launch_app_enforces_launch_deadline_on_stalled_warmup_and_checks_crashes() {
        use deja_flow::LaunchOptions;
        use std::ffi::OsString;

        let root = unique_temp_dir("stalled-warmup");
        let bin_dir = root.join("bin");
        let crash_dir = root.join("crashes");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&crash_dir).unwrap();

        let xcrun_path = bin_dir.join("xcrun");
        std::fs::write(
            &xcrun_path,
            "#!/bin/sh\nif [ \"$2\" = \"launch\" ]; then echo \"dev.deja.ios.checkout: 999\"; fi\nexit 0\n",
        )
        .unwrap();
        crate::test_executable::make_executable(&xcrun_path);

        let warmups = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let warmups_seen = Arc::clone(&warmups);
        let mock = MockAgent::start_async(Arc::new(move |req| {
            let warmups = Arc::clone(&warmups_seen);
            Box::pin(async move {
                if req.target == "/health" {
                    (
                        200,
                        json!({"status": "ok", "agent": "DejaXCTestRunner", "version": "1", "pid": 88}).to_string(),
                    )
                } else if req.target == "/warmup" {
                    warmups.fetch_add(1, Ordering::SeqCst);
                    // Simulate a stalled HTTP response much longer than `app_launch_timeout`.
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    (200, r#"{"ok":false}"#.to_string())
                } else {
                    (200, r#"{"ok":true}"#.to_string())
                }
            })
        }))
        .await;

        let mut cfg = IosDriverConfig::new(TEST_UDID);
        cfg.env.env_path = Some(OsString::from(bin_dir.as_os_str()));
        cfg.crash_report_dir = Some(crash_dir.clone());
        // Room for a slow first run of the stub, yet far below the 5 s stall.
        cfg.app_launch_timeout = Duration::from_millis(600);
        cfg.crash_report_grace = Duration::from_millis(30);
        cfg.request_timeout = Duration::from_secs(30);
        let driver = IosDriver::with_mock_client_for_tests(
            cfg.clone(),
            mock.client_with_timeout(Duration::from_secs(30)),
        )
        .expect("driver");
        let cancel = CancellationToken::new();

        // Subcase A: No .ips report -> LaunchFailed promptly within launch budget (not 30s)
        // AND stalled `/warmup` invalidates the runner session so it is never reused busy.
        let t0 = Instant::now();
        let err = driver
            .launch_app("dev.deja.ios.checkout", &LaunchOptions::default(), &cancel)
            .await
            .expect_err("stalled warmup must fail");
        assert!(
            matches!(err, DriverError::LaunchFailed { .. }),
            "got {err:?}"
        );
        assert!(
            t0.elapsed() < Duration::from_millis(2_000),
            "stalled warmup overshot app_launch_timeout: {:?}",
            t0.elapsed()
        );
        assert!(
            !driver.has_active_session(),
            "stalled warmup timeout must invalidate active runner session"
        );

        // Subcase B: .ips written while warmup is stalled -> routes through crash check -> AppCrashed.
        let driver_b = IosDriver::with_mock_client_for_tests(
            cfg,
            mock.client_with_timeout(Duration::from_secs(30)),
        )
        .expect("driver_b");
        let dir_for_writer = crash_dir.clone();
        let writer = tokio::spawn(async move {
            // Only reports written after the launch count, so wait for this launch's warmup.
            while warmups.load(Ordering::SeqCst) < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let content = format!(
                "{{\"app_name\":\"DejaFixture\",\"bundleID\":\"dev.deja.ios.checkout\"}}\n{{\"procName\":\"DejaFixture\",\"procPath\":\"/sim/Library/Developer/CoreSimulator/Devices/{TEST_UDID}/data/Containers/Bundle/Application/11111111-2222-3333-4444-555555555555/DejaFixture.app/DejaFixture\"}}\n"
            );
            std::fs::write(dir_for_writer.join("stalled-crash.ips"), content).unwrap();
        });
        let t1 = Instant::now();
        match driver_b
            .launch_app("dev.deja.ios.checkout", &LaunchOptions::default(), &cancel)
            .await
        {
            Err(DriverError::AppCrashed(sig)) => {
                assert_eq!(sig.report_file.as_deref(), Some("stalled-crash.ips"));
            }
            other => panic!("expected AppCrashed after stalled warmup, got {other:?}"),
        }
        writer.await.unwrap();
        assert!(
            t1.elapsed() < Duration::from_millis(2_000),
            "crash attribution after stalled warmup took {:?}",
            t1.elapsed()
        );
        assert!(!driver_b.has_active_session());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn check_app_crash_includes_reports_written_after_slow_app_state_probe() {
        let mock = MockAgent::start_async(Arc::new(|req| {
            Box::pin(async move {
                if req.target.starts_with("/appState") {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    (
                        200,
                        json!({
                            "appId": "dev.deja.ios.checkout",
                            "state": "not_running",
                            "stateCode": 1
                        })
                        .to_string(),
                    )
                } else {
                    (404, "{}".to_string())
                }
            })
        }))
        .await;

        let crash_dir = unique_temp_dir("crash-post-probe-grace");
        let mut cfg = IosDriverConfig::new(TEST_UDID);
        cfg.crash_report_dir = Some(crash_dir.clone());
        cfg.crash_report_grace = Duration::from_millis(350);
        let driver = IosDriver::with_mock_client_for_tests(cfg, mock.client()).expect("driver");
        let cancel = CancellationToken::new();
        let since = super::now_epoch_ms().saturating_sub(500);

        // Write the .ips file at t=450ms (AFTER initial `now + 350ms`, but well INSIDE
        // `grace_start + 350ms` after the 300ms `/appState` probe completes).
        let dir_for_writer = crash_dir.clone();
        let writer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(450)).await;
            let content = format!(
                "{{\"app_name\":\"DejaFixture\",\"bundleID\":\"dev.deja.ios.checkout\"}}\n{{\"procName\":\"DejaFixture\",\"procPath\":\"/sim/Library/Developer/CoreSimulator/Devices/{TEST_UDID}/data/Containers/Bundle/Application/11111111-2222-3333-4444-555555555555/DejaFixture.app/DejaFixture\"}}\n"
            );
            std::fs::write(dir_for_writer.join("late-grace.ips"), content).unwrap();
        });

        let found = driver
            .check_app_crash("dev.deja.ios.checkout", since, &cancel)
            .await
            .expect("check_app_crash")
            .expect("report written during post-probe grace period must be discovered");
        writer.await.unwrap();
        assert_eq!(found.report_file.as_deref(), Some("late-grace.ips"));

        let _ = std::fs::remove_dir_all(&crash_dir);
    }

    #[tokio::test]
    async fn shutdown_serializes_teardown_before_publishing_detached_and_replacement_start() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let mock = MockAgent::start(Arc::new(|_| (200, r#"{"ok":true}"#.to_string()))).await;
        let mut cfg = IosDriverConfig::new(TEST_UDID);
        cfg.auto_boot_simulator = false;
        cfg.disable_animations = false;
        // Point PATH to an empty directory so replacement startup cannot spawn real xcodebuild.
        let empty_bin = unique_temp_dir("empty-bin-serialize");
        cfg.env.env_path = Some(empty_bin.as_os_str().to_os_string());

        let teardown_done = Arc::new(AtomicBool::new(false));
        let mut raw_driver = IosDriver::with_mock_client_and_teardown_for_tests(
            cfg,
            mock.client(),
            Duration::from_millis(180),
            Some(Arc::clone(&teardown_done)),
        )
        .expect("driver");
        raw_driver.simulator_locks_dir = Some(empty_bin.join("locks"));
        let driver = Arc::new(raw_driver);

        let driver_a = Arc::clone(&driver);
        let shutdown_task = tokio::spawn(async move { driver_a.shutdown().await });

        // Wait until shutdown has taken the session and entered the 180ms teardown.
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(
            !teardown_done.load(Ordering::SeqCst),
            "teardown should still be in progress"
        );
        assert!(
            !driver.has_active_session(),
            "dying session must not be served during teardown"
        );
        assert!(
            !driver.is_detached(),
            "Detached must NOT be published before teardown completes"
        );

        // Concurrent replacement attempt must block on `lifecycle` until teardown completes.
        let driver_b = Arc::clone(&driver);
        let done_for_b = Arc::clone(&teardown_done);
        let replacement_task = tokio::spawn(async move {
            let cancel = CancellationToken::new();
            let res = driver_b.ensure_session(&cancel).await;
            let saw_teardown_done = done_for_b.load(Ordering::SeqCst);
            (res, saw_teardown_done)
        });

        shutdown_task.await.unwrap().expect("shutdown ok");
        assert!(teardown_done.load(Ordering::SeqCst));
        assert!(driver.is_detached());

        let (replace_res, saw_teardown_done) = replacement_task.await.unwrap();
        assert!(
            saw_teardown_done,
            "replacement ensure_session must wait until prior runner teardown finishes"
        );
        assert!(
            replace_res.is_err(),
            "replacement startup with empty PATH should fail cleanly after waiting for teardown"
        );

        let _ = std::fs::remove_dir_all(&empty_bin);
    }

    #[tokio::test]
    async fn act_and_observe_honors_post_action_delays_longer_than_5s_clamp() {
        let mock = MockAgent::start(Arc::new(|req| {
            if req.target.starts_with("/hierarchy") {
                (
                    200,
                    json!({
                        "appId": "dev.deja.ios.checkout",
                        "state": "running_foreground",
                        "stateCode": 4,
                        "truncated": false,
                        "hierarchyHash": "0123456789abcdef",
                        "unchanged": false,
                        "nodeCount": 1,
                        "nodes": [sample_hierarchy_node(0, "Application", "", "App")]
                    })
                    .to_string(),
                )
            } else {
                (200, r#"{"ok":true}"#.to_string())
            }
        }))
        .await;

        let mut driver =
            IosDriver::with_mock_client_for_tests(IosDriverConfig::new(TEST_UDID), mock.client())
                .expect("driver");

        // Subcase A: Real > 5,000 ms threshold bypasses `/act`, executes primitive `/tap`,
        // waits locally (cancellable), and does not call `/hierarchy` if cancelled during delay.
        let cancel_a = CancellationToken::new();
        let cancel_trigger = cancel_a.clone();
        let canceller = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(120)).await;
            cancel_trigger.cancel();
        });
        let t0 = Instant::now();
        let err = driver
            .act_and_observe(
                &ActPayload {
                    app_id: "dev.deja.ios.checkout".to_string(),
                    action: ActAction::Tap { x: 10.0, y: 20.0 },
                    post_action_delay_ms: Some(6_000),
                    return_hierarchy: true,
                    include_system_ui: false,
                    known_hash: None,
                },
                &cancel_a,
            )
            .await
            .expect_err("long local delay must honor cancellation");
        canceller.await.unwrap();
        assert!(matches!(err, DriverError::Cancelled));
        assert!(t0.elapsed() >= Duration::from_millis(100));
        let recorded_a = mock.recorded();
        assert!(recorded_a.iter().any(|r| r.target == "/tap"));
        assert!(
            !recorded_a.iter().any(|r| r.target == "/act"),
            "delay > 5,000 ms must bypass clamped /act endpoint"
        );
        assert!(
            !recorded_a
                .iter()
                .any(|r| r.target.starts_with("/hierarchy")),
            "cancelled delay must not fetch hierarchy"
        );

        // Subcase B: Full local delay completion + post-delay hierarchy fetch.
        driver.max_server_post_action_delay_ms = 50;
        let cancel_b = CancellationToken::new();
        let t1 = Instant::now();
        let outcome = driver
            .act_and_observe(
                &ActPayload {
                    app_id: "dev.deja.ios.checkout".to_string(),
                    action: ActAction::Tap { x: 15.0, y: 25.0 },
                    post_action_delay_ms: Some(120),
                    return_hierarchy: true,
                    include_system_ui: false,
                    known_hash: None,
                },
                &cancel_b,
            )
            .await
            .expect("full local delay + hierarchy capture");
        assert!(outcome.action_ok);
        assert!(outcome.hierarchy.is_some());
        assert!(outcome.hierarchy_error.is_none());
        assert!(
            t1.elapsed() >= Duration::from_millis(110),
            "expected full >=120ms delay, elapsed={:?}",
            t1.elapsed()
        );
        assert!(
            !mock.recorded().iter().any(|r| r.target == "/act"),
            "delay above server clamp must route through primitive action + local delay + /hierarchy"
        );
    }

    #[tokio::test]
    async fn cancelling_in_flight_rpc_quiesces_runner_before_returning_cancelled() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let mock = MockAgent::start_async(Arc::new(|req| {
            Box::pin(async move {
                if req.target == "/tap" {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
                (200, r#"{"ok":true}"#.to_string())
            })
        }))
        .await;

        let empty_bin = unique_temp_dir("empty-bin-quiesce");
        let mut cfg = IosDriverConfig::new(TEST_UDID).with_disable_animations(false);
        cfg.auto_boot_simulator = false;
        cfg.env.env_path = Some(empty_bin.as_os_str().to_os_string());

        let teardown_done = Arc::new(AtomicBool::new(false));
        let mut driver = IosDriver::with_mock_client_and_teardown_for_tests(
            cfg,
            mock.client(),
            Duration::from_millis(120),
            Some(Arc::clone(&teardown_done)),
        )
        .expect("driver");
        driver.simulator_locks_dir = Some(empty_bin.join("locks"));

        let cancel = CancellationToken::new();
        let cancel_trigger = cancel.clone();
        let canceller = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            cancel_trigger.cancel();
        });

        let res = driver
            .tap_point("dev.deja.ios.checkout", UiPoint::new(10.0, 20.0), &cancel)
            .await;
        canceller.await.unwrap();

        assert!(
            matches!(res, Err(DriverError::Cancelled)),
            "expected Cancelled, got {res:?}"
        );
        assert!(
            teardown_done.load(Ordering::SeqCst),
            "runner teardown must finish BEFORE returning Cancelled on an in-flight RPC"
        );
        assert!(
            driver.is_detached(),
            "driver must be detached after quiescing a cancelled in-flight RPC"
        );

        // Next call must start fresh instead of reusing the torn-down mock runner.
        let fresh_cancel = CancellationToken::new();
        let next_res = driver
            .tap_point(
                "dev.deja.ios.checkout",
                UiPoint::new(15.0, 25.0),
                &fresh_cancel,
            )
            .await;
        assert!(
            next_res.is_err(),
            "detached driver with empty PATH must attempt fresh startup rather than reusing stale mock"
        );

        let _ = std::fs::remove_dir_all(&empty_bin);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn detached_destructive_calls_require_simulator_lock_and_fail_closed_when_busy() {
        use crate::process::acquire_simulator_lock_in_dir;
        use deja_flow::{LaunchOptions, OpenLinkOptions};
        use std::ffi::OsString;

        let root = unique_temp_dir("sim-ownership");
        let locks_dir = root.join("locks");
        let bin_dir = root.join("bin");
        let log_file = root.join("simctl.log");
        let media_file = root.join("sample.png");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::write(&media_file, b"\x89PNG\r\n\x1a\n").unwrap();

        let xcrun_path = bin_dir.join("xcrun");
        std::fs::write(
            &xcrun_path,
            format!(
                "#!/bin/sh\necho \"$@\" >> \"{}\"\nexit 0\n",
                log_file.display()
            ),
        )
        .unwrap();
        crate::test_executable::make_executable(&xcrun_path);

        let mut cfg = IosDriverConfig::new(TEST_UDID);
        cfg.env.env_path = Some(OsString::from(bin_dir.as_os_str()));
        cfg.auto_boot_simulator = true;
        let mut driver = IosDriver::new(cfg).expect("driver");
        driver.simulator_locks_dir = Some(locks_dir.clone());
        let cancel = CancellationToken::new();

        // Another process/runner holds the exclusive simulator lease for TEST_UDID.
        let external_lock =
            acquire_simulator_lock_in_dir(&locks_dir, TEST_UDID).expect("external lock");

        let assert_busy = |label: &str, res: std::result::Result<(), DriverError>| match res {
            Err(DriverError::Transport {
                transient: false,
                detail,
                ..
            }) => {
                let lower = detail.to_ascii_lowercase();
                assert!(
                    lower.contains("already locked") || lower.contains("busy"),
                    "{label}: expected busy/locked detail, got `{detail}`"
                );
            }
            other => panic!("{label}: expected fail-closed Transport lock error, got {other:?}"),
        };

        assert_busy(
            "stop_app",
            driver.stop_app("dev.deja.ios.checkout", &cancel).await,
        );
        assert_busy(
            "kill_app",
            driver.kill_app("dev.deja.ios.checkout", &cancel).await,
        );
        assert_busy(
            "clear_state",
            driver.clear_state("dev.deja.ios.checkout", &cancel).await,
        );
        assert_busy("clear_keychain", driver.clear_keychain(&cancel).await);
        assert_busy(
            "open_link",
            driver
                .open_link(
                    None,
                    "https://example.com/cart",
                    &OpenLinkOptions::default(),
                    &cancel,
                )
                .await,
        );
        assert_busy(
            "add_media",
            driver
                .add_media(std::slice::from_ref(&media_file), &cancel)
                .await,
        );
        assert_busy(
            "launch_app",
            driver
                .launch_app("dev.deja.ios.checkout", &LaunchOptions::default(), &cancel)
                .await,
        );
        assert!(
            !log_file.exists(),
            "no simctl commands may run while another runner holds the simulator lock"
        );

        // Once the external owner releases the simulator lease, detached mutating calls succeed
        // and release their temporary lock immediately upon completion.
        drop(external_lock);
        driver
            .stop_app("dev.deja.ios.checkout", &cancel)
            .await
            .expect("stop_app when unowned");
        driver
            .kill_app("dev.deja.ios.checkout", &cancel)
            .await
            .expect("kill_app when unowned");
        driver
            .clear_keychain(&cancel)
            .await
            .expect("clear_keychain when unowned");
        driver
            .open_link(
                None,
                "https://example.com/cart",
                &OpenLinkOptions::default(),
                &cancel,
            )
            .await
            .expect("open_link when unowned");
        driver
            .add_media(std::slice::from_ref(&media_file), &cancel)
            .await
            .expect("add_media when unowned");

        let log_contents = std::fs::read_to_string(&log_file).expect("simctl log written");
        assert!(log_contents.contains("terminate"));
        assert!(log_contents.contains("keychain"));
        assert!(log_contents.contains("openurl"));
        assert!(log_contents.contains("addmedia"));

        // Temporary locks must be released cleanly so another runner can lock immediately.
        let reacquired =
            acquire_simulator_lock_in_dir(&locks_dir, TEST_UDID).expect("reacquire lock");
        drop(reacquired);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn launch_app_passes_full_remaining_launch_budget_to_warmup() {
        use deja_flow::LaunchOptions;
        use std::ffi::OsString;

        let root = unique_temp_dir("warmup-budget");
        let bin_dir = root.join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();

        let xcrun_path = bin_dir.join("xcrun");
        std::fs::write(
            &xcrun_path,
            "#!/bin/sh\nif [ \"$2\" = \"launch\" ]; then echo \"dev.deja.ios.checkout: 123\"; fi\nexit 0\n",
        )
        .unwrap();
        crate::test_executable::make_executable(&xcrun_path);

        let mock = MockAgent::start_async(Arc::new(|req| {
            Box::pin(async move {
                if req.target == "/health" {
                    (
                        200,
                        json!({"status": "ok", "agent": "DejaXCTestRunner", "version": "1", "pid": 88}).to_string(),
                    )
                } else if req.target == "/warmup" {
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    (
                        200,
                        json!({
                            "ok": true,
                            "appId": "dev.deja.ios.checkout",
                            "state": "running_foreground",
                            "stateCode": 4,
                            "elapsedMs": 40,
                            "nodeCount": 5,
                            "hierarchyHash": "0123456789abcdef"
                        })
                        .to_string(),
                    )
                } else {
                    (200, r#"{"ok":true}"#.to_string())
                }
            })
        }))
        .await;

        let mut cfg = IosDriverConfig::new(TEST_UDID);
        cfg.env.env_path = Some(OsString::from(bin_dir.as_os_str()));
        cfg.app_launch_timeout = Duration::from_secs(15);
        let driver = IosDriver::with_mock_client_for_tests(cfg, mock.client()).expect("driver");
        let cancel = CancellationToken::new();

        driver
            .launch_app("dev.deja.ios.checkout", &LaunchOptions::default(), &cancel)
            .await
            .expect("launch_app should succeed");

        let warmup_req = mock
            .recorded()
            .into_iter()
            .find(|r| r.target == "/warmup")
            .expect("expected POST /warmup");
        let sent_timeout_ms = warmup_req.body.as_ref().unwrap()["timeoutMs"]
            .as_u64()
            .expect("timeoutMs in /warmup request");
        assert!(
            (10_000..=15_000).contains(&sent_timeout_ms),
            "expected full remaining launch budget (~15_000ms, not capped at 1_800ms), got {sent_timeout_ms}ms"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn launch_app_bounds_stalled_simctl_launch_with_app_launch_timeout() {
        use deja_flow::LaunchOptions;
        use std::ffi::OsString;

        let root = unique_temp_dir("stalled-simctl-launch");
        let bin_dir = root.join("bin");
        let crash_dir = root.join("crashes");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&crash_dir).unwrap();

        let xcrun_path = bin_dir.join("xcrun");
        std::fs::write(
            &xcrun_path,
            "#!/bin/sh\nif [ \"$2\" = \"launch\" ]; then exec /bin/sleep 5; fi\nexit 0\n",
        )
        .unwrap();
        crate::test_executable::make_executable(&xcrun_path);

        let mock = MockAgent::start(Arc::new(|req| {
            if req.target == "/health" {
                (
                    200,
                    json!({"status": "ok", "agent": "DejaXCTestRunner", "version": "1", "pid": 88})
                        .to_string(),
                )
            } else {
                (200, r#"{"ok":true}"#.to_string())
            }
        }))
        .await;

        let mut cfg = IosDriverConfig::new(TEST_UDID);
        cfg.env.env_path = Some(OsString::from(bin_dir.as_os_str()));
        cfg.crash_report_dir = Some(crash_dir);
        cfg.app_launch_timeout = Duration::from_millis(180);
        cfg.crash_report_grace = Duration::from_millis(20);
        let driver = IosDriver::with_mock_client_for_tests(cfg, mock.client()).expect("driver");
        let cancel = CancellationToken::new();

        let t0 = Instant::now();
        let err = driver
            .launch_app("dev.deja.ios.checkout", &LaunchOptions::default(), &cancel)
            .await
            .expect_err("stalled simctl launch must fail");
        match err {
            DriverError::LaunchFailed { app_id, detail } => {
                assert_eq!(app_id, "dev.deja.ios.checkout");
                assert!(
                    detail.contains("simctl launch"),
                    "unexpected detail: {detail}"
                );
            }
            other => panic!("expected LaunchFailed for stalled simctl launch, got {other:?}"),
        }
        assert!(
            t0.elapsed() < Duration::from_millis(1_000),
            "stalled simctl launch overshot app_launch_timeout: {:?}",
            t0.elapsed()
        );
        assert!(
            !mock.recorded().iter().any(|r| r.target == "/warmup"),
            "timed-out simctl launch must not proceed to /warmup"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn server_wait_for_selector_enforces_deadline_and_preserves_zero_timeout_probe() {
        use std::sync::atomic::{AtomicBool, Ordering};

        // Subcase A: positive selector timeout stalls on server -> aborts promptly around
        // `timeout_ms + 250ms` (NOT 30s), invalidates the stalled runner, and returns transient error.
        let stalled_mock = MockAgent::start_async(Arc::new(|req| {
            Box::pin(async move {
                if req.target == "/waitForSelector" {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
                (200, r#"{"matched":false,"elapsedMs":5000,"polls":1,"hierarchyHash":"","visibleSample":[]}"#.to_string())
            })
        }))
        .await;

        let teardown_done = Arc::new(AtomicBool::new(false));
        let mut cfg = IosDriverConfig::new(TEST_UDID);
        cfg.request_timeout = Duration::from_secs(30);
        let stalled_driver = IosDriver::with_mock_client_and_teardown_for_tests(
            cfg,
            stalled_mock.client_with_timeout(Duration::from_secs(30)),
            Duration::from_millis(40),
            Some(Arc::clone(&teardown_done)),
        )
        .expect("stalled driver");
        let cancel = CancellationToken::new();

        let req_pos = WaitSelectorRequest::visible(
            "dev.deja.ios.checkout",
            Selector::by_text("Order confirmed"),
            Duration::from_millis(150),
        );
        let t0 = Instant::now();
        let err = stalled_driver
            .wait_for_selector(&req_pos, &cancel)
            .await
            .expect_err("stalled /waitForSelector must time out locally");
        assert!(
            matches!(
                err,
                DriverError::Transport {
                    transient: true,
                    ..
                }
            ),
            "expected transient Transport error, got {err:?}"
        );
        assert!(
            t0.elapsed() < Duration::from_millis(1_200),
            "stalled /waitForSelector overshot selector deadline: {:?}",
            t0.elapsed()
        );
        assert!(
            teardown_done.load(Ordering::SeqCst),
            "timed-out /waitForSelector must tear down the stalled runner before returning"
        );
        assert!(stalled_driver.is_detached());

        // Subcase B: `timeout == Duration::ZERO` preserves single-probe semantics (does NOT time
        // out at 0ms) and keeps the runner session healthy.
        let probe_mock = MockAgent::start_async(Arc::new(|req| {
            Box::pin(async move {
                if req.target == "/waitForSelector" {
                    tokio::time::sleep(Duration::from_millis(60)).await;
                    (
                        200,
                        json!({
                            "matched": true,
                            "elapsedMs": 60,
                            "polls": 1,
                            "hierarchyHash": "0123456789abcdef",
                            "visibleSample": [],
                            "node": sample_hierarchy_node(0, "StaticText", "order_ok", "Order confirmed")
                        })
                        .to_string(),
                    )
                } else {
                    (404, "{}".to_string())
                }
            })
        }))
        .await;

        let probe_driver = IosDriver::with_mock_client_for_tests(
            IosDriverConfig::new(TEST_UDID),
            probe_mock.client(),
        )
        .expect("probe driver");
        let req_zero = WaitSelectorRequest::visible(
            "dev.deja.ios.checkout",
            Selector::by_text("Order confirmed"),
            Duration::ZERO,
        );
        let outcome = probe_driver
            .wait_for_selector(&req_zero, &cancel)
            .await
            .expect("zero-timeout single probe should succeed");
        assert!(outcome.matched);
        assert_eq!(outcome.polls, 1);
        assert!(probe_driver.has_active_session());
        let sent = probe_mock
            .recorded()
            .into_iter()
            .find(|r| r.target == "/waitForSelector")
            .expect("recorded /waitForSelector");
        assert_eq!(sent.body.as_ref().unwrap()["timeoutMs"], json!(0));
    }

    #[tokio::test]
    async fn redacts_raw_whitespace_and_newline_secrets_before_normalizing_across_hierarchy_and_sample_paths()
     {
        use deja_flow::{FlowExecutionConfig, FlowExecutor};

        let secret = "my  secret\npayload";
        let secret_for_mock = secret.to_string();
        let mode = Arc::new(StdMutex::new(0u8));
        let mode_clone = Arc::clone(&mode);

        let mock = MockAgent::start(Arc::new(move |req| {
            if req.target == "/waitForSelector" {
                let m = *mode_clone.lock().unwrap();
                match m {
                    0 => {
                        // Both raw `hierarchy` AND a pre-collapsed `visibleSample` are present:
                        // `server_wait_for_selector` MUST prefer raw `hierarchy` so the secret
                        // containing repeated spaces + newline is redacted BEFORE normalization.
                        (
                            200,
                            json!({
                                "matched": false,
                                "elapsedMs": 20,
                                "polls": 2,
                                "hierarchyHash": "0123456789abcdef",
                                "visibleSample": ["Token my secret payload ok"],
                                "hierarchy": {
                                    "appId": "dev.deja.ios.checkout",
                                    "state": "running_foreground",
                                    "stateCode": 4,
                                    "truncated": false,
                                    "hierarchyHash": "0123456789abcdef",
                                    "unchanged": false,
                                    "nodeCount": 1,
                                    "nodes": [sample_hierarchy_node(0, "StaticText", "tok", &format!("Token {secret_for_mock} ok"))]
                                }
                            })
                            .to_string(),
                        )
                    }
                    _ => {
                        // Fallback path: no `hierarchy`, only raw uncollapsed `visibleSample`
                        // matching Swift's updated `extractVisibleSample`.
                        (
                            200,
                            json!({
                                "matched": false,
                                "elapsedMs": 20,
                                "polls": 2,
                                "hierarchyHash": "0123456789abcdef",
                                "visibleSample": [format!("Banner {secret_for_mock} footer")]
                            })
                            .to_string(),
                        )
                    }
                }
            } else if req.target == "/health" {
                (
                    200,
                    json!({
                        "status": "ok",
                        "agent": "DejaXCTestRunner",
                        "version": "1",
                        "pid": 88
                    })
                    .to_string(),
                )
            } else if req.target.starts_with("/appState") {
                (
                    200,
                    json!({
                        "appId": "dev.deja.ios.checkout",
                        "state": "running_foreground",
                        "stateCode": 4
                    })
                    .to_string(),
                )
            } else {
                (200, r#"{"ok":true}"#.to_string())
            }
        }))
        .await;

        let driver =
            IosDriver::with_mock_client_for_tests(IosDriverConfig::new(TEST_UDID), mock.client())
                .expect("driver");
        let cancel = CancellationToken::new();

        // Subcase A: raw hierarchy preferred over pre-collapsed visibleSample.
        let mut req_a = WaitSelectorRequest::visible(
            "dev.deja.ios.checkout",
            Selector::by_text("Missing"),
            Duration::from_millis(200),
        );
        req_a.redactor = Some(create_redactor("/tmp/ws", None, &[secret.to_string()]));
        req_a.provider_redactor = Some(provider_key_redactor(std::iter::empty::<(&str, &str)>()));
        let out_a = driver.wait_for_selector(&req_a, &cancel).await.unwrap();
        let sum_a = out_a.visible_context.format_summary();
        assert!(
            !sum_a.contains("secret") && !sum_a.contains("payload"),
            "raw hierarchy path leaked multi-space/newline secret: {sum_a}"
        );
        assert!(
            sum_a.contains("<redacted-fixture-value>")
                && sum_a.contains("Token")
                && sum_a.contains("ok"),
            "unexpected raw hierarchy summary: {sum_a}"
        );

        // Subcase B: fallback `visibleSample` path redacts raw text before normalization.
        *mode.lock().unwrap() = 1;
        let out_b = driver.wait_for_selector(&req_a, &cancel).await.unwrap();
        let sum_b = out_b.visible_context.format_summary();
        assert!(
            !sum_b.contains("secret") && !sum_b.contains("payload"),
            "visibleSample fallback leaked multi-space/newline secret: {sum_b}"
        );
        assert!(
            sum_b.contains("<redacted-fixture-value>")
                && sum_b.contains("Banner")
                && sum_b.contains("footer"),
            "unexpected visibleSample summary: {sum_b}"
        );

        // Subcase C: end-to-end FlowExecutor assertion failure message + VisibleContext redaction.
        let ws = unique_temp_dir("redact-flow");
        let mut exec_cfg = FlowExecutionConfig::new(ws.clone());
        exec_cfg.default_step_timeout = Duration::from_millis(120);
        exec_cfg.redactor =
            create_redactor(ws.to_string_lossy().as_ref(), None, &[secret.to_string()]);
        let executor = FlowExecutor::new(exec_cfg);
        let outcome = executor
            .execute_yaml(
                &driver,
                "appId: dev.deja.ios.checkout\n---\n- assertVisible: Not present\n",
                &cancel,
            )
            .await;
        assert!(!outcome.passed);
        let failed = outcome.failed_step.expect("failed step");
        assert!(
            !failed.message.contains("secret") && !failed.message.contains("payload"),
            "assertion failure message leaked secret: {}",
            failed.message
        );
        let vis = failed
            .visible_context
            .expect("visible context")
            .format_summary();
        assert!(
            !vis.contains("secret") && !vis.contains("payload"),
            "assertion VisibleContext leaked secret: {vis}"
        );
        assert!(vis.contains("<redacted-fixture-value>"));
        let _ = std::fs::remove_dir_all(&ws);
    }

    /// DEJA-101: a capture that outlasts the settle deadline and its grace used to be dropped, so the
    /// tap had to recycle the runner first.
    #[tokio::test]
    async fn slow_capture_before_a_tap_completes_and_keeps_the_session_clean() {
        use deja_flow::{FlowExecutionConfig, FlowExecutor};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let captures = Arc::new(AtomicUsize::new(0));
        let mock = MockAgent::start_async(Arc::new(move |req| {
            let captures = Arc::clone(&captures);
            Box::pin(async move {
                if req.target == "/health" {
                    let health =
                        json!({"status": "ok", "agent": "DejaXCTestRunner", "version": "1", "pid": 88});
                    (200, health.to_string())
                } else if req.target.starts_with("/hierarchy") {
                    let mut node = sample_hierarchy_node(0, "Button", "pay", "Pay");
                    node.frame.height = 40.0;
                    if captures.fetch_add(1, Ordering::SeqCst) > 0 {
                        tokio::time::sleep(Duration::from_millis(2_400)).await;
                        node.frame.y = 600.0;
                    }
                    let tree = json!({
                        "appId": "dev.deja.ios.checkout",
                        "state": "running_foreground",
                        "stateCode": 4,
                        "truncated": false,
                        "hierarchyHash": "",
                        "unchanged": false,
                        "nodeCount": 1,
                        "nodes": [node]
                    });
                    (200, tree.to_string())
                } else {
                    (200, json!({"ok": true, "elapsedMs": 5}).to_string())
                }
            })
        }))
        .await;
        let driver =
            IosDriver::with_mock_client_for_tests(IosDriverConfig::new(TEST_UDID), mock.client())
                .expect("driver");
        assert!(!driver.can_drop_hierarchy_capture());

        let ws = unique_temp_dir("slow-capture");
        let mut flow_cfg = FlowExecutionConfig::new(ws.clone());
        flow_cfg.tap_settle_timeout = Duration::from_millis(50);
        let outcome = FlowExecutor::new(flow_cfg)
            .execute_yaml(
                &driver,
                // `enabled` keeps the lookup out of `/waitForSelector`.
                "appId: dev.deja.ios.checkout\n---\n- tapOn:\n    id: pay\n    enabled: true\n",
                &CancellationToken::new(),
            )
            .await;
        assert!(outcome.passed, "{:#?}", outcome.failed_step);
        assert!(!driver.session_needs_quiesce());
        assert!(!driver.is_detached());
        let recorded = mock.recorded();
        let act = recorded
            .iter()
            .find(|r| r.target == "/act")
            .and_then(|r| r.body.as_ref())
            .expect("the tap reached the same runner");
        assert_eq!(act["y"], 620.0, "{act}");

        let _ = std::fs::remove_dir_all(&ws);
    }

    #[tokio::test]
    async fn a_never_idle_screen_opens_the_tree_busy_breaker_and_an_action_or_launch_probes_again()
    {
        use std::sync::atomic::{AtomicBool, Ordering};

        let is_busy = Arc::new(AtomicBool::new(true));
        let busy = Arc::clone(&is_busy);
        let mock = MockAgent::start(Arc::new(move |req| {
            if req.target.starts_with("/hierarchy") {
                if busy.load(Ordering::SeqCst) {
                    return (409, r#"{"error":"runner busy"}"#.to_string());
                }
                let tree = json!({
                    "appId": "dev.deja.game", "state": "running_foreground",
                    "stateCode": 4, "truncated": false, "unchanged": false, "nodeCount": 0,
                    "hierarchyHash": "28940cf4aa2f4599", "nodes": [],
                });
                return (200, tree.to_string());
            }
            (200, r#"{"ok":true}"#.to_string())
        }))
        .await;
        let captures = || {
            let recorded = mock.recorded();
            let tree = recorded
                .iter()
                .filter(|r| r.target.starts_with("/hierarchy"));
            tree.count()
        };
        let mut cfg = IosDriverConfig::new(TEST_UDID);
        cfg.tree_busy.threshold = 3;
        cfg.tree_busy.cooldown = Duration::from_secs(60);
        let driver = IosDriver::with_mock_client_for_tests(cfg, mock.client()).expect("driver");
        let cancel = CancellationToken::new();
        let look = || driver.hierarchy("dev.deja.game", false, None, &cancel);

        for _ in 0..2 {
            assert!(matches!(
                look().await,
                Err(DriverError::Transport {
                    transient: true,
                    ..
                })
            ));
        }
        for _ in 0..10 {
            let err = look().await.unwrap_err();
            assert!(
                matches!(err, DriverError::TreeBusy { consecutive: 3, .. }),
                "{err:?}"
            );
        }
        assert_eq!(captures(), 3, "an open breaker does not ask the runner");

        // A tap can lead to another screen: one probe, which opens it again.
        let point = UiPoint::new(10.0, 10.0);
        driver
            .tap_point("dev.deja.game", point, &cancel)
            .await
            .unwrap();
        for _ in 0..2 {
            assert!(matches!(look().await, Err(DriverError::TreeBusy { .. })));
        }
        assert_eq!(captures(), 4);

        is_busy.store(false, Ordering::SeqCst);
        driver
            .tap_point("dev.deja.game", point, &cancel)
            .await
            .unwrap();
        for _ in 0..3 {
            look().await.expect("a readable tree closes it");
        }
        is_busy.store(true, Ordering::SeqCst);
        assert!(matches!(look().await, Err(DriverError::Transport { .. })));
    }

    /// A driver whose breaker is open and lets a probe through at once if `cooldown` is zero.
    fn driver_with_open_breaker(mock: &MockAgent, cooldown: Duration) -> IosDriver {
        let mut cfg = IosDriverConfig::new(TEST_UDID);
        cfg.tree_busy.threshold = 1;
        cfg.tree_busy.cooldown = cooldown;
        cfg.tree_busy.probe_timeout = Duration::from_millis(600);
        let driver = IosDriver::with_mock_client_for_tests(cfg, mock.client()).expect("driver");
        let open = driver.tree_busy.record_busy(super::TreeBusyKind::Refused);
        assert!(open.is_some());
        driver
    }

    #[tokio::test]
    async fn the_snapshot_of_a_late_probe_is_evaluated_before_another_wait() {
        let mock = MockAgent::start(Arc::new(|req| {
            if req.target != "/waitForSelector" {
                return (200, r#"{"ok":true}"#.to_string());
            }
            let answer = json!({
                "matched": false, "elapsedMs": 400, "polls": 1, "visibleSample": [],
                "hierarchyHash": "28940cf4aa2f4599",
                "hierarchy": {
                    "appId": "dev.deja.game", "state": "running_foreground", "stateCode": 4,
                    "truncated": false, "unchanged": false, "nodeCount": 1,
                    "hierarchyHash": "28940cf4aa2f4599", "nodes": [{
                        "index": 0, "depth": 0, "source": "app", "elementType": "staticText",
                        "identifier": "", "label": "Play", "title": "", "enabled": true,
                        "selected": false, "hasFocus": false, "hittable": true, "isOnScreen": true,
                        "frame": {"x": 0.0, "y": 0.0, "width": 10.0, "height": 10.0},
                    }],
                },
            });
            (200, answer.to_string())
        }))
        .await;
        let mut req = WaitSelectorRequest::visible(
            "dev.deja.game",
            Selector::by_text("Play"),
            Duration::from_secs(10),
        );
        req.return_hierarchy = false;
        let driver = driver_with_open_breaker(&mock, Duration::ZERO);
        let cancel = CancellationToken::new();
        let outcome = driver.wait_for_selector(&req, &cancel).await.unwrap();
        assert!(outcome.matched);
        assert_eq!(outcome.matched_node.unwrap().label, "Play");
        assert_eq!(outcome.hierarchy, None, "nobody asked for it");
        let recorded = mock.recorded();
        let waits = recorded.iter().filter(|r| r.target == "/waitForSelector");
        assert_eq!(waits.count(), 1);
    }

    /// The runner answers every wait late with a miss and a screen that says `label`.
    async fn late_miss(label: &'static str) -> MockAgent {
        MockAgent::start_async(Arc::new(move |req| {
            Box::pin(async move {
                if req.target != "/waitForSelector" {
                    return (200, r#"{"ok":true}"#.to_string());
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
                let answer = json!({
                    "matched": false, "elapsedMs": 250, "polls": 1, "visibleSample": [],
                    "hierarchyHash": "28940cf4aa2f4599",
                    "hierarchy": {
                        "appId": "dev.deja.game", "state": "running_foreground", "stateCode": 4,
                        "truncated": false, "unchanged": false, "nodeCount": 1,
                        "hierarchyHash": "28940cf4aa2f4599",
                        "nodes": [sample_hierarchy_node(0, "StaticText", "", label)],
                    },
                });
                (200, answer.to_string())
            })
        }))
        .await
    }

    #[tokio::test]
    async fn a_probe_that_ends_after_the_time_of_the_caller_is_no_match() {
        let mock = late_miss("Play").await;
        let cancel = CancellationToken::new();
        // The probe may take longer than the first caller waits.
        for (timeout_ms, is_match) in [(100, false), (10_000, true)] {
            let req = WaitSelectorRequest::visible(
                "dev.deja.game",
                Selector::by_text("Play"),
                Duration::from_millis(timeout_ms),
            );
            let driver = driver_with_open_breaker(&mock, Duration::ZERO);
            let outcome = driver.wait_for_selector(&req, &cancel).await.unwrap();
            assert_eq!(outcome.matched, is_match, "{timeout_ms} ms");
        }
    }

    /// For Swift, both are the same text, so the runner is right that it is still there.
    #[tokio::test]
    async fn a_probe_never_confirms_that_an_accented_text_is_gone() {
        let mock = late_miss("Cafe\u{301}").await;
        let mut req = WaitSelectorRequest::visible(
            "dev.deja.game",
            Selector::by_text("Caf\u{e9}"),
            Duration::from_secs(2),
        );
        req.not_visible = true;
        let driver = driver_with_open_breaker(&mock, Duration::ZERO);
        let cancel = CancellationToken::new();
        let outcome = driver.wait_for_selector(&req, &cancel).await.unwrap();
        assert!(!outcome.matched);
        let recorded = mock.recorded();
        let waits = recorded.iter().filter(|r| r.target == "/waitForSelector");
        assert_eq!(
            waits.count(),
            2,
            "the runner decides in the rest of the time"
        );
    }

    #[tokio::test]
    async fn an_action_does_not_wait_for_the_tree_while_the_breaker_is_open() {
        let mock = MockAgent::start(Arc::new(|req| {
            let body = req.body.clone().unwrap_or_default();
            if body["returnHierarchy"] == true {
                let answer = json!({"ok": true, "elapsedMs": 5, "hierarchyError": "never idle"});
                return (200, answer.to_string());
            }
            (200, r#"{"ok":true,"elapsedMs":5}"#.to_string())
        }))
        .await;
        let cancel = CancellationToken::new();
        let tap = ActPayload {
            app_id: "dev.deja.game".to_string(),
            action: ActAction::Tap { x: 10.0, y: 10.0 },
            post_action_delay_ms: None,
            return_hierarchy: true,
            include_system_ui: false,
            known_hash: None,
        };
        let driver = driver_with_open_breaker(&mock, Duration::from_secs(60));
        let outcome = driver.act_and_observe(&tap, &cancel).await.unwrap();
        assert!(outcome.action_ok && outcome.hierarchy.is_none());
        assert_eq!(
            outcome.hierarchy_error.as_deref(),
            Some(super::SKIPPED_TREE)
        );

        // On a closed breaker the runner tries, and its failure counts.
        driver.tree_busy.reset();
        let outcome = driver.act_and_observe(&tap, &cancel).await.unwrap();
        assert!(outcome.action_ok);
        assert_eq!(outcome.hierarchy_error.as_deref(), Some("never idle"));
        assert!(!driver.tree_busy.is_closed());
    }

    #[tokio::test]
    async fn one_slow_request_does_not_exceed_the_time_to_check_an_opened_link() {
        let mock = MockAgent::start_async(Arc::new(|_| {
            Box::pin(async {
                tokio::time::sleep(Duration::from_secs(20)).await;
                (200, "{}".to_string())
            })
        }))
        .await;
        let client = mock.client_with_timeout(Duration::from_secs(20));
        let cfg = IosDriverConfig::new(TEST_UDID);
        let driver = IosDriver::with_mock_client_for_tests(cfg, client).expect("driver");
        let cancel = CancellationToken::new();
        let started = std::time::Instant::now();
        driver
            .confirm_opened_link("dev.deja.example", &cancel)
            .await
            .expect("the check is no assertion");
        assert!(started.elapsed() < super::LINK_VERIFY_TIMEOUT + Duration::from_secs(3));

        let point = UiPoint::new(10.0, 10.0);
        let client = mock.client_with_timeout(Duration::from_secs(20));
        let cfg = IosDriverConfig::new(TEST_UDID);
        let driver = IosDriver::with_mock_client_for_tests(cfg, client).expect("driver");
        let deadline = tokio::time::Instant::now() + Duration::from_millis(200);
        let started = std::time::Instant::now();
        let tapped = driver
            .tap_before("dev.deja.example", point, Some(deadline), &cancel)
            .await;
        assert!(tapped.is_err());
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn timed_out_captures_open_the_tree_busy_breaker() {
        let mock = MockAgent::start_async(Arc::new(|_| {
            Box::pin(async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                (200, "{}".to_string())
            })
        }))
        .await;
        let mut cfg = IosDriverConfig::new(TEST_UDID);
        cfg.tree_busy.timeout_threshold = 1;
        let client = mock.client_with_timeout(Duration::from_millis(60));
        let driver = IosDriver::with_mock_client_for_tests(cfg, client).expect("driver");
        let cancel = CancellationToken::new();
        for _ in 0..2 {
            // The second one does not even start a new runner.
            let err = driver
                .hierarchy("dev.deja.game", false, None, &cancel)
                .await
                .unwrap_err();
            assert!(matches!(err, DriverError::TreeBusy { .. }), "{err:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn temporary_files_are_private_and_removed() {
        use std::os::unix::fs::PermissionsExt;

        let guard = super::TempFileGuard::new("private", "png").unwrap();
        let dir = guard.path().parent().unwrap().to_path_buf();
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        std::fs::write(guard.path(), b"picture").unwrap();
        drop(guard);
        assert!(!dir.exists());
    }

    #[tokio::test]
    async fn a_server_side_wait_without_any_tree_is_an_unreadable_tree_and_not_a_miss() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let has_tree = Arc::new(AtomicBool::new(false));
        let has_tree_in = Arc::clone(&has_tree);
        let mock = MockAgent::start(Arc::new(move |req| {
            if req.target != "/waitForSelector" {
                return (200, r#"{"ok":true}"#.to_string());
            }
            let is_readable = has_tree_in.load(Ordering::SeqCst);
            let hash = if is_readable { "0123456789abcdef" } else { "" };
            let answer = json!({
                "matched": false, "elapsedMs": 5, "polls": 3,
                "hierarchyHash": hash, "visibleSample": [],
            });
            (200, answer.to_string())
        }))
        .await;
        let cfg = IosDriverConfig::new(TEST_UDID);
        let driver = IosDriver::with_mock_client_for_tests(cfg, mock.client()).expect("driver");
        let cancel = CancellationToken::new();
        let req = WaitSelectorRequest::visible(
            "dev.deja.game",
            Selector::by_text("Play"),
            Duration::from_millis(100),
        );
        let err = driver.wait_for_selector(&req, &cancel).await.unwrap_err();
        assert!(matches!(err, DriverError::Transport { .. }), "{err:?}");
        assert!(err.is_unreadable_tree(), "{err:?}");
        has_tree.store(true, Ordering::SeqCst);
        let miss = driver
            .wait_for_selector(&req, &cancel)
            .await
            .expect("a miss");
        assert!(!miss.matched && miss.obtained_fresh_observation);
    }

    #[tokio::test]
    async fn the_probe_of_a_server_side_wait_is_short_and_the_wait_goes_on_if_it_succeeds() {
        for is_healthy in [false, true] {
            let mock = MockAgent::start_async(Arc::new(move |req| {
                Box::pin(async move {
                    if req.target != "/waitForSelector" {
                        return (200, r#"{"ok":true}"#.to_string());
                    }
                    let wait_ms = req.body.unwrap()["timeoutMs"].as_u64().unwrap();
                    if !is_healthy {
                        tokio::time::sleep(Duration::from_secs(20)).await;
                    }
                    // The element comes only after the time of the probe.
                    let is_probe = wait_ms <= 400;
                    if is_probe {
                        tokio::time::sleep(Duration::from_millis(wait_ms)).await;
                    }
                    let answer = json!({
                        "matched": !is_probe, "elapsedMs": wait_ms, "polls": 2,
                        "hierarchyHash": "0123456789abcdef", "visibleSample": [],
                    });
                    (200, answer.to_string())
                })
            }))
            .await;
            let mut cfg = IosDriverConfig::new(TEST_UDID);
            cfg.tree_busy.threshold = 1;
            cfg.tree_busy.cooldown = Duration::ZERO;
            cfg.tree_busy.probe_timeout = Duration::from_millis(400);
            let driver = IosDriver::with_mock_client_for_tests(cfg, mock.client()).expect("driver");
            let opened = driver.tree_busy.record_busy(super::TreeBusyKind::Refused);
            assert!(opened.is_some());
            let req = WaitSelectorRequest::visible(
                "dev.deja.game",
                Selector::by_text("Play"),
                Duration::from_secs(10),
            );
            let started = Instant::now();
            let waited = driver
                .wait_for_selector(&req, &CancellationToken::new())
                .await;
            assert!(started.elapsed() < Duration::from_secs(5));
            let asked: Vec<u64> = mock
                .recorded()
                .iter()
                .filter(|r| r.target == "/waitForSelector")
                .map(|r| r.body.as_ref().unwrap()["timeoutMs"].as_u64().unwrap())
                .collect();
            assert!(asked[0] < 400, "{asked:?}");
            if is_healthy {
                let outcome = waited.expect("the element came");
                assert!(outcome.matched);
                assert_eq!((outcome.polls, asked.len()), (4, 2), "{asked:?}");
                assert!((9_000..10_000).contains(&asked[1]), "{asked:?}");
            } else {
                let err = waited.unwrap_err();
                assert!(matches!(err, DriverError::TreeBusy { .. }), "{err:?}");
                assert_eq!(asked.len(), 1);
            }
        }
    }

    #[tokio::test]
    async fn dropped_hierarchy_rpc_marks_session_dirty_and_quiesces_runner_on_next_call() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let mock = MockAgent::start_async(Arc::new(|req| {
            Box::pin(async move {
                if req.target == "/health" {
                    // XCTest still answers `/health` 200 OK while `busyLock` is stuck on a
                    // dropped `/hierarchy` request.
                    (
                        200,
                        json!({"status": "ok", "agent": "DejaXCTestRunner", "version": "1", "pid": 88})
                            .to_string(),
                    )
                } else if req.target.starts_with("/hierarchy") {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    (409, r#"{"error":"runner busy"}"#.to_string())
                } else {
                    (200, r#"{"ok":true}"#.to_string())
                }
            })
        }))
        .await;

        let empty_bin = unique_temp_dir("empty-bin-drop-quiesce");
        let mut cfg = IosDriverConfig::new(TEST_UDID).with_disable_animations(false);
        cfg.auto_boot_simulator = false;
        cfg.env.env_path = Some(empty_bin.as_os_str().to_os_string());

        let teardown_done = Arc::new(AtomicBool::new(false));
        let mut driver = IosDriver::with_mock_client_and_teardown_for_tests(
            cfg,
            mock.client(),
            Duration::from_millis(50),
            Some(Arc::clone(&teardown_done)),
        )
        .expect("driver");
        driver.simulator_locks_dir = Some(empty_bin.join("locks"));
        let cancel = CancellationToken::new();

        // Simulate `deja-flow`'s local selector timeout dropping `driver.hierarchy(...)` directly
        // without signalling `cancel`.
        let timed = tokio::time::timeout(
            Duration::from_millis(60),
            driver.hierarchy("dev.deja.ios.checkout", false, None, &cancel),
        )
        .await;
        assert!(
            timed.is_err(),
            "outer timeout should drop /hierarchy future"
        );
        assert!(
            driver.session_needs_quiesce(),
            "dropping an in-flight RPC future must synchronously mark the session dirty"
        );
        assert!(
            !teardown_done.load(Ordering::SeqCst),
            "teardown runs asynchronously on the next lifecycle entry"
        );

        let hierarchies_before = mock
            .recorded()
            .iter()
            .filter(|r| r.target.starts_with("/hierarchy"))
            .count();

        // Next call must tear down the dirty runner rather than reusing it via `/health` 200.
        let next_res = driver
            .hierarchy("dev.deja.ios.checkout", false, None, &cancel)
            .await;
        assert!(
            next_res.is_err(),
            "replacement startup with empty PATH should fail after tearing down dirty runner"
        );
        assert!(
            teardown_done.load(Ordering::SeqCst),
            "next driver call must tear down dirty runner before attempting reuse"
        );
        assert!(driver.is_detached());
        assert_eq!(
            mock.recorded()
                .iter()
                .filter(|r| r.target.starts_with("/hierarchy"))
                .count(),
            hierarchies_before,
            "dirty runner must NOT receive another /hierarchy request"
        );

        let _ = std::fs::remove_dir_all(&empty_bin);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn aborted_clear_state_signals_cancel_retains_simulator_lock_and_blocks_subsequent_ops() {
        use super::ClearStateTestHook;
        use crate::error::IosDriverError;
        use crate::process::acquire_simulator_lock_in_dir;
        use std::ffi::OsString;
        use std::sync::atomic::{AtomicBool, Ordering};

        let root = unique_temp_dir("aborted-wipe-ownership");
        let locks_dir = root.join("locks");
        let bin_dir = root.join("bin");
        let log_file = root.join("simctl.log");
        std::fs::create_dir_all(&bin_dir).unwrap();

        let container = root
            .join("CoreSimulator/Devices")
            .join(TEST_UDID)
            .join("data/Containers/Data/Application/99999999-2222-3333-4444-555555555555");
        std::fs::create_dir_all(container.join("Documents")).unwrap();
        std::fs::write(container.join("Documents/keep_if_cancelled.txt"), b"data").unwrap();

        let xcrun_path = bin_dir.join("xcrun");
        std::fs::write(
            &xcrun_path,
            format!(
                r#"#!/bin/sh
echo "$@" >> "{log}"
if [ "$2" = "get_app_container" ] && [ "$5" = "data" ]; then
  echo "{container}"
  exit 0
fi
exit 0
"#,
                log = log_file.display(),
                container = container.display()
            ),
        )
        .unwrap();
        crate::test_executable::make_executable(&xcrun_path);

        struct ReleaseOnDrop(Arc<AtomicBool>);
        impl Drop for ReleaseOnDrop {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let worker_entered = Arc::new(AtomicBool::new(false));
        let worker_entered_notify = Arc::new(tokio::sync::Notify::new());
        let release_worker = Arc::new(AtomicBool::new(false));
        let _release_guard = ReleaseOnDrop(Arc::clone(&release_worker));
        let worker_saw_cancel = Arc::new(AtomicBool::new(false));
        let worker_saw_cancel_notify = Arc::new(tokio::sync::Notify::new());

        let entered_clone = Arc::clone(&worker_entered);
        let notify_clone = Arc::clone(&worker_entered_notify);
        let release_clone = Arc::clone(&release_worker);
        let saw_cancel_clone = Arc::clone(&worker_saw_cancel);
        let saw_cancel_notify_clone = Arc::clone(&worker_saw_cancel_notify);

        let mut cfg = IosDriverConfig::new(TEST_UDID);
        cfg.env.env_path = Some(OsString::from(bin_dir.as_os_str()));
        let mut driver = IosDriver::new(cfg).expect("driver");
        driver.simulator_locks_dir = Some(locks_dir.clone());
        driver.on_clear_state_worker = Some(ClearStateTestHook(Arc::new(move |cancel_flag| {
            entered_clone.store(true, Ordering::SeqCst);
            notify_clone.notify_one();
            let worker_deadline = std::time::Instant::now() + Duration::from_secs(10);
            let mut notified_cancel = false;
            while !release_clone.load(Ordering::SeqCst)
                && std::time::Instant::now() < worker_deadline
            {
                if cancel_flag.load(Ordering::SeqCst) {
                    saw_cancel_clone.store(true, Ordering::SeqCst);
                    if !notified_cancel {
                        notified_cancel = true;
                        saw_cancel_notify_clone.notify_one();
                    }
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            if cancel_flag.load(Ordering::SeqCst) {
                saw_cancel_clone.store(true, Ordering::SeqCst);
                if !notified_cancel {
                    saw_cancel_notify_clone.notify_one();
                }
            }
        })));
        let driver = Arc::new(driver);
        let cancel = CancellationToken::new();

        // Deterministically drop the `clear_state` future mid-wipe right after the blocking worker
        // has entered (simulating an outer `tokio::time::timeout` dropping the future).
        tokio::select! {
            biased;
            _ = worker_entered_notify.notified() => {}
            res = driver.clear_state("dev.deja.ios.checkout", &cancel) => {
                panic!("clear_state unexpectedly completed before abort: {res:?}");
            }
        }
        assert!(
            worker_entered.load(Ordering::SeqCst),
            "blocking wipe worker should have entered before outer drop"
        );

        // Wait deterministically (bounded) for the spinning worker to observe `cancel_flag == true`
        // written synchronously by `ActiveWipeGuard::drop`.
        if !worker_saw_cancel.load(Ordering::SeqCst) {
            tokio::time::timeout(Duration::from_secs(2), worker_saw_cancel_notify.notified())
                .await
                .expect("dropping clear_state future must synchronously signal cancel_flag");
        }
        assert!(
            worker_saw_cancel.load(Ordering::SeqCst),
            "dropping clear_state future must synchronously signal cancel_flag"
        );

        // 1. OS simulator advisory lock MUST still be held by the running wipe worker.
        assert!(
            matches!(
                acquire_simulator_lock_in_dir(&locks_dir, TEST_UDID),
                Err(IosDriverError::SimulatorBusy { .. })
            ),
            "simulator lock must remain held until the aborted wipe worker exits"
        );

        // 2. A subsequent operation on the same IosDriver MUST wait for the aborted wipe worker.
        let log_before_stop = std::fs::read_to_string(&log_file).unwrap_or_default();
        let driver_for_stop = Arc::clone(&driver);
        let cancel_for_stop = cancel.clone();
        let stop_task = tokio::spawn(async move {
            driver_for_stop
                .stop_app("dev.deja.ios.checkout", &cancel_for_stop)
                .await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let log_while_blocked = std::fs::read_to_string(&log_file).unwrap_or_default();
        assert_eq!(
            log_before_stop, log_while_blocked,
            "subsequent stop_app must not execute while aborted wipe worker is still active"
        );

        // 3. Let the aborted wipe worker finish; stop_app completes and lock releases cleanly.
        release_worker.store(true, Ordering::SeqCst);
        stop_task
            .await
            .unwrap()
            .expect("stop_app succeeds after aborted wipe exits");
        assert!(
            container.join("Documents/keep_if_cancelled.txt").exists(),
            "cancelled wipe should not have deleted files after cancel_flag was signaled"
        );
        let reacquired = acquire_simulator_lock_in_dir(&locks_dir, TEST_UDID)
            .expect("simulator lock must be released once aborted wipe and stop_app finish");
        drop(reacquired);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stalled_simulator_boot_respects_startup_timeout_and_releases_lock() {
        use crate::process::acquire_simulator_lock_in_dir;
        use std::ffi::OsString;

        let root = unique_temp_dir("stalled-boot-timeout");
        let locks_dir = root.join("locks");
        let bin_dir = root.join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();

        let xcrun_path = bin_dir.join("xcrun");
        std::fs::write(
            &xcrun_path,
            "#!/bin/sh\nif [ \"$2\" = \"bootstatus\" ]; then exec /bin/sleep 5; fi\nexit 0\n",
        )
        .unwrap();
        crate::test_executable::make_executable(&xcrun_path);

        let mut cfg = IosDriverConfig::new(TEST_UDID);
        cfg.env.env_path = Some(OsString::from(bin_dir.as_os_str()));
        cfg.startup_timeout = Duration::from_millis(180);
        cfg.auto_boot_simulator = true;
        let mut driver = IosDriver::new(cfg).expect("driver");
        driver.simulator_locks_dir = Some(locks_dir.clone());
        let cancel = CancellationToken::new();

        let t0 = Instant::now();
        let err = driver
            .ensure_session(&cancel)
            .await
            .expect_err("stalled simulator boot must time out");
        match err {
            DriverError::Timeout { operation, .. } => assert_eq!(operation, "ensure_booted"),
            other => panic!("expected Timeout(ensure_booted), got {other:?}"),
        }
        assert!(
            t0.elapsed() < Duration::from_millis(1_000),
            "stalled simulator boot overshot startup_timeout: {:?}",
            t0.elapsed()
        );
        let lock = acquire_simulator_lock_in_dir(&locks_dir, TEST_UDID)
            .expect("simulator lock must be released after boot timeout");
        drop(lock);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn launch_app_applies_default_all_allow_when_permissions_omitted_and_skips_when_empty() {
        use deja_flow::LaunchOptions;
        use std::collections::BTreeMap;
        use std::ffi::OsString;

        let root = unique_temp_dir("launch-default-perms");
        let bin_dir = root.join("bin");
        let log_file = root.join("simctl.log");
        std::fs::create_dir_all(&bin_dir).unwrap();

        let xcrun_path = bin_dir.join("xcrun");
        std::fs::write(
            &xcrun_path,
            format!(
                r#"#!/bin/sh
echo "$@" >> "{log}"
if [ "$2" = "launch" ]; then echo "dev.deja.ios.checkout: 555"; fi
exit 0
"#,
                log = log_file.display()
            ),
        )
        .unwrap();
        crate::test_executable::make_executable(&xcrun_path);

        let mock = MockAgent::start(Arc::new(|req| {
            if req.target == "/health" {
                (
                    200,
                    json!({"status": "ok", "agent": "DejaXCTestRunner", "version": "1", "pid": 88})
                        .to_string(),
                )
            } else if req.target == "/warmup" {
                (
                    200,
                    json!({
                        "ok": true,
                        "appId": "dev.deja.ios.checkout",
                        "state": "running_foreground",
                        "stateCode": 4,
                        "elapsedMs": 10,
                        "nodeCount": 2
                    })
                    .to_string(),
                )
            } else {
                (200, r#"{"ok":true}"#.to_string())
            }
        }))
        .await;

        let mut cfg = IosDriverConfig::new(TEST_UDID);
        cfg.env.env_path = Some(OsString::from(bin_dir.as_os_str()));
        let driver = IosDriver::with_mock_client_for_tests(cfg, mock.client()).expect("driver");
        let cancel = CancellationToken::new();

        // 1. Omitted (`permissions: None`) -> grants Maestro's default `all: allow`.
        driver
            .launch_app("dev.deja.ios.checkout", &LaunchOptions::default(), &cancel)
            .await
            .expect("launch with default permissions");
        let log_a = std::fs::read_to_string(&log_file).unwrap();
        assert!(
            log_a.contains(&format!(
                "simctl privacy {TEST_UDID} grant all dev.deja.ios.checkout"
            )),
            "omitted permissions must apply Maestro default `grant all`, log:\n{log_a}"
        );

        // 2. Explicitly empty (`permissions: Some({})`) -> zero `privacy` calls.
        std::fs::write(&log_file, "").unwrap();
        let explicit_empty = LaunchOptions {
            permissions: Some(BTreeMap::new()),
            ..LaunchOptions::default()
        };
        driver
            .launch_app("dev.deja.ios.checkout", &explicit_empty, &cancel)
            .await
            .expect("launch with explicit empty permissions");
        let log_b = std::fs::read_to_string(&log_file).unwrap();
        assert!(
            !log_b.contains("privacy"),
            "explicit empty `permissions: {{}}` must make zero privacy calls, log:\n{log_b}"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn disable_animations_sets_reduce_motion_by_default_and_supports_opt_out() {
        use std::ffi::OsString;

        let root = unique_temp_dir("disable-animations-attach");
        let locks_dir = root.join("locks");
        let bin_dir = root.join("bin");
        let log_file = root.join("simctl.log");
        std::fs::create_dir_all(&bin_dir).unwrap();

        // Stub `xcrun` records all simctl invocations and succeeds; `xcodebuild` is absent so
        // `ensure_session` stops cleanly right after simulator boot + ReduceMotionEnabled setup.
        let xcrun_path = bin_dir.join("xcrun");
        std::fs::write(
            &xcrun_path,
            format!(
                "#!/bin/sh\necho \"$@\" >> \"{}\"\nexit 0\n",
                log_file.display()
            ),
        )
        .unwrap();
        crate::test_executable::make_executable(&xcrun_path);

        let cancel = CancellationToken::new();

        // 1. Default (`disable_animations: true`): advertises DisableAnimations and writes
        //    `ReduceMotionEnabled -int 1` on attach.
        let mut default_cfg = IosDriverConfig::new(TEST_UDID);
        default_cfg.env.env_path = Some(OsString::from(bin_dir.as_os_str()));
        default_cfg.deja_home = Some(root.join("deja-home-default"));
        let mut default_driver = IosDriver::new(default_cfg).expect("default driver");
        default_driver.simulator_locks_dir = Some(locks_dir.clone());
        assert!(
            default_driver
                .capabilities()
                .supports(DriverCapability::DisableAnimations)
        );
        let _ = default_driver.ensure_session(&cancel).await;
        let log_default = std::fs::read_to_string(&log_file).unwrap_or_default();
        assert!(
            log_default.contains(&format!(
                "simctl spawn {TEST_UDID} defaults write com.apple.Accessibility ReduceMotionEnabled -int 1"
            )),
            "expected ReduceMotionEnabled=1 on default attach, got:\n{log_default}"
        );

        // 2. Opt-out (`disable_animations: false`): omits DisableAnimations and makes ZERO
        //    `defaults write` / `ReduceMotionEnabled` calls.
        std::fs::write(&log_file, "").unwrap();
        let mut opt_out_cfg = IosDriverConfig::new(TEST_UDID).with_disable_animations(false);
        opt_out_cfg.env.env_path = Some(OsString::from(bin_dir.as_os_str()));
        opt_out_cfg.deja_home = Some(root.join("deja-home-optout"));
        let mut opt_out_driver = IosDriver::new(opt_out_cfg).expect("opt-out driver");
        opt_out_driver.simulator_locks_dir = Some(locks_dir);
        assert!(
            !opt_out_driver
                .capabilities()
                .supports(DriverCapability::DisableAnimations)
        );
        let _ = opt_out_driver.ensure_session(&cancel).await;
        let log_opt_out = std::fs::read_to_string(&log_file).unwrap_or_default();
        assert!(
            !log_opt_out.contains("ReduceMotionEnabled") && !log_opt_out.contains("defaults write"),
            "opt-out must not write ReduceMotionEnabled, got:\n{log_opt_out}"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn missing_keyboard_focus_is_typed_and_keeps_the_runner_warm() {
        let mock = MockAgent::start(Arc::new(|req| match req.target.as_str() {
            "/type" | "/act" => (
                422,
                json!({
                    "error": "no element has keyboard focus; text was not typed",
                    "errorCode": "no_keyboard_focus"
                })
                .to_string(),
            ),
            _ => (200, r#"{"ok":true}"#.to_string()),
        }))
        .await;
        let driver =
            IosDriver::with_mock_client_for_tests(IosDriverConfig::new(TEST_UDID), mock.client())
                .expect("driver");
        let cancel = CancellationToken::new();
        let app = "dev.deja.ios.checkout";

        let typed = driver.input_text(app, "hunter2", &cancel).await;
        let acted = driver
            .act_and_observe(
                &ActPayload {
                    app_id: app.to_string(),
                    action: ActAction::InputText {
                        text: "hunter2".to_string(),
                    },
                    post_action_delay_ms: None,
                    return_hierarchy: true,
                    include_system_ui: false,
                    known_hash: None,
                },
                &cancel,
            )
            .await
            .map(|_| ());
        for res in [typed, acted] {
            match res {
                Err(DriverError::NoKeyboardFocus { detail }) => {
                    assert_eq!(detail, "no element has keyboard focus; text was not typed");
                }
                other => panic!("expected NoKeyboardFocus, got {other:?}"),
            }
        }

        assert!(driver.has_active_session());
        assert!(!driver.lock_session().handle().expect("handle").is_dirty());
        driver
            .tap_point(app, UiPoint::new(1.0, 1.0), &cancel)
            .await
            .expect("the same session still works");
        assert_eq!(driver.attach_count(), 1);
    }

    #[tokio::test]
    async fn server_wait_miss_lists_similar_elements_before_document_order() {
        let mut nodes: Vec<HierarchyNode> = (0..40)
            .map(|i| sample_hierarchy_node(i, "StaticText", "", &format!("Row {i}")))
            .collect();
        nodes.push(sample_hierarchy_node(40, "Button", "tab_home", "hunter2"));
        let body = json!({
            "matched": false,
            "elapsedMs": 10,
            "polls": 1,
            "hierarchyHash": "0123456789abcdef",
            "visibleSample": [],
            "hierarchy": {
                "appId": "dev.deja.ios.checkout",
                "state": "running_foreground",
                "stateCode": 4,
                "nodeCount": nodes.len(),
                "truncated": false,
                "elapsedMs": 1,
                "hierarchyHash": "0123456789abcdef",
                "nodes": nodes
            }
        })
        .to_string();
        let mock = MockAgent::start(Arc::new(move |_| (200, body.clone()))).await;
        let driver =
            IosDriver::with_mock_client_for_tests(IosDriverConfig::new(TEST_UDID), mock.client())
                .expect("driver");
        let mut req = WaitSelectorRequest::visible(
            "dev.deja.ios.checkout",
            Selector::by_id("tab_feed"),
            Duration::from_millis(200),
        );
        req.redactor = Some(create_redactor("", None, &["hunter2".to_string()]));

        let outcome = driver
            .wait_for_selector(&req, &CancellationToken::new())
            .await
            .expect("wait");
        assert!(!outcome.matched);
        let items = outcome.visible_context.items();
        let tab = items.iter().position(|i| i == "tab_home");
        let row = items.iter().position(|i| i == "Row 0");
        assert!(tab.is_some() && tab < row, "{items:?}");
        assert!(!items.iter().any(|i| i.contains("hunter2")), "{items:?}");
    }

    // ------------------------------------------------------------ Reduce Motion

    /// A stub simulator whose Reduce Motion value lives in a file. `xcodebuild` is missing, so every
    /// attach fails right after simulator setup.
    #[cfg(unix)]
    struct MotionSim {
        root: PathBuf,
    }

    #[cfg(unix)]
    impl MotionSim {
        fn new(tag: &str, initial: Option<&str>) -> Self {
            let root = unique_temp_dir(tag);
            std::fs::create_dir_all(root.join("bin")).unwrap();
            if let Some(value) = initial {
                std::fs::write(root.join("value"), value).unwrap();
            }
            // $4.. is `defaults <read|write|delete> <domain> <key> [-int <value>]`. A file named
            // `slow-<verb>` stalls that verb past every limit, `pause-<verb>` only delays it, and
            // `fail-<verb>` makes it fail.
            let script = r#"#!/bin/sh
cd "ROOT" || exit 9
[ "$4" = defaults ] || exit 0
echo "$5 $9" >> log
[ -f "slow-$5" ] && /bin/sleep 5
[ -f "pause-$5" ] && /bin/sleep 1
[ -f "fail-$5" ] && { echo "lookup failed" >&2; exit 1; }
case "$5" in
  read) [ -f value ] || { echo "Error: Could not find key" >&2; exit 1; }; /bin/cat value ;;
  write) echo "$9" > value ;;
  delete) [ -f value ] || { echo "Could not find key" >&2; exit 1; }; /bin/rm value ;;
esac
"#
            .replace("ROOT", &root.display().to_string());
            let xcrun = root.join("bin/xcrun");
            std::fs::write(&xcrun, script).unwrap();
            crate::test_executable::make_executable(&xcrun);
            Self { root }
        }

        fn driver(&self, disable_animations: bool) -> IosDriver {
            let mut cfg =
                IosDriverConfig::new(TEST_UDID).with_disable_animations(disable_animations);
            cfg.env.env_path = Some(self.root.join("bin").into_os_string());
            cfg.deja_home = Some(self.root.join("home"));
            let mut driver = IosDriver::new(cfg).expect("driver");
            driver.simulator_locks_dir = Some(self.root.join("locks"));
            driver
        }

        async fn attach(&self, driver: &IosDriver) {
            let res = driver.ensure_session(&CancellationToken::new()).await;
            assert!(res.is_err(), "attach must fail without xcodebuild");
        }

        /// Turns Reduce Motion on the way an attach does, then installs a mock live session that
        /// holds the simulator lock. The flag is set once that session's teardown ends.
        async fn attach_live(&self, driver: &IosDriver) -> (MockAgent, Arc<AtomicBool>) {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            driver
                .record_prior_reduce_motion_locked(deadline, &CancellationToken::new())
                .await
                .expect("record");
            driver
                .simctl
                .set_reduce_motion(&driver.udid, true)
                .await
                .expect("set");
            let mock = MockAgent::start(Arc::new(|_| (200, r#"{"ok":true}"#.to_string()))).await;
            let teardown_done = Arc::new(AtomicBool::new(false));
            *driver.lock_session() = super::SessionState::Mock {
                client: mock.client(),
                dirty: Arc::default(),
                teardown_delay: Duration::ZERO,
                teardown_done: Some(Arc::clone(&teardown_done)),
                sim_lock: Some(Arc::new(self.lock())),
            };
            (mock, teardown_done)
        }

        fn try_lock(&self) -> crate::error::Result<crate::process::SimulatorLockGuard> {
            crate::process::acquire_simulator_lock_in_dir(&self.root.join("locks"), TEST_UDID)
        }

        fn lock(&self) -> crate::process::SimulatorLockGuard {
            self.try_lock().expect("simulator lock is free")
        }

        fn value(&self) -> Option<String> {
            std::fs::read_to_string(self.root.join("value"))
                .ok()
                .map(|v| v.trim().to_string())
        }

        fn log(&self) -> Vec<String> {
            std::fs::read_to_string(self.root.join("log"))
                .unwrap_or_default()
                .lines()
                .map(|l| l.trim().to_string())
                .collect()
        }

        fn set(&self, flag: &str, on: bool) {
            let path = self.root.join(flag);
            if on {
                std::fs::write(path, "").unwrap();
            } else {
                std::fs::remove_file(path).unwrap();
            }
        }

        async fn wait_for_log(&self, line: &str) {
            for _ in 0..400 {
                if self.log().iter().any(|l| l == line) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("never ran `{line}`: {:?}", self.log());
        }
    }

    #[cfg(unix)]
    impl Drop for MotionSim {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn failed_attach_puts_reduce_motion_back() {
        for (initial, writes_one, restore) in [
            (None, true, Some("delete")),
            (Some("0"), true, Some("write 0")),
            (Some("1"), false, None),
        ] {
            let sim = MotionSim::new("motion-restore", initial);
            let driver = sim.driver(true);
            let mut expected = Vec::new();
            // The second attach reads the value again and skips writing when already `1`.
            for _ in 0..2 {
                sim.attach(&driver).await;
                assert_eq!(sim.value().as_deref(), initial);
                expected.push("read");
                if writes_one {
                    expected.push("write 1");
                }
                expected.extend(restore);
                assert_eq!(sim.log(), expected, "{initial:?}");
                drop(sim.lock());
            }

            driver.shutdown().await.expect("shutdown");
            assert_eq!(sim.log(), expected, "a restored value is not written again");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn every_failed_attach_restores_reduce_motion_before_unlocking() {
        // Which `write 1` flag makes setup fail; without one, starting the runner fails.
        for (flag, cancelled) in [
            (None, false),
            (Some("fail-write"), false),
            (Some("slow-write"), false),
            (Some("slow-write"), true),
        ] {
            let sim = MotionSim::new("motion-locked", None);
            sim.set("pause-delete", true);
            if let Some(flag) = flag {
                sim.set(flag, true);
            }
            let mut driver = sim.driver(true);
            if flag == Some("slow-write") && !cancelled {
                driver.config.startup_timeout = Duration::from_secs(2);
            }
            let cancel = CancellationToken::new();
            let (res, ()) = tokio::join!(driver.ensure_session(&cancel), async {
                if cancelled {
                    sim.wait_for_log("write 1").await;
                    cancel.cancel();
                }
                sim.wait_for_log("delete").await;
                assert!(
                    sim.try_lock().is_err(),
                    "{flag:?}: unlocked before the restore ended"
                );
            });
            let err = res.expect_err("attach must fail");
            match (flag, cancelled) {
                (_, true) => assert!(matches!(err, DriverError::Cancelled), "{err:?}"),
                (Some("slow-write"), _) => {
                    assert!(matches!(err, DriverError::Timeout { .. }), "{err:?}");
                }
                _ => {}
            }
            assert_eq!(sim.log(), ["read", "write 1", "delete"], "{flag:?}");
            assert_eq!(sim.value(), None);
            assert!(driver.lock_prior_reduce_motion().is_none());
            drop(sim.lock());
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unreadable_reduce_motion_is_never_guessed() {
        let sim = MotionSim::new("motion-unreadable", Some("0"));
        sim.set("fail-read", true);
        let driver = sim.driver(true);
        sim.attach(&driver).await;
        driver.shutdown().await.expect("shutdown");
        assert_eq!(sim.log(), ["read", "write 1"]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn failed_or_skipped_restore_is_retried_later() {
        let sim = MotionSim::new("motion-retry", None);
        let driver = sim.driver(true);
        sim.set("fail-delete", true);
        sim.attach(&driver).await;
        assert_eq!(sim.value().as_deref(), Some("1"));
        // A second attach must not record the `1` this driver wrote.
        sim.attach(&driver).await;
        driver.shutdown().await.expect("a warning only");
        assert_eq!(sim.value().as_deref(), Some("1"));
        let expected = ["read", "write 1", "delete", "write 1", "delete", "delete"];
        assert_eq!(sim.log(), expected);
        sim.set("fail-delete", false);

        let other_owner = sim.lock();
        driver.shutdown().await.expect("a warning only");
        assert_eq!(
            sim.log(),
            expected,
            "must not touch a simulator another session owns"
        );
        drop(other_owner);

        driver.shutdown().await.expect("shutdown");
        assert_eq!(sim.value(), None);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stalled_restore_does_not_hold_up_shutdown() {
        let sim = MotionSim::new("motion-stalled", None);
        let driver = sim.driver(true);
        let _live = sim.attach_live(&driver).await;
        sim.set("slow-delete", true);
        let started = Instant::now();
        driver.shutdown().await.expect("shutdown");
        let elapsed = started.elapsed();
        assert!(elapsed < Duration::from_secs(4), "{elapsed:?}");
        assert!(driver.lock_prior_reduce_motion().is_some());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn attach_cancelled_while_reading_reduce_motion_records_nothing() {
        let sim = MotionSim::new("motion-cancel", Some("0"));
        sim.set("slow-read", true);
        let driver = sim.driver(true);
        let cancel = CancellationToken::new();
        let started = Instant::now();
        let (res, ()) = tokio::join!(driver.ensure_session(&cancel), async {
            sim.wait_for_log("read").await;
            cancel.cancel();
        });
        assert!(matches!(res, Err(DriverError::Cancelled)), "{res:?}");
        assert!(started.elapsed() < Duration::from_secs(4));
        assert!(driver.lock_prior_reduce_motion().is_none());
        driver.shutdown().await.expect("shutdown");
        assert_eq!(sim.log(), ["read"]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn live_runner_is_torn_down_before_reduce_motion_is_restored_and_unlocked() {
        for (initial, restore, pause) in [
            (None, "delete", "pause-delete"),
            (Some("0"), "write 0", "pause-write"),
        ] {
            for invalidate in [false, true] {
                let sim = MotionSim::new("motion-order", initial);
                let driver = sim.driver(true);
                let (mock, teardown_done) = sim.attach_live(&driver).await;

                // The slow restore leaves time to look at the state while it runs.
                sim.set(pause, true);
                let end_session = async {
                    if invalidate {
                        let client = mock.client();
                        driver
                            .invalidate_session_if_matching(client.base_url())
                            .await;
                    } else {
                        driver.shutdown().await.expect("shutdown");
                    }
                };
                tokio::join!(end_session, async {
                    sim.wait_for_log(restore).await;
                    assert!(
                        teardown_done.load(Ordering::SeqCst),
                        "`{restore}` ran before the runner stopped (invalidate: {invalidate})"
                    );
                    assert!(
                        sim.try_lock().is_err(),
                        "unlocked before `{restore}` ended (invalidate: {invalidate})"
                    );
                });
                assert!(driver.is_detached());
                assert_eq!(sim.value().as_deref(), initial);
                assert!(driver.lock_prior_reduce_motion().is_none());
                drop(sim.lock());
            }
        }
    }

    /// Watches from outside the runtime, because a dropped future restores while blocking it. Returns
    /// whether the runner had stopped and the simulator was still locked while `restore` ran.
    #[cfg(unix)]
    fn watch_restore(
        sim: &MotionSim,
        restore: &'static str,
        runner_stopped: Arc<AtomicBool>,
    ) -> std::thread::JoinHandle<Option<(bool, bool)>> {
        let root = sim.root.clone();
        std::thread::spawn(move || {
            let started = Instant::now();
            while started.elapsed() < Duration::from_secs(10) {
                let log = std::fs::read_to_string(root.join("log")).unwrap_or_default();
                if log.lines().any(|line| line.trim() == restore) {
                    let stopped = runner_stopped.load(Ordering::SeqCst);
                    let lock = crate::process::acquire_simulator_lock_in_dir(
                        &root.join("locks"),
                        TEST_UDID,
                    );
                    return Some((stopped, lock.is_err()));
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            None
        })
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn interrupted_teardown_still_stops_runner_then_restores_then_unlocks() {
        for (initial, restore, pause) in [
            (None, "delete", "pause-delete"),
            (Some("0"), "write 0", "pause-write"),
        ] {
            for invalidate in [false, true] {
                let case = format!("{initial:?}, invalidate: {invalidate}");
                let sim = MotionSim::new("motion-interrupted", initial);
                let driver = sim.driver(true);
                let (mock, runner_stopped) = sim.attach_live(&driver).await;
                if let super::SessionState::Mock { teardown_delay, .. } =
                    &mut *driver.lock_session()
                {
                    *teardown_delay = Duration::from_secs(60);
                }
                // The slow restore gives the watcher time to look at the state while it runs.
                sim.set(pause, true);
                let watcher = watch_restore(&sim, restore, Arc::clone(&runner_stopped));

                let client = mock.client();
                let end_session = async {
                    if invalidate {
                        driver
                            .invalidate_session_if_matching(client.base_url())
                            .await;
                    } else {
                        driver.shutdown().await.expect("shutdown");
                    }
                };
                let started = Instant::now();
                tokio::time::timeout(Duration::from_millis(100), end_session)
                    .await
                    .expect_err("teardown must be interrupted");
                assert!(started.elapsed() < Duration::from_secs(4), "{case}");

                let (stopped, locked) = watcher.join().unwrap().expect("restore ran");
                assert!(stopped, "restored before the runner stopped ({case})");
                assert!(locked, "unlocked before the restore ended ({case})");
                assert_eq!(sim.value().as_deref(), initial, "{case}");
                assert!(driver.is_detached());
                assert!(driver.lock_prior_reduce_motion().is_none());
                drop(sim.lock());

                // Restored once: neither another shutdown nor dropping the driver repeats it.
                driver.shutdown().await.expect("shutdown");
                drop(driver);
                assert_eq!(sim.log(), ["read", "write 1", restore], "{case}");
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn interrupted_restore_is_finished_before_unlocking() {
        let sim = MotionSim::new("motion-interrupted-restore", Some("0"));
        let driver = sim.driver(true);
        let _live = sim.attach_live(&driver).await;
        sim.set("pause-write", true);
        tokio::time::timeout(Duration::from_millis(300), driver.shutdown())
            .await
            .expect_err("the restore must be interrupted");
        assert_eq!(sim.value().as_deref(), Some("0"));
        assert!(driver.lock_prior_reduce_motion().is_none());
        drop(sim.lock());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn interrupted_teardown_never_guesses_an_unread_value() {
        let sim = MotionSim::new("motion-interrupted-unread", Some("0"));
        sim.set("fail-read", true);
        let driver = sim.driver(true);
        let _live = sim.attach_live(&driver).await;
        if let super::SessionState::Mock { teardown_delay, .. } = &mut *driver.lock_session() {
            *teardown_delay = Duration::from_secs(60);
        }
        tokio::time::timeout(Duration::from_millis(50), driver.shutdown())
            .await
            .expect_err("teardown must be interrupted");
        drop(driver);
        assert_eq!(sim.log(), ["read", "write 1"]);
        drop(sim.lock());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dropped_attach_restores_reduce_motion() {
        let sim = MotionSim::new("motion-dropped-attach", None);
        sim.set("pause-write", true);
        let driver = sim.driver(true);
        let cancel = CancellationToken::new();
        tokio::select! {
            res = driver.ensure_session(&cancel) => panic!("attach ended early: {res:?}"),
            () = sim.wait_for_log("write 1") => {}
        }
        assert_eq!(sim.log(), ["read", "write 1", "delete"]);
        drop(sim.lock());
    }

    #[cfg(unix)]
    #[test]
    fn dropping_a_live_driver_outside_a_runtime_restores_reduce_motion() {
        let sim = MotionSim::new("motion-dropped-driver", Some("0"));
        let driver = sim.driver(true);
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let live = runtime.block_on(sim.attach_live(&driver));
        // A shutdown that times out while another operation holds `lifecycle` never takes the session.
        runtime.block_on(async {
            let _busy = driver.lifecycle.lock().await;
            tokio::time::timeout(Duration::from_millis(50), driver.shutdown())
                .await
                .expect_err("shutdown must wait for the operation");
        });
        assert_eq!(sim.value().as_deref(), Some("1"));
        drop(live);
        drop(runtime);
        drop(driver);
        assert_eq!(sim.log(), ["read", "write 1", "write 0"]);
        drop(sim.lock());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn attach_after_invalidation_reads_and_sets_reduce_motion_again() {
        let sim = MotionSim::new("motion-invalidate", Some("0"));
        let driver = sim.driver(true);
        for round in 1..=2 {
            let (mock, _) = sim.attach_live(&driver).await;
            assert_eq!(sim.value().as_deref(), Some("1"));
            // A session that is not the current one leaves everything alone.
            driver
                .invalidate_session_if_matching("http://127.0.0.1:1")
                .await;
            assert_eq!(sim.value().as_deref(), Some("1"));
            let client = mock.client();
            driver
                .invalidate_session_if_matching(client.base_url())
                .await;
            assert_eq!(sim.value().as_deref(), Some("0"));
            assert_eq!(sim.log(), ["read", "write 1", "write 0"].repeat(round));
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn opting_out_never_touches_reduce_motion() {
        let opted_out = MotionSim::new("motion-opt-out", Some("0"));
        let driver = opted_out.driver(false);
        opted_out.attach(&driver).await;
        driver.shutdown().await.expect("shutdown");
        assert!(opted_out.log().is_empty(), "{:?}", opted_out.log());
    }
}
