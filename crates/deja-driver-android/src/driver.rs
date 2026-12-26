//! Production native Android [`PlatformDriver`] implementation (`AndroidDriver`, `DEJA-68` + `DEJA-85`).
//!
//! Combines `adb` device pinning (`ro.serialno`), rotation-aware display bounds, cached
//! wake/keyguard lock guard, `AnimationScaleGuard`, per-device advisory locking, warm
//! `deja-android-agent` UiAutomator2 HTTP sessions over `adb forward`, compound `/act` with
//! hold-before-lift zero-fling swipe, adaptive `/waitForSelector`, tree-busy circuit breaker,
//! and scoped `logcat -b crash` crash detection.

use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Mutex as StdMutex, MutexGuard as StdMutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use deja_core::provider_key_redactor;
use deja_flow::{
    ActAction, ActOutcome, ActPayload, DeviceOrientation, DriverCapabilities, DriverCapability,
    DriverCrashSignal, DriverError, DriverFuture, GeoPoint, KeyPress, LaunchOptions,
    ObservationSource, OpenLinkOptions, PlatformDriver, SwipeParams, TreeAccess, TreeBusyBreaker,
    TreeBusyConfig, TreeBusyKind, UiHierarchy, UiNode, UiPoint, UiRect, UiSize,
    UnsupportedCapability, VisibleContext, WaitSelectorOutcome, WaitSelectorRequest,
    build_visible_context, recheck_last_capture, wait_local,
};
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info};

use crate::adb::{
    Adb, AdbForwardGuard, AnimationScaleGuard, apply_clock_offset_ms, device_lock_key,
    ensure_forwards_are_reachable, is_wireless_or_tcp_serial, server_scoped_serial,
    validate_package_id,
};
use crate::app_state::AppStateDevice;
use crate::cache::{resolve_deja_home, resolve_or_build_agent_apk};
use crate::client::{
    ActKind, ActRequest, AgentClient, CLIPBOARD_ENDPOINT, HierarchyNode, HierarchyRequest,
    HierarchyResponse, InFlightRpcGuard, TextMatchMode, WaitForSelectorRequest,
};
use crate::crash::{find_android_crash_with_grace, parse_crash_logcat};
use crate::device_state::DeviceState;
use crate::error::{AndroidDriverError, Result};
#[cfg(test)]
use crate::process::acquire_device_lock_in_dir;
use crate::process::{
    AGENT_PACKAGE_ID, DEFAULT_DEVICE_PORT, DeviceLockGuard, ManagedInstrumentation,
    acquire_device_lock, validate_serial,
};

const MAX_KEY_BATCH: u32 = 100;
const MAX_ERASE_BATCH: u32 = 200;
const DEFAULT_LONG_PRESS_MS: u64 = 1_000;
const MAX_SERVER_WAIT_TIMEOUT: Duration = Duration::from_secs(60);
const SERVER_WAIT_GRACE_MS: u64 = 500;
const ZERO_TIMEOUT_SINGLE_PROBE_CAP: Duration = Duration::from_secs(10);
const MAX_SERVER_POST_ACTION_DELAY_MS: u64 = 5_000;
const DEFAULT_WAKE_CACHE_TTL: Duration = Duration::from_secs(2);
const KEEP_AWAKE_MIN_INTERVAL: Duration = Duration::from_secs(15);

#[cfg(not(unix))]
static TOKEN_NONCE: AtomicU64 = AtomicU64::new(0);

/// Configuration for [`AndroidDriver`].
#[derive(Debug, Clone)]
pub struct AndroidDriverConfig {
    pub serial: String,
    pub deja_home: Option<PathBuf>,
    pub env: BTreeMap<String, String>,
    pub device_port: u16,
    pub startup_timeout: Duration,
    pub request_timeout: Duration,
    pub app_launch_timeout: Duration,
    pub crash_report_grace: Duration,
    /// When `true` (default), zeroes Android global animation scales on attach, restores the
    /// exact originals on shutdown/drop, and advertises [`DriverCapability::DisableAnimations`].
    pub disable_animations: bool,
    /// Opt-in non-mutating `input keyevent 0` wake-timer keep-alive (`false` by default).
    pub keep_awake: bool,
    /// When consecutive `409`, empty-tree, and timed-out captures open the tree-busy circuit breaker.
    pub tree_busy: TreeBusyConfig,
    /// TTL for cached wakefulness + keyguard lock-screen checks (`DEJA-85`, default 2s).
    pub wake_cache_ttl: Duration,
}

impl AndroidDriverConfig {
    pub fn new(serial: impl Into<String>) -> Self {
        Self {
            serial: serial.into(),
            deja_home: None,
            env: BTreeMap::new(),
            device_port: DEFAULT_DEVICE_PORT,
            startup_timeout: Duration::from_secs(60),
            request_timeout: Duration::from_secs(30),
            app_launch_timeout: Duration::from_secs(20),
            crash_report_grace: Duration::from_secs(2),
            disable_animations: true,
            keep_awake: false,
            tree_busy: TreeBusyConfig::default(),
            wake_cache_ttl: DEFAULT_WAKE_CACHE_TTL,
        }
    }

    #[must_use]
    pub fn with_disable_animations(mut self, enabled: bool) -> Self {
        self.disable_animations = enabled;
        self
    }

    #[must_use]
    pub fn with_keep_awake(mut self, enabled: bool) -> Self {
        self.keep_awake = enabled;
        self
    }

    #[must_use]
    pub fn with_env(mut self, env: BTreeMap<String, String>) -> Self {
        self.env = env;
        self
    }
}

#[derive(Debug, Clone)]
struct SessionHandle {
    client: AgentClient,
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

#[derive(Debug)]
struct LiveSession {
    client: AgentClient,
    dirty: Arc<AtomicBool>,
    instrumentation: ManagedInstrumentation,
    forward: AdbForwardGuard,
    animation_guard: Option<AnimationScaleGuard>,
}

impl LiveSession {
    async fn shutdown(mut self) {
        let _ = self.client.shutdown().await;
        self.instrumentation.shutdown().await;
        self.forward.remove().await;
        if let Some(mut anim) = self.animation_guard.take() {
            anim.restore().await;
        }
    }
}

#[derive(Debug)]
enum SessionState {
    Detached,
    Stopping,
    Live(Box<LiveSession>),
    #[cfg(test)]
    Mock {
        client: AgentClient,
        dirty: Arc<AtomicBool>,
        teardown_done: Option<Arc<AtomicBool>>,
        has_mock_adb: bool,
    },
}

impl SessionState {
    fn handle(&self) -> Option<SessionHandle> {
        match self {
            Self::Detached | Self::Stopping => None,
            Self::Live(live) => Some(SessionHandle {
                client: live.client.clone(),
                dirty: Arc::clone(&live.dirty),
            }),
            #[cfg(test)]
            Self::Mock { client, dirty, .. } => Some(SessionHandle {
                client: client.clone(),
                dirty: Arc::clone(dirty),
            }),
        }
    }
}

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

async fn teardown_session(taken: SessionState) {
    match taken {
        SessionState::Live(live) => live.shutdown().await,
        SessionState::Detached | SessionState::Stopping => {}
        #[cfg(test)]
        SessionState::Mock { teardown_done, .. } => {
            if let Some(flag) = teardown_done {
                flag.store(true, Ordering::SeqCst);
            }
        }
    }
}

/// Releases the device lock at the end, unless a session or a setting that still has to be put back needs
/// it. Only used while `lifecycle` is locked.
struct DeviceLockScope<'a> {
    driver: &'a AndroidDriver,
}

impl Drop for DeviceLockScope<'_> {
    fn drop(&mut self) {
        let has_session = self.driver.lock_session().handle().is_some();
        if !has_session && !self.driver.device_state.needs_restore() {
            *self.driver.device_lock_slot() = None;
        }
    }
}

struct DeviceOwnershipLease<'a> {
    _temp_lock: Option<DeviceLockScope<'a>>,
    _lifecycle: tokio::sync::MutexGuard<'a, ()>,
}

/// Production native Android [`PlatformDriver`].
#[derive(Debug)]
pub struct AndroidDriver {
    serial: String,
    config: AndroidDriverConfig,
    capabilities: DriverCapabilities,
    adb: StdMutex<Option<Adb>>,
    session: StdMutex<SessionState>,
    lifecycle: AsyncMutex<()>,
    attach_count: AtomicU64,
    agent_pid: AtomicU32,
    tree_busy: TreeBusyBreaker,
    last_wake_check: StdMutex<Option<Instant>>,
    /// From the output of the last wake check.
    density: StdMutex<Option<f64>>,
    last_keep_awake: StdMutex<Option<Instant>>,
    installed_agent_sha: StdMutex<Option<String>>,
    resolved_lock_key: StdMutex<Option<String>>,
    device_clock_offset_ms: StdMutex<Option<i64>>,
    /// Must only be changed and restored while `device_lock` is held.
    device_state: DeviceState,
    /// Held during a session, and after it until `device_state` is restored. See [`DeviceLockScope`].
    device_lock: StdMutex<Option<DeviceLockGuard>>,
    #[cfg(test)]
    device_locks_dir: Option<PathBuf>,
}

impl AndroidDriver {
    /// Creates a new [`AndroidDriver`] bound to a validated Android device serial.
    ///
    /// Does not invoke `adb` or launch instrumentation until [`PlatformDriver::ensure_session`]
    /// or a device operation is called.
    pub fn new(config: AndroidDriverConfig) -> Result<Self> {
        let serial = validate_serial(&config.serial)?;
        let capabilities = android_capabilities(config.disable_animations);
        let tree_busy = TreeBusyBreaker::new(config.tree_busy);
        Ok(Self {
            serial,
            config,
            capabilities,
            adb: StdMutex::new(None),
            session: StdMutex::new(SessionState::Detached),
            lifecycle: AsyncMutex::new(()),
            attach_count: AtomicU64::new(0),
            agent_pid: AtomicU32::new(0),
            tree_busy,
            last_wake_check: StdMutex::new(None),
            density: StdMutex::new(None),
            last_keep_awake: StdMutex::new(None),
            installed_agent_sha: StdMutex::new(None),
            resolved_lock_key: StdMutex::new(None),
            device_clock_offset_ms: StdMutex::new(None),
            device_state: DeviceState::default(),
            device_lock: StdMutex::new(None),
            #[cfg(test)]
            device_locks_dir: None,
        })
    }

    #[cfg(test)]
    pub(crate) fn with_mock_client_for_tests(
        config: AndroidDriverConfig,
        client: AgentClient,
        adb: Option<Adb>,
        teardown_done: Option<Arc<AtomicBool>>,
    ) -> Result<Self> {
        let driver = Self::new(config)?;
        let has_mock_adb = adb.is_some();
        if let Some(a) = adb {
            *driver.adb.lock().unwrap_or_else(|p| p.into_inner()) = Some(a);
        }
        driver.attach_count.store(1, Ordering::SeqCst);
        let mut guard = driver.lock_session();
        *guard = SessionState::Mock {
            client,
            dirty: Arc::new(AtomicBool::new(false)),
            teardown_done,
            has_mock_adb,
        };
        drop(guard);
        Ok(driver)
    }

    /// A driver without a session, which locks devices in `locks_dir`.
    #[cfg(all(test, unix))]
    pub(crate) fn for_app_state_tests(
        config: AndroidDriverConfig,
        adb: Adb,
        locks_dir: PathBuf,
    ) -> Self {
        let mut driver = Self::new(config).unwrap();
        driver.device_locks_dir = Some(locks_dir);
        *driver.adb.lock().unwrap() = Some(adb);
        driver
    }

    #[must_use]
    pub fn serial(&self) -> &str {
        &self.serial
    }

    #[must_use]
    pub fn attach_count(&self) -> u64 {
        self.attach_count.load(Ordering::SeqCst)
    }

    #[must_use]
    pub fn agent_pid(&self) -> Option<u32> {
        let pid = self.agent_pid.load(Ordering::SeqCst);
        (pid != 0).then_some(pid)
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

    fn lock_session(&self) -> StdMutexGuard<'_, SessionState> {
        self.session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn resolve_adb(&self) -> Result<Adb> {
        let mut slot = self.adb.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(ref existing) = *slot {
            return Ok(existing.clone());
        }
        let discovered = Adb::discover(self.config.env.clone())?;
        *slot = Some(discovered.clone());
        Ok(discovered)
    }

    fn acquire_device_lock_for_key(&self, lock_key: &str) -> Result<DeviceLockGuard> {
        #[cfg(test)]
        if let Some(ref dir) = self.device_locks_dir {
            return acquire_device_lock_in_dir(dir, lock_key);
        }
        let guard = acquire_device_lock(lock_key, &self.config.env)?;
        guard.record_holder(&self.scoped_serial());
        Ok(guard)
    }

    fn device_lock_slot(&self) -> StdMutexGuard<'_, Option<DeviceLockGuard>> {
        self.device_lock.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Takes the device lock, or keeps the one that an unfinished cleanup still holds. Fails if that is for
    /// another device, which had this address before.
    fn hold_device_lock(&self, lock_key: &str) -> Result<DeviceLockScope<'_>> {
        self.device_state
            .bind(lock_key)
            .map_err(|bound| self.device_replaced(&bound, lock_key))?;
        let mut slot = self.device_lock_slot();
        if slot.as_ref().is_some_and(|lock| lock.serial() != lock_key) {
            *slot = None;
        }
        if slot.is_none() {
            *slot = Some(self.acquire_device_lock_for_key(lock_key)?);
        }
        Ok(DeviceLockScope { driver: self })
    }

    fn device_replaced(&self, expected_key: &str, actual_key: &str) -> AndroidDriverError {
        let serial_of = |key: &str| key.strip_prefix("hw-").unwrap_or(key).to_string();
        AndroidDriverError::DeviceIdentityMismatch {
            serial: self.serial.clone(),
            expected_serial: serial_of(expected_key),
            actual_serialno: serial_of(actual_key),
        }
    }

    fn scoped_serial(&self) -> String {
        server_scoped_serial(&self.serial, &self.config.env)
    }

    fn cached_lock_key(&self) -> Option<String> {
        self.resolved_lock_key
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// The key of the device that has the serial now, and the id of its connection for
    /// [`Adb::pin_transport`].
    async fn resolve_lock_key(
        &self,
        adb: &Adb,
        cancel: &CancellationToken,
    ) -> Result<(String, Option<String>)> {
        // Another phone can get the same address.
        if !is_wireless_or_tcp_serial(&self.serial)
            && let Some(key) = self.cached_lock_key()
        {
            return Ok((key, None));
        }
        if self.serial.starts_with("emulator-") {
            let key = device_lock_key(&self.scoped_serial(), None);
            *self
                .resolved_lock_key
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = Some(key.clone());
            return Ok((key, None));
        }
        let dev = adb.resolve_target_device(&self.serial, cancel).await?;
        let key = device_lock_key(&self.serial, dev.hardware_serial.as_deref());
        *self
            .resolved_lock_key
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(key.clone());
        Ok((key, dev.transport_id))
    }

    async fn sample_device_clock_offset_ms(
        &self,
        adb: &Adb,
        cancel: &CancellationToken,
    ) -> Option<i64> {
        let host_before = now_epoch_ms();
        let device_ms = adb.device_epoch_ms(&self.serial, cancel).await.ok()?;
        let host_after = now_epoch_ms();
        let host_mid = host_before / 2 + host_after / 2 + ((host_before & 1) & (host_after & 1));
        let offset = (i128::from(device_ms) - i128::from(host_mid))
            .clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;
        *self
            .device_clock_offset_ms
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(offset);
        Some(offset)
    }

    async fn cached_or_sample_clock_offset_ms(&self, adb: &Adb, cancel: &CancellationToken) -> i64 {
        if let Some(cached) = *self
            .device_clock_offset_ms
            .lock()
            .unwrap_or_else(|p| p.into_inner())
        {
            return cached;
        }
        self.sample_device_clock_offset_ms(adb, cancel)
            .await
            .unwrap_or(0)
    }

    /// Runs the cached wake/keyguard guard (`DEJA-85`) prior to UI input actions even when
    /// reusing a warm session so an auto-locked device fails immediately with `DeviceLocked`.
    async fn ensure_awake_before_input(
        &self,
        operation: &str,
        cancel: &CancellationToken,
    ) -> std::result::Result<(), DriverError> {
        #[cfg(test)]
        {
            if matches!(
                *self.lock_session(),
                SessionState::Mock {
                    has_mock_adb: false,
                    ..
                }
            ) {
                return Ok(());
            }
        }
        let adb = self
            .resolve_adb()
            .map_err(|err| map_android_err(operation, err))?;
        self.check_wake_and_lock_cached(&adb, cancel)
            .await
            .map_err(|err| map_android_err(operation, err))
    }

    async fn check_wake_and_lock_cached(
        &self,
        adb: &Adb,
        cancel: &CancellationToken,
    ) -> Result<()> {
        if !self.config.wake_cache_ttl.is_zero() {
            let guard = self
                .last_wake_check
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(last) = *guard
                && last.elapsed() < self.config.wake_cache_ttl
            {
                return Ok(());
            }
        }
        let res = adb.ensure_awake_and_unlocked(&self.serial, cancel).await;
        match res {
            Ok(density) => {
                *self.density.lock().unwrap_or_else(|p| p.into_inner()) = density;
                *self
                    .last_wake_check
                    .lock()
                    .unwrap_or_else(|p| p.into_inner()) = Some(Instant::now());
                Ok(())
            }
            Err(err) => {
                *self
                    .last_wake_check
                    .lock()
                    .unwrap_or_else(|p| p.into_inner()) = None;
                Err(err)
            }
        }
    }

    async fn maybe_keep_awake(&self, cancel: &CancellationToken) {
        if !self.config.keep_awake || cancel.is_cancelled() {
            return;
        }
        let should_ping = {
            let mut slot = self
                .last_keep_awake
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if slot.is_none_or(|last| last.elapsed() >= KEEP_AWAKE_MIN_INTERVAL) {
                *slot = Some(Instant::now());
                true
            } else {
                false
            }
        };
        if should_ping && let Ok(adb) = self.resolve_adb() {
            let _ = adb.keep_awake_ping(&self.serial, cancel).await;
        }
    }

    /// Counts a capture that gave no readable tree. `Err` once the breaker is open, which also recycles
    /// the agent session.
    fn record_tree_busy(
        &self,
        handle: &SessionHandle,
        kind: TreeBusyKind,
        operation: &str,
        reason: &str,
    ) -> std::result::Result<(), DriverError> {
        match self.tree_busy.record_busy(kind) {
            Some(open) => {
                handle.mark_dirty();
                Err(open.into_error(operation, reason))
            }
            None => Ok(()),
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

    async fn ensure_session_handle(
        &self,
        cancel: &CancellationToken,
    ) -> std::result::Result<SessionHandle, DriverError> {
        if cancel.is_cancelled() {
            return Err(DriverError::Cancelled);
        }

        // Fast path: reuse warm healthy session verified via `/health` `tokenDigest`.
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
                Ok(h) if health_matches_session(&h, &handle.client) => {
                    if !handle.is_dirty() {
                        self.agent_pid.store(h.pid, Ordering::SeqCst);
                        return Ok(handle.clone());
                    }
                }
                Ok(h) => {
                    debug!(
                        serial = %self.serial,
                        status = %h.status,
                        token_digest = ?h.token_digest,
                        "warm Android agent failed health or tokenDigest check; recycling session"
                    );
                }
                Err(err) => {
                    debug!(
                        serial = %self.serial,
                        error = %err,
                        "warm Android agent health probe failed; recycling session"
                    );
                }
            }
        }

        let _lifecycle = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(DriverError::Cancelled),
            guard = self.lifecycle.lock() => guard,
        };
        if cancel.is_cancelled() {
            return Err(DriverError::Cancelled);
        }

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
                    && health_matches_session(&h, &handle.client)
                    && !handle.is_dirty()
                {
                    self.agent_pid.store(h.pid, Ordering::SeqCst);
                    return Ok(handle);
                }
            }
            self.invalidate_session_locked(handle.client.base_url())
                .await;
        }

        let adb = self
            .resolve_adb()
            .map_err(|err| map_android_err("ensure_session", err))?;
        ensure_forwards_are_reachable(&self.config.env)
            .await
            .map_err(|err| map_android_err("ensure_session", err))?;

        // 1. Fail-closed target device & `ro.serialno` verification BEFORE acquiring the device
        //    lock so USB and wireless/TCP transports for the same physical device share one lock.
        let resolved_device = adb
            .resolve_target_device(&self.serial, cancel)
            .await
            .map_err(|err| map_android_err("ensure_session", err))?;
        let lock_key = device_lock_key(
            &self.scoped_serial(),
            resolved_device.hardware_serial.as_deref(),
        );
        *self
            .resolved_lock_key
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(lock_key.clone());

        // 2. Exclusive per-device advisory lock (`O_NOFOLLOW`) keyed by physical identity.
        let _device_lock = self
            .hold_device_lock(&lock_key)
            .map_err(|err| map_android_err("ensure_session", err))?;
        adb.pin_transport(&self.serial, resolved_device.transport_id);

        // 2b. Sample device-vs-host wall clock offset (best-effort) for crash logcat windowing.
        let _ = self.sample_device_clock_offset_ms(&adb, cancel).await;

        // 3. Cached wake & keyguard lock-screen guard (`DEJA-85`).
        self.check_wake_and_lock_cached(&adb, cancel)
            .await
            .map_err(|err| map_android_err("ensure_session", err))?;

        // 4. Optional animation scale guard (`disable_animations == true` by default).
        let mut animation_guard = if self.config.disable_animations {
            Some(
                AnimationScaleGuard::disable_animations(&adb, &self.serial, &lock_key, cancel)
                    .await
                    .map_err(|err| map_android_err("disable_animations", err))?,
            )
        } else {
            None
        };

        // 5. Resolve or compile `deja-android-agent.apk` and ensure installed on device.
        let deja_home = resolve_deja_home(self.config.deja_home.as_deref(), &self.config.env)
            .map_err(|err| map_android_err("resolve_deja_home", err))?;
        let apk = match resolve_or_build_agent_apk(&deja_home, &self.config.env, cancel).await {
            Ok(apk) => apk,
            Err(err) => {
                if let Some(ref mut anim) = animation_guard {
                    anim.restore().await;
                }
                return Err(map_android_err("resolve_agent_apk", err));
            }
        };

        let needs_install = {
            let last_sha = self
                .installed_agent_sha
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            if last_sha.as_deref() == Some(apk.sha256.as_str()) {
                !adb.is_package_installed(&self.serial, AGENT_PACKAGE_ID, cancel)
                    .await
                    .unwrap_or(false)
            } else {
                true
            }
        };
        if needs_install {
            if let Err(err) = adb
                .install_agent_apk(&self.serial, &apk.apk_path, cancel)
                .await
            {
                if let Some(ref mut anim) = animation_guard {
                    anim.restore().await;
                }
                return Err(map_android_err("install_agent_apk", err));
            }
            *self
                .installed_agent_sha
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = Some(apk.sha256.clone());
        }

        // 6. Stop any stale `dev.deja.agent` instrumentation before re-binding port 7007.
        let _ = adb.force_stop(&self.serial, AGENT_PACKAGE_ID, cancel).await;

        // 7. Create dynamic loopback forward `tcp:0 -> tcp:<device_port>`.
        let mut forward = match AdbForwardGuard::create(
            &adb,
            &self.serial,
            self.config.device_port,
            cancel,
        )
        .await
        {
            Ok(fwd) => fwd,
            Err(err) => {
                if let Some(ref mut anim) = animation_guard {
                    anim.restore().await;
                }
                return Err(map_android_err("adb_forward", err));
            }
        };

        // 8. Spawn instrumentation with per-session high-entropy token.
        let token = generate_agent_token().map_err(|err| map_android_err("generate_token", err))?;
        let mut instrumentation = match ManagedInstrumentation::spawn(
            &adb,
            &self.serial,
            &token,
            self.config.device_port,
        ) {
            Ok(inst) => inst,
            Err(err) => {
                forward.remove().await;
                if let Some(ref mut anim) = animation_guard {
                    anim.restore().await;
                }
                return Err(map_android_err("spawn_instrumentation", err));
            }
        };

        let client = match AgentClient::new(forward.host_port(), token, self.config.request_timeout)
        {
            Ok(c) => c,
            Err(err) => {
                instrumentation.shutdown().await;
                forward.remove().await;
                if let Some(ref mut anim) = animation_guard {
                    anim.restore().await;
                }
                return Err(map_android_err("init_agent_client", err));
            }
        };

        // 9. Wait for instrumentation ready sentinel + `/health` verifying `tokenDigest`.
        let startup_deadline = tokio::time::Instant::now() + self.config.startup_timeout;
        let health =
            match wait_for_agent_ready(&mut instrumentation, &client, startup_deadline, cancel)
                .await
            {
                Ok(h) => h,
                Err(err) => {
                    instrumentation.shutdown().await;
                    forward.remove().await;
                    if let Some(ref mut anim) = animation_guard {
                        anim.restore().await;
                    }
                    return Err(map_android_err("wait_for_agent_ready", err));
                }
            };

        let dirty = Arc::new(AtomicBool::new(false));
        let handle = SessionHandle {
            client: client.clone(),
            dirty: Arc::clone(&dirty),
        };
        info!(
            serial = %self.serial,
            host_port = forward.host_port(),
            device_port = self.config.device_port,
            agent_pid = health.pid,
            sdk_int = health.sdk_int,
            "Déjà Android UiAutomator2 HTTP agent ready"
        );

        let live = LiveSession {
            client,
            dirty,
            instrumentation,
            forward,
            animation_guard,
        };

        // 10. Set again what the flow had set before the last session broke. Other callers use a session
        //     as soon as it is published, so it must be complete by then.
        if let Err(err) = self.device_state.reapply(&adb, &self.serial, cancel).await {
            self.restore_device_state().await;
            live.shutdown().await;
            return Err(map_android_err("restore_device_settings", err));
        }

        self.agent_pid.store(health.pid, Ordering::SeqCst);
        self.attach_count.fetch_add(1, Ordering::SeqCst);
        // A new agent does not make a never-idle screen readable, so this is not a reset.
        self.tree_busy.expect_new_screen();
        let previous = {
            let mut guard = self.lock_session();
            std::mem::replace(&mut *guard, SessionState::Live(Box::new(live)))
        };
        teardown_session(previous).await;

        Ok(handle)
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
        self.invalidate_session_locked(base_url).await;
    }

    async fn invalidate_session_locked(&self, base_url: &str) {
        let _device_lock = DeviceLockScope { driver: self };
        let taken = {
            let mut guard = self.lock_session();
            let matches = guard
                .handle()
                .is_some_and(|handle| handle.client.base_url() == base_url);
            if matches {
                self.agent_pid.store(0, Ordering::SeqCst);
                Some(std::mem::replace(&mut *guard, SessionState::Stopping))
            } else {
                None
            }
        };
        if let Some(old) = taken {
            let _reset_guard = ResetStoppingGuard {
                session: &self.session,
            };
            self.restore_device_state().await;
            teardown_session(old).await;
        }
    }

    /// Whether there are settings to put back, and their device is still ours to change. The commands check
    /// themselves that they run on that device.
    fn can_restore_device_state(&self) -> bool {
        self.device_state.needs_restore()
            && self
                .device_lock_slot()
                .as_ref()
                .is_some_and(|lock| self.device_state.belongs_to(lock.serial()))
    }

    async fn restore_device_state(&self) {
        if self.can_restore_device_state()
            && let Ok(adb) = self.resolve_adb()
        {
            self.device_state.restore(&adb, &self.serial).await;
        }
    }

    /// `adb` and the right to change a device setting. The session is started first, because it is what
    /// puts the setting back.
    async fn device_setting_access(
        &self,
        operation: &str,
        cancel: &CancellationToken,
    ) -> std::result::Result<(Adb, DeviceOwnershipLease<'_>), DriverError> {
        self.get_handle_or_start(cancel).await?;
        let adb = self
            .resolve_adb()
            .map_err(|err| map_android_err(operation, err))?;
        let lease = self.acquire_device_ownership(operation, cancel).await?;
        Ok((adb, lease))
    }

    /// Fails if another phone has the address of the session by now, which the session may not have noticed yet.
    /// Otherwise all commands stay on the connection that was checked.
    async fn verify_locked_device(&self, cancel: &CancellationToken) -> Result<()> {
        if !is_wireless_or_tcp_serial(&self.serial) {
            return Ok(());
        }
        let adb = self.resolve_adb()?;
        let (key, transport_id) = self.resolve_lock_key(&adb, cancel).await?;
        if let Some(lock) = self.device_lock_slot().as_ref()
            && lock.serial() != key
        {
            return Err(self.device_replaced(lock.serial(), &key));
        }
        adb.pin_transport(&self.serial, transport_id);
        Ok(())
    }

    /// The right to change the device with `adb`, which is checked to be the locked one.
    async fn acquire_device_ownership(
        &self,
        operation: &str,
        cancel: &CancellationToken,
    ) -> std::result::Result<DeviceOwnershipLease<'_>, DriverError> {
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

        let existing_handle = self.lock_session().handle();
        if let Some(handle) = existing_handle
            && handle.is_dirty()
        {
            self.invalidate_session_locked(handle.client.base_url())
                .await;
        }

        let already_owned = self.lock_session().handle().is_some();
        let temp_lock = if already_owned {
            self.verify_locked_device(cancel)
                .await
                .map_err(|err| map_android_err(operation, err))?;
            None
        } else {
            let adb = self
                .resolve_adb()
                .map_err(|err| map_android_err(operation, err))?;
            let (lock_key, transport_id) = self
                .resolve_lock_key(&adb, cancel)
                .await
                .map_err(|err| map_android_err(operation, err))?;
            let lock = self
                .hold_device_lock(&lock_key)
                .map_err(|err| map_android_err(operation, err))?;
            adb.pin_transport(&self.serial, transport_id);
            Some(lock)
        };
        Ok(DeviceOwnershipLease {
            _temp_lock: temp_lock,
            _lifecycle: lifecycle_guard,
        })
    }

    /// `adb`, the key of the locked device, and the right to change that device.
    async fn app_state_access(
        &self,
        operation: &str,
        cancel: &CancellationToken,
    ) -> std::result::Result<(Adb, String, DeviceOwnershipLease<'_>), DriverError> {
        let adb = self
            .resolve_adb()
            .map_err(|err| map_android_err(operation, err))?;
        let lease = self.acquire_device_ownership(operation, cancel).await?;
        let lock_key = self
            .device_lock_slot()
            .as_ref()
            .map(|lock| lock.serial().to_string())
            .ok_or_else(|| {
                DriverError::SessionClosed("the Android device is not locked".to_string())
            })?;
        Ok((adb, lock_key, lease))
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
                    self.record_tree_busy(
                        handle,
                        kind,
                        operation,
                        "no answer before the deadline",
                    )?;
                }
                return Err(DriverError::Transport {
                    operation: operation.to_string(),
                    detail: format!(
                        "Android agent RPC `{operation}` exceeded local {}ms deadline; recycled session",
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
                if is_input(operation) {
                    self.tree_busy.expect_new_screen();
                }
                Ok(val)
            }
            Err(err) => {
                if let AndroidDriverError::AgentHttpStatus {
                    status: 409,
                    ref body,
                    ..
                } = err
                {
                    rpc_guard.disarm();
                    // An input or the clipboard can meet a busy agent too, which says nothing about the tree.
                    if is_tree_capture(operation) {
                        self.record_tree_busy(handle, TreeBusyKind::Refused, operation, body)?;
                    }
                }
                let timed_out = is_reqwest_timeout_error(&err);
                if is_dead_session_error(&err) || timed_out {
                    handle.mark_dirty();
                    self.invalidate_session_if_matching(handle.client.base_url())
                        .await;
                    if timed_out && is_tree_capture(operation) {
                        let kind = TreeBusyKind::Timeout;
                        self.record_tree_busy(handle, kind, operation, "the capture timed out")?;
                    }
                } else {
                    rpc_guard.disarm();
                }
                Err(map_agent_err(
                    operation,
                    started.elapsed().as_millis() as u64,
                    err,
                ))
            }
        }
    }

    async fn enrich_viewport_if_needed(
        &self,
        mut ui: UiHierarchy,
        cancel: &CancellationToken,
    ) -> UiHierarchy {
        if !ui.unchanged
            && ui.viewport.is_none_or(|vp| !vp.is_positive())
            && let Ok(adb) = self.resolve_adb()
            && let Ok(Some(bounds)) = adb.display_bounds(&self.serial, cancel).await
        {
            ui.viewport = Some(bounds);
        }
        ui.density = *self.density.lock().unwrap_or_else(|p| p.into_inner());
        ui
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
            id: req.selector.id.clone(),
            text: req.selector.text.clone(),
            regex: Some(false),
            text_match: req.selector.text.as_ref().map(|_| TextMatchMode::Exact),
            not_visible: Some(req.not_visible),
            wait_stable: Some(req.wait_stable),
            stable_polls: req.wait_stable.then_some(req.stable_polls as u32),
            timeout_ms: Some(timeout_ms),
            include_system_ui: Some(req.include_system_ui),
            return_hierarchy: Some(req.return_hierarchy),
            max_depth: None,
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

        let ui_hierarchy = match resp.hierarchy.as_ref() {
            Some(raw) => Some(
                self.enrich_viewport_if_needed(hierarchy_response_to_ui(raw), cancel)
                    .await,
            ),
            None => None,
        };
        let matched_node = resp.node.as_ref().map(hierarchy_node_to_ui_node);

        // Redact raw uncollapsed visibleSample BEFORE whitespace normalization (`DEJA-64` P1 invariant).
        let visible_context = if resp.matched {
            VisibleContext::default()
        } else if let Some(ref h) = ui_hierarchy {
            build_visible_context(
                &h.nodes,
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

        // Defense-in-depth: never accept a positive `notVisible` confirmation backed by a
        // truncated hierarchy snapshot.
        if req.not_visible && resp.matched && ui_hierarchy.as_ref().is_some_and(|h| h.truncated) {
            return Err(DriverError::Transport {
                operation: "wait_for_selector".to_string(),
                detail: "server-side waitForSelector confirmed notVisible against a truncated UI hierarchy".to_string(),
                transient: false,
            });
        }

        let obtained_fresh =
            resp.matched || !resp.hierarchy_hash.is_empty() || ui_hierarchy.is_some();
        if !resp.matched && !obtained_fresh {
            self.record_tree_busy(
                &handle,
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

    async fn execute_single_act(
        &self,
        app_id: &str,
        kind: ActKind,
        operation: &str,
        cancel: &CancellationToken,
    ) -> std::result::Result<(), DriverError> {
        self.maybe_keep_awake(cancel).await;
        let handle = self.get_handle_or_start(cancel).await?;
        self.ensure_awake_before_input(operation, cancel).await?;
        let req = ActRequest {
            app_id: app_id.to_string(),
            kind,
            post_action_delay_ms: None,
            return_hierarchy: Some(false),
            include_system_ui: Some(false),
            known_hash: None,
            max_depth: None,
        };
        let resp = self
            .call_agent(&handle, operation, handle.client.act(&req), cancel)
            .await?;
        if !resp.ok {
            return Err(DriverError::Transport {
                operation: operation.to_string(),
                detail: "Android agent returned ok=false".to_string(),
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
}

impl Drop for AndroidDriver {
    fn drop(&mut self) {
        if self.can_restore_device_state()
            && let Ok(adb) = self.resolve_adb()
        {
            self.device_state.restore_blocking(&adb, &self.serial);
        }
        // Synchronously drop any live session so instrumentation `-pgid`, `adb forward --remove`,
        // and `AnimationScaleGuard` restoration always execute. `device_lock` is released after that.
        let mut guard = self
            .session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _taken = std::mem::replace(&mut *guard, SessionState::Detached);
    }
}

impl PlatformDriver for AndroidDriver {
    fn platform(&self) -> &'static str {
        "android"
    }

    fn capabilities(&self) -> &DriverCapabilities {
        &self.capabilities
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
            // `opts.clear_keychain` needs nothing here, see `clear_keychain`.
            let pkg = validate_package_id(app_id)
                .map_err(|err| DriverError::InvalidArgument(err.to_string()))?;

            // Note: `FlowExecutor` always passes `state.env.merged()` into `opts.env`.
            // Android intents do not accept arbitrary POSIX process env maps, so `opts.env`
            // is accepted and ignored cleanly rather than failing normal flows with `env:` headers.
            let _ = &opts.env;

            let handle = self.ensure_session_handle(cancel).await?;
            self.tree_busy.reset();
            let adb = self
                .resolve_adb()
                .map_err(|err| map_android_err("launch_app", err))?;

            let _lease = self.acquire_device_ownership("launch_app", cancel).await?;
            self.check_wake_and_lock_cached(&adb, cancel)
                .await
                .map_err(|err| map_android_err("launch_app", err))?;

            if opts.clear_state {
                adb.clear_state(&self.serial, &pkg, cancel)
                    .await
                    .map_err(|err| map_android_err("clear_state", err))?;
            } else if opts.stop_app {
                adb.force_stop(&self.serial, &pkg, cancel)
                    .await
                    .map_err(|err| map_android_err("stop_app", err))?;
            }

            let default_permissions: BTreeMap<String, String>;
            let effective_permissions = match &opts.permissions {
                None => {
                    default_permissions =
                        BTreeMap::from([("all".to_string(), "allow".to_string())]);
                    &default_permissions
                }
                Some(explicit) => explicit,
            };
            if !effective_permissions.is_empty() {
                adb.set_permissions(&self.serial, &pkg, effective_permissions, cancel)
                    .await
                    .map_err(|err| map_android_err("set_permissions", err))?;
            }

            let clock_offset_ms = self.cached_or_sample_clock_offset_ms(&adb, cancel).await;
            let launch_started_epoch_ms = apply_clock_offset_ms(now_epoch_ms(), clock_offset_ms);
            let deadline = tokio::time::Instant::now() + self.config.app_launch_timeout;

            let launch_outcome = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(DriverError::Cancelled),
                timed = tokio::time::timeout_at(
                    deadline,
                    adb.launch_app(&self.serial, &pkg, &opts.arguments, cancel),
                ) => timed,
            };
            drop(_lease);

            match launch_outcome {
                Ok(Ok(())) => {}
                Ok(Err(AndroidDriverError::InvalidArgument(msg))) => {
                    return Err(DriverError::InvalidArgument(msg));
                }
                Ok(Err(err)) => {
                    return Err(DriverError::LaunchFailed {
                        app_id: pkg,
                        detail: err.to_string(),
                    });
                }
                Err(_) => {
                    let device_now = apply_clock_offset_ms(now_epoch_ms(), clock_offset_ms);
                    if let Some(sig) = find_android_crash_with_grace(
                        &adb,
                        &self.serial,
                        &pkg,
                        launch_started_epoch_ms,
                        device_now,
                        self.config.crash_report_grace,
                        cancel,
                    )
                    .await
                    .map_err(|err| map_android_err("check_app_crash", err))?
                    {
                        return Err(DriverError::AppCrashed(sig));
                    }
                    return Err(DriverError::LaunchFailed {
                        app_id: pkg,
                        detail: format!(
                            "timed out after {}ms waiting for `am start -W`",
                            self.config.app_launch_timeout.as_millis()
                        ),
                    });
                }
            }

            // Wait until the app reaches foreground with a readable accessibility tree.
            let mut delay_ms = 25u64;
            let mut last_detail =
                "app did not reach foreground with readable hierarchy".to_string();
            loop {
                if cancel.is_cancelled() {
                    return Err(DriverError::Cancelled);
                }
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    break;
                }

                let state_res = self
                    .call_agent_with_timeout(
                        &handle,
                        "launch_app_state",
                        handle.client.app_state(&pkg),
                        Some(remaining.min(Duration::from_secs(3))),
                        cancel,
                    )
                    .await;

                match state_res {
                    Ok(state) if state.foreground => {
                        let req = HierarchyRequest {
                            app_id: Some(pkg.clone()),
                            include_system_ui: Some(false),
                            known_hash: None,
                            max_depth: None,
                        };
                        if let Ok(h) = self
                            .call_agent_with_timeout(
                                &handle,
                                "launch_app_warmup",
                                handle.client.hierarchy(&req),
                                Some(remaining.min(Duration::from_secs(4))),
                                cancel,
                            )
                            .await
                            && !h.nodes.is_empty()
                        {
                            self.tree_busy.reset();
                            return Ok(());
                        }
                        last_detail =
                            "app reached foreground but hierarchy is not ready yet".to_string();
                    }
                    Ok(state) => {
                        last_detail = format!(
                            "foreground package is `{}` (running={})",
                            state.foreground_package, state.running
                        );
                        if !state.running
                            && let Ok(logcat) = adb.logcat_crash_epoch(&self.serial, cancel).await
                            && let Some(sig) = parse_crash_logcat(
                                &logcat,
                                &pkg,
                                launch_started_epoch_ms,
                                apply_clock_offset_ms(now_epoch_ms(), clock_offset_ms),
                            )
                        {
                            return Err(DriverError::AppCrashed(sig));
                        }
                    }
                    Err(DriverError::Cancelled) => return Err(DriverError::Cancelled),
                    Err(err) => {
                        last_detail = err.to_string();
                    }
                }

                let sleep_for = Duration::from_millis(delay_ms)
                    .min(deadline.saturating_duration_since(tokio::time::Instant::now()));
                if sleep_for.is_zero() {
                    break;
                }
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Err(DriverError::Cancelled),
                    _ = tokio::time::sleep(sleep_for) => {}
                }
                delay_ms = (delay_ms * 2).min(150);
            }

            if let Some(sig) = find_android_crash_with_grace(
                &adb,
                &self.serial,
                &pkg,
                launch_started_epoch_ms,
                apply_clock_offset_ms(now_epoch_ms(), clock_offset_ms),
                self.config.crash_report_grace,
                cancel,
            )
            .await
            .map_err(|err| map_android_err("check_app_crash", err))?
            {
                return Err(DriverError::AppCrashed(sig));
            }

            Err(DriverError::LaunchFailed {
                app_id: pkg,
                detail: format!(
                    "timed out after {}ms waiting for Android app foreground warmup: {last_detail}",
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
            let adb = self
                .resolve_adb()
                .map_err(|err| map_android_err("stop_app", err))?;
            let _lease = self.acquire_device_ownership("stop_app", cancel).await?;
            adb.force_stop(&self.serial, app_id, cancel)
                .await
                .map_err(|err| map_android_err("stop_app", err))
        })
    }

    fn kill_app<'a>(
        &'a self,
        app_id: &'a str,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            let adb = self
                .resolve_adb()
                .map_err(|err| map_android_err("kill_app", err))?;
            let _lease = self.acquire_device_ownership("kill_app", cancel).await?;
            adb.force_stop(&self.serial, app_id, cancel)
                .await
                .map_err(|err| map_android_err("kill_app", err))
        })
    }

    fn clear_state<'a>(
        &'a self,
        app_id: &'a str,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            let adb = self
                .resolve_adb()
                .map_err(|err| map_android_err("clear_state", err))?;
            let _lease = self.acquire_device_ownership("clear_state", cancel).await?;
            adb.clear_state(&self.serial, app_id, cancel)
                .await
                .map_err(|err| map_android_err("clear_state", err))
        })
    }

    fn checkpoint_scope<'a>(
        &'a self,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, Option<String>> {
        Box::pin(async move {
            const OP: &str = "checkpoint_scope";
            let (adb, lock_key, _lease) = self.app_state_access(OP, cancel).await?;
            AppStateDevice::new(&adb, &self.serial, &lock_key)
                .scope(cancel)
                .await
                .map(Some)
                .map_err(|err| map_setting_err(OP, DriverCapability::StateCheckpoints, err))
        })
    }

    fn snapshot_app_state<'a>(
        &'a self,
        app_id: &'a str,
        dest: &'a Path,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            const OP: &str = "snapshot_app_state";
            let (adb, lock_key, _lease) = self.app_state_access(OP, cancel).await?;
            AppStateDevice::new(&adb, &self.serial, &lock_key)
                .snapshot(app_id, dest, cancel)
                .await
                .map_err(|err| map_setting_err(OP, DriverCapability::StateCheckpoints, err))
        })
    }

    fn restore_app_state<'a>(
        &'a self,
        app_id: &'a str,
        src: &'a Path,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            const OP: &str = "restore_app_state";
            let (adb, lock_key, _lease) = self.app_state_access(OP, cancel).await?;
            AppStateDevice::new(&adb, &self.serial, &lock_key)
                .restore(app_id, src, cancel)
                .await
                .map_err(|err| map_setting_err(OP, DriverCapability::StateCheckpoints, err))
        })
    }

    /// Does nothing, as in Maestro. Android has no keychain that apps share or that outlives their data:
    /// an app's Keystore keys and saved logins belong to its data, which `clear_state` deletes.
    fn clear_keychain<'a>(&'a self, cancel: &'a CancellationToken) -> DriverFuture<'a, ()> {
        Box::pin(async {
            if cancel.is_cancelled() {
                return Err(DriverError::Cancelled);
            }
            debug!(
                "clearKeychain does nothing on Android; clearState deletes an app's credentials"
            );
            Ok(())
        })
    }

    fn get_clipboard<'a>(
        &'a self,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, Option<String>> {
        Box::pin(async move {
            let handle = self.get_handle_or_start(cancel).await?;
            let read = handle.client.clipboard(None);
            let resp = self
                .call_agent(&handle, "get_clipboard", read, cancel)
                .await?;
            Ok(resp.text.filter(|text| !text.is_empty()))
        })
    }

    fn set_clipboard<'a>(
        &'a self,
        text: &'a str,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            let handle = self.get_handle_or_start(cancel).await?;
            let write = handle.client.clipboard(Some(text));
            self.call_agent(&handle, "set_clipboard", write, cancel)
                .await?;
            Ok(())
        })
    }

    fn set_location<'a>(
        &'a self,
        point: GeoPoint,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            let (adb, _lease) = self.device_setting_access("set_location", cancel).await?;
            self.device_state
                .set_location(&adb, &self.serial, point, cancel)
                .await
                .map_err(|err| map_setting_err("set_location", DriverCapability::Location, err))
        })
    }

    fn set_orientation<'a>(
        &'a self,
        _app_id: &'a str,
        orientation: DeviceOrientation,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            let (adb, _lease) = self
                .device_setting_access("set_orientation", cancel)
                .await?;
            self.device_state
                .set_orientation(&adb, &self.serial, orientation, cancel)
                .await
                .map_err(|err| {
                    map_setting_err("set_orientation", DriverCapability::Orientation, err)
                })
        })
    }

    fn set_airplane_mode<'a>(
        &'a self,
        enabled: Option<bool>,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            let (adb, _lease) = self
                .device_setting_access("set_airplane_mode", cancel)
                .await?;
            self.device_state
                .set_airplane_mode(&adb, &self.serial, enabled, cancel)
                .await
                .map_err(|err| {
                    map_setting_err("set_airplane_mode", DriverCapability::AirplaneMode, err)
                })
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
            let adb = self
                .resolve_adb()
                .map_err(|err| map_android_err("open_link", err))?;
            let _lease = self.acquire_device_ownership("open_link", cancel).await?;
            adb.open_link(
                &self.serial,
                app_id,
                url,
                opts.browser == Some(true),
                cancel,
            )
            .await
            .map_err(|err| match err {
                AndroidDriverError::InvalidArgument(_) => {
                    DriverError::InvalidArgument(err.to_string())
                }
                AndroidDriverError::Cancelled => DriverError::Cancelled,
                other => DriverError::NavigationFailed {
                    target: url.to_string(),
                    detail: other.to_string(),
                },
            })
        })
    }

    fn add_media<'a>(
        &'a self,
        paths: &'a [PathBuf],
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            let adb = self
                .resolve_adb()
                .map_err(|err| map_android_err("add_media", err))?;
            let _lease = self.acquire_device_ownership("add_media", cancel).await?;
            adb.add_media(&self.serial, paths, cancel)
                .await
                .map_err(|err| map_android_err("add_media", err))
        })
    }

    fn hierarchy<'a>(
        &'a self,
        app_id: &'a str,
        include_system_ui: bool,
        known_hash: Option<&'a str>,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, UiHierarchy> {
        Box::pin(async move {
            let access = self.admit_tree_capture("hierarchy")?;
            let time_limit = matches!(access, TreeAccess::Probe(_))
                .then(|| self.tree_busy.config().probe_timeout);
            let handle = self.get_handle_or_start(cancel).await?;
            let req = HierarchyRequest {
                app_id: (!app_id.is_empty()).then(|| app_id.to_string()),
                include_system_ui: Some(include_system_ui),
                known_hash: known_hash
                    .filter(|h| !h.is_empty())
                    .map(ToString::to_string),
                max_depth: None,
            };
            let resp = self
                .call_agent_with_timeout(
                    &handle,
                    "hierarchy",
                    handle.client.hierarchy(&req),
                    time_limit,
                    cancel,
                )
                .await?;

            if !resp.unchanged && resp.nodes.is_empty() {
                self.record_tree_busy(
                    &handle,
                    TreeBusyKind::Refused,
                    "hierarchy",
                    "accessibility tree returned zero nodes",
                )?;
            } else {
                self.tree_busy.reset();
            }

            let ui = hierarchy_response_to_ui(&resp);
            Ok(self.enrich_viewport_if_needed(ui, cancel).await)
        })
    }

    fn tap_point<'a>(
        &'a self,
        app_id: &'a str,
        point: UiPoint,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            validate_point(point)?;
            self.execute_single_act(
                app_id,
                ActKind::Tap {
                    x: point.x,
                    y: point.y,
                    count: Some(1),
                    duration_ms: None,
                },
                "tap_point",
                cancel,
            )
            .await
        })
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
            self.execute_single_act(
                app_id,
                ActKind::LongPress {
                    x: point.x,
                    y: point.y,
                    duration_ms: Some(duration_ms.unwrap_or(DEFAULT_LONG_PRESS_MS).max(1)),
                },
                "long_press_point",
                cancel,
            )
            .await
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
            self.execute_single_act(
                app_id,
                ActKind::DoubleTap {
                    x: point.x,
                    y: point.y,
                },
                "double_tap_point",
                cancel,
            )
            .await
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
            self.execute_single_act(
                &params.app_id,
                ActKind::Swipe {
                    start_x: params.start.x,
                    start_y: params.start.y,
                    end_x: params.end.x,
                    end_y: params.end.y,
                    duration_ms: Some(params.duration_ms),
                    hold_duration_ms: params.hold_duration_ms,
                },
                "swipe",
                cancel,
            )
            .await
        })
    }

    fn input_text<'a>(
        &'a self,
        app_id: &'a str,
        text: &'a str,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            self.execute_single_act(
                app_id,
                ActKind::Type {
                    text: text.to_string(),
                },
                "input_text",
                cancel,
            )
            .await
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
            let mut remaining = count;
            while remaining > 0 {
                let batch = remaining.min(MAX_ERASE_BATCH);
                self.execute_single_act(
                    app_id,
                    ActKind::Erase { count: batch },
                    "erase_text",
                    cancel,
                )
                .await?;
                remaining -= batch;
            }
            Ok(())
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
            if key.key.trim().is_empty() {
                return Err(DriverError::InvalidArgument(
                    "press_key requires a non-empty key name".to_string(),
                ));
            }
            let mut remaining = key.count;
            while remaining > 0 {
                let batch = remaining.min(MAX_KEY_BATCH);
                self.execute_single_act(
                    app_id,
                    ActKind::Key {
                        key: key.key.trim().to_string(),
                        modifiers: key.modifiers.clone(),
                        count: Some(batch),
                    },
                    "press_key",
                    cancel,
                )
                .await?;
                remaining -= batch;
            }
            Ok(())
        })
    }

    fn hide_keyboard<'a>(
        &'a self,
        app_id: &'a str,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            self.execute_single_act(app_id, ActKind::HideKeyboard, "hide_keyboard", cancel)
                .await
        })
    }

    fn back<'a>(&'a self, app_id: &'a str, cancel: &'a CancellationToken) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            self.execute_single_act(app_id, ActKind::Back, "back", cancel)
                .await
        })
    }

    fn take_screenshot<'a>(
        &'a self,
        _app_id: &'a str,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let adb = self
                .resolve_adb()
                .map_err(|err| map_android_err("take_screenshot", err))?;
            adb.screencap(&self.serial, cancel)
                .await
                .map_err(|err| map_android_err("take_screenshot", err))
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
            let adb = self
                .resolve_adb()
                .map_err(|err| map_android_err("check_app_crash", err))?;
            let clock_offset_ms = self.cached_or_sample_clock_offset_ms(&adb, cancel).await;
            let device_since_ms = apply_clock_offset_ms(since_epoch_ms, clock_offset_ms);
            let device_now_ms = apply_clock_offset_ms(now_epoch_ms(), clock_offset_ms);

            // 1. Immediate logcat crash buffer scan in device wall-clock time.
            let immediate = adb
                .logcat_crash_epoch(&self.serial, cancel)
                .await
                .map_err(|err| map_android_err("check_app_crash", err))?;
            if let Some(sig) =
                parse_crash_logcat(&immediate, app_id, device_since_ms, device_now_ms)
            {
                return Ok(Some(sig));
            }

            // 2. If a clean agent session is running and reports the app still alive, skip grace.
            let existing_handle = self.lock_session().handle();
            if let Some(handle) = existing_handle
                && !handle.is_dirty()
            {
                let probe_timeout = Duration::from_secs(2).min(self.config.request_timeout);
                if let Ok(state) = self
                    .call_agent_with_timeout(
                        &handle,
                        "check_app_crash_state",
                        handle.client.app_state(app_id),
                        Some(probe_timeout),
                        cancel,
                    )
                    .await
                    && (state.foreground || state.running)
                {
                    return Ok(None);
                }
            }

            // 3. App is not running or liveness unknown: poll logcat crash buffer for grace period.
            let device_grace_start = apply_clock_offset_ms(now_epoch_ms(), clock_offset_ms);
            find_android_crash_with_grace(
                &adb,
                &self.serial,
                app_id,
                device_since_ms,
                device_grace_start,
                self.config.crash_report_grace,
                cancel,
            )
            .await
            .map_err(|err| map_android_err("check_app_crash", err))
        })
    }

    fn shutdown<'a>(&'a self) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            let _lifecycle = self.lifecycle.lock().await;
            let _device_lock = DeviceLockScope { driver: self };
            let taken = {
                let mut guard = self.lock_session();
                self.agent_pid.store(0, Ordering::SeqCst);
                if matches!(*guard, SessionState::Detached) {
                    SessionState::Detached
                } else {
                    std::mem::replace(&mut *guard, SessionState::Stopping)
                }
            };
            let _reset_guard = ResetStoppingGuard {
                session: &self.session,
            };
            self.restore_device_state().await;
            self.device_state.forget_wanted();
            teardown_session(taken).await;
            Ok(())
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
            self.maybe_keep_awake(cancel).await;

            // Delays longer than the agent's 5s clamp run locally so we never silently truncate.
            if req
                .post_action_delay_ms
                .is_some_and(|ms| ms > MAX_SERVER_POST_ACTION_DELAY_MS)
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
                    ActAction::Back => {
                        self.back(&req.app_id, cancel).await?;
                    }
                }
                return self.observe_post_action(req, started, cancel).await;
            }

            let act_kind = match &req.action {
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
                    ActKind::LongPress {
                        x: *x,
                        y: *y,
                        duration_ms: Some(duration_ms.unwrap_or(DEFAULT_LONG_PRESS_MS).max(1)),
                    }
                }
                ActAction::DoubleTap { x, y } => {
                    validate_point(UiPoint::new(*x, *y))?;
                    ActKind::DoubleTap { x: *x, y: *y }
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
                ActAction::InputText { text } => ActKind::Type { text: text.clone() },
                ActAction::EraseText { count } => {
                    if *count == 0 {
                        return self.observe_post_action(req, started, cancel).await;
                    }
                    let mut remaining = *count;
                    if remaining > MAX_ERASE_BATCH {
                        let pre = remaining - ((remaining - 1) % MAX_ERASE_BATCH + 1);
                        self.erase_text(&req.app_id, pre, cancel).await?;
                        remaining -= pre;
                    }
                    ActKind::Erase { count: remaining }
                }
                ActAction::PressKey {
                    key,
                    modifiers,
                    count,
                } => {
                    if key.trim().is_empty() {
                        return Err(DriverError::InvalidArgument(
                            "press_key requires a non-empty key name".to_string(),
                        ));
                    }
                    if *count == 0 {
                        return self.observe_post_action(req, started, cancel).await;
                    }
                    let mut remaining = *count;
                    if remaining > MAX_KEY_BATCH {
                        let pre = remaining - ((remaining - 1) % MAX_KEY_BATCH + 1);
                        let kp = KeyPress {
                            key: key.clone(),
                            modifiers: modifiers.clone(),
                            count: pre,
                        };
                        self.press_key(&req.app_id, &kp, cancel).await?;
                        remaining -= pre;
                    }
                    ActKind::Key {
                        key: key.trim().to_string(),
                        modifiers: modifiers.clone(),
                        count: Some(remaining),
                    }
                }
                ActAction::HideKeyboard => ActKind::HideKeyboard,
                ActAction::Back => ActKind::Back,
            };

            let handle = self.get_handle_or_start(cancel).await?;
            self.ensure_awake_before_input("act_and_observe", cancel)
                .await?;
            // The action itself needs no tree, so it must not wait for one that nobody could read so far.
            let skips_tree = req.return_hierarchy && !self.tree_busy.is_closed();
            let wire_req = ActRequest {
                app_id: req.app_id.clone(),
                kind: act_kind,
                post_action_delay_ms: req.post_action_delay_ms,
                return_hierarchy: Some(req.return_hierarchy && !skips_tree),
                include_system_ui: Some(req.include_system_ui),
                known_hash: req.known_hash.clone(),
                max_depth: None,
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
            let hierarchy = match resp.hierarchy.as_ref() {
                Some(raw) => {
                    let counted = if !raw.unchanged && raw.nodes.is_empty() {
                        self.record_tree_busy(
                            &handle,
                            TreeBusyKind::Refused,
                            "act_and_observe",
                            "post-action hierarchy returned zero nodes",
                        )
                    } else {
                        self.tree_busy.reset();
                        Ok(())
                    };
                    match counted {
                        Ok(()) => Some(
                            self.enrich_viewport_if_needed(hierarchy_response_to_ui(raw), cancel)
                                .await,
                        ),
                        // The action is done. An error here would call it failed, and could repeat it.
                        Err(err) => {
                            hierarchy_error.get_or_insert_with(|| err.to_string());
                            None
                        }
                    }
                }
                None => {
                    if hierarchy_error.is_some() {
                        // Only counted: the action is done, as above.
                        let _ = self.record_tree_busy(
                            &handle,
                            TreeBusyKind::Refused,
                            "act_and_observe",
                            "no post-action hierarchy",
                        );
                    }
                    None
                }
            };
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
                hierarchy,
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
                && !req.require_hittable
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

fn health_matches_session(health: &crate::client::HealthResponse, client: &AgentClient) -> bool {
    health.status == "ok" && health.token_digest.as_deref() == Some(client.expected_token_digest())
}

async fn wait_for_agent_ready(
    instrumentation: &mut ManagedInstrumentation,
    client: &AgentClient,
    deadline: tokio::time::Instant,
    cancel: &CancellationToken,
) -> Result<crate::client::HealthResponse> {
    let mut last_health_err: Option<String> = None;
    let mut ready_rx = instrumentation.ready_receiver().clone();
    let mut poll = tokio::time::interval(Duration::from_millis(60));
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        if cancel.is_cancelled() {
            return Err(AndroidDriverError::Cancelled);
        }
        let sentinel_seen = ready_rx.borrow().is_some();

        // Probe `/health` either once sentinel arrives or periodically after a short delay.
        if sentinel_seen || tokio::time::Instant::now() + Duration::from_secs(59) >= deadline {
            let probe = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(AndroidDriverError::Cancelled),
                _ = tokio::time::sleep_until(deadline) => {
                    return Err(AndroidDriverError::Timeout(format!(
                        "timed out waiting for deja-android-agent /health (last_err={last_health_err:?}). Output:\n{}",
                        instrumentation.output_tail_string()
                    )));
                }
                status = instrumentation.child_mut().wait() => {
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    return Err(AndroidDriverError::AgentExitedEarly {
                        status: status.ok().and_then(|s| s.code()),
                        output: instrumentation.output_tail_string(),
                    });
                }
                res = client.health() => res,
            };

            match probe {
                Ok(health) if health_matches_session(&health, client) => {
                    return Ok(health);
                }
                Ok(health) => {
                    last_health_err = Some(format!(
                        "unexpected /health payload (status={}, tokenDigest={:?})",
                        health.status, health.token_digest
                    ));
                }
                Err(err) => {
                    last_health_err = Some(err.to_string());
                }
            }
        }

        tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(AndroidDriverError::Cancelled),
            _ = tokio::time::sleep_until(deadline) => {
                return Err(AndroidDriverError::Timeout(format!(
                    "timed out waiting for deja-android-agent startup (last_err={last_health_err:?}). Output:\n{}",
                    instrumentation.output_tail_string()
                )));
            }
            status = instrumentation.child_mut().wait() => {
                tokio::time::sleep(Duration::from_millis(40)).await;
                return Err(AndroidDriverError::AgentExitedEarly {
                    status: status.ok().and_then(|s| s.code()),
                    output: instrumentation.output_tail_string(),
                });
            }
            _ = ready_rx.changed() => {}
            _ = poll.tick() => {}
        }
    }
}

fn android_capabilities(disable_animations: bool) -> DriverCapabilities {
    let mut caps = vec![
        DriverCapability::AccessibilityTree,
        DriverCapability::SystemBack,
        DriverCapability::AppInventory,
        DriverCapability::ClearState,
        DriverCapability::ClearKeychain,
        DriverCapability::CompoundAct,
        DriverCapability::ServerSideWait,
        DriverCapability::HierarchyHashShortCircuit,
        DriverCapability::HoldScroll,
        DriverCapability::AppCrashReports,
        DriverCapability::Clipboard,
        DriverCapability::Location,
        DriverCapability::Orientation,
        DriverCapability::AirplaneMode,
    ];
    if disable_animations {
        caps.push(DriverCapability::DisableAnimations);
    }
    DriverCapabilities::with(caps)
}

fn unsupported(capability: DriverCapability, reason: String) -> DriverError {
    DriverError::Unsupported(UnsupportedCapability {
        platform: "android".to_string(),
        capability,
        reason,
    })
}

fn map_setting_err(
    operation: &str,
    capability: DriverCapability,
    err: AndroidDriverError,
) -> DriverError {
    match err {
        AndroidDriverError::Unsupported(reason) => unsupported(capability, reason),
        other => map_android_err(operation, other),
    }
}

/// Converts a `deja-android-agent` [`HierarchyNode`] into a platform-neutral [`UiNode`].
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
        checked: node.checked,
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
        visible_frame: node
            .visible_frame
            .map(|vf| UiRect::new(vf.x, vf.y, vf.width, vf.height)),
        css_matches: Vec::new(),
        css_only: false,
    }
}

/// Converts a `deja-android-agent` [`HierarchyResponse`] into a platform-neutral [`UiHierarchy`].
#[must_use]
pub fn hierarchy_response_to_ui(resp: &HierarchyResponse) -> UiHierarchy {
    let viewport = if resp.unchanged {
        None
    } else {
        resp.viewport
            .map(|vp| UiSize::new(vp.width, vp.height))
            .filter(|vp| vp.is_positive())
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

/// Redacts raw uncollapsed `visibleSample` items BEFORE whitespace collapsing (`DEJA-64` P1 invariant).
pub(crate) fn scrub_visible_sample(
    sample: &[String],
    redactor: Option<&deja_core::Redactor>,
    provider_redactor: Option<&deja_core::ProviderKeyRedactor>,
) -> VisibleContext {
    let default_provider = provider_key_redactor(std::iter::empty::<(&str, &str)>());
    let provider = provider_redactor.unwrap_or(&default_provider);

    let scrubbed: Vec<String> = sample
        .iter()
        .map(|raw| {
            let step1 = match redactor {
                Some(r) => r.redact(raw),
                None => raw.clone(),
            };
            provider.redact(&step1)
        })
        .collect();

    VisibleContext::from_candidates(
        scrubbed.iter().map(String::as_str),
        VisibleContext::DEFAULT_LIMIT,
    )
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

/// Whether the agent has to read the accessibility tree for `operation`.
fn is_tree_capture(operation: &str) -> bool {
    matches!(operation, "hierarchy" | "wait_for_selector")
}

/// Whether `operation` can lead to another screen.
fn is_input(operation: &str) -> bool {
    const READS_ONLY: &[&str] = &["launch_app", "check_app", "get_clipboard", "set_clipboard"];
    !is_tree_capture(operation) && !READS_ONLY.iter().any(|name| operation.starts_with(name))
}

/// Why an action has no hierarchy while the tree-busy breaker is not closed.
const SKIPPED_TREE: &str =
    "not read after the action, because the last captures of the accessibility tree failed";

/// How long the agent may wait when it has to answer within `limit`. The rest is for the answer: a healthy
/// screen without the element must not look like a busy one.
fn probe_wait(limit: Duration) -> Duration {
    limit.saturating_sub(Duration::from_millis(SERVER_WAIT_GRACE_MS).min(limit / 2))
}

fn is_dead_session_error(err: &AndroidDriverError) -> bool {
    match err {
        AndroidDriverError::Http { source, .. } => !source.is_timeout(),
        AndroidDriverError::AgentHttpStatus { status: 503, .. } => true,
        _ => false,
    }
}

fn is_reqwest_timeout_error(err: &AndroidDriverError) -> bool {
    matches!(err, AndroidDriverError::Http { source, .. } if source.is_timeout())
}

fn map_agent_err(operation: &str, elapsed_ms: u64, err: AndroidDriverError) -> DriverError {
    match err {
        AndroidDriverError::Cancelled => DriverError::Cancelled,
        AndroidDriverError::AgentHttpStatus {
            status: 409,
            endpoint,
            body,
        } => DriverError::Transport {
            operation: operation.to_string(),
            detail: format!("Android agent busy on `{endpoint}` (HTTP 409): {body}"),
            transient: true,
        },
        AndroidDriverError::AgentHttpStatus {
            status: 400,
            endpoint,
            body,
        } => DriverError::InvalidArgument(format!(
            "Android agent rejected `{endpoint}` (HTTP 400): {body}"
        )),
        // 404 comes from an older agent APK that was set by hand.
        AndroidDriverError::AgentHttpStatus {
            status: status @ (404 | 501),
            endpoint,
            body,
        } if endpoint == CLIPBOARD_ENDPOINT => unsupported(
            DriverCapability::Clipboard,
            format!("the Android agent cannot do this (HTTP {status}): {body}"),
        ),
        AndroidDriverError::Http { endpoint, source } if source.is_timeout() => {
            DriverError::Timeout {
                operation: operation.to_string(),
                elapsed_ms,
                detail: format!("HTTP timeout calling `{endpoint}`: {source}"),
            }
        }
        other => map_android_err(operation, other),
    }
}

fn map_android_err(operation: &str, err: AndroidDriverError) -> DriverError {
    match err {
        AndroidDriverError::Cancelled => DriverError::Cancelled,
        AndroidDriverError::InvalidSerial(_)
        | AndroidDriverError::InvalidPackageId(_)
        | AndroidDriverError::InvalidPath(_)
        | AndroidDriverError::InvalidArgument(_)
        | AndroidDriverError::InvalidAdbPath { .. } => {
            DriverError::InvalidArgument(err.to_string())
        }
        AndroidDriverError::Timeout(detail) => DriverError::Timeout {
            operation: operation.to_string(),
            elapsed_ms: 0,
            detail,
        },
        AndroidDriverError::Io { source, .. } => DriverError::Io(source),
        other => DriverError::Transport {
            operation: operation.to_string(),
            detail: other.to_string(),
            transient: false,
        },
    }
}

fn generate_agent_token() -> Result<String> {
    #[cfg(unix)]
    {
        use std::io::Read;
        let mut bytes = [0u8; 32];
        let mut urandom =
            std::fs::File::open("/dev/urandom").map_err(|source| AndroidDriverError::Io {
                context: "open /dev/urandom for Android agent token".to_string(),
                source,
            })?;
        urandom
            .read_exact(&mut bytes)
            .map_err(|source| AndroidDriverError::Io {
                context: "read random bytes for Android agent token".to_string(),
                source,
            })?;
        Ok(hex::encode(bytes))
    }
    #[cfg(not(unix))]
    {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(std::process::id().to_be_bytes());
        hasher.update(TOKEN_NONCE.fetch_add(1, Ordering::Relaxed).to_be_bytes());
        if let Ok(dur) = SystemTime::now().duration_since(UNIX_EPOCH) {
            hasher.update(dur.as_nanos().to_be_bytes());
        }
        Ok(hex::encode(hasher.finalize()))
    }
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::{AndroidDriver, AndroidDriverConfig, scrub_visible_sample};
    use crate::adb::Adb;
    use crate::client::{AgentClient, token_digest};
    #[cfg(unix)]
    use crate::process::acquire_device_lock_in_dir;
    use deja_core::{create_redactor, provider_key_redactor};
    use deja_flow::{
        ActAction, ActPayload, DeviceOrientation, DriverCapability, DriverError, LaunchOptions,
        PlatformDriver, Selector, UiPoint, WaitSelectorRequest,
    };
    use serde_json::{Value, json};
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_util::sync::CancellationToken;

    async fn spawn_mock_agent<F>(handler: F) -> (u16, tokio::task::JoinHandle<()>)
    where
        F: Fn(String, String, String) -> (u16, String) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handler = Arc::new(handler);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let header_end = loop {
                        let Ok(n) = stream.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let header_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
                    let content_len: usize = header_str
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while buf.len() < header_end + content_len {
                        let Ok(n) = stream.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                    }
                    let req_line = header_str.lines().next().unwrap_or("");
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("").to_string();
                    let path = parts.next().unwrap_or("").to_string();
                    let body = String::from_utf8_lossy(
                        &buf[header_end..(header_end + content_len).min(buf.len())],
                    )
                    .to_string();

                    let (status, resp_body) = handler(method, path, body);
                    let resp = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });
        (port, task)
    }

    #[test]
    fn capabilities_reflect_disable_animations_opt_out() {
        let default_drv =
            AndroidDriver::new(AndroidDriverConfig::new("emulator-5554")).expect("driver");
        assert_eq!(default_drv.platform(), "android");
        let caps = default_drv.capabilities();
        assert!(caps.supports(DriverCapability::AccessibilityTree));
        assert!(caps.supports(DriverCapability::SystemBack));
        assert!(caps.supports(DriverCapability::AppInventory));
        assert!(caps.supports(DriverCapability::ClearState));
        assert!(caps.supports(DriverCapability::CompoundAct));
        assert!(caps.supports(DriverCapability::ServerSideWait));
        assert!(caps.supports(DriverCapability::HierarchyHashShortCircuit));
        assert!(caps.supports(DriverCapability::HoldScroll));
        assert!(caps.supports(DriverCapability::AppCrashReports));
        assert!(caps.supports(DriverCapability::DisableAnimations));
        assert!(caps.supports(DriverCapability::ClearKeychain));
        assert!(caps.supports(DriverCapability::Clipboard));
        assert!(caps.supports(DriverCapability::Location));
        assert!(caps.supports(DriverCapability::Orientation));
        assert!(caps.supports(DriverCapability::AirplaneMode));

        let opt_out = AndroidDriver::new(
            AndroidDriverConfig::new("emulator-5554").with_disable_animations(false),
        )
        .expect("opt-out driver");
        assert!(
            !opt_out
                .capabilities()
                .supports(DriverCapability::DisableAnimations)
        );
    }

    #[tokio::test]
    async fn clear_keychain_has_nothing_to_do() {
        let drv = AndroidDriver::new(AndroidDriverConfig::new("emulator-5554")).unwrap();
        let cancel = CancellationToken::new();
        drv.clear_keychain(&cancel).await.expect("does nothing");
        assert!(drv.is_detached(), "it must not even start a session");
        cancel.cancel();
        assert!(matches!(
            drv.clear_keychain(&cancel).await,
            Err(DriverError::Cancelled)
        ));
    }

    #[tokio::test]
    async fn the_clipboard_goes_through_the_agent() {
        let clipboard = Arc::new(std::sync::Mutex::new(Some("from the device".to_string())));
        let on_device = Arc::clone(&clipboard);
        let (port, server) = spawn_mock_agent(move |_method, path, body| {
            assert_eq!(path, "/clipboard");
            let body: Value = serde_json::from_str(&body).unwrap();
            let mut on_device = on_device.lock().unwrap();
            match body.get("text") {
                Some(text) => {
                    *on_device = Some(text.as_str().unwrap().to_string());
                    (200, json!({"ok": true}).to_string())
                }
                None => (200, json!({"ok": true, "text": *on_device}).to_string()),
            }
        })
        .await;
        let drv = clipboard_driver(port);
        let cancel = CancellationToken::new();
        let read = || drv.get_clipboard(&cancel);
        assert_eq!(read().await.unwrap().as_deref(), Some("from the device"));
        let text = "Größe \"5\" $HOME\n🙂";
        drv.set_clipboard(text, &cancel).await.unwrap();
        assert_eq!(read().await.unwrap().as_deref(), Some(text));
        drv.set_clipboard("", &cancel).await.unwrap();
        assert_eq!(read().await.unwrap(), None);
        *clipboard.lock().unwrap() = None;
        assert_eq!(read().await.unwrap(), None);
        server.abort();
    }

    #[tokio::test]
    async fn an_agent_without_a_clipboard_is_unsupported_and_other_errors_are_not() {
        for (status, is_unsupported) in [(404, true), (501, true), (500, false)] {
            let (port, server) =
                spawn_mock_agent(move |_, _, _| (status, json!({"error": "no"}).to_string())).await;
            let drv = clipboard_driver(port);
            let err = drv
                .set_clipboard("s3cret-text", &CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(
                matches!(&err, DriverError::Unsupported(u) if u.capability == DriverCapability::Clipboard),
                is_unsupported,
                "HTTP {status}: {err}"
            );
            assert!(!err.to_string().contains("s3cret-text"), "{err}");
            server.abort();
        }
    }

    fn clipboard_driver(port: u16) -> AndroidDriver {
        let client = AgentClient::new(port, "token".to_string(), Duration::from_secs(5)).unwrap();
        let config = AndroidDriverConfig::new("emulator-5554");
        AndroidDriver::with_mock_client_for_tests(config, client, None, None).unwrap()
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn device_settings_are_restored_on_shutdown_and_on_drop() {
        for shuts_down in [true, false] {
            let dir = std::env::temp_dir().join(format!(
                "deja-android-settings-{shuts_down}-{}-{}",
                std::process::id(),
                super::now_epoch_ms()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let bin = dir.join("adb");
            let log = dir.join("log");
            let script = format!(
                "#!/bin/sh\necho \"$*\" >> '{}'\ncase \"$*\" in *\" settings get \"*) echo 1 ;; *get-current-user) echo 0 ;; esac\n",
                log.display()
            );
            std::fs::write(&bin, script).unwrap();
            crate::test_executable::make_executable(&bin);
            let client = AgentClient::new(9, "token".to_string(), Duration::from_secs(1)).unwrap();
            let drv = AndroidDriver::with_mock_client_for_tests(
                AndroidDriverConfig::new("emulator-5554"),
                client,
                Some(Adb::from_path(bin, BTreeMap::new())),
                None,
            )
            .unwrap();
            let lock = acquire_device_lock_in_dir(&dir, "emulator-5554").unwrap();
            *drv.device_lock_slot() = Some(lock);
            drv.device_state.bind("emulator-5554").unwrap();
            drv.set_orientation(
                "com.example.app",
                DeviceOrientation::LandscapeLeft,
                &CancellationToken::new(),
            )
            .await
            .unwrap();
            let restored = [
                "-s emulator-5554 shell settings put --user 0 system user_rotation 1",
                "-s emulator-5554 shell settings put --user 0 system accelerometer_rotation 1",
            ];
            let calls = || std::fs::read_to_string(&log).unwrap();
            assert!(!calls().contains(restored[1]));
            if shuts_down {
                drv.shutdown().await.unwrap();
                assert!(
                    calls().trim_end().ends_with(&restored.join("\n")),
                    "{}",
                    calls()
                );
            }
            drop(drv);
            assert!(
                calls().trim_end().ends_with(&restored.join("\n")),
                "{}",
                calls()
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// A driver that starts real sessions with a mock `adb` and agent. In `dir`, the file `offline` makes
    /// `settings` fail, and `block` stops `settings put` of `user_rotation 1`. `hardware` has the hardware
    /// serial of the phone that is connected. The log leaves out what is meant for another phone.
    #[cfg(unix)]
    struct SessionFixture {
        dir: std::path::PathBuf,
        drv: Arc<AndroidDriver>,
        server: tokio::task::JoinHandle<()>,
    }

    #[cfg(unix)]
    impl SessionFixture {
        async fn new(tag: &str) -> Self {
            Self::with_serial(tag, "emulator-5554").await
        }

        async fn with_serial(tag: &str, serial: &str) -> Self {
            let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
            let dir = std::env::temp_dir().join(format!(
                "deja-android-{tag}-{}-{}",
                std::process::id(),
                nanos.as_nanos()
            ));
            std::fs::create_dir_all(dir.join("locks")).unwrap();
            let token_file = dir.join("token");
            let (port, server) = spawn_mock_agent(move |_, path, _| {
                let token = std::fs::read_to_string(&token_file).unwrap_or_default();
                let body = match path.as_str() {
                    "/health" => json!({
                        "status": "ok",
                        "agent": "deja-android-agent",
                        "protocolVersion": 1,
                        "pid": 777,
                        "sdkInt": 35,
                        "tokenDigest": token_digest(&token),
                    }),
                    _ => json!({"ok": true}),
                };
                (200, body.to_string())
            })
            .await;
            let script = r#"#!/bin/sh
D="$(dirname "$0")"
case "$*" in
  *"= '$(cat "$D/hardware" 2>/dev/null)' ] && "*) ;;
  *'"$(getprop ro.serialno)" = '*) exit 1 ;;
esac
echo "$*" >> "$D/log"
case "$*" in
  "devices -l") printf 'List of devices attached\nSERIAL device product:p model:m transport_id:1\n' ;;
  *" shell getprop ro.serialno") cat "$D/hardware" ;;
  *" forward tcp:0 "*) echo PORT ;;
  *" install "*) echo Success ;;
  *" am instrument "*)
    printf %s "${10}" > "$D/token"
    echo 'INSTRUMENTATION_STATUS: stream=DEJA_ANDROID_AGENT_READY {"port":7007,"pid":777}'
    exec sleep 60 ;;
  *" am get-current-user") echo 0 ;;
  *" settings "*)
    [ -e "$D/offline" ] && exit 1
    case "$*" in
      *" get "*" accelerometer_rotation") echo 1 ;;
      *" get "*) echo 0 ;;
      *" user_rotation 1") while [ -e "$D/block" ]; do sleep 0.02; done ;;
    esac ;;
esac
"#;
            let bin = dir.join("adb");
            let script = script
                .replace("PORT", &port.to_string())
                .replace("SERIAL", serial);
            std::fs::write(&bin, script).unwrap();
            crate::test_executable::make_executable(&bin);
            let mut config = AndroidDriverConfig::new(serial).with_disable_animations(false);
            config.deja_home = Some(dir.join("home"));
            let mut drv = AndroidDriver::new(config).unwrap();
            drv.device_locks_dir = Some(dir.join("locks"));
            *drv.adb.lock().unwrap() = Some(Adb::from_path(bin, BTreeMap::new()));
            Self {
                dir,
                drv: Arc::new(drv),
                server,
            }
        }

        async fn turn_left(&self) {
            let cancel = CancellationToken::new();
            self.drv
                .set_orientation("a.b", DeviceOrientation::LandscapeLeft, &cancel)
                .await
                .unwrap();
        }

        fn log(&self) -> String {
            std::fs::read_to_string(self.dir.join("log")).unwrap()
        }

        fn flag(&self, name: &str, on: bool) {
            let path = self.dir.join(name);
            if on {
                std::fs::write(path, "").unwrap();
            } else {
                std::fs::remove_file(path).unwrap();
            }
        }

        fn is_locked(&self) -> bool {
            self.is_key_locked("emulator-5554")
        }

        fn is_key_locked(&self, key: &str) -> bool {
            acquire_device_lock_in_dir(&self.dir.join("locks"), key).is_err()
        }

        /// Another phone takes over the address.
        fn connect(&self, hardware_serial: &str) {
            std::fs::write(self.dir.join("hardware"), hardware_serial).unwrap();
        }

        fn restores(&self) -> usize {
            self.log().matches(ROTATION_RESTORED).count()
        }
    }

    #[cfg(unix)]
    impl Drop for SessionFixture {
        fn drop(&mut self) {
            self.server.abort();
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[cfg(unix)]
    const ROTATION_RESTORED: &str = "settings put --user 0 system accelerometer_rotation 1";

    #[cfg(unix)]
    #[tokio::test]
    async fn the_device_stays_locked_until_its_settings_are_restored() {
        let fixture = SessionFixture::new("cleanup").await;
        fixture.turn_left().await;
        assert!(fixture.is_locked());
        fixture.flag("offline", true);
        fixture.drv.shutdown().await.unwrap();
        assert!(fixture.drv.is_detached());
        assert!(fixture.drv.device_state.needs_restore());
        assert!(fixture.is_locked(), "a retry needs the lock");

        // A second shutdown finishes the cleanup and gives the device back.
        fixture.flag("offline", false);
        fixture.drv.shutdown().await.unwrap();
        assert!(fixture.log().trim_end().ends_with(ROTATION_RESTORED));
        assert!(!fixture.is_locked());
        let log = fixture.log();
        fixture.drv.shutdown().await.unwrap();
        assert_eq!(fixture.log(), log, "nothing is left to restore");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dropping_the_driver_finishes_the_cleanup_and_unlocks_the_device() {
        let mut fixture = SessionFixture::new("cleanup-drop").await;
        fixture.turn_left().await;
        fixture.flag("offline", true);
        fixture.drv.shutdown().await.unwrap();
        fixture.flag("offline", false);
        let before = fixture.log().matches(ROTATION_RESTORED).count();
        let other = AndroidDriver::new(AndroidDriverConfig::new("emulator-5556")).unwrap();
        drop(std::mem::replace(&mut fixture.drv, Arc::new(other)));
        assert_eq!(fixture.log().matches(ROTATION_RESTORED).count(), before + 1);
        assert!(!fixture.is_locked());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn settings_are_never_restored_without_the_device_lock() {
        let fixture = SessionFixture::new("no-lock").await;
        fixture.turn_left().await;
        let lock = fixture.drv.device_lock_slot().take();
        drop(lock);
        let log = fixture.log();
        fixture.drv.restore_device_state().await;
        assert_eq!(fixture.log(), log);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_new_session_is_published_only_after_the_settings_are_replayed() {
        for is_aborted in [false, true] {
            let fixture = SessionFixture::new(&format!("replay-{is_aborted}")).await;
            fixture.turn_left().await;
            assert_eq!(fixture.drv.attach_count(), 1);
            fixture.drv.lock_session().handle().unwrap().mark_dirty();
            fixture.flag("block", true);
            let left = "settings put --user 0 system user_rotation 1";
            let turns = || fixture.log().matches(left).count();
            let before = turns();
            let drv = Arc::clone(&fixture.drv);
            let start =
                tokio::spawn(async move { drv.ensure_session(&CancellationToken::new()).await });
            let wait = async {
                while turns() == before {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(20), wait)
                .await
                .expect("the replay starts");
            assert!(fixture.drv.lock_session().handle().is_none());
            assert_eq!(fixture.drv.attach_count(), 1);
            assert!(fixture.is_locked());

            if is_aborted {
                start.abort();
                assert!(start.await.unwrap_err().is_cancelled());
                assert!(fixture.drv.lock_session().handle().is_none());
                assert!(fixture.is_locked(), "the settings still have to go back");
                fixture.flag("block", false);
            } else {
                fixture.flag("block", false);
                start.await.unwrap().unwrap();
                assert!(fixture.drv.lock_session().handle().is_some());
                assert_eq!(fixture.drv.attach_count(), 2);
            }
            fixture.drv.shutdown().await.unwrap();
            assert!(fixture.log().rfind(ROTATION_RESTORED) > fixture.log().rfind(left));
            assert!(!fixture.is_locked());
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_failed_replay_stops_the_new_session() {
        let fixture = SessionFixture::new("replay-fails").await;
        fixture.turn_left().await;
        fixture.drv.lock_session().handle().unwrap().mark_dirty();
        fixture.flag("offline", true);
        let cancel = CancellationToken::new();
        fixture.drv.ensure_session(&cancel).await.unwrap_err();
        assert!(fixture.drv.is_detached());
        assert_eq!(fixture.log().matches("forward --remove").count(), 2);

        fixture.flag("offline", false);
        fixture.drv.ensure_session(&cancel).await.unwrap();
        fixture.drv.shutdown().await.unwrap();
        assert!(!fixture.is_locked());
    }

    #[cfg(unix)]
    const TCP_SERIAL: &str = "10.0.0.5:5555";

    #[cfg(unix)]
    #[tokio::test]
    async fn another_phone_at_the_same_address_never_gets_the_cleanup_or_the_lock_of_the_first() {
        let fixture = SessionFixture::with_serial("replaced", TCP_SERIAL).await;
        let cancel = CancellationToken::new();
        fixture.connect("PHONE-A");
        fixture.turn_left().await;
        assert!(fixture.is_key_locked("hw-PHONE-A"));

        fixture.connect("PHONE-B");
        fixture.drv.lock_session().handle().unwrap().mark_dirty();
        for result in [
            fixture.drv.ensure_session(&cancel).await,
            fixture.drv.stop_app("com.example.app", &cancel).await,
        ] {
            let err = result.unwrap_err().to_string();
            assert!(err.contains("reported `PHONE-B`"), "{err}");
            assert!(err.contains("expected `PHONE-A`"), "{err}");
        }
        fixture.drv.shutdown().await.unwrap();
        assert_eq!(fixture.restores(), 0, "{}", fixture.log());
        assert!(!fixture.log().contains("force-stop com.example.app"));
        assert!(fixture.drv.device_state.needs_restore());
        assert!(fixture.is_key_locked("hw-PHONE-A"));
        assert!(!fixture.is_key_locked("hw-PHONE-B"));

        fixture.connect("PHONE-A");
        fixture.drv.shutdown().await.unwrap();
        assert_eq!(fixture.restores(), 1, "{}", fixture.log());
        assert!(!fixture.is_key_locked("hw-PHONE-A"));

        // Nothing is left of the first phone, so the driver can work with the second one.
        fixture.connect("PHONE-B");
        fixture.turn_left().await;
        assert!(!fixture.is_key_locked("hw-PHONE-A"));
        assert!(fixture.is_key_locked("hw-PHONE-B"));
        fixture.drv.shutdown().await.unwrap();
        assert_eq!(fixture.restores(), 2, "{}", fixture.log());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_warm_session_does_not_change_settings_of_another_phone_at_its_address() {
        for has_changes in [false, true] {
            let mut fixture =
                SessionFixture::with_serial(&format!("warm-{has_changes}"), TCP_SERIAL).await;
            let cancel = CancellationToken::new();
            fixture.connect("PHONE-A");
            fixture.drv.ensure_session(&cancel).await.unwrap();
            if has_changes {
                fixture.turn_left().await;
            }
            fixture.connect("PHONE-B");
            let puts = || fixture.log().matches("settings put").count();
            let before = puts();
            let right = DeviceOrientation::LandscapeRight;
            let err = fixture.drv.set_orientation("a.b", right, &cancel).await;
            let err = err.unwrap_err().to_string();
            assert!(err.contains("reported `PHONE-B`"), "{err}");
            assert_eq!(puts(), before);

            // Dropping the driver does not clean up the wrong phone either.
            let other = AndroidDriver::new(AndroidDriverConfig::new("emulator-5556")).unwrap();
            drop(std::mem::replace(&mut fixture.drv, Arc::new(other)));
            assert_eq!(fixture.restores(), 0, "{}", fixture.log());
            assert!(!fixture.is_key_locked("hw-PHONE-A"));
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_warm_session_never_runs_app_commands_on_another_phone_at_its_address() {
        let fixture = SessionFixture::with_serial("warm-apps", TCP_SERIAL).await;
        let cancel = CancellationToken::new();
        let (drv, app) = (&fixture.drv, "com.example.app");
        fixture.connect("PHONE-A");
        drv.ensure_session(&cancel).await.unwrap();

        fixture.connect("PHONE-B");
        let launch = LaunchOptions {
            clear_state: true,
            ..LaunchOptions::default()
        };
        let link = deja_flow::OpenLinkOptions::default();
        let before = fixture.log().lines().count();
        for (name, result) in [
            ("clear_state", drv.clear_state(app, &cancel).await),
            ("stop_app", drv.stop_app(app, &cancel).await),
            ("kill_app", drv.kill_app(app, &cancel).await),
            ("launch_app", drv.launch_app(app, &launch, &cancel).await),
            (
                "open_link",
                drv.open_link(Some(app), "app://x", &link, &cancel).await,
            ),
            ("add_media", drv.add_media(&[], &cancel).await),
        ] {
            let err = result.expect_err(name).to_string();
            assert!(err.contains("reported `PHONE-B`"), "{name}: {err}");
        }
        for line in fixture.log().lines().skip(before) {
            let only_asks = line == "devices -l" || line.ends_with("getprop ro.serialno");
            assert!(only_asks, "{line}");
        }

        fixture.connect("PHONE-A");
        let _ = drv.clear_state(app, &cancel).await;
        assert!(fixture.log().contains("pm clear"), "{}", fixture.log());
        // Everything that is not a cleanup stays on the connection that was checked.
        for line in fixture.log().lines().filter(|line| *line != "devices -l") {
            assert!(line.starts_with("-t 1 "), "{line}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn settings_are_restored_over_a_new_connection_to_the_same_phone() {
        let fixture = SessionFixture::with_serial("reconnected", TCP_SERIAL).await;
        fixture.connect("PHONE-A");
        fixture.turn_left().await;
        fixture.drv.shutdown().await.unwrap();
        let log = fixture.log();
        let restored = log.lines().find(|line| line.contains(ROTATION_RESTORED));
        let restored = restored.expect("the restore");
        assert!(
            restored.starts_with(&format!("-s {TCP_SERIAL} ")),
            "{restored}"
        );
        assert!(restored.contains("ro.serialno"), "{restored}");
    }

    #[tokio::test]
    async fn compound_act_forwards_hold_duration_ms_and_wait_for_selector_redacts_raw_visible_sample()
     {
        let captured_act = Arc::new(std::sync::Mutex::new(Option::<Value>::None));
        let captured_clone = Arc::clone(&captured_act);
        let token = "test-android-token-secret".to_string();
        let digest = token_digest(&token);

        let (port, server) = spawn_mock_agent(move |_method, path, body| match path.as_str() {
            "/health" => (
                200,
                json!({
                    "status": "ok",
                    "agent": "deja-android-agent",
                    "protocolVersion": 1,
                    "pid": 777,
                    "sdkInt": 35,
                    "tokenDigest": digest,
                    "display": {"width": 1080, "height": 2400}
                })
                .to_string(),
            ),
            "/act" => {
                let parsed: Value = serde_json::from_str(&body).unwrap();
                *captured_clone.lock().unwrap() = Some(parsed);
                (
                    200,
                    json!({
                        "ok": true,
                        "elapsedMs": 120,
                        "hierarchy": {
                            "appId": "com.example.app",
                            "state": "running_foreground",
                            "viewport": {"width": 1080, "height": 2400},
                            "truncated": false,
                            "hierarchyHash": "28940cf4aa2f4599",
                            "unchanged": false,
                            "nodeCount": 1,
                            "nodes": [{
                                "index": 0,
                                "depth": 0,
                                "source": "app",
                                "elementType": "Button",
                                "identifier": "com.example.app:id/pay",
                                "label": "Pay now",
                                "title": "",
                                "enabled": true,
                                "checked": false,
                                "selected": false,
                                "hasFocus": false,
                                "hittable": true,
                                "isOnScreen": true,
                                "frame": {"x": 10, "y": 20, "width": 200, "height": 60}
                            }]
                        }
                    })
                    .to_string(),
                )
            }
            "/waitForSelector" => (
                200,
                json!({
                    "matched": false,
                    "elapsedMs": 45,
                    "polls": 2,
                    "hierarchyHash": "28940cf4aa2f4599",
                    // Raw uncollapsed whitespace containing a multi-space secret!
                    "visibleSample": ["Token: my   secret\npass", "Checkout"]
                })
                .to_string(),
            ),
            _ => (404, json!({"error": "not found"}).to_string()),
        })
        .await;

        let client = AgentClient::new(port, token, Duration::from_secs(5)).unwrap();
        let drv = AndroidDriver::with_mock_client_for_tests(
            AndroidDriverConfig::new("emulator-5554"),
            client,
            None,
            None,
        )
        .unwrap();
        let cancel = CancellationToken::new();

        // 1. Compound `/act` forwards `holdDurationMs` for zero-fling scroll (`DEJA-85`).
        let outcome = drv
            .act_and_observe(
                &ActPayload {
                    app_id: "com.example.app".to_string(),
                    action: ActAction::Swipe {
                        start: UiPoint::new(500.0, 1800.0),
                        end: UiPoint::new(500.0, 600.0),
                        duration_ms: 400,
                        hold_duration_ms: Some(180),
                    },
                    post_action_delay_ms: Some(50),
                    return_hierarchy: true,
                    include_system_ui: false,
                    known_hash: None,
                },
                &cancel,
            )
            .await
            .expect("compound swipe act should succeed");
        assert!(outcome.action_ok);
        assert_eq!(outcome.hierarchy.unwrap().nodes.len(), 1);
        let sent = captured_act.lock().unwrap().clone().expect("act captured");
        assert_eq!(sent["action"], "swipe");
        assert_eq!(sent["holdDurationMs"], 180);

        // 2. `/waitForSelector` timeout redacts raw multi-space secret BEFORE whitespace collapse!
        let redactor = create_redactor("/ws", None, &["my   secret\npass".to_string()]);
        let mut req = WaitSelectorRequest::visible(
            "com.example.app",
            Selector::by_text("MissingButton"),
            Duration::from_millis(500),
        );
        req.return_hierarchy = false;
        req.redactor = Some(redactor);
        req.provider_redactor = Some(provider_key_redactor(std::iter::empty::<(&str, &str)>()));

        let wait_out = drv
            .wait_for_selector(&req, &cancel)
            .await
            .expect("wait_for_selector should return timeout outcome");
        assert!(!wait_out.matched);
        let summary = wait_out.visible_context.format_summary();
        assert!(
            !summary.contains("secret") && !summary.contains("pass"),
            "raw multi-space secret leaked into VisibleContext: {summary}"
        );
        assert!(summary.contains("Checkout"));

        server.abort();
    }

    #[tokio::test]
    async fn tree_busy_circuit_breaker_trips_and_marks_session_dirty() {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = Arc::clone(&calls);
        let (port, server) = spawn_mock_agent(move |_method, path, _body| {
            if path == "/hierarchy" {
                calls_clone.fetch_add(1, Ordering::SeqCst);
                (409, json!({"error": "agent busy"}).to_string())
            } else {
                (200, json!({"status": "ok"}).to_string())
            }
        })
        .await;

        let mut cfg = AndroidDriverConfig::new("emulator-5554");
        cfg.tree_busy.threshold = 3;
        cfg.tree_busy.cooldown = Duration::from_millis(400);
        let client = AgentClient::new(port, "tok".to_string(), Duration::from_secs(5)).unwrap();
        let drv = AndroidDriver::with_mock_client_for_tests(cfg, client, None, None).unwrap();
        let cancel = CancellationToken::new();

        for attempt in 1..=2 {
            let err = drv
                .hierarchy("com.example.app", false, None, &cancel)
                .await
                .expect_err("409 should error");
            assert!(
                matches!(
                    err,
                    DriverError::Transport {
                        transient: true,
                        ..
                    }
                ),
                "attempt {attempt} before threshold should remain transient: {err:?}"
            );
            assert!(!drv.session_needs_quiesce());
        }

        // 3rd consecutive 409 trips the circuit breaker (`TreeBusy` + marks session dirty).
        let tripped = drv
            .hierarchy("com.example.app", false, None, &cancel)
            .await
            .expect_err("3rd 409 must trip circuit breaker");
        assert!(matches!(
            tripped,
            DriverError::TreeBusy {
                consecutive: 3,
                retry_after_ms: 400,
                ..
            }
        ));
        assert!(tripped.to_string().contains("tree-busy circuit breaker"));
        assert!(drv.session_needs_quiesce());
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        // While it is open, neither polls nor waits reach the agent.
        let started = std::time::Instant::now();
        for _ in 0..20 {
            let err = drv
                .hierarchy("com.example.app", false, None, &cancel)
                .await
                .expect_err("open breaker");
            assert!(matches!(err, DriverError::TreeBusy { .. }), "{err:?}");
        }
        let wait = WaitSelectorRequest::visible(
            "com.example.app",
            Selector::by_text("Play"),
            Duration::from_secs(10),
        );
        let err = drv.wait_for_selector(&wait, &cancel).await.unwrap_err();
        assert!(matches!(err, DriverError::TreeBusy { .. }), "{err:?}");
        assert!(started.elapsed() < Duration::from_millis(300));
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        server.abort();
    }

    #[tokio::test]
    async fn a_busy_agent_that_is_not_asked_for_the_tree_never_opens_the_breaker() {
        let (port, server) = spawn_mock_agent(|_method, path, _body| match path.as_str() {
            "/health" => (200, json!({"status": "ok"}).to_string()),
            _ => (409, json!({"error": "agent busy"}).to_string()),
        })
        .await;
        let mut cfg = AndroidDriverConfig::new("emulator-5554");
        cfg.tree_busy.threshold = 2;
        let client = AgentClient::new(port, "tok".to_string(), Duration::from_secs(5)).unwrap();
        let drv = AndroidDriver::with_mock_client_for_tests(cfg, client, None, None).unwrap();
        let cancel = CancellationToken::new();
        let handle = drv.get_handle_or_start(&cancel).await.unwrap();
        for operation in ["tap_point", "get_clipboard", "set_clipboard", "launch_app"] {
            for _ in 0..3 {
                let busy = async {
                    Err::<(), _>(super::AndroidDriverError::AgentHttpStatus {
                        status: 409,
                        endpoint: "/act".to_string(),
                        body: "agent busy".to_string(),
                    })
                };
                let err = drv
                    .call_agent_with_timeout(&handle, operation, busy, None, &cancel)
                    .await
                    .unwrap_err();
                let is_transient = matches!(
                    err,
                    DriverError::Transport {
                        transient: true,
                        ..
                    }
                );
                assert!(is_transient, "{operation}: {err:?}");
            }
        }
        assert!(!drv.session_needs_quiesce());
        // None of them counted: the first capture is still below the threshold.
        let look = || drv.hierarchy("com.example.app", false, None, &cancel);
        assert!(matches!(look().await, Err(DriverError::Transport { .. })));
        assert!(matches!(look().await, Err(DriverError::TreeBusy { .. })));
        server.abort();
    }

    #[tokio::test]
    async fn an_action_counts_as_done_even_if_the_tree_after_it_opens_the_breaker() {
        let taps = Arc::new(AtomicUsize::new(0));
        let taps_in = Arc::clone(&taps);
        let (port, server) = spawn_mock_agent(move |_method, path, _body| {
            if path != "/act" {
                return (200, json!({"status": "ok"}).to_string());
            }
            taps_in.fetch_add(1, Ordering::SeqCst);
            let tree = json!({
                "appId": "com.example.app", "state": "running_foreground", "truncated": false,
                "hierarchyHash": "", "unchanged": false, "nodes": [],
            });
            (
                200,
                json!({"ok": true, "elapsedMs": 5, "hierarchy": tree}).to_string(),
            )
        })
        .await;
        let mut cfg = AndroidDriverConfig::new("emulator-5554");
        cfg.tree_busy.threshold = 2;
        cfg.tree_busy.cooldown = Duration::from_secs(60);
        let client = AgentClient::new(port, "tok".to_string(), Duration::from_secs(5)).unwrap();
        let drv = AndroidDriver::with_mock_client_for_tests(cfg, client, None, None).unwrap();
        let cancel = CancellationToken::new();
        // The first failure counts here, so the action opens the breaker.
        let counted = drv.tree_busy.record_busy(super::TreeBusyKind::Refused);
        assert_eq!(counted, None);
        let tap = ActPayload {
            app_id: "com.example.app".to_string(),
            action: ActAction::Tap { x: 10.0, y: 10.0 },
            post_action_delay_ms: None,
            return_hierarchy: true,
            include_system_ui: false,
            known_hash: None,
        };
        let outcome = drv.act_and_observe(&tap, &cancel).await.expect("tapped");
        assert!(outcome.action_ok);
        assert_eq!(outcome.hierarchy, None);
        let why = outcome.hierarchy_error.expect("why there is no tree");
        assert!(why.contains("zero nodes"), "{why}");
        assert_eq!(taps.load(Ordering::SeqCst), 1);
        let err = drv
            .hierarchy("com.example.app", false, None, &cancel)
            .await
            .unwrap_err();
        assert!(matches!(err, DriverError::TreeBusy { .. }), "{err:?}");
        server.abort();
    }

    #[tokio::test]
    async fn a_server_side_wait_without_any_tree_is_an_unreadable_tree_and_not_a_miss() {
        let has_tree = Arc::new(AtomicBool::new(false));
        let has_tree_in = Arc::clone(&has_tree);
        let (port, server) = spawn_mock_agent(move |_method, path, _body| {
            if path != "/waitForSelector" {
                return (200, json!({"status": "ok"}).to_string());
            }
            let is_readable = has_tree_in.load(Ordering::SeqCst);
            let hash = if is_readable { "0123456789abcdef" } else { "" };
            let answer = json!({
                "matched": false, "elapsedMs": 5, "polls": 3,
                "hierarchyHash": hash, "visibleSample": [],
            });
            (200, answer.to_string())
        })
        .await;
        let cfg = AndroidDriverConfig::new("emulator-5554");
        let client = AgentClient::new(port, "tok".to_string(), Duration::from_secs(5)).unwrap();
        let drv = AndroidDriver::with_mock_client_for_tests(cfg, client, None, None).unwrap();
        let cancel = CancellationToken::new();
        let req = WaitSelectorRequest::visible(
            "com.example.app",
            Selector::by_text("Play"),
            Duration::from_millis(100),
        );
        let err = drv.wait_for_selector(&req, &cancel).await.unwrap_err();
        assert!(matches!(err, DriverError::Transport { .. }), "{err:?}");
        assert!(err.is_unreadable_tree(), "{err:?}");
        has_tree.store(true, Ordering::SeqCst);
        let miss = drv.wait_for_selector(&req, &cancel).await.expect("a miss");
        assert!(!miss.matched && miss.obtained_fresh_observation);
        server.abort();
    }

    #[tokio::test]
    async fn the_probe_of_a_server_side_wait_is_short_and_the_wait_goes_on_if_it_succeeds() {
        let asked = Arc::new(super::StdMutex::new(Vec::new()));
        let asked_in = Arc::clone(&asked);
        let (port, server) = spawn_mock_agent(move |_method, path, body| {
            if path != "/waitForSelector" {
                return (200, json!({"status": "ok"}).to_string());
            }
            let body: Value = serde_json::from_str(&body).unwrap();
            let wait_ms = body["timeoutMs"].as_u64().unwrap();
            asked_in.lock().unwrap().push(wait_ms);
            // The element comes only after the time of the probe.
            let answer = json!({
                "matched": wait_ms > 400, "elapsedMs": 1, "polls": 2,
                "hierarchyHash": "0123456789abcdef", "visibleSample": [],
            });
            (200, answer.to_string())
        })
        .await;
        // Accepts and never answers.
        let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let silent_port = silent.local_addr().unwrap().port();
        let req = WaitSelectorRequest::visible(
            "com.example.app",
            Selector::by_text("Play"),
            Duration::from_secs(10),
        );
        let cancel = CancellationToken::new();
        let driver = |port| {
            let mut cfg = AndroidDriverConfig::new("emulator-5554");
            cfg.tree_busy.threshold = 1;
            cfg.tree_busy.cooldown = Duration::ZERO;
            cfg.tree_busy.probe_timeout = Duration::from_millis(400);
            let client = AgentClient::new(port, "tok".to_string(), Duration::from_secs(5)).unwrap();
            let drv = AndroidDriver::with_mock_client_for_tests(cfg, client, None, None).unwrap();
            assert!(
                drv.tree_busy
                    .record_busy(super::TreeBusyKind::Refused)
                    .is_some()
            );
            drv
        };

        let outcome = driver(port).wait_for_selector(&req, &cancel).await.unwrap();
        assert!(outcome.matched);
        assert_eq!(outcome.polls, 4);
        let asked = asked.lock().unwrap().clone();
        assert_eq!(asked.len(), 2, "{asked:?}");
        assert!(asked[0] < 400 && asked[1] > 9_000, "{asked:?}");

        let started = std::time::Instant::now();
        let err = driver(silent_port)
            .wait_for_selector(&req, &cancel)
            .await
            .unwrap_err();
        assert!(matches!(err, DriverError::TreeBusy { .. }), "{err:?}");
        assert!(started.elapsed() < Duration::from_secs(5));
        server.abort();
    }

    /// A driver whose breaker is open and lets a probe through at once if `cooldown` is zero.
    fn driver_with_open_breaker(port: u16, cooldown: Duration) -> AndroidDriver {
        let mut cfg = AndroidDriverConfig::new("emulator-5554");
        cfg.tree_busy.threshold = 1;
        cfg.tree_busy.cooldown = cooldown;
        cfg.tree_busy.probe_timeout = Duration::from_millis(600);
        let client = AgentClient::new(port, "tok".to_string(), Duration::from_secs(5)).unwrap();
        let drv = AndroidDriver::with_mock_client_for_tests(cfg, client, None, None).unwrap();
        let open = drv.tree_busy.record_busy(super::TreeBusyKind::Refused);
        assert!(open.is_some());
        drv
    }

    fn play_screen() -> Value {
        json!({
            "appId": "com.example.app", "state": "running_foreground", "truncated": false,
            "viewport": {"width": 100.0, "height": 200.0},
            "hierarchyHash": "28940cf4aa2f4599", "unchanged": false, "nodes": [{
                "index": 0, "depth": 0, "source": "app", "elementType": "android.widget.TextView",
                "identifier": "", "label": "Play", "title": "", "enabled": true, "selected": false,
                "hasFocus": false, "hittable": true, "isOnScreen": true,
                "frame": {"x": 0.0, "y": 0.0, "width": 10.0, "height": 10.0},
            }],
        })
    }

    #[tokio::test]
    async fn the_snapshot_of_a_late_probe_is_evaluated_before_another_wait() {
        let waits = Arc::new(AtomicUsize::new(0));
        let waits_in = Arc::clone(&waits);
        let (port, server) = spawn_mock_agent(move |_method, path, body| {
            if path != "/waitForSelector" {
                return (200, json!({"status": "ok"}).to_string());
            }
            waits_in.fetch_add(1, Ordering::SeqCst);
            let body: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(body["returnHierarchy"], true);
            let answer = json!({
                "matched": false, "elapsedMs": 400, "polls": 1, "visibleSample": [],
                "hierarchyHash": "28940cf4aa2f4599", "hierarchy": play_screen(),
            });
            (200, answer.to_string())
        })
        .await;
        let mut req = WaitSelectorRequest::visible(
            "com.example.app",
            Selector::by_text("Play"),
            Duration::from_secs(10),
        );
        req.return_hierarchy = false;
        let drv = driver_with_open_breaker(port, Duration::ZERO);
        let cancel = CancellationToken::new();
        let outcome = drv.wait_for_selector(&req, &cancel).await.unwrap();
        assert!(outcome.matched);
        assert_eq!(outcome.matched_node.unwrap().label, "Play");
        assert_eq!(outcome.hierarchy, None, "nobody asked for it");
        assert_eq!(waits.load(Ordering::SeqCst), 1);
        server.abort();
    }

    #[tokio::test]
    async fn a_probe_that_ends_after_the_time_of_the_caller_is_no_match() {
        let (port, server) = spawn_mock_agent(move |_method, path, _body| {
            if path != "/waitForSelector" {
                return (200, json!({"status": "ok"}).to_string());
            }
            // Longer than the caller waits, but not than the probe may take.
            std::thread::sleep(Duration::from_millis(250));
            let answer = json!({
                "matched": false, "elapsedMs": 250, "polls": 1, "visibleSample": [],
                "hierarchyHash": "28940cf4aa2f4599", "hierarchy": play_screen(),
            });
            (200, answer.to_string())
        })
        .await;
        let cancel = CancellationToken::new();
        for (timeout_ms, is_match) in [(100, false), (10_000, true)] {
            let req = WaitSelectorRequest::visible(
                "com.example.app",
                Selector::by_text("Play"),
                Duration::from_millis(timeout_ms),
            );
            let drv = driver_with_open_breaker(port, Duration::ZERO);
            let outcome = drv.wait_for_selector(&req, &cancel).await.unwrap();
            assert_eq!(outcome.matched, is_match, "{timeout_ms} ms");
        }
        server.abort();
    }

    #[tokio::test]
    async fn an_action_does_not_wait_for_the_tree_while_the_breaker_is_open() {
        let asked = Arc::new(super::StdMutex::new(Vec::new()));
        let asked_in = Arc::clone(&asked);
        let (port, server) = spawn_mock_agent(move |_method, path, body| {
            if path != "/act" {
                return (200, json!({"status": "ok"}).to_string());
            }
            let body: Value = serde_json::from_str(&body).unwrap();
            let wants_tree = body["returnHierarchy"].as_bool().unwrap();
            asked_in.lock().unwrap().push(wants_tree);
            let mut answer = json!({"ok": true, "elapsedMs": 5});
            if wants_tree {
                answer["hierarchyError"] = json!("never idle");
            }
            (200, answer.to_string())
        })
        .await;
        let cancel = CancellationToken::new();
        let tap = ActPayload {
            app_id: "com.example.app".to_string(),
            action: ActAction::Tap { x: 10.0, y: 10.0 },
            post_action_delay_ms: None,
            return_hierarchy: true,
            include_system_ui: false,
            known_hash: None,
        };
        let drv = driver_with_open_breaker(port, Duration::from_secs(60));
        let outcome = drv.act_and_observe(&tap, &cancel).await.unwrap();
        assert!(outcome.action_ok && outcome.hierarchy.is_none());
        assert_eq!(
            outcome.hierarchy_error.as_deref(),
            Some(super::SKIPPED_TREE)
        );

        // On a closed breaker the agent tries, and its failure counts.
        drv.tree_busy.reset();
        let outcome = drv.act_and_observe(&tap, &cancel).await.unwrap();
        assert!(outcome.action_ok);
        assert_eq!(outcome.hierarchy_error.as_deref(), Some("never idle"));
        assert!(!drv.tree_busy.is_closed());
        assert_eq!(*asked.lock().unwrap(), [false, true]);
        server.abort();
    }

    #[tokio::test]
    async fn tree_busy_breaker_probes_after_the_cooldown_and_ignores_healthy_screens() {
        let mode = Arc::new(AtomicUsize::new(0));
        let served = Arc::new(AtomicUsize::new(0));
        let (mode_in, served_in) = (Arc::clone(&mode), Arc::clone(&served));
        let (port, server) = spawn_mock_agent(move |_method, path, _body| {
            if path != "/hierarchy" {
                return (200, json!({"status": "ok"}).to_string());
            }
            let n = served_in.fetch_add(1, Ordering::SeqCst);
            // 1: every other capture is busy, as on a normal screen that moves. 2: healthy.
            if mode_in.load(Ordering::SeqCst) == 0
                || (mode_in.load(Ordering::SeqCst) == 1 && n % 2 == 0)
            {
                return (409, json!({"error": "agent busy"}).to_string());
            }
            let node = json!({
                "index": 0, "depth": 0, "source": "app", "elementType": "android.widget.TextView",
                "identifier": "", "label": "Home", "title": "", "enabled": true, "selected": false,
                "hasFocus": false, "hittable": true, "isOnScreen": true,
                "frame": {"x": 0.0, "y": 0.0, "width": 10.0, "height": 10.0},
            });
            let tree = json!({
                "appId": "com.example.app", "state": "running_foreground", "truncated": false,
                "viewport": {"width": 100.0, "height": 200.0},
                "hierarchyHash": "28940cf4aa2f4599", "unchanged": false, "nodes": [node],
            });
            (200, tree.to_string())
        })
        .await;
        let mut cfg = AndroidDriverConfig::new("emulator-5554");
        cfg.tree_busy.threshold = 2;
        cfg.tree_busy.cooldown = Duration::from_millis(150);
        let client = AgentClient::new(port, "tok".to_string(), Duration::from_secs(5)).unwrap();
        let drv = AndroidDriver::with_mock_client_for_tests(cfg, client, None, None).unwrap();
        let cancel = CancellationToken::new();
        let look = || drv.hierarchy("com.example.app", false, None, &cancel);

        mode.store(1, Ordering::SeqCst);
        for _ in 0..10 {
            if let Err(err) = look().await {
                assert!(matches!(err, DriverError::Transport { .. }), "{err:?}");
            }
        }
        assert_eq!(served.load(Ordering::SeqCst), 10);
        assert!(!drv.session_needs_quiesce());

        assert_eq!(
            drv.tree_busy.record_busy(deja_flow::TreeBusyKind::Refused),
            None
        );
        assert!(
            drv.tree_busy
                .record_busy(deja_flow::TreeBusyKind::Refused)
                .is_some()
        );
        assert!(matches!(look().await, Err(DriverError::TreeBusy { .. })));
        mode.store(2, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(170)).await;
        assert_eq!(look().await.expect("probe").nodes.len(), 1);
        look().await.expect("closed");
        assert_eq!(served.load(Ordering::SeqCst), 12);

        server.abort();
    }

    #[tokio::test]
    async fn cancellation_during_in_flight_rpc_quiesces_and_tears_down_session() {
        let teardown_done = Arc::new(AtomicBool::new(false));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let slow_server = tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        });

        let client = AgentClient::new(port, "tok".to_string(), Duration::from_secs(10)).unwrap();
        let drv = AndroidDriver::with_mock_client_for_tests(
            AndroidDriverConfig::new("emulator-5554"),
            client,
            None,
            Some(Arc::clone(&teardown_done)),
        )
        .unwrap();

        let cancel = CancellationToken::new();
        let cancel_trigger = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            cancel_trigger.cancel();
        });

        let err = drv
            .hierarchy("com.example.app", false, None, &cancel)
            .await
            .expect_err("cancellation must abort in-flight RPC");
        assert!(matches!(err, DriverError::Cancelled));
        assert!(
            teardown_done.load(Ordering::SeqCst),
            "session teardown must run on cancellation"
        );
        assert!(drv.is_detached());

        slow_server.abort();
    }

    #[test]
    fn scrub_visible_sample_redacts_before_collapsing_whitespace() {
        let redactor = create_redactor("/ws", None, &["alpha   beta\tgamma".to_string()]);
        let ctx = scrub_visible_sample(
            &["prefix alpha   beta\tgamma suffix".to_string()],
            Some(&redactor),
            None,
        );
        let summary = ctx.format_summary();
        assert!(!summary.contains("alpha"));
        assert!(!summary.contains("beta"));
        assert!(summary.contains("prefix"));
        assert!(summary.contains("suffix"));
    }

    #[tokio::test]
    async fn warm_session_reused_when_health_and_token_digest_match() {
        let token = "warm-session-token-xyz".to_string();
        let digest = token_digest(&token);
        let (port, server) = spawn_mock_agent(move |_m, path, _b| {
            if path == "/health" {
                (
                    200,
                    json!({
                        "status": "ok",
                        "agent": "deja-android-agent",
                        "protocolVersion": 1,
                        "pid": 9001,
                        "sdkInt": 35,
                        "tokenDigest": digest
                    })
                    .to_string(),
                )
            } else {
                (404, "{}".to_string())
            }
        })
        .await;

        let client = AgentClient::new(port, token, Duration::from_secs(5)).unwrap();
        let drv = AndroidDriver::with_mock_client_for_tests(
            AndroidDriverConfig::new("emulator-5554"),
            client,
            Some(Adb::from_path(
                std::path::PathBuf::from("/nonexistent/adb"),
                BTreeMap::new(),
            )),
            None,
        )
        .unwrap();
        let cancel = CancellationToken::new();

        drv.ensure_session(&cancel)
            .await
            .expect("warm healthy session with matching tokenDigest should reuse without adb");
        assert_eq!(drv.attach_count(), 1);
        assert_eq!(drv.agent_pid(), Some(9001));

        drv.shutdown().await.expect("shutdown succeeds");
        assert!(drv.is_detached());
        server.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn launch_app_ignores_env_passes_typed_extras_and_checks_crash_and_actions() {
        use deja_core::{CrashSignalSource, LaunchArgumentValue};
        use deja_flow::{KeyPress, OpenLinkOptions};
        use std::fs;

        let dir = std::env::temp_dir().join(format!(
            "deja-android-driver-full-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let log_file = dir.join("adb.log");
        let adb_bin = dir.join("adb");
        let media_file = dir.join("photo.png");
        fs::write(&media_file, b"\x89PNG\r\n\x1a\nfake").unwrap();

        let script = format!(
            r#"#!/bin/sh
echo "$*" >> "{log}"
case "$*" in
  *"dumpsys power"*)
    echo "  mWakefulness=Awake"
    ;;
  *"dumpsys window displays"*)
    echo "  init=1080x2400 cur=2400x1080 app=2256x1080"
    ;;
  *"dumpsys window"*)
    echo "  isKeyguardShowing=false"
    ;;
  *"resolve-activity"*"http://example.invalid"*)
    echo "priority=0"
    echo "com.android.chrome/com.google.android.apps.chrome.Main"
    ;;
  *"resolve-activity"*)
    echo "priority=0"
    echo "com.example.app/.MainActivity"
    ;;
  *"exec-out screencap -p"*)
    printf '\211PNG\r\n\032\nFAKEPNG'
    ;;
  *"logcat -d -b crash -v epoch"*)
    echo "         1700000010.500  3333  3333 E AndroidRuntime: FATAL EXCEPTION: main"
    echo "         1700000010.501  3333  3333 E AndroidRuntime: Process: com.example.app, PID: 3333"
    ;;
  *)
    exit 0
    ;;
esac
"#,
            log = log_file.display()
        );
        fs::write(&adb_bin, script).unwrap();
        crate::test_executable::make_executable(&adb_bin);

        let token = "full-flow-token".to_string();
        let digest = token_digest(&token);
        let actions_seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let actions_clone = Arc::clone(&actions_seen);

        let (port, server) = spawn_mock_agent(move |_m, path, body| match path.as_str() {
            "/health" => (
                200,
                json!({
                    "status": "ok",
                    "agent": "deja-android-agent",
                    "protocolVersion": 1,
                    "pid": 500,
                    "sdkInt": 35,
                    "tokenDigest": digest
                })
                .to_string(),
            ),
            "/appState" => (
                200,
                json!({
                    "appId": "com.example.app",
                    "foreground": true,
                    "foregroundPackage": "com.example.app",
                    "running": true
                })
                .to_string(),
            ),
            "/hierarchy" => (
                200,
                json!({
                    "appId": "com.example.app",
                    "state": "running_foreground",
                    "truncated": false,
                    "hierarchyHash": "28940cf4aa2f4599",
                    "unchanged": false,
                    "nodeCount": 1,
                    "nodes": [{
                        "index": 0,
                        "depth": 0,
                        "source": "app",
                        "elementType": "FrameLayout",
                        "identifier": "root",
                        "label": "Home",
                        "title": "",
                        "enabled": true,
                        "checked": false,
                        "selected": false,
                        "hasFocus": false,
                        "hittable": true,
                        "isOnScreen": true,
                        "frame": {"x": 0, "y": 0, "width": 2400, "height": 1080}
                    }]
                })
                .to_string(),
            ),
            "/act" => {
                let parsed: Value = serde_json::from_str(&body).unwrap();
                actions_clone
                    .lock()
                    .unwrap()
                    .push(parsed["action"].as_str().unwrap_or("").to_string());
                (200, json!({"ok": true, "elapsedMs": 10}).to_string())
            }
            _ => (404, "{}".to_string()),
        })
        .await;

        let mut cfg = AndroidDriverConfig::new("emulator-5554").with_keep_awake(true);
        cfg.crash_report_grace = Duration::from_millis(50);
        let client = AgentClient::new(port, token, Duration::from_secs(5)).unwrap();
        let adb = Adb::from_path(adb_bin, BTreeMap::new());
        let drv = AndroidDriver::with_mock_client_for_tests(cfg, client, Some(adb), None).unwrap();
        let cancel = CancellationToken::new();

        // 1. launch_app accepts & ignores `opts.env`, passes typed extras, grants permissions.
        let mut launch_opts = LaunchOptions {
            clear_state: true,
            clear_keychain: false,
            stop_app: true,
            permissions: Some(BTreeMap::from([(
                "camera".to_string(),
                "allow".to_string(),
            )])),
            arguments: BTreeMap::from([
                (
                    "mode".to_string(),
                    LaunchArgumentValue::String("demo".to_string()),
                ),
                ("flag".to_string(), LaunchArgumentValue::Bool(true)),
                ("count".to_string(), LaunchArgumentValue::Number(42.into())),
            ]),
            env: BTreeMap::from([("FLOW_VAR".to_string(), "should-not-fail".to_string())]),
        };
        drv.launch_app("com.example.app", &launch_opts, &cancel)
            .await
            .expect("launch_app should succeed even when opts.env is non-empty");
        launch_opts.clear_state = false;

        // 2. Hierarchy falls back to rotated `dumpsys window displays` bounds (2400x1080) when agent omits viewport.
        let h = drv
            .hierarchy("com.example.app", false, None, &cancel)
            .await
            .expect("hierarchy");
        assert_eq!(h.viewport, Some(deja_flow::UiSize::new(2400.0, 1080.0)));

        // 3. Primitives: back, hide_keyboard, input_text, erase_text, press_key, open_link, add_media, screenshot.
        drv.back("com.example.app", &cancel).await.unwrap();
        drv.hide_keyboard("com.example.app", &cancel).await.unwrap();
        drv.input_text("com.example.app", "hello", &cancel)
            .await
            .unwrap();
        drv.erase_text("com.example.app", 3, &cancel).await.unwrap();
        drv.press_key("com.example.app", &KeyPress::single("enter"), &cancel)
            .await
            .unwrap();
        drv.open_link(
            Some("com.example.app"),
            "https://deja.run/demo",
            &OpenLinkOptions {
                auto_verify: None,
                browser: Some(true),
            },
            &cancel,
        )
        .await
        .unwrap();
        drv.add_media(&[media_file], &cancel).await.unwrap();
        let png = drv
            .take_screenshot("com.example.app", &cancel)
            .await
            .unwrap();
        assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));

        // 4. Scoped crash detection detects ART crash inside window.
        let crash = drv
            .check_app_crash("com.example.app", 1_700_000_000_000, &cancel)
            .await
            .expect("check_app_crash")
            .expect("should detect ART crash");
        assert_eq!(crash.source, CrashSignalSource::CrashReport);
        assert_eq!(crash.process.as_deref(), Some("com.example.app"));

        let seen = actions_seen.lock().unwrap().clone();
        assert_eq!(seen, vec!["back", "hideKeyboard", "type", "erase", "key"]);

        let log = fs::read_to_string(&log_file).unwrap();
        assert!(log.contains("pm clear com.example.app"));
        assert!(log.contains("pm grant com.example.app android.permission.CAMERA"));
        assert!(log.contains("--es 'mode' 'demo'"));
        assert!(log.contains("--ez 'flag' true"));
        assert!(log.contains("--ei 'count' 42"));
        assert!(log.contains("input keyevent 0"));
        assert!(log.contains("android.intent.action.VIEW"));
        assert!(log.contains("MEDIA_SCANNER_SCAN_FILE"));

        server.abort();
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn wait_for_selector_not_visible_and_act_injection_failure_fail_closed() {
        let mode = Arc::new(AtomicUsize::new(0));
        let mode_clone = Arc::clone(&mode);

        let (port, server) = spawn_mock_agent(move |_m, path, _body| match path.as_str() {
            "/waitForSelector" => match mode_clone.load(Ordering::SeqCst) {
                0 => (
                    200,
                    // Unreadable root capture timeout: empty hierarchyHash + no hierarchy.
                    json!({
                        "matched": false,
                        "elapsedMs": 120,
                        "polls": 4,
                        "hierarchyHash": "",
                        "visibleSample": []
                    })
                    .to_string(),
                ),
                1 => (
                    200,
                    // Truncated capture timeout for notVisible: matched=false (never falsely passes).
                    json!({
                        "matched": false,
                        "elapsedMs": 120,
                        "polls": 4,
                        "hierarchyHash": "28940cf4aa2f4599",
                        "visibleSample": ["Checkout"],
                        "hierarchy": {
                            "appId": "com.example.app",
                            "state": "running_foreground",
                            "truncated": true,
                            "hierarchyHash": "28940cf4aa2f4599",
                            "unchanged": false,
                            "nodeCount": 1,
                            "nodes": []
                        }
                    })
                    .to_string(),
                ),
                _ => (
                    200,
                    // Misbehaving server falsely confirming notVisible on a truncated tree.
                    json!({
                        "matched": true,
                        "elapsedMs": 15,
                        "polls": 1,
                        "hierarchyHash": "28940cf4aa2f4599",
                        "visibleSample": [],
                        "hierarchy": {
                            "appId": "com.example.app",
                            "state": "running_foreground",
                            "truncated": true,
                            "hierarchyHash": "28940cf4aa2f4599",
                            "unchanged": false,
                            "nodeCount": 1,
                            "nodes": []
                        }
                    })
                    .to_string(),
                ),
            },
            "/act" => (
                500,
                json!({
                    "ok": false,
                    "error": "UiAutomation.injectInputEvent rejected ACTION_DOWN (missing INJECT_EVENTS permission or blocked window)"
                })
                .to_string(),
            ),
            _ => (404, "{}".to_string()),
        })
        .await;

        let client = AgentClient::new(port, "tok".to_string(), Duration::from_secs(5)).unwrap();
        let drv = AndroidDriver::with_mock_client_for_tests(
            AndroidDriverConfig::new("emulator-5554"),
            client,
            None,
            None,
        )
        .unwrap();
        let cancel = CancellationToken::new();

        let mut not_vis_req = WaitSelectorRequest::not_visible(
            "com.example.app",
            Selector::by_text("Loading"),
            Duration::from_millis(200),
        );
        not_vis_req.return_hierarchy = true;

        // 1. Unreadable capture timeout surfaces DriverError::Transport.
        mode.store(0, Ordering::SeqCst);
        let unreadable_err = drv
            .wait_for_selector(&not_vis_req, &cancel)
            .await
            .expect_err("unreadable capture timeout must return DriverError::Transport");
        assert!(matches!(unreadable_err, DriverError::Transport { .. }));

        // 2. Truncated hierarchy timeout returns matched=false (never falsely confirms absence).
        mode.store(1, Ordering::SeqCst);
        let trunc_out = drv
            .wait_for_selector(&not_vis_req, &cancel)
            .await
            .expect("truncated timeout returns matched=false outcome");
        assert!(!trunc_out.matched);
        assert!(trunc_out.hierarchy.as_ref().is_some_and(|h| h.truncated));

        // 3. Defense-in-depth rejects matched=true with truncated hierarchy on notVisible.
        mode.store(2, Ordering::SeqCst);
        let misbehaving_err = drv
            .wait_for_selector(&not_vis_req, &cancel)
            .await
            .expect_err("truncated matched=true on notVisible must fail closed");
        assert!(matches!(misbehaving_err, DriverError::Transport { .. }));

        // 4. Rejected input injection HTTP 500 surfaces as DriverError::Transport.
        let act_err = drv
            .tap_point("com.example.app", UiPoint::new(100.0, 200.0), &cancel)
            .await
            .expect_err("rejected injectInputEvent HTTP 500 must fail");
        assert!(matches!(
            act_err,
            DriverError::Transport { ref detail, .. } if detail.contains("injectInputEvent")
        ));

        server.abort();
    }

    #[tokio::test]
    async fn a_session_is_refused_before_adb_runs_if_its_server_is_on_another_computer() {
        let mut config = AndroidDriverConfig::new("emulator-5554");
        // Reserved for documentation by RFC 5737.
        config.env = BTreeMap::from([(
            "ANDROID_ADB_SERVER_ADDRESS".to_string(),
            "192.0.2.1".to_string(),
        )]);
        let driver = AndroidDriver::new(config).unwrap();
        // Running this one would fail with another error.
        let missing_adb = std::env::temp_dir().join("deja-android-no-such-adb");
        *driver.adb.lock().unwrap() = Some(Adb::from_path(missing_adb, BTreeMap::new()));
        let err = driver
            .ensure_session(&CancellationToken::new())
            .await
            .unwrap_err();
        assert!(
            matches!(err, DriverError::InvalidArgument(ref detail) if detail.contains("192.0.2.1")),
            "{err:?}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn physical_usb_and_wireless_transports_share_same_device_lock_identity() {
        use std::fs;

        let dir = std::env::temp_dir().join(format!(
            "deja-android-hw-lock-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let locks_dir = dir.join("locks");
        fs::create_dir_all(&locks_dir).unwrap();
        let adb_bin = dir.join("adb");
        let script = r#"#!/bin/sh
case "$*" in
  "devices -l")
    echo "List of devices attached"
    echo "R5CT123                                     device product:p model:Pixel transport_id:1"
    echo "adb-R5CT123-xyz._adb-tls-connect._tcp       device product:p model:Pixel transport_id:2"
    ;;
  "-s R5CT123 shell getprop ro.serialno")
    echo "R5CT123"
    ;;
  "-t 2 shell getprop ro.serialno")
    echo "R5CT123"
    ;;
  *)
    exit 0
    ;;
esac
"#;
        fs::write(&adb_bin, script).unwrap();
        crate::test_executable::make_executable(&adb_bin);

        let adb = Adb::from_path(adb_bin, BTreeMap::new());

        let mut usb_drv = AndroidDriver::new(AndroidDriverConfig::new("R5CT123")).unwrap();
        usb_drv.device_locks_dir = Some(locks_dir.clone());
        *usb_drv.adb.lock().unwrap() = Some(adb.clone());

        let mut wifi_drv = AndroidDriver::new(AndroidDriverConfig::new(
            "adb-R5CT123-xyz._adb-tls-connect._tcp",
        ))
        .unwrap();
        wifi_drv.device_locks_dir = Some(locks_dir.clone());
        *wifi_drv.adb.lock().unwrap() = Some(adb);

        let cancel = CancellationToken::new();
        // Acquire lock through USB driver (physical hw-R5CT123 lock).
        let _usb_lease = usb_drv
            .acquire_device_ownership("stop_app", &cancel)
            .await
            .expect("USB driver acquires physical device lock");

        // Wireless mDNS driver addressing the SAME physical phone must fail closed with DeviceBusy!
        let wifi_err = wifi_drv
            .stop_app("com.example.app", &cancel)
            .await
            .expect_err("wireless transport for same physical phone must contend on same lock");
        assert!(
            matches!(
                wifi_err,
                DriverError::Transport { ref detail, .. } if detail.contains("already locked")
            ),
            "expected DeviceBusy lock error, got {wifi_err:?}"
        );

        drop(_usb_lease);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn warm_session_rechecks_keyguard_before_input_and_blocks_act_when_locked() {
        use std::fs;

        let dir = std::env::temp_dir().join(format!(
            "deja-android-warm-lock-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let locked_flag = dir.join("locked.flag");
        let adb_bin = dir.join("adb");
        let script = format!(
            r#"#!/bin/sh
case "$*" in
  *"dumpsys power"*)
    echo "  mWakefulness=Awake"
    ;;
  *"dumpsys window"*)
    if [ -f "{flag}" ]; then
      echo "  isKeyguardShowing=true"
    else
      echo "  isKeyguardShowing=false"
    fi
    ;;
  *)
    exit 0
    ;;
esac
"#,
            flag = locked_flag.display()
        );
        fs::write(&adb_bin, script).unwrap();
        crate::test_executable::make_executable(&adb_bin);

        let act_hits = Arc::new(AtomicUsize::new(0));
        let act_hits_clone = Arc::clone(&act_hits);
        let (port, server) = spawn_mock_agent(move |_m, path, _b| {
            if path == "/act" {
                act_hits_clone.fetch_add(1, Ordering::SeqCst);
                (200, json!({"ok": true, "elapsedMs": 5}).to_string())
            } else {
                (200, json!({"status": "ok"}).to_string())
            }
        })
        .await;

        let mut cfg = AndroidDriverConfig::new("emulator-5554");
        cfg.wake_cache_ttl = Duration::from_millis(15);
        let client = AgentClient::new(port, "tok".to_string(), Duration::from_secs(5)).unwrap();
        let adb = Adb::from_path(adb_bin, BTreeMap::new());
        let drv = AndroidDriver::with_mock_client_for_tests(cfg, client, Some(adb), None).unwrap();
        let cancel = CancellationToken::new();

        // 1. Unlocked warm session allows tap.
        drv.tap_point("com.example.app", UiPoint::new(100.0, 200.0), &cancel)
            .await
            .expect("unlocked warm tap succeeds");
        assert_eq!(act_hits.load(Ordering::SeqCst), 1);

        // 2. Device auto-locks and TTL expires -> next tap AND act_and_observe fail closed
        //    with DeviceLocked WITHOUT sending /act to the agent.
        fs::write(&locked_flag, b"locked").unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;

        let tap_err = drv
            .tap_point("com.example.app", UiPoint::new(100.0, 200.0), &cancel)
            .await
            .expect_err("locked warm session must fail closed before tap");
        assert!(
            matches!(
                tap_err,
                DriverError::Transport { ref detail, .. } if detail.contains("is locked")
            ),
            "expected DeviceLocked error, got {tap_err:?}"
        );
        assert_eq!(
            act_hits.load(Ordering::SeqCst),
            1,
            "tap must not hit /act when locked"
        );

        let act_err = drv
            .act_and_observe(
                &ActPayload {
                    app_id: "com.example.app".to_string(),
                    action: ActAction::Tap { x: 100.0, y: 200.0 },
                    post_action_delay_ms: None,
                    return_hierarchy: false,
                    include_system_ui: false,
                    known_hash: None,
                },
                &cancel,
            )
            .await
            .expect_err("locked warm session must fail closed before act_and_observe");
        assert!(matches!(
            act_err,
            DriverError::Transport { ref detail, .. } if detail.contains("is locked")
        ));
        assert_eq!(
            act_hits.load(Ordering::SeqCst),
            1,
            "act_and_observe must not hit /act when locked"
        );

        server.abort();
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn check_app_crash_translates_host_window_using_skewed_device_clock() {
        use deja_core::CrashSignalSource;
        use std::fs;

        let host_now = super::now_epoch_ms();
        let host_since = host_now.saturating_sub(2_000);

        for skew_ms in [-120_000_i64, 120_000_i64] {
            let dir = std::env::temp_dir().join(format!(
                "deja-android-skew-{}-{}-{}",
                skew_ms,
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir_all(&dir).unwrap();
            let adb_bin = dir.join("adb");
            let dev_now = super::apply_clock_offset_ms(host_now, skew_ms);
            // Current-run crash at device_now - 500ms; pre-run stale crash at device_now - 10_000ms.
            let current_crash_sec = (dev_now - 500) / 1000;
            let current_crash_ms = (dev_now - 500) % 1000;
            let stale_crash_sec = (dev_now - 10_000) / 1000;
            let stale_crash_ms = (dev_now - 10_000) % 1000;

            let script = format!(
                r#"#!/bin/sh
case "$*" in
  *"date +%s%3N"*)
    echo "{dev_now}"
    ;;
  *"logcat -d -b crash -v epoch"*)
    echo "         {stale_sec}.{stale_ms:03}  1111  1111 E AndroidRuntime: FATAL EXCEPTION: old"
    echo "         {stale_sec}.{stale_ms:03}  1111  1111 E AndroidRuntime: Process: com.example.stale, PID: 1111"
    echo "         {cur_sec}.{cur_ms:03}  2222  2222 E AndroidRuntime: FATAL EXCEPTION: main"
    echo "         {cur_sec}.{cur_ms:03}  2222  2222 E AndroidRuntime: Process: com.example.app, PID: 2222"
    ;;
  *)
    exit 0
    ;;
esac
"#,
                dev_now = dev_now,
                stale_sec = stale_crash_sec,
                stale_ms = stale_crash_ms,
                cur_sec = current_crash_sec,
                cur_ms = current_crash_ms,
            );
            fs::write(&adb_bin, script).unwrap();
            crate::test_executable::make_executable(&adb_bin);

            let mut cfg = AndroidDriverConfig::new("emulator-5554");
            cfg.crash_report_grace = Duration::from_millis(20);
            let drv = AndroidDriver::new(cfg).unwrap();
            *drv.adb.lock().unwrap() = Some(Adb::from_path(adb_bin, BTreeMap::new()));
            let cancel = CancellationToken::new();

            // 1. Current-run crash IS detected despite ±120s device clock skew!
            let found = drv
                .check_app_crash("com.example.app", host_since, &cancel)
                .await
                .expect("check_app_crash should succeed")
                .expect("skewed-clock current crash must be detected");
            assert_eq!(found.source, CrashSignalSource::CrashReport);
            assert_eq!(found.process.as_deref(), Some("com.example.app"));

            // 2. Pre-run crash remains excluded!
            let stale = drv
                .check_app_crash("com.example.stale", host_since, &cancel)
                .await
                .expect("check_app_crash should succeed");
            assert!(
                stale.is_none(),
                "pre-run crash must stay excluded under skew {skew_ms}ms"
            );

            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[tokio::test]
    async fn health_without_exact_token_digest_is_rejected_on_warm_and_initial_startup() {
        let token = "strict-token-secret".to_string();
        let (port, server) = spawn_mock_agent(move |_m, path, _b| {
            if path == "/health" {
                // Deliberately omit `tokenDigest`!
                (
                    200,
                    json!({
                        "status": "ok",
                        "agent": "deja-android-agent",
                        "protocolVersion": 1,
                        "pid": 4242,
                        "sdkInt": 35
                    })
                    .to_string(),
                )
            } else {
                (404, "{}".to_string())
            }
        })
        .await;

        let client = AgentClient::new(port, token, Duration::from_secs(2)).unwrap();
        let health = client.health().await.expect("GET /health decodes");
        assert!(health.token_digest.is_none());
        assert!(
            !super::health_matches_session(&health, &client),
            "/health omitting tokenDigest must be rejected"
        );

        // Warm session whose `/health` omits `tokenDigest` must NOT be reused (it recycles and
        // tries to start a new session via adb, which fails here because adb is nonexistent).
        let drv = AndroidDriver::with_mock_client_for_tests(
            AndroidDriverConfig::new("emulator-5554"),
            client.clone(),
            Some(Adb::from_path(
                std::path::PathBuf::from("/nonexistent/adb"),
                BTreeMap::new(),
            )),
            None,
        )
        .unwrap();
        let cancel = CancellationToken::new();
        let err = drv
            .ensure_session(&cancel)
            .await
            .expect_err("warm /health without tokenDigest must not be accepted");
        assert!(matches!(
            err,
            DriverError::Io(_) | DriverError::Transport { .. }
        ));
        assert!(
            drv.is_detached(),
            "unverified warm session must be torn down"
        );

        // Initial startup `wait_for_agent_ready` must also reject `/health` omitting `tokenDigest`.
        #[cfg(unix)]
        {
            use crate::process::ManagedInstrumentation;
            use std::fs;

            let dir = std::env::temp_dir().join(format!(
                "deja-android-health-startup-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir_all(&dir).unwrap();
            let fake_adb = dir.join("adb");
            fs::write(
                &fake_adb,
                format!(
                    "#!/bin/sh\necho 'INSTRUMENTATION_STATUS: stream=DEJA_ANDROID_AGENT_READY {{\"port\":{port},\"pid\":4242,\"sdkInt\":35}}'\nsleep 10\n"
                ),
            )
            .unwrap();
            crate::test_executable::make_executable(&fake_adb);

            let mut inst = ManagedInstrumentation::spawn(
                &Adb::from_path(fake_adb, BTreeMap::new()),
                "emulator-5554",
                "strict-token-secret",
                port,
            )
            .unwrap();
            let deadline = tokio::time::Instant::now() + Duration::from_millis(250);
            let startup_err = super::wait_for_agent_ready(&mut inst, &client, deadline, &cancel)
                .await
                .expect_err("initial startup must reject /health without tokenDigest");
            assert!(
                matches!(startup_err, crate::error::AndroidDriverError::Timeout(ref msg) if msg.contains("unexpected /health payload")),
                "expected timeout rejecting missing tokenDigest, got {startup_err:?}"
            );
            inst.shutdown().await;
            let _ = fs::remove_dir_all(&dir);
        }

        server.abort();
    }
}
