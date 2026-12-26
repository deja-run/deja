//! Device lock preflight for iOS simulators (DEJA-89) and Android devices (DEJA-120).
//!
//! A warm driver pooled in `deja daemon` keeps its device's lock while idle. Before a new driver is
//! created, this module checks the lock: when an idle daemon holds it, the daemon is asked to release
//! that device; otherwise the caller gets an error naming the holder and what to do, instead of a bare
//! "device busy" once the run is already under way.
//!
//! A run that changes settings of an Android device holds the lock itself, with an [`AndroidLease`].

use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use deja_driver_android::{
    AndroidDriverError, DeviceLockGuard, acquire_device_lock_in_dir, discover_adb,
    read_device_lock_holder_in_dir, resolve_deja_home, resolve_device_lock_key,
    resolve_device_locks_dir, server_scoped_serial,
};
use deja_driver_ios::{
    IosDriverError, acquire_simulator_lock_in_dir, read_simulator_lock_holder_in_dir,
};

use tokio_util::sync::CancellationToken;

use crate::commands::manifest::posix_single_quote;
use crate::daemon::daemon_dir_from_lock_owner;
use crate::daemon::pool::ReleaseIdleOutcome;
use crate::driver_factory::DriverFactoryError;

/// How long to wait for the simulator lock to become free after a daemon released the device.
const LOCK_FREE_WAIT: Duration = Duration::from_secs(5);
const LOCK_FREE_POLL: Duration = Duration::from_millis(50);

/// Why a daemon could not be asked to release a device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseError {
    /// The caller cancelled while the request was pending.
    Cancelled,
    /// The daemon could not be reached or answered with an error.
    Failed(String),
    /// The daemon now serving the recorded directory is not the process that holds the lock.
    NotHolder,
}

/// Outcome of asking a daemon to release a device.
pub type ReleaseResult = Result<ReleaseIdleOutcome, ReleaseError>;

/// The lock file of one device.
enum DeviceLock<'a> {
    Ios {
        locks_dir: &'a Path,
        udid: &'a str,
    },
    Android {
        locks_dir: &'a Path,
        lock_key: &'a str,
        serial: &'a str,
    },
}

/// Who holds a [`DeviceLock`], as recorded by the holder.
struct Holder {
    pid: u32,
    owner: Option<String>,
    /// How the holder addresses the device.
    device: String,
}

impl DeviceLock<'_> {
    fn is_free(&self) -> bool {
        // Invalid device names or unreadable lock dirs are reported by the driver itself.
        match *self {
            Self::Ios { locks_dir, udid } => !matches!(
                acquire_simulator_lock_in_dir(locks_dir, udid),
                Err(IosDriverError::SimulatorBusy { .. })
            ),
            Self::Android {
                locks_dir,
                lock_key,
                ..
            } => !matches!(
                acquire_device_lock_in_dir(locks_dir, lock_key),
                Err(AndroidDriverError::DeviceBusy { .. })
            ),
        }
    }

    fn holder(&self) -> Option<Holder> {
        match *self {
            Self::Ios { locks_dir, udid } => {
                let holder = read_simulator_lock_holder_in_dir(locks_dir, udid)?;
                Some(Holder {
                    pid: holder.pid,
                    owner: holder.owner,
                    device: udid.to_string(),
                })
            }
            Self::Android {
                locks_dir,
                lock_key,
                ..
            } => {
                let holder = read_device_lock_holder_in_dir(locks_dir, lock_key)?;
                Some(Holder {
                    pid: holder.pid,
                    owner: holder.owner,
                    device: holder.device,
                })
            }
        }
    }

    fn name(&self) -> String {
        match self {
            Self::Ios { udid, .. } => format!("iOS simulator {udid}"),
            Self::Android { serial, .. } => format!("Android device {serial}"),
        }
    }

    fn kind(&self) -> &'static str {
        match self {
            Self::Ios { .. } => "simulator",
            Self::Android { .. } => "device",
        }
    }
}

/// Checks `<locks_dir>/<udid>.lock` and, when an idle daemon holds it, asks that daemon to release
/// the device through `release` (given the daemon directory and the recorded holder PID, which
/// `release` must match against the daemon it reaches), then waits for the lock.
///
/// Returns `Ok(())` when the simulator is free (or the check itself cannot run, in which case the
/// driver reports any real problem later), [`DriverFactoryError::Cancelled`] when `cancel` fires,
/// and otherwise `Err` with an actionable message naming who keeps the simulator.
pub async fn preflight_simulator_lock_with<F, Fut>(
    locks_dir: &Path,
    udid: &str,
    cancel: &CancellationToken,
    release: F,
) -> Result<(), DriverFactoryError>
where
    F: FnOnce(PathBuf, u32) -> Fut,
    Fut: Future<Output = ReleaseResult>,
{
    let lock = DeviceLock::Ios { locks_dir, udid };
    preflight(&lock, cancel, |dir, pid, _| release(dir, pid)).await
}

/// Like [`preflight_simulator_lock_with`] for the Android lock `lock_key` of the device `serial`.
/// `release` also gets the serial that the holder uses for the device.
pub async fn preflight_android_lock_with<F, Fut>(
    locks_dir: &Path,
    lock_key: &str,
    serial: &str,
    cancel: &CancellationToken,
    release: F,
) -> Result<(), DriverFactoryError>
where
    F: FnOnce(PathBuf, u32, String) -> Fut,
    Fut: Future<Output = ReleaseResult>,
{
    let lock = DeviceLock::Android {
        locks_dir,
        lock_key,
        serial,
    };
    preflight(&lock, cancel, release).await
}

async fn preflight<F, Fut>(
    lock: &DeviceLock<'_>,
    cancel: &CancellationToken,
    release: F,
) -> Result<(), DriverFactoryError>
where
    F: FnOnce(PathBuf, u32, String) -> Fut,
    Fut: Future<Output = ReleaseResult>,
{
    if lock.is_free() {
        return Ok(());
    }
    let holder = lock.holder();
    let daemon = holder
        .as_ref()
        .filter(|h| h.pid != std::process::id())
        .and_then(|h| {
            let dir = daemon_dir_from_lock_owner(h.owner.as_deref()?)?;
            Some((dir, h.pid, h.device.clone()))
        });
    let holder_pid = holder.map(|h| h.pid);

    let Some((daemon_dir, daemon_pid, device)) = daemon else {
        return Err(busy_error(lock, holder_pid, None));
    };

    let outcome = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(DriverFactoryError::Cancelled),
        outcome = release(daemon_dir.clone(), daemon_pid, device) => outcome,
    };
    match outcome {
        Ok(ReleaseIdleOutcome::Released | ReleaseIdleOutcome::NotPooled) => {
            if wait_for_lock_free(lock, cancel).await? {
                Ok(())
            } else {
                Err(busy_error(
                    lock,
                    holder_pid,
                    Some(DaemonState::DidNotRelease(&daemon_dir)),
                ))
            }
        }
        Ok(ReleaseIdleOutcome::Busy) => Err(busy_error(
            lock,
            holder_pid,
            Some(DaemonState::Leased(&daemon_dir)),
        )),
        Err(ReleaseError::Cancelled) => Err(DriverFactoryError::Cancelled),
        // A different daemon now serves that directory: never ask it to release or tell the user
        // to stop it, since it does not own this device.
        Err(ReleaseError::NotHolder) => Err(DriverFactoryError::Runtime(format!(
            "{} is locked by another Déjà process (pid {daemon_pid}) that is not the daemon now running in its recorded directory; wait for it to finish or use a different {}",
            lock.name(),
            lock.kind()
        ))),
        Err(ReleaseError::Failed(_)) => Err(busy_error(
            lock,
            holder_pid,
            Some(DaemonState::Unreachable(&daemon_dir)),
        )),
    }
}

/// Asks the daemon in `daemon_dir` to release `device`, if it is the process `holder_pid`.
#[cfg(unix)]
async fn release_from_daemon(
    platform: &str,
    device: &str,
    daemon_dir: PathBuf,
    holder_pid: u32,
    cancel: &CancellationToken,
) -> ReleaseResult {
    let paths = crate::daemon::paths::DaemonPaths::from_dir(daemon_dir)
        .map_err(|err| ReleaseError::Failed(err.to_string()))?;
    let client = crate::daemon::client::DaemonClient::connect(&paths)
        .await
        .map_err(|err| ReleaseError::Failed(err.to_string()))?;
    if client.metadata().pid != holder_pid {
        return Err(ReleaseError::NotHolder);
    }
    client
        .release_idle_device(platform, device, cancel)
        .await
        .map_err(|err| match err {
            deja_flow::DriverError::Cancelled => ReleaseError::Cancelled,
            other => ReleaseError::Failed(other.to_string()),
        })
}

/// Non-Unix builds have no daemon; only the holder message applies.
#[cfg(not(unix))]
async fn release_from_daemon(
    _platform: &str,
    _device: &str,
    _daemon_dir: PathBuf,
    _holder_pid: u32,
    _cancel: &CancellationToken,
) -> ReleaseResult {
    Err(ReleaseError::Failed(
        "no daemon support on this platform".to_string(),
    ))
}

/// [`preflight_simulator_lock_with`] in the default simulator locks directory, releasing through
/// the holder daemon's socket.
pub async fn preflight_simulator_lock(
    udid: &str,
    cancel: &CancellationToken,
) -> Result<(), DriverFactoryError> {
    let Ok(locks_dir) = deja_driver_ios::resolve_simulator_locks_dir() else {
        return Ok(());
    };
    preflight_simulator_lock_with(&locks_dir, udid, cancel, |daemon_dir, pid| {
        release_from_daemon("ios", udid, daemon_dir, pid, cancel)
    })
    .await
}

/// [`preflight_android_lock_with`], releasing through the holder daemon's socket.
async fn preflight_android_lock(
    locks_dir: &Path,
    lock_key: &str,
    serial: &str,
    cancel: &CancellationToken,
) -> Result<(), DriverFactoryError> {
    preflight_android_lock_with(
        locks_dir,
        lock_key,
        serial,
        cancel,
        |daemon_dir, pid, device| async move {
            release_from_daemon("android", &device, daemon_dir, pid, cancel).await
        },
    )
    .await
}

/// Locks directory and lock key of a device.
type AndroidLockId = (PathBuf, String);

/// The devices of all [`AndroidLease`]s in this process, with the variables that its own drivers need.
static ANDROID_LEASES: Mutex<BTreeMap<AndroidLockId, BTreeMap<String, String>>> =
    Mutex::new(BTreeMap::new());

fn android_leases() -> MutexGuard<'static, BTreeMap<AndroidLockId, BTreeMap<String, String>>> {
    ANDROID_LEASES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

/// Keeps the lock of an Android device for longer than one driver has it, so that no other run gets the
/// device before its settings are restored. Drivers of this process still work: see [`android_driver_env`].
#[derive(Debug)]
pub struct AndroidLease {
    id: AndroidLockId,
    /// Released last.
    _lock: DeviceLockGuard,
}

impl Drop for AndroidLease {
    fn drop(&mut self) {
        android_leases().remove(&self.id);
    }
}

fn android_lock_error(err: AndroidDriverError) -> DriverFactoryError {
    match err {
        AndroidDriverError::Cancelled => DriverFactoryError::Cancelled,
        other => DriverFactoryError::Runtime(other.to_string()),
    }
}

/// Takes the device `serial` for this process, also from an idle daemon. Never waits for another run.
pub async fn lease_android_device(
    serial: &str,
    env: &BTreeMap<String, String>,
    cancel: &CancellationToken,
) -> Result<AndroidLease, DriverFactoryError> {
    let locks_dir = resolve_device_locks_dir(env).map_err(android_lock_error)?;
    let lock_key = resolve_device_lock_key(serial, env, cancel)
        .await
        .map_err(android_lock_error)?;
    preflight_android_lock(&locks_dir, &lock_key, serial, cancel).await?;
    let lock = acquire_device_lock_in_dir(&locks_dir, &lock_key).map_err(|err| match err {
        // Another run was faster.
        AndroidDriverError::DeviceBusy { .. } => {
            let lock = DeviceLock::Android {
                locks_dir: &locks_dir,
                lock_key: &lock_key,
                serial,
            };
            busy_error(&lock, lock.holder().map(|holder| holder.pid), None)
        }
        other => android_lock_error(other),
    })?;
    lock.record_holder(&server_scoped_serial(serial, env));
    let own_env = leased_driver_env(&locks_dir, env)?;
    let id = (locks_dir, lock_key);
    android_leases().insert(id.clone(), own_env);
    Ok(AndroidLease { id, _lock: lock })
}

/// A driver always locks its device itself, in `$HOME/.deja/locks/android`. With a lease it would lock out
/// itself, so it gets a home directory of its own, and everything else it finds through `HOME` by name.
fn leased_driver_env(
    locks_dir: &Path,
    env: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, DriverFactoryError> {
    let home = locks_dir.join("leased");
    std::fs::create_dir_all(&home).map_err(|err| {
        DriverFactoryError::Runtime(format!("cannot create {}: {err}", home.display()))
    })?;
    #[cfg(unix)]
    if let Some(real_home) = env
        .get("HOME")
        .filter(|home| !home.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
    {
        // The keys of `adb`, its password for the console of emulators (`setLocation`), and the usual places
        // of the Android SDK.
        for name in [
            ".android",
            ".emulator_console_auth_token",
            "Library",
            "Android",
        ] {
            if let Ok(target) = std::path::absolute(real_home.join(name))
                && target.exists()
            {
                // An earlier run may have made the link.
                let _ = std::os::unix::fs::symlink(target, home.join(name));
            }
        }
    }
    let deja_home = resolve_deja_home(None, env).map_err(android_lock_error)?;
    let adb = discover_adb(env).map_err(android_lock_error)?;
    [("HOME", home), ("DEJA_HOME", deja_home), ("DEJA_ADB", adb)]
        .into_iter()
        .map(|(name, path)| match path.to_str() {
            Some(path) => Ok((name.to_string(), path.to_string())),
            None => Err(DriverFactoryError::Runtime(format!(
                "not a UTF-8 path: {}",
                path.display()
            ))),
        })
        .collect()
}

/// The environment for a driver of the device `serial`, once the device is free for it: this process has
/// an [`AndroidLease`], or nobody holds the device, or an idle daemon gave it up.
pub async fn android_driver_env(
    serial: &str,
    env: &BTreeMap<String, String>,
    cancel: &CancellationToken,
) -> Result<BTreeMap<String, String>, DriverFactoryError> {
    let mut env = env.clone();
    let Ok(locks_dir) = resolve_device_locks_dir(&env) else {
        return Ok(env);
    };
    let lock_key = match resolve_device_lock_key(serial, &env, cancel).await {
        Ok(key) => key,
        Err(AndroidDriverError::Cancelled) => return Err(DriverFactoryError::Cancelled),
        // The driver reports it.
        Err(_) => return Ok(env),
    };
    let id = (locks_dir, lock_key);
    let leased = android_leases().get(&id).cloned();
    match leased {
        Some(own_env) => env.extend(own_env),
        None => preflight_android_lock(&id.0, &id.1, serial, cancel).await?,
    }
    Ok(env)
}

async fn wait_for_lock_free(
    lock: &DeviceLock<'_>,
    cancel: &CancellationToken,
) -> Result<bool, DriverFactoryError> {
    let deadline = tokio::time::Instant::now() + LOCK_FREE_WAIT;
    loop {
        if lock.is_free() {
            return Ok(true);
        }
        if tokio::time::Instant::now() >= deadline {
            return Ok(false);
        }
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(DriverFactoryError::Cancelled),
            _ = tokio::time::sleep(LOCK_FREE_POLL) => {}
        }
    }
}

enum DaemonState<'a> {
    Leased(&'a Path),
    DidNotRelease(&'a Path),
    Unreachable(&'a Path),
}

fn busy_error(
    lock: &DeviceLock<'_>,
    holder_pid: Option<u32>,
    daemon: Option<DaemonState<'_>>,
) -> DriverFactoryError {
    let name = lock.name();
    let pid = holder_pid.map_or_else(|| "unknown".to_string(), |pid| pid.to_string());
    let quoted = |dir: &Path| posix_single_quote(&dir.to_string_lossy());
    let msg = match daemon {
        Some(DaemonState::Leased(dir)) => format!(
            "{name} is in use by a run in the Déjà daemon (pid {pid}, DEJA_DAEMON_DIR={}); wait for that run to finish, or stop the daemon with `DEJA_DAEMON_DIR={} deja daemon stop`",
            dir.display(),
            quoted(dir)
        ),
        Some(DaemonState::DidNotRelease(dir) | DaemonState::Unreachable(dir)) => format!(
            "{name} is held by a Déjà daemon (pid {pid}, DEJA_DAEMON_DIR={}) that did not release it; run `DEJA_DAEMON_DIR={} deja daemon stop`",
            dir.display(),
            quoted(dir)
        ),
        None if holder_pid.is_some() => format!(
            "{name} is in use by another Déjà process (pid {pid}); wait for it to finish or use a different {}",
            lock.kind()
        ),
        None => format!(
            "{name} is locked by another Déjà session; if a Déjà daemon is running, `deja daemon stop` releases it"
        ),
    };
    DriverFactoryError::Runtime(msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use deja_driver_ios::SimulatorLockHolder;
    use std::time::{SystemTime, UNIX_EPOCH};

    const UDID: &str = "BA555783-AC7E-46E3-B749-34F9499B2C2B";

    fn temp_locks_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("deja-simlock-{tag}-{}-{nanos}", std::process::id()))
    }

    /// Holds the lock in this process but records a foreign holder, as another process would.
    fn hold_as(dir: &Path, pid: u32, owner: Option<&str>) -> deja_driver_ios::SimulatorLockGuard {
        let guard = acquire_simulator_lock_in_dir(dir, UDID).unwrap();
        let record = SimulatorLockHolder {
            pid,
            owner: owner.map(str::to_string),
        };
        std::fs::write(guard.lock_path(), serde_json::to_vec(&record).unwrap()).unwrap();
        guard
    }

    fn message(err: DriverFactoryError) -> String {
        match err {
            DriverFactoryError::Runtime(msg) => msg,
            other => panic!("expected Runtime, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn free_simulator_passes_without_asking_any_daemon() {
        let dir = temp_locks_dir("free");
        preflight_simulator_lock_with(&dir, UDID, &CancellationToken::new(), |_, _| async {
            panic!("must not contact a daemon when the lock is free")
        })
        .await
        .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn idle_daemon_holder_is_asked_to_release_and_the_run_proceeds() {
        let dir = temp_locks_dir("idle");
        let guard = Mutex::new(Some(hold_as(&dir, 1, Some("deja-daemon:/tmp/dj-daemon"))));
        let asked = Mutex::new(None);
        preflight_simulator_lock_with(&dir, UDID, &CancellationToken::new(), |daemon_dir, _| {
            *asked.lock().unwrap() = Some(daemon_dir);
            // The daemon shuts its idle driver down, which frees the simulator lock.
            guard.lock().unwrap().take();
            async { Ok(ReleaseIdleOutcome::Released) }
        })
        .await
        .unwrap();
        assert_eq!(
            asked.lock().unwrap().as_deref(),
            Some(Path::new("/tmp/dj-daemon"))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A phone connected over Wi-Fi here, which an idle daemon uses over USB.
    #[tokio::test]
    async fn idle_daemon_is_asked_to_release_an_android_device_by_its_own_serial() {
        let dir = temp_locks_dir("android");
        let hold = || {
            let guard = acquire_device_lock_in_dir(&dir, "hw-R5CT123").unwrap();
            guard.record_holder("R5CT123");
            let mut record = read_device_lock_holder_in_dir(&dir, "hw-R5CT123").unwrap();
            (record.pid, record.owner) = (4242, Some("deja-daemon:/tmp/dj-daemon".to_string()));
            std::fs::write(guard.lock_path(), serde_json::to_vec(&record).unwrap()).unwrap();
            guard
        };
        let serial = "10.0.0.5:5555";
        let cancel = CancellationToken::new();

        let guard = hold();
        preflight_android_lock_with(
            &dir,
            "hw-R5CT123",
            serial,
            &cancel,
            |daemon, pid, device| {
                assert_eq!(daemon, Path::new("/tmp/dj-daemon"));
                assert_eq!((pid, device.as_str()), (4242, "R5CT123"));
                drop(guard);
                async { Ok(ReleaseIdleOutcome::Released) }
            },
        )
        .await
        .unwrap();

        let _guard = hold();
        let busy =
            preflight_android_lock_with(&dir, "hw-R5CT123", serial, &cancel, |_, _, _| async {
                Ok(ReleaseIdleOutcome::Busy)
            });
        let msg = message(busy.await.unwrap_err());
        assert!(
            msg.starts_with("Android device 10.0.0.5:5555 is in use by a run in the Déjà daemon"),
            "{msg}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn leased_daemon_holder_yields_wait_or_stop_guidance() {
        let dir = temp_locks_dir("leased");
        let _guard = hold_as(&dir, 4242, Some("deja-daemon:/tmp/dj-daemon"));
        let err =
            preflight_simulator_lock_with(&dir, UDID, &CancellationToken::new(), |_, _| async {
                Ok(ReleaseIdleOutcome::Busy)
            })
            .await
            .unwrap_err();
        let msg = message(err);
        assert!(
            msg.contains("in use by a run in the Déjà daemon (pid 4242"),
            "{msg}"
        );
        assert!(
            msg.contains("DEJA_DAEMON_DIR=/tmp/dj-daemon deja daemon stop"),
            "{msg}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn unreachable_daemon_holder_yields_stop_guidance() {
        let dir = temp_locks_dir("unreach");
        let _guard = hold_as(&dir, 4242, Some("deja-daemon:/tmp/dj-daemon"));
        let err =
            preflight_simulator_lock_with(&dir, UDID, &CancellationToken::new(), |_, _| async {
                Err(ReleaseError::Failed("connection refused".to_string()))
            })
            .await
            .unwrap_err();
        assert!(message(err).contains("that did not release it"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn non_daemon_and_unknown_holders_are_named_without_contacting_a_daemon() {
        let dir = temp_locks_dir("cli");
        let guard = hold_as(&dir, 777, None);
        let err =
            preflight_simulator_lock_with(&dir, UDID, &CancellationToken::new(), |_, _| async {
                panic!("a non-daemon holder must not be asked to release")
            })
            .await
            .unwrap_err();
        assert!(message(err).contains("another Déjà process (pid 777)"));

        std::fs::write(guard.lock_path(), b"not a record").unwrap();
        let err =
            preflight_simulator_lock_with(&dir, UDID, &CancellationToken::new(), |_, _| async {
                panic!("an unknown holder must not be asked to release")
            })
            .await
            .unwrap_err();
        assert!(message(err).contains("`deja daemon stop` releases it"));
        drop(guard);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn cancellation_during_release_is_reported_as_cancelled() {
        let dir = temp_locks_dir("cancel");
        let _guard = hold_as(&dir, 4242, Some("deja-daemon:/tmp/dj daemon"));
        let cancel = CancellationToken::new();
        let c2 = cancel.clone();
        let err = preflight_simulator_lock_with(&dir, UDID, &cancel, |_, _| async move {
            c2.cancel();
            std::future::pending::<ReleaseResult>().await
        })
        .await
        .unwrap_err();
        assert!(matches!(err, DriverFactoryError::Cancelled), "{err:?}");

        let err =
            preflight_simulator_lock_with(&dir, UDID, &CancellationToken::new(), |_, _| async {
                Err(ReleaseError::Cancelled)
            })
            .await
            .unwrap_err();
        assert!(matches!(err, DriverFactoryError::Cancelled), "{err:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn stop_guidance_shell_quotes_the_daemon_dir() {
        let dir = temp_locks_dir("quote");
        let _guard = hold_as(&dir, 4242, Some("deja-daemon:/tmp/dj daemon"));
        let err =
            preflight_simulator_lock_with(&dir, UDID, &CancellationToken::new(), |_, _| async {
                Ok(ReleaseIdleOutcome::Busy)
            })
            .await
            .unwrap_err();
        assert!(message(err).contains("DEJA_DAEMON_DIR='/tmp/dj daemon' deja daemon stop"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn replacement_daemon_is_treated_as_an_unknown_holder() {
        let dir = temp_locks_dir("replaced");
        let _guard = hold_as(&dir, 4242, Some("deja-daemon:/tmp/dj-daemon"));
        let seen_pid = Mutex::new(0);
        let err = preflight_simulator_lock_with(
            &dir,
            UDID,
            &CancellationToken::new(),
            |_, holder_pid| {
                *seen_pid.lock().unwrap() = holder_pid;
                async { Err(ReleaseError::NotHolder) }
            },
        )
        .await
        .unwrap_err();
        assert_eq!(*seen_pid.lock().unwrap(), 4242);
        let msg = message(err);
        assert!(!msg.contains("DEJA_DAEMON_DIR="), "{msg}");
        assert!(
            !msg.contains("daemon stop"),
            "no stop advice for a daemon known not to hold the simulator: {msg}"
        );
        assert!(msg.contains("pid 4242"), "{msg}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
