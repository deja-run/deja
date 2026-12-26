//! Lets an Android device reach the network proxy on this computer, and undoes that at the end.
//!
//! `adb reverse` makes the port of the proxy available as `127.0.0.1` on the device. On request, the
//! device-wide HTTP proxy also points there. That setting outlives a killed command and would leave the
//! device without a network, so the old value is first written to a setting of its own on the device. The
//! next run finds it there and restores it.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use deja_driver_android::shell_quote;

use crate::driver_factory::ProxyGuard;

const ADB_TIMEOUT: Duration = Duration::from_secs(10);
const PROXY_SETTING: &str = "http_proxy";
const BACKUP_SETTING: &str = "deja_http_proxy_backup";
/// In [`BACKUP_SETTING`]: there was no proxy.
const NO_PROXY: &str = "none";
/// Turns the proxy off. Android ignores it when the setting is only deleted, and keeps the old proxy.
const CLEARED_PROXY: &str = ":0";
/// Where Android keeps the proxy that is really in use. It follows [`PROXY_SETTING`] a moment later.
const EFFECTIVE_PORT_SETTING: &str = "global_http_proxy_port";
/// A device that has just started needs some seconds.
const APPLY_TIMEOUT: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 10 });
const CLEAR_TIMEOUT: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 3 });

/// One device as `adb` sees it. Everything blocks, so that a destructor can use it.
#[derive(Debug, Clone)]
pub struct AdbDevice {
    pub adb: PathBuf,
    pub env: BTreeMap<String, String>,
    pub serial: String,
}

impl AdbDevice {
    pub(crate) fn run(&self, args: &[&str]) -> Result<String, String> {
        let shown = format!("`adb {}`", args.join(" "));
        let mut command = Command::new(&self.adb);
        command
            .args(["-s", &self.serial])
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for name in ["PATH", "HOME", "ANDROID_HOME", "ANDROID_SDK_ROOT"] {
            if let Some(value) = self.env.get(name) {
                command.env(name, value);
            }
        }
        // As in the driver: these select the ADB server, so both have to use the same ones.
        for name in [
            "ADB_SERVER_SOCKET",
            "ANDROID_ADB_SERVER_ADDRESS",
            "ANDROID_ADB_SERVER_PORT",
        ] {
            match self.env.get(name) {
                Some(value) => command.env(name, value),
                None => command.env_remove(name),
            };
        }
        let mut child = command
            .spawn()
            .map_err(|err| format!("{shown} did not start: {err}"))?;
        let deadline = Instant::now() + ADB_TIMEOUT;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("{shown} did not finish"));
                }
            }
        };
        // These commands print a line at most, which always fits into the pipe.
        let read = |stream: Option<&mut dyn Read>| {
            let mut text = String::new();
            if let Some(stream) = stream {
                let _ = stream.take(4096).read_to_string(&mut text);
            }
            text.trim().to_string()
        };
        let stdout = read(child.stdout.as_mut().map(|out| out as &mut dyn Read));
        if status.success() {
            return Ok(stdout);
        }
        let stderr = read(child.stderr.as_mut().map(|err| err as &mut dyn Read));
        Err(format!("{shown} failed: {stderr}"))
    }

    fn setting(&self, name: &str) -> Result<Option<String>, String> {
        let value = self.run(&["shell", "settings", "get", "global", name])?;
        Ok(Some(value).filter(|value| !value.is_empty() && value != "null"))
    }

    fn put_setting(&self, name: &str, value: &str) -> Result<(), String> {
        let value = shell_quote(value);
        self.run(&["shell", "settings", "put", "global", name, &value])
            .map(drop)
    }

    /// Whether the port of the proxy in use becomes one that `is_expected` before the `timeout`. Without a
    /// proxy it is `0` or empty.
    fn waits_for_port(
        &self,
        timeout: Duration,
        is_expected: impl Fn(&str) -> bool,
    ) -> Result<bool, String> {
        let deadline = Instant::now() + timeout;
        loop {
            let port = self.setting(EFFECTIVE_PORT_SETTING)?.unwrap_or_default();
            if is_expected(&port) {
                return Ok(true);
            }
            if Instant::now() >= deadline {
                return Ok(false);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn delete_setting(&self, name: &str) -> Result<(), String> {
        self.run(&["shell", "settings", "delete", "global", name])
            .map(drop)
    }
}

/// Why [`AndroidProxy::attach`] changed nothing.
#[derive(Debug, thiserror::Error)]
pub enum AttachError {
    /// The device already sends this port somewhere else. Another port can work.
    #[error("{0}")]
    PortInUse(String),
    #[error("{0}")]
    Failed(String),
}

impl From<String> for AttachError {
    fn from(message: String) -> Self {
        Self::Failed(message)
    }
}

/// What was changed on a device. Dropping it undoes the changes that are left.
#[derive(Debug)]
pub struct AndroidProxy {
    device: AdbDevice,
    port: u16,
    is_reversed: bool,
    changed_system_proxy: bool,
    /// Whether Android was seen to use the changed setting.
    is_effective: bool,
}

impl AndroidProxy {
    /// Makes the proxy on `port` reachable, and with `system_proxy` also the default for all apps. An
    /// error leaves the device as it was.
    pub fn attach(device: AdbDevice, port: u16, system_proxy: bool) -> Result<Self, AttachError> {
        let address = format!("tcp:{port}");
        // A mapping that is already there belongs to another program, and must also not be removed.
        device
            .run(&["reverse", "--no-rebind", &address, &address])
            .map_err(|err| {
                if err.contains("cannot rebind") {
                    let serial = &device.serial;
                    AttachError::PortInUse(format!(
                        "port {port} on {serial} is already in use by another `adb reverse` ({err})"
                    ))
                } else {
                    AttachError::Failed(err)
                }
            })?;
        // From here on, an error undoes what was done.
        let mut attached = Self {
            device,
            port,
            is_reversed: true,
            changed_system_proxy: false,
            is_effective: false,
        };
        if system_proxy {
            let device = &attached.device;
            // A backup that is still there is from a run that was killed. The current value is then only
            // the address of its proxy.
            if device.setting(BACKUP_SETTING)?.is_none() {
                let current = device
                    .setting(PROXY_SETTING)?
                    .filter(|value| value != CLEARED_PROXY);
                device.put_setting(BACKUP_SETTING, current.as_deref().unwrap_or(NO_PROXY))?;
            }
            attached.changed_system_proxy = true;
            let proxy = format!("127.0.0.1:{port}");
            attached.device.put_setting(PROXY_SETTING, &proxy)?;
            // The app would otherwise send its requests past the proxy, to real servers.
            let wanted = port.to_string();
            attached.is_effective = attached
                .device
                .waits_for_port(APPLY_TIMEOUT, |now| now == wanted)?;
            if !attached.is_effective {
                return Err(format!(
                    "{} did not start to use the HTTP proxy setting within {} s",
                    attached.device.serial,
                    APPLY_TIMEOUT.as_secs()
                )
                .into());
            }
        }
        Ok(attached)
    }

    fn restore_system_proxy(&self) -> Result<(), String> {
        let device = &self.device;
        match device.setting(BACKUP_SETTING)? {
            Some(previous) if previous != NO_PROXY => {
                device.put_setting(PROXY_SETTING, &previous)?;
            }
            _ => {
                device.put_setting(PROXY_SETTING, CLEARED_PROXY)?;
                // Android reads the setting a moment after each change. If it had not come to this value,
                // it would see no setting at all, and keep the proxy of this run. In doubt, the value
                // stays, which also means that there is no proxy.
                let is_cleared = |port: &str| matches!(port, "" | "0");
                if self.is_effective && device.waits_for_port(CLEAR_TIMEOUT, is_cleared)? {
                    device.delete_setting(PROXY_SETTING)?;
                }
            }
        }
        device.delete_setting(BACKUP_SETTING)
    }
}

impl ProxyGuard for AndroidProxy {
    fn detach(&mut self) -> Result<(), String> {
        let mut result = Ok(());
        if self.changed_system_proxy {
            result = self.restore_system_proxy().map_err(|err| {
                format!(
                    "the HTTP proxy of {0} was not restored: {err}. Run `adb -s {0} shell settings put global {PROXY_SETTING} {CLEARED_PROXY}`, or another run with `--auto-proxy`",
                    self.device.serial
                )
            });
            // Otherwise the destructor tries once more.
            self.changed_system_proxy = result.is_err();
        }
        if self.is_reversed {
            // It is gone anyway once the device is disconnected.
            let _ = self
                .device
                .run(&["reverse", "--remove", &format!("tcp:{}", self.port)]);
            self.is_reversed = false;
        }
        result
    }
}

impl Drop for AndroidProxy {
    fn drop(&mut self) {
        let _ = self.detach();
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::net_ca::TempCaDir as TempDir;
    use std::fs;
    use std::path::Path;

    /// An `adb` that keeps settings as files and logs its other commands. It fails to put a setting that
    /// has a file `<name>.fail`. The proxy in use follows its setting, unless there is a file `slow`. A file
    /// `tcp:<port>` is a mapping of another program.
    fn fake_device(root: &Path) -> AdbDevice {
        let adb = root.join("adb");
        let script = format!(
            r#"#!/bin/sh
cd "{}" || exit 9
[ "$1 $2" = "-s emulator-5554" ] || exit 8
shift 2
case "$*" in
  "shell settings get global "*) if [ -f "$5" ]; then /bin/cat "$5"; else echo null; fi ;;
  "shell settings put global "*)
    if [ -f "$5.fail" ]; then echo "no permission" >&2; exit 1; fi
    eval "value=$6"; printf %s "$value" > "$5"; echo "put $5 $value" >> log
    if [ "$5" = http_proxy ] && [ ! -f slow ]; then echo "${{value##*:}}" > global_http_proxy_port; fi ;;
  "shell settings delete global "*) /bin/rm -f "$5"; echo "delete $5" >> log ;;
  "reverse --no-rebind "*)
    if [ -f "$3" ]; then echo "adb: error: cannot rebind existing socket" >&2; exit 1; fi
    echo "$*" >> log ;;
  *) echo "$*" >> log ;;
esac
"#,
            root.display()
        );
        fs::write(&adb, script).unwrap();
        crate::test_executable::make_executable(&adb);
        AdbDevice {
            adb,
            env: BTreeMap::new(),
            serial: "emulator-5554".to_string(),
        }
    }

    fn read(root: &Path, name: &str) -> Option<String> {
        fs::read_to_string(root.join(name)).ok()
    }

    #[test]
    fn a_port_is_opened_and_closed_without_touching_settings() {
        let root = TempDir::new("android-reverse");
        let device = fake_device(&root.0);
        let mut proxy = AndroidProxy::attach(device.clone(), 4567, false).unwrap();
        proxy.detach().unwrap();
        drop(proxy);
        let expected = "reverse --no-rebind tcp:4567 tcp:4567\nreverse --remove tcp:4567\n";
        assert_eq!(read(&root.0, "log").unwrap(), expected);

        // Dropping it is enough.
        drop(AndroidProxy::attach(device, 4567, false).unwrap());
        assert_eq!(read(&root.0, "log").unwrap(), expected.repeat(2));
    }

    #[test]
    fn the_system_proxy_goes_back_to_what_it_was() {
        for previous in [None, Some(":0"), Some("proxy.example.com:8080")] {
            let root = TempDir::new("android-restore");
            let device = fake_device(&root.0);
            if let Some(previous) = previous {
                fs::write(root.0.join(PROXY_SETTING), previous).unwrap();
            }
            let proxy = AndroidProxy::attach(device, 4567, true).unwrap();
            assert_eq!(read(&root.0, PROXY_SETTING).unwrap(), "127.0.0.1:4567");
            drop(proxy);
            let expected = previous.filter(|value| *value != CLEARED_PROXY);
            assert_eq!(read(&root.0, PROXY_SETTING).as_deref(), expected);
            assert_eq!(read(&root.0, BACKUP_SETTING), None);
            let log = read(&root.0, "log").unwrap();
            let cleared = log.contains("put http_proxy :0\ndelete http_proxy\n");
            assert_eq!(cleared, expected.is_none(), "{log}");
            let port = read(&root.0, EFFECTIVE_PORT_SETTING).unwrap();
            assert_eq!(port.trim(), expected.map_or("0", |_| "8080"));
        }
    }

    #[test]
    fn a_setting_that_android_has_not_read_yet_is_not_deleted() {
        let root = TempDir::new("android-slow");
        let mut proxy = AndroidProxy::attach(fake_device(&root.0), 4567, true).unwrap();
        fs::write(root.0.join("slow"), "").unwrap();
        proxy.detach().unwrap();
        assert_eq!(read(&root.0, PROXY_SETTING).unwrap(), CLEARED_PROXY);
        assert_eq!(read(&root.0, BACKUP_SETTING), None);
    }

    #[test]
    fn a_proxy_that_android_never_uses_is_an_error_and_undone() {
        for previous in [None, Some("proxy.example.com:8080")] {
            let root = TempDir::new("android-ignored");
            let device = fake_device(&root.0);
            fs::write(root.0.join("slow"), "").unwrap();
            if let Some(previous) = previous {
                fs::write(root.0.join(PROXY_SETTING), previous).unwrap();
            }
            let err = AndroidProxy::attach(device, 4567, true).unwrap_err();
            assert!(err.to_string().contains("did not start to use"), "{err}");
            let now = read(&root.0, PROXY_SETTING).unwrap();
            assert_eq!(now, previous.unwrap_or(CLEARED_PROXY));
            assert_eq!(read(&root.0, BACKUP_SETTING), None);
            let log = read(&root.0, "log").unwrap();
            assert!(log.ends_with("reverse --remove tcp:4567\n"), "{log}");
        }
    }

    #[test]
    fn a_port_of_another_program_is_left_alone() {
        let root = TempDir::new("android-rebind");
        let device = fake_device(&root.0);
        fs::write(root.0.join("tcp:4567"), "").unwrap();
        let err = AndroidProxy::attach(device, 4567, true).unwrap_err();
        assert!(matches!(err, AttachError::PortInUse(_)), "{err:?}");
        assert!(
            err.to_string().contains("already in use by another"),
            "{err}"
        );
        // Neither the mapping nor a setting was touched.
        assert_eq!(read(&root.0, "log"), None);
    }

    #[test]
    fn a_killed_run_is_cleaned_up_by_the_next_one() {
        let root = TempDir::new("android-killed");
        let device = fake_device(&root.0);
        fs::write(root.0.join(PROXY_SETTING), "proxy.example.com:8080").unwrap();
        std::mem::forget(AndroidProxy::attach(device.clone(), 4567, true).unwrap());
        assert_eq!(read(&root.0, PROXY_SETTING).unwrap(), "127.0.0.1:4567");
        drop(AndroidProxy::attach(device, 4568, true).unwrap());
        assert_eq!(
            read(&root.0, PROXY_SETTING).unwrap(),
            "proxy.example.com:8080"
        );
        assert_eq!(read(&root.0, BACKUP_SETTING), None);
    }

    #[test]
    fn failures_are_undone_or_reported() {
        let root = TempDir::new("android-failure");
        let device = fake_device(&root.0);
        let fail = root.0.join("http_proxy.fail");
        fs::write(&fail, "").unwrap();
        let err = AndroidProxy::attach(device.clone(), 4567, true).unwrap_err();
        assert!(
            matches!(&err, AttachError::Failed(why) if why.contains("no permission")),
            "{err}"
        );
        let log = read(&root.0, "log").unwrap();
        assert!(log.ends_with("reverse --remove tcp:4567\n"), "{log}");

        fs::remove_file(&fail).unwrap();
        let mut proxy = AndroidProxy::attach(device, 4567, true).unwrap();
        fs::write(&fail, "").unwrap();
        let err = proxy.detach().unwrap_err();
        assert!(err.contains("was not restored"), "{err}");
        fs::remove_file(&fail).unwrap();
        drop(proxy);
        assert_eq!(read(&root.0, PROXY_SETTING), None);
    }
}
