//! Device settings that a flow changes: rotation, airplane mode and test locations. They are put back
//! when the session ends, and set again if the session has to be restarted in the middle of a run.

use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use deja_flow::{DeviceOrientation, GeoPoint};
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::adb::Adb;
use crate::error::{AndroidDriverError, Result};

const RESTORE_TIMEOUT: Duration = Duration::from_secs(2);
/// An app that does not support the orientation never turns, so this must not fail the step.
const ROTATION_WAIT: Duration = Duration::from_secs(2);
const ROTATION_POLL: Duration = Duration::from_millis(100);

const AIRPLANE_MODE: &str = "airplane_mode_on";
const TEST_PROVIDERS: [&str; 2] = ["gps", "network"];

/// How to put one setting back.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Undo {
    key: &'static str,
    command: String,
}

/// What the flow asked for last.
#[derive(Debug, Default, Clone, Copy)]
struct Wanted {
    orientation: Option<DeviceOrientation>,
    airplane_mode: Option<bool>,
    /// Only for test providers. An emulator keeps the location that its console was given.
    test_location: Option<GeoPoint>,
}

#[derive(Debug, Default)]
struct Inner {
    undo: Vec<Undo>,
    wanted: Wanted,
    has_test_providers: bool,
}

#[derive(Debug, Default)]
pub(crate) struct DeviceState {
    inner: Mutex<Inner>,
}

impl DeviceState {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(crate) fn needs_restore(&self) -> bool {
        !self.lock().undo.is_empty()
    }

    fn is_remembered(&self, key: &str) -> bool {
        self.lock().undo.iter().any(|undo| undo.key == key)
    }

    /// Keeps the first command for each `key`, because later ones no longer know the original value.
    fn remember(&self, key: &'static str, command: String) {
        let mut inner = self.lock();
        if !inner.undo.iter().any(|undo| undo.key == key) {
            inner.undo.push(Undo { key, command });
        }
    }

    fn forget(&self, key: &str) {
        self.lock().undo.retain(|undo| undo.key != key);
    }

    /// Runs the undo commands, the latest first. One that fails is tried again the next time.
    pub(crate) async fn restore(&self, adb: &Adb, serial: &str) {
        let adb = adb.clone().with_timeouts(RESTORE_TIMEOUT, RESTORE_TIMEOUT);
        let cancel = CancellationToken::new();
        let undo = self.lock().undo.clone();
        for Undo { key, command } in undo.iter().rev() {
            match adb.shell(serial, &[command], &cancel).await {
                Ok(_) => self.forget(key),
                Err(err) => {
                    debug!(serial, setting = key, error = %err, "could not restore a device setting");
                    // The device is gone or hangs, so the rest would only take as long.
                    if matches!(err, AndroidDriverError::Timeout(_)) {
                        break;
                    }
                }
            }
        }
        self.lock().has_test_providers = false;
    }

    /// [`Self::restore`] for `Drop`.
    pub(crate) fn restore_blocking(&self, adb: &Adb, serial: &str) {
        let undo = self.lock().undo.clone();
        for Undo { key, command } in undo.iter().rev() {
            match adb.shell_blocking(serial, command) {
                Some(true) => self.forget(key),
                Some(false) => {}
                None => break,
            }
        }
    }

    /// The run is over, so a later session must not set anything again.
    pub(crate) fn forget_wanted(&self) {
        self.lock().wanted = Wanted::default();
    }

    /// Sets again what [`Self::restore`] put back when the last session broke.
    pub(crate) async fn reapply(
        &self,
        adb: &Adb,
        serial: &str,
        cancel: &CancellationToken,
    ) -> Result<()> {
        let wanted = self.lock().wanted;
        if let Some(orientation) = wanted.orientation {
            self.set_orientation(adb, serial, orientation, cancel)
                .await?;
        }
        if wanted.airplane_mode.is_some() {
            self.set_airplane_mode(adb, serial, wanted.airplane_mode, cancel)
                .await?;
        }
        if let Some(point) = wanted.test_location {
            self.set_test_location(adb, serial, point, cancel).await?;
        }
        Ok(())
    }

    pub(crate) async fn set_orientation(
        &self,
        adb: &Adb,
        serial: &str,
        orientation: DeviceOrientation,
        cancel: &CancellationToken,
    ) -> Result<()> {
        for key in ["accelerometer_rotation", "user_rotation"] {
            if self.is_remembered(key) {
                continue;
            }
            let value = adb
                .shell(serial, &["settings", "get", "system", key], cancel)
                .await?;
            let value = value.trim();
            let is_number = !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit());
            let command = if is_number {
                format!("settings put system {key} {value}")
            } else {
                format!("settings delete system {key}")
            };
            self.remember(key, command);
        }
        let rotation = match orientation {
            DeviceOrientation::Portrait => "0",
            DeviceOrientation::LandscapeLeft => "1",
            DeviceOrientation::UpsideDown => "2",
            DeviceOrientation::LandscapeRight => "3",
        };
        for (key, value) in [("accelerometer_rotation", "0"), ("user_rotation", rotation)] {
            adb.shell(serial, &["settings", "put", "system", key, value], cancel)
                .await?;
        }
        self.lock().wanted.orientation = Some(orientation);

        let deadline = tokio::time::Instant::now() + ROTATION_WAIT;
        while tokio::time::Instant::now() < deadline {
            let displays = adb
                .shell(serial, &["dumpsys", "window", "displays"], cancel)
                .await?;
            // Old Android versions do not say how the screen is turned.
            if parse_display_rotation(&displays).is_none_or(|current| current == rotation) {
                break;
            }
            tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(AndroidDriverError::Cancelled),
                () = tokio::time::sleep(ROTATION_POLL) => {}
            }
        }
        Ok(())
    }

    /// `None` switches to the other state.
    pub(crate) async fn set_airplane_mode(
        &self,
        adb: &Adb,
        serial: &str,
        enabled: Option<bool>,
        cancel: &CancellationToken,
    ) -> Result<()> {
        let before = airplane_mode(adb, serial, cancel).await?;
        let target = enabled.unwrap_or(!before);
        if target != before {
            let command = |on| {
                let verb = if on { "enable" } else { "disable" };
                format!("cmd connectivity airplane-mode {verb}")
            };
            let is_first_change = !self.is_remembered(AIRPLANE_MODE);
            self.remember(AIRPLANE_MODE, command(before));
            // Before Android 11 there is no such command, and some versions still report success.
            if let Err(err @ (AndroidDriverError::Cancelled | AndroidDriverError::Timeout(_))) =
                adb.shell(serial, &[&command(target)], cancel).await
            {
                return Err(err);
            }
            if airplane_mode(adb, serial, cancel).await? != target {
                if is_first_change {
                    self.forget(AIRPLANE_MODE);
                    self.remember(AIRPLANE_MODE, airplane_mode_broadcast(before));
                }
                let sent = adb
                    .shell(serial, &[&airplane_mode_broadcast(target)], cancel)
                    .await;
                match sent {
                    Err(err @ (AndroidDriverError::Cancelled | AndroidDriverError::Timeout(_))) => {
                        return Err(err);
                    }
                    Ok(out) if out.contains("Broadcast completed") => {}
                    // The setting alone does not switch the radios off, so it must not stay.
                    Ok(_) | Err(_) => {
                        let value = u8::from(before);
                        let undo = format!("settings put global {AIRPLANE_MODE} {value}");
                        adb.shell(serial, &[&undo], cancel).await?;
                        if is_first_change {
                            self.forget(AIRPLANE_MODE);
                        }
                        return Err(AndroidDriverError::Unsupported(
                            "airplane mode needs Android 11 or later, or a device with root access"
                                .to_string(),
                        ));
                    }
                }
            }
        }
        self.lock().wanted.airplane_mode = Some(target);
        Ok(())
    }

    pub(crate) async fn set_location(
        &self,
        adb: &Adb,
        serial: &str,
        point: GeoPoint,
        cancel: &CancellationToken,
    ) -> Result<()> {
        // A test provider hides the GPS of the emulator, so do not go back to that.
        let has_console = serial.starts_with("emulator-") && !self.lock().has_test_providers;
        if has_console {
            let (longitude, latitude) = (point.longitude.to_string(), point.latitude.to_string());
            match adb
                .emu(serial, &["geo", "fix", &longitude, &latitude], cancel)
                .await
            {
                Ok(()) => return Ok(()),
                Err(AndroidDriverError::Cancelled) => return Err(AndroidDriverError::Cancelled),
                Err(err) => {
                    debug!(serial, error = %err, "the emulator console refused the location");
                }
            }
        }
        self.set_test_location(adb, serial, point, cancel).await
    }

    async fn set_test_location(
        &self,
        adb: &Adb,
        serial: &str,
        point: GeoPoint,
        cancel: &CancellationToken,
    ) -> Result<()> {
        if !self.lock().has_test_providers {
            self.add_test_providers(adb, serial, cancel).await?;
            self.lock().has_test_providers = true;
        }
        let GeoPoint {
            latitude,
            longitude,
        } = point;
        let command = TEST_PROVIDERS
            .map(|provider| {
                format!(
                    "cmd location providers set-test-provider-location {provider} --location {latitude},{longitude}"
                )
            })
            .join(" && ");
        run_location_command(adb, serial, &command, cancel).await?;
        self.lock().wanted.test_location = Some(point);
        Ok(())
    }

    async fn add_test_providers(
        &self,
        adb: &Adb,
        serial: &str,
        cancel: &CancellationToken,
    ) -> Result<()> {
        const ALLOW: &str = "appops set com.android.shell android:mock_location";
        let mode = adb
            .shell(
                serial,
                &[
                    "appops",
                    "get",
                    "com.android.shell",
                    "android:mock_location",
                ],
                cancel,
            )
            .await?;
        let mode = parse_mock_location_mode(&mode);
        if mode != "allow" {
            self.remember("mock_location", format!("{ALLOW} {mode}"));
            adb.shell(serial, &[&format!("{ALLOW} allow")], cancel)
                .await?;
        }
        for (provider, key) in TEST_PROVIDERS
            .into_iter()
            .zip(["gps_test_provider", "network_test_provider"])
        {
            self.remember(
                key,
                format!("cmd location providers remove-test-provider {provider}"),
            );
            let command = format!(
                "cmd location providers add-test-provider {provider} && cmd location providers set-test-provider-enabled {provider} true"
            );
            run_location_command(adb, serial, &command, cancel).await?;
        }
        Ok(())
    }
}

/// `cmd location` can report success for a command it does not know. It prints something then.
async fn run_location_command(
    adb: &Adb,
    serial: &str,
    command: &str,
    cancel: &CancellationToken,
) -> Result<()> {
    let detail = match adb.shell(serial, &[command], cancel).await {
        Ok(out) if out.trim().is_empty() => return Ok(()),
        Ok(out) => out,
        Err(AndroidDriverError::CommandFailed { stderr, .. }) => stderr,
        Err(err) => return Err(err),
    };
    // The rest is a Java stack trace.
    let reason = detail
        .lines()
        .find(|line| line.contains("Exception:"))
        .or_else(|| detail.lines().find(|line| !line.trim().is_empty()))
        .unwrap_or("no reason given")
        .trim();
    Err(AndroidDriverError::Unsupported(format!(
        "the device refused a test location, which needs Android 12 or later: {reason}"
    )))
}

async fn airplane_mode(adb: &Adb, serial: &str, cancel: &CancellationToken) -> Result<bool> {
    let out = adb
        .shell(
            serial,
            &["settings", "get", "global", AIRPLANE_MODE],
            cancel,
        )
        .await?;
    Ok(out.trim() == "1")
}

/// How airplane mode was switched before Android 11. Only root may send the broadcast.
fn airplane_mode_broadcast(on: bool) -> String {
    format!(
        "settings put global {AIRPLANE_MODE} {} && am broadcast -a android.intent.action.AIRPLANE_MODE --ez state {on}",
        u8::from(on)
    )
}

/// The value for `user_rotation` that the screen shows now.
fn parse_display_rotation(displays: &str) -> Option<&'static str> {
    let (_, rest) = displays.split_once("mCurrentRotation=")?;
    let value = rest.strip_prefix("ROTATION_").unwrap_or(rest);
    let end = value
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(value.len());
    match &value[..end] {
        "0" => Some("0"),
        "1" | "90" => Some("1"),
        "2" | "180" => Some("2"),
        "3" | "270" => Some("3"),
        _ => None,
    }
}

/// The mode in the output of `appops get`, for example `MOCK_LOCATION: allow; time=+1s ago`.
fn parse_mock_location_mode(output: &str) -> &'static str {
    let mode = output
        .split_once("MOCK_LOCATION:")
        .map_or("", |(_, rest)| rest.trim_start());
    ["allow", "deny", "ignore"]
        .into_iter()
        .find(|known| mode.starts_with(known))
        .unwrap_or("default")
}

#[cfg(all(test, unix))]
mod tests;
