//! Physical iPhones and iPads, found with `xcrun devicectl`.
//!
//! Déjà drives only simulators so far. This module lets it say so when a flow targets a real device,
//! and what is missing, instead of calling the device an unknown simulator.

use std::process::Stdio;
use std::time::Duration;

use serde::Deserialize;
use tokio::process::Command;
use tracing::debug;

use crate::driver::TempFileGuard;
use crate::error::{IosDriverError, Result};
use crate::simctl::SimctlEnv;

/// How long `devicectl` itself looks for devices, in seconds.
const LIST_TIMEOUT_SECS: u64 = 10;
/// It starts a system service first, which can take longer.
const PROCESS_TIMEOUT: Duration = Duration::from_secs(20);

/// An iPhone or iPad that this Mac knows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhysicalDevice {
    /// The identifier that only CoreDevice uses. Looks like the UDID of a simulator.
    pub identifier: String,
    /// The hardware UDID, as in Xcode and Finder.
    pub udid: Option<String>,
    pub name: String,
    pub model: Option<String>,
    pub os_version: Option<String>,
    pub paired: bool,
    /// Plugged in, or reachable over the network.
    pub connected: bool,
    /// `None` if `devicectl` cannot tell.
    pub developer_mode: Option<bool>,
}

impl PhysicalDevice {
    #[must_use]
    pub fn is(&self, id: &str) -> bool {
        self.identifier.eq_ignore_ascii_case(id)
            || self
                .udid
                .as_deref()
                .is_some_and(|udid| udid.eq_ignore_ascii_case(id))
    }

    /// For example `iPhone 15 Pro, iOS 18.5, paired, Developer Mode on`. Without the name and the IDs,
    /// which are private.
    #[must_use]
    pub fn describe(&self) -> String {
        let mut parts = vec![self.model.as_deref().unwrap_or("iOS device").to_string()];
        if let Some(version) = &self.os_version {
            parts.push(format!("iOS {version}"));
        }
        parts.push(if self.paired { "paired" } else { "not paired" }.to_string());
        match self.developer_mode {
            Some(true) => parts.push("Developer Mode on".to_string()),
            Some(false) => parts.push("Developer Mode off".to_string()),
            None => {}
        }
        parts.join(", ")
    }
}

/// Whether `id` has the format of a hardware UDID: 40 hex digits on old devices, and 8 and 16 with a
/// hyphen on all since the iPhone XS. Simulators have a UUID.
#[must_use]
pub fn is_physical_udid(id: &str) -> bool {
    let is_hex = |part: &str, length: usize| {
        part.len() == length && part.bytes().all(|b| b.is_ascii_hexdigit())
    };
    is_hex(id, 40)
        || id
            .split_once('-')
            .is_some_and(|(chip, unique)| is_hex(chip, 8) && is_hex(unique, 16))
}

/// What to tell someone who targets the physical device `id`.
#[must_use]
pub fn physical_device_message(id: &str) -> String {
    format!(
        "`{id}` is a physical iOS device, and Déjà can only drive iOS Simulators so far. A physical \
         device needs a DejaXCTestRunner that is signed with your Apple development team, a device \
         that is paired with this Mac, trusts it and has Developer Mode on, and a CoreDevice tunnel \
         to the runner. Déjà does not set these up yet. Use a simulator UDID from `xcrun simctl list \
         devices available`"
    )
}

/// Wrapper around `xcrun devicectl`.
#[derive(Debug, Clone, Default)]
pub struct Devicectl {
    env: SimctlEnv,
}

impl Devicectl {
    #[must_use]
    pub fn with_env(env: SimctlEnv) -> Self {
        Self { env }
    }

    /// The iPhones and iPads that this Mac knows, connected or not. Fails before Xcode 15, which had no
    /// `devicectl`.
    pub async fn list_devices(&self) -> Result<Vec<PhysicalDevice>> {
        let failed = |detail: String| {
            IosDriverError::Toolchain(format!("`xcrun devicectl list devices` {detail}"))
        };
        // Apple promises a stable format only for the file, not for the output.
        let file = TempFileGuard::new("devicectl", "json")
            .map_err(|err| failed(format!("has no place for its result: {err}")))?;
        let mut command = Command::new("xcrun");
        command
            .args(["devicectl", "list", "devices", "--timeout"])
            .arg(LIST_TIMEOUT_SECS.to_string())
            .arg("--json-output")
            .arg(file.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        if let Some(path) = &self.env.env_path {
            command.env("PATH", path);
        }
        if let Some(developer_dir) = &self.env.developer_dir {
            command.env("DEVELOPER_DIR", developer_dir);
        }
        let output = tokio::time::timeout(PROCESS_TIMEOUT, command.output())
            .await
            .map_err(|_| failed("did not finish in time".to_string()))?
            .map_err(|err| failed(format!("did not start: {err}")))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let reason = stderr.trim().lines().next().unwrap_or("").to_string();
            return Err(failed(format!("failed: {reason}")));
        }
        let json = tokio::fs::read(file.path())
            .await
            .map_err(|err| failed(format!("wrote no result: {err}")))?;
        let devices = parse_devicectl_devices(&json)?;
        debug!(count = devices.len(), "listed physical iOS devices");
        Ok(devices)
    }

    /// The known physical device with the UDID or CoreDevice identifier `id`.
    pub async fn find_device(&self, id: &str) -> Result<Option<PhysicalDevice>> {
        let devices = self.list_devices().await?;
        Ok(devices.into_iter().find(|device| device.is(id)))
    }
}

#[derive(Deserialize)]
struct RawOutput {
    result: RawResult,
}

#[derive(Deserialize)]
struct RawResult {
    #[serde(default)]
    devices: Vec<serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawDevice {
    identifier: String,
    #[serde(default)]
    connection_properties: RawConnection,
    #[serde(default)]
    device_properties: RawProperties,
    #[serde(default)]
    hardware_properties: RawHardware,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawConnection {
    pairing_state: Option<String>,
    tunnel_state: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawProperties {
    name: Option<String>,
    os_version_number: Option<String>,
    developer_mode_status: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawHardware {
    udid: Option<String>,
    platform: Option<String>,
    reality: Option<String>,
    marketing_name: Option<String>,
    product_type: Option<String>,
}

/// Reads the file that `xcrun devicectl list devices --json-output` writes. Leaves out watches, TVs,
/// simulators, and entries it does not understand.
pub fn parse_devicectl_devices(json: &[u8]) -> Result<Vec<PhysicalDevice>> {
    let output: RawOutput = serde_json::from_slice(json).map_err(|err| {
        IosDriverError::Toolchain(format!("cannot read the output of `devicectl`: {err}"))
    })?;
    let devices = output.result.devices.into_iter().filter_map(|device| {
        let device: RawDevice = serde_json::from_value(device).ok()?;
        let (hardware, properties) = (device.hardware_properties, device.device_properties);
        let is_ios = matches!(hardware.platform.as_deref(), Some("iOS" | "iPadOS"));
        // Old versions list only physical devices and do not say so.
        let is_physical = hardware.reality.as_deref().is_none_or(|r| r == "physical");
        (is_ios && is_physical).then(|| PhysicalDevice {
            identifier: device.identifier,
            udid: hardware.udid,
            name: properties.name.unwrap_or_default(),
            model: hardware.marketing_name.or(hardware.product_type),
            os_version: properties.os_version_number,
            paired: device.connection_properties.pairing_state.as_deref() == Some("paired"),
            // `disconnected` only means that there is no tunnel right now.
            connected: matches!(
                device.connection_properties.tunnel_state.as_deref(),
                Some("connected" | "connecting" | "disconnected")
            ),
            developer_mode: match properties.developer_mode_status.as_deref() {
                Some("enabled") => Some(true),
                Some("disabled") => Some(false),
                _ => None,
            },
        })
    });
    Ok(devices.collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const UDID: &str = "00008130-001A2B3C4D5E6F70";
    const CORE_DEVICE_ID: &str = "11111111-2222-3333-4444-555555555555";

    fn listing() -> String {
        serde_json::json!({
            "info": { "jsonVersion": 2, "outcome": "success" },
            "result": { "devices": [
                {
                    "identifier": CORE_DEVICE_ID,
                    "connectionProperties": {
                        "pairingState": "paired", "tunnelState": "disconnected",
                        "transportType": "wired"
                    },
                    "deviceProperties": {
                        "name": "Test Phone", "osVersionNumber": "18.5",
                        "developerModeStatus": "enabled"
                    },
                    "hardwareProperties": {
                        "udid": UDID, "platform": "iOS", "reality": "physical",
                        "marketingName": "iPhone 15 Pro", "productType": "iPhone16,1"
                    }
                },
                {
                    "identifier": "A", "connectionProperties": {
                        "pairingState": "unpaired", "tunnelState": "unavailable"
                    },
                    "deviceProperties": { "developerModeStatus": "disabled" },
                    "hardwareProperties": { "platform": "iPadOS", "productType": "iPad13,1" }
                },
                { "identifier": "B", "hardwareProperties": { "platform": "watchOS" } },
                {
                    "identifier": "C",
                    "hardwareProperties": { "platform": "iOS", "reality": "simulated" }
                },
                { "unknown": true }
            ] }
        })
        .to_string()
    }

    #[test]
    fn only_physical_phones_and_tablets_are_listed() {
        let devices = parse_devicectl_devices(listing().as_bytes()).unwrap();
        let [phone, tablet] = &devices[..] else {
            panic!("{devices:?}");
        };
        assert_eq!(
            phone,
            &PhysicalDevice {
                identifier: CORE_DEVICE_ID.to_string(),
                udid: Some(UDID.to_string()),
                name: "Test Phone".to_string(),
                model: Some("iPhone 15 Pro".to_string()),
                os_version: Some("18.5".to_string()),
                paired: true,
                connected: true,
                developer_mode: Some(true),
            }
        );
        assert_eq!(
            phone.describe(),
            "iPhone 15 Pro, iOS 18.5, paired, Developer Mode on"
        );
        assert!(phone.is(&UDID.to_ascii_lowercase()) && phone.is(CORE_DEVICE_ID));
        assert!(!phone.is("A"));
        assert!(!tablet.connected && !tablet.paired);
        assert_eq!(
            tablet.describe(),
            "iPad13,1, not paired, Developer Mode off"
        );

        assert!(parse_devicectl_devices(b"{}").is_err());
        let none = parse_devicectl_devices(br#"{"result": {}}"#).unwrap();
        assert!(none.is_empty());
    }

    #[test]
    fn hardware_udids_differ_from_simulator_udids() {
        assert!(is_physical_udid(UDID));
        assert!(is_physical_udid(&"a1".repeat(20)));
        for other in [
            CORE_DEVICE_ID,
            "",
            "00008130",
            "00008130-001A2B3C4D5E6F7",
            "00008130-001A2B3C4D5E6F7G",
            "emulator-5554",
        ] {
            assert!(!is_physical_udid(other), "{other}");
        }
        let err = crate::validate_udid(UDID).unwrap_err();
        assert!(matches!(err, IosDriverError::PhysicalDevice(_)));
        let message = err.to_string();
        for needed in ["physical iOS device", "signed", "Developer Mode", "tunnel"] {
            assert!(message.contains(needed), "{message}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn devices_come_from_the_file_that_devicectl_writes() {
        let dir = std::env::temp_dir().join(format!("deja-devicectl-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("listing.json"), listing()).unwrap();
        let xcrun = dir.join("xcrun");
        let stub = |script: &str| {
            std::fs::write(&xcrun, format!("#!/bin/sh\n{script}\n")).unwrap();
            crate::test_executable::make_executable(&xcrun);
        };
        let devicectl = Devicectl::with_env(SimctlEnv {
            env_path: Some(format!("{}:/usr/bin:/bin", dir.display()).into()),
            developer_dir: None,
        });
        stub(&format!(
            "[ \"$1 $2 $3\" = 'devicectl list devices' ] || exit 9\nfor last; do :; done\ncp '{}' \"$last\"",
            dir.join("listing.json").display()
        ));
        let found = devicectl.find_device(CORE_DEVICE_ID).await.unwrap();
        assert_eq!(found.unwrap().udid.as_deref(), Some(UDID));
        assert!(devicectl.find_device("Z").await.unwrap().is_none());

        stub("echo 'xcrun: error: unable to find utility \"devicectl\"' >&2; exit 72");
        let err = devicectl.list_devices().await.unwrap_err().to_string();
        assert!(err.contains("unable to find utility"), "{err}");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
