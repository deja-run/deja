//! Runs the offline self-test of `scripts/install.sh` and `scripts/release-notes.sh` in CI, and checks which
//! devices `scripts/verify-android-live.sh` refuses.
#![cfg(unix)]

use std::path::Path;
use std::process::Command;

#[test]
fn installer_and_release_notes_self_test_passes() {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/test-install.sh");
    let out = Command::new("sh").arg(script).output().expect("run sh");
    assert!(
        out.status.success(),
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn the_live_android_script_refuses_network_devices_before_it_uses_them() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let run = |serial: &str| {
        // Accepts every command but reports no device, so a serial that is not refused stops there.
        let out = Command::new("bash")
            .arg(root.join("scripts/verify-android-live.sh"))
            .args(["--serial", serial])
            .env("DEJA_ADB", "/usr/bin/true")
            .output()
            .expect("run bash");
        assert_eq!(out.status.code(), Some(1), "{serial}");
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    for serial in [
        "192.168.1.20:5555",
        "[fe80::1]:5555",
        "adb-R5CT123-abcdef._adb-tls-connect._tcp",
        "adb-R5CT123-abcdef._adb-tls-connect._tcp.",
        "adb-R5CT123._adb._tcp",
    ] {
        assert!(deja_driver_android::is_wireless_or_tcp_serial(serial));
        let error = run(serial);
        assert!(error.contains("connected over the network"), "{error}");
    }
    for serial in ["R5CT123", "emulator-5554"] {
        assert!(!deja_driver_android::is_wireless_or_tcp_serial(serial));
        let error = run(serial);
        assert!(error.contains("is not ready"), "{error}");
    }
}
