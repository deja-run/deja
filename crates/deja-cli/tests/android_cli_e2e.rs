//! Live Android Emulator / Device E2E test exercising the real `deja` CLI binary end-to-end
//! with zero Maestro dependency.
//!
//! `scripts/verify-android-live.sh` runs all of these tests with the app in `spikes/001-android-deja`, which
//! the device command tests need. To run them by hand against a dedicated Android emulator or device:
//! `DEJA_ANDROID_TEST_SERIAL=emulator-5554 DEJA_ANDROID_TEST_APK=/path/to/app.apk DEJA_ANDROID_TEST_APP_ID=dev.deja.checkout cargo test --locked --offline -p deja-cli --test android_cli_e2e -- --ignored --nocapture`

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use deja_driver_android::{
    Adb, AndroidDriver, AndroidDriverConfig, is_wireless_or_tcp_serial, validate_serial,
};
use deja_flow::{DeviceOrientation, GeoPoint, PlatformDriver};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

const TEST_STORE_ID: &str = "android-e2e";

/// The app in `spikes/001-android-deja`.
const FIXTURE_APP_ID: &str = "dev.deja.checkout";

/// The tests share one device.
static DEVICE: Mutex<()> = Mutex::new(());

fn lock_device() -> MutexGuard<'static, ()> {
    DEVICE.lock().unwrap_or_else(|p| p.into_inner())
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "deja-cli-android-e2e-{prefix}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self {
            path: fs::canonicalize(&path).expect("canonical temp dir"),
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn require_test_serial() -> String {
    let raw = std::env::var("DEJA_ANDROID_TEST_SERIAL").expect(
        "DEJA_ANDROID_TEST_SERIAL must be set to a connected Android emulator or device serial",
    );
    validate_serial(&raw).expect("DEJA_ANDROID_TEST_SERIAL must be a valid Android serial")
}

/// For tests that turn on airplane mode, which would end a network connection to the device.
fn require_local_test_serial() -> String {
    let serial = require_test_serial();
    assert!(
        !is_wireless_or_tcp_serial(&serial),
        "{serial} is connected over the network, and this test turns on airplane mode"
    );
    serial
}

fn require_test_apk() -> PathBuf {
    let raw = std::env::var("DEJA_ANDROID_TEST_APK")
        .expect("DEJA_ANDROID_TEST_APK must be set to an existing test `.apk` path");
    let path = PathBuf::from(raw);
    assert!(
        path.is_file(),
        "DEJA_ANDROID_TEST_APK does not exist as a regular file: {}",
        path.display()
    );
    path
}

/// These tests have a daemon of their own. The directory is short because it holds a Unix socket.
fn daemon_dir() -> PathBuf {
    PathBuf::from(format!("/tmp/deja-android-e2e-{}", std::process::id()))
}

fn run_deja(ws: &Path, args: &[&str]) -> std::process::Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_deja"));
    cmd.current_dir(ws)
        .args(args)
        .env("DEJA_DAEMON_DIR", daemon_dir())
        .env_remove("DEJA_MAESTRO")
        .env_remove("DEJA_DEVICE");
    cmd.output().expect("spawn deja binary")
}

/// The daemon started by [`run_deja`] keeps the device for itself until it stops.
struct StopDaemon<'a>(&'a Path);

impl Drop for StopDaemon<'_> {
    fn drop(&mut self) {
        run_deja(self.0, &["daemon", "stop"]);
        let _ = fs::remove_dir_all(daemon_dir());
    }
}

fn write_config(ws: &Path, app_id: &str, apk_path: &Path, serial: &str) {
    let config = json!({
        "workspaceRoot": ".",
        "platform": "android",
        "appId": app_id,
        "adapter": "maestro-android/v1",
        "buildPath": apk_path.to_string_lossy(),
        "device": serial,
        "manifest": "deja.walks.json",
        "flowsDir": "flows",
        "timeoutMs": 120000,
        "verificationTimeoutMs": 120000,
        "crashReportGraceMs": 1000,
        "disableAnimations": true
    });
    fs::write(
        ws.join("deja.config.json"),
        serde_json::to_string_pretty(&config).unwrap(),
    )
    .unwrap();
}

#[test]
#[ignore = "requires live Android emulator/device (DEJA_ANDROID_TEST_SERIAL & DEJA_ANDROID_TEST_APK)"]
fn live_android_cli_end_to_end_lifecycle_without_maestro() {
    let _device = lock_device();
    let serial = require_test_serial();
    let apk_path = require_test_apk();
    let app_id = std::env::var("DEJA_ANDROID_TEST_APP_ID")
        .unwrap_or_else(|_| "dev.deja.android.fixture".to_string());

    let ws = TempDirGuard::new("ws");
    let _daemon = StopDaemon(ws.path());
    let flow_path = ws.path().join("flows/smoke.yaml");
    fs::create_dir_all(flow_path.parent().unwrap()).unwrap();
    let flow_yaml = format!(
        "appId: {app_id}\n---\n- launchApp:\n    clearState: true\n- assertVisible:\n    text: \".*\"\n"
    );
    fs::write(&flow_path, flow_yaml).unwrap();

    write_config(ws.path(), &app_id, &apk_path, &serial);

    // 1. `deja doctor --json`
    let doc = run_deja(ws.path(), &["doctor", "--json"]);
    assert_eq!(
        doc.status.code(),
        Some(0),
        "doctor failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&doc.stdout),
        String::from_utf8_lossy(&doc.stderr)
    );
    let doc_json: Value = serde_json::from_slice(&doc.stdout).expect("doctor JSON");
    assert_eq!(doc_json["ready"], true);

    // 2. `deja remember`
    let rem = run_deja(
        ws.path(),
        &[
            "remember",
            "launch android smoke",
            "--flow",
            "flows/smoke.yaml",
            "--store",
            TEST_STORE_ID,
            "--summary",
            "--json",
        ],
    );
    assert_eq!(
        rem.status.code(),
        Some(0),
        "remember failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&rem.stdout),
        String::from_utf8_lossy(&rem.stderr)
    );
    let rem_json: Value = serde_json::from_slice(&rem.stdout).expect("remember JSON");
    assert_eq!(rem_json["outcome"], "remembered");
    assert_eq!(rem_json["modelCalls"], 0);
    let runtime = rem_json["runtime"]
        .as_str()
        .expect("remember must record resolved Android runtime")
        .to_string();
    assert!(
        runtime.starts_with("android-"),
        "expected android-<sdk> runtime, got {runtime}"
    );

    // 3. `deja run`
    let run_out = run_deja(
        ws.path(),
        &[
            "run",
            "launch android smoke",
            "--store",
            TEST_STORE_ID,
            "--summary",
            "--json",
        ],
    );
    assert_eq!(
        run_out.status.code(),
        Some(0),
        "run failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );
    let run_json: Value = serde_json::from_slice(&run_out.stdout).expect("run JSON");
    assert_eq!(run_json["outcome"], "passed");
    assert_eq!(run_json["cacheStatus"], "hit");
    assert_eq!(run_json["modelCalls"], 0);

    // 4. `deja gate`
    let ev_path = ws.path().join(".deja/gate/android-e2e.json");
    let gate_out = run_deja(
        ws.path(),
        &[
            "gate",
            "--goals",
            "deja.walks.json",
            "--store",
            TEST_STORE_ID,
            "--runtime",
            &runtime,
            "--label",
            "deja-68-e2e",
            "--evidence",
            ev_path.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(
        gate_out.status.code(),
        Some(0),
        "gate failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&gate_out.stdout),
        String::from_utf8_lossy(&gate_out.stderr)
    );
    let gate_json: Value = serde_json::from_slice(&gate_out.stdout).expect("gate JSON");
    assert_eq!(gate_json["verdict"], "passed");
    assert!(ev_path.is_file());
}

fn is_fixture_app() -> bool {
    std::env::var("DEJA_ANDROID_TEST_APP_ID").as_deref() == Ok(FIXTURE_APP_ID)
}

/// Rotation, automatic rotation and airplane mode. Every user has a rotation of their own, and the driver sets
/// that of the active one.
async fn device_settings(adb: &Adb, serial: &str) -> [String; 3] {
    let cancel = CancellationToken::new();
    let user = adb
        .shell(serial, &["am", "get-current-user"], &cancel)
        .await
        .expect("read the active user");
    let user = Some(user.trim())
        .filter(|user| user.parse::<u32>().is_ok())
        .unwrap_or("0");
    let mut values = [const { String::new() }; 3];
    for (value, (namespace, key)) in values.iter_mut().zip([
        ("system", "user_rotation"),
        ("system", "accelerometer_rotation"),
        ("global", "airplane_mode_on"),
    ]) {
        let mut command = vec!["settings", "get"];
        if namespace == "system" {
            command.extend(["--user", user]);
        }
        command.extend([namespace, key]);
        let out = adb
            .shell(serial, &command, &cancel)
            .await
            .expect("read a device setting");
        *value = out.trim().to_string();
    }
    values
}

#[tokio::test]
#[ignore = "requires live Android emulator/device (DEJA_ANDROID_TEST_SERIAL)"]
#[allow(clippy::await_holding_lock)] // Each test has its own runtime.
async fn live_device_commands_change_the_device_and_shutdown_restores_it() {
    let _device = lock_device();
    let serial = require_local_test_serial();
    let env = std::env::vars().collect::<std::collections::BTreeMap<_, _>>();
    let adb = Adb::discover(env.clone()).expect("adb");
    let before = device_settings(&adb, &serial).await;
    let driver =
        AndroidDriver::new(AndroidDriverConfig::new(serial.as_str()).with_env(env)).unwrap();
    let cancel = CancellationToken::new();

    for (orientation, rotation) in [
        (DeviceOrientation::LandscapeLeft, "1"),
        (DeviceOrientation::UpsideDown, "2"),
        (DeviceOrientation::LandscapeRight, "3"),
        (DeviceOrientation::Portrait, "0"),
    ] {
        driver
            .set_orientation(FIXTURE_APP_ID, orientation, &cancel)
            .await
            .unwrap();
        let [user_rotation, automatic, _] = device_settings(&adb, &serial).await;
        assert_eq!(
            (user_rotation.as_str(), automatic.as_str()),
            (rotation, "0")
        );
    }

    let is_airplane = before[2] == "1";
    for (enabled, expected) in [
        (Some(true), true),
        (None, false),
        (None, true),
        (Some(is_airplane), is_airplane),
        (None, !is_airplane),
    ] {
        driver.set_airplane_mode(enabled, &cancel).await.unwrap();
        let [.., mode] = device_settings(&adb, &serial).await;
        assert_eq!(mode == "1", expected, "{enabled:?}");
    }

    for text in ["Größe \"5\" $HOME `id` 🙂\nsecond line", "plain"] {
        driver.set_clipboard(text, &cancel).await.unwrap();
        let copied = driver.get_clipboard(&cancel).await.unwrap();
        assert_eq!(copied.as_deref(), Some(text));
    }
    driver.set_clipboard("", &cancel).await.unwrap();
    assert_eq!(driver.get_clipboard(&cancel).await.unwrap(), None);

    let point = GeoPoint::new(-33.8568, 151.2153).unwrap();
    driver.set_location(point, &cancel).await.unwrap();
    driver.clear_keychain(&cancel).await.unwrap();

    driver.shutdown().await.unwrap();
    assert_eq!(device_settings(&adb, &serial).await, before);
}

#[tokio::test]
#[ignore = "requires live Android emulator/device (DEJA_ANDROID_TEST_SERIAL, DEJA_ANDROID_TEST_APK & DEJA_ANDROID_TEST_APP_ID=dev.deja.checkout)"]
#[allow(clippy::await_holding_lock)] // Each test has its own runtime.
async fn live_flows_run_the_device_commands() {
    let _device = lock_device();
    assert!(
        is_fixture_app(),
        "set DEJA_ANDROID_TEST_APP_ID={FIXTURE_APP_ID} and DEJA_ANDROID_TEST_APK to its APK"
    );
    let serial = require_local_test_serial();
    let adb = Adb::discover(std::env::vars().collect()).expect("adb");
    let before = device_settings(&adb, &serial).await;
    let ws = TempDirGuard::new("device");
    write_config(ws.path(), FIXTURE_APP_ID, &require_test_apk(), &serial);

    let commands = r#"
- launchApp:
    clearState: true
    clearKeychain: true
- clearKeychain
- setLocation:
    latitude: 37.7749
    longitude: -122.4194
- travel:
    points: ["37.7749,-122.4194", "37.7759,-122.4194"]
    speed: 200
- setOrientation: LANDSCAPE_LEFT
- assertVisible:
    id: username_input
- setOrientation: PORTRAIT
- setAirplaneMode: enabled
- toggleAirplaneMode
- toggleAirplaneMode
- setClipboard: from-flow@example.com
- tapOn:
    id: username_input
- pasteText
- assertVisible: from-flow@example.com
- copyTextFrom:
    id: username_input
- assertTrue: ${maestro.copiedText == "from-flow@example.com" && maestro.platform == "android"}
"#;
    // Copies nothing itself, so the text can only come from the clipboard of the device.
    let paste = r#"
- launchApp:
    clearState: true
- tapOn:
    id: username_input
- pasteText
- assertVisible: from-flow@example.com
"#;
    for (name, steps) in [("commands", commands), ("paste", paste)] {
        let flow = format!("{name}.yaml");
        fs::write(
            ws.path().join(&flow),
            format!("appId: {FIXTURE_APP_ID}\n---{steps}"),
        )
        .unwrap();
        // The daemon would keep the session, and with it the settings, after the run.
        let out = run_deja(ws.path(), &["test", &flow, "--no-daemon", "--json"]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{name} failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(device_settings(&adb, &serial).await, before, "{name}");
    }
}
