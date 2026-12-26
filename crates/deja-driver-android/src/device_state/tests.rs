use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use super::*;

const EMULATOR: &str = "emulator-5554";
const PHONE: &str = "USB12345";

/// A device whose settings are files in `dir`. Like the real `adb shell`, it joins the arguments and
/// lets a shell run them. The files `no-*` switch single features off.
const MOCK_ADB: &str = r#"#!/bin/sh
D="$(dirname "$0")"
echo "$*" >> "$D/log"
shift 2
settings() {
  verb="$1"; shift
  user=""
  if [ "$1" = --user ]; then [ "$2" = 0 ] || user="user$2."; shift 2; fi
  file="$D/$user$1.$2"
  case "$verb" in
    get) if [ -f "$file" ]; then cat "$file"; else echo null; fi ;;
    put) echo "$3" > "$file" ;;
    delete) rm -f "$file" ;;
  esac
}
dumpsys() {
  if [ "$1" = location ]; then
    [ -f "$D/no-list" ] && return "$(cat "$D/no-list")"
    for p in gps network; do
      if [ -f "$D/provider.$p" ]; then echo "    $p provider [mock]:"; else echo "    $p provider:"; fi
    done
    return
  fi
  [ -f "$D/no-rotation" ] || echo "  mCurrentRotation=ROTATION_$(cat "$D/shown" 2>/dev/null || echo 0)"
}
am() {
  if [ "$1" = get-current-user ]; then
    [ -f "$D/no-user" ] && { echo "Error: unknown command"; return 255; }
    cat "$D/user" 2>/dev/null || echo 0
    return
  fi
  [ -f "$D/root" ] || { echo "java.lang.SecurityException: Permission Denial"; return 255; }
  echo "Broadcast completed: result=0"
}
appops() {
  case "$1" in
    get) echo "MOCK_LOCATION: $(cat "$D/mock-mode" 2>/dev/null || echo default); time=+1s ago" ;;
    set) echo "$4" > "$D/mock-mode" ;;
  esac
}
cmd() {
  case "$1 $2" in
    "connectivity airplane-mode")
      [ -f "$D/no-airplane" ] && { echo "Unknown command: airplane-mode"; return 0; }
      if [ "$3" = enable ]; then settings put global airplane_mode_on 1; else settings put global airplane_mode_on 0; fi ;;
    "location providers")
      [ -f "$D/no-location" ] && { echo "Unknown command: providers"; return 0; }
      [ "$(cat "$D/mock-mode" 2>/dev/null)" = allow ] || {
        printf '\nException occurred while executing:\njava.lang.SecurityException: not allowed to perform MOCK_LOCATION\n\tat a.b.C\n' >&2
        return 255
      }
      case "$3" in
        add-test-provider) echo unset > "$D/provider.$4" ;;
        remove-test-provider) [ -f "$D/no-remove.$4" ] && return 255; rm -f "$D/provider.$4" ;;
        set-test-provider-location) echo "$6" > "$D/provider.$4" ;;
      esac ;;
  esac
}
wm() { cat "$D/size" 2>/dev/null; }
getprop() { cat "$D/hardware"; }
[ -f "$D/offline" ] && exit 1
case "$1" in
  shell) shift; eval "$*" ;;
  emu) if [ -f "$D/no-console" ]; then echo "KO: refused"; else shift; echo "$*" > "$D/console"; echo OK; fi ;;
esac
"#;

struct Device {
    dir: PathBuf,
    adb: Adb,
    state: DeviceState,
    cancel: CancellationToken,
}

impl Device {
    fn new(tag: &str) -> Self {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "deja-device-state-{tag}-{}-{}",
            std::process::id(),
            now.as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("adb");
        fs::write(&path, MOCK_ADB).unwrap();
        crate::test_executable::make_executable(&path);
        let state = DeviceState::default();
        state.bind(EMULATOR).unwrap();
        Self {
            adb: Adb::from_path(path, BTreeMap::new()),
            dir,
            state,
            cancel: CancellationToken::new(),
        }
    }

    fn write(&self, name: &str, text: &str) {
        fs::write(self.dir.join(name), text).unwrap();
    }

    fn remove(&self, name: &str) {
        fs::remove_file(self.dir.join(name)).unwrap();
    }

    fn read(&self, name: &str) -> Option<String> {
        let text = fs::read_to_string(self.dir.join(name)).ok()?;
        Some(text.trim().to_string())
    }

    async fn turn(&self, orientation: DeviceOrientation) -> Result<()> {
        self.state
            .set_orientation(&self.adb, EMULATOR, orientation, &self.cancel)
            .await
    }

    async fn airplane(&self, enabled: Option<bool>) -> Result<()> {
        self.state
            .set_airplane_mode(&self.adb, EMULATOR, enabled, &self.cancel)
            .await
    }

    async fn locate(&self, serial: &str, latitude: f64, longitude: f64) -> Result<()> {
        let point = GeoPoint::new(latitude, longitude).unwrap();
        self.state
            .set_location(&self.adb, serial, point, &self.cancel)
            .await
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[tokio::test]
async fn orientation_is_set_and_the_original_rotation_comes_back() {
    let device = Device::new("rotation");
    device.write("system.accelerometer_rotation", "1");
    device.write("no-rotation", "");
    for (orientation, value) in [
        (DeviceOrientation::LandscapeLeft, "1"),
        (DeviceOrientation::UpsideDown, "2"),
        (DeviceOrientation::LandscapeRight, "3"),
        (DeviceOrientation::Portrait, "0"),
    ] {
        device.turn(orientation).await.unwrap();
        assert_eq!(device.read("system.user_rotation").as_deref(), Some(value));
        assert_eq!(
            device.read("system.accelerometer_rotation").as_deref(),
            Some("0")
        );
    }
    device.state.restore(&device.adb, EMULATOR).await;
    assert_eq!(
        device.read("system.accelerometer_rotation").as_deref(),
        Some("1")
    );
    assert_eq!(device.read("system.user_rotation"), None);
    assert!(!device.state.needs_restore());
}

#[tokio::test]
async fn a_screen_that_is_naturally_landscape_turns_from_there() {
    let device = Device::new("natural");
    device.write("no-rotation", "");
    let landscape = "Physical size: 2560x1600";
    let overridden = "Physical size: 1080x2400\nOverride size: 2400x1080";
    for (size, values) in [
        (landscape, ["3", "0", "1", "2"]),
        (overridden, ["3", "0", "1", "2"]),
        ("Physical size: 1080x2400", ["0", "1", "2", "3"]),
        ("Error: unknown", ["0", "1", "2", "3"]),
    ] {
        device.write("size", size);
        for (orientation, value) in [
            DeviceOrientation::Portrait,
            DeviceOrientation::LandscapeLeft,
            DeviceOrientation::UpsideDown,
            DeviceOrientation::LandscapeRight,
        ]
        .into_iter()
        .zip(values)
        {
            device.turn(orientation).await.unwrap();
            assert_eq!(
                device.read("system.user_rotation").as_deref(),
                Some(value),
                "{orientation:?} with {size}"
            );
        }
    }
}

#[tokio::test]
async fn rotation_belongs_to_the_user_on_screen() {
    let device = Device::new("user");
    device.write("no-rotation", "");
    device.write("user", "10");
    device.write("system.accelerometer_rotation", "0");
    device.write("user10.system.accelerometer_rotation", "1");
    let automatic = |user: &str| device.read(&format!("{user}system.accelerometer_rotation"));
    device.turn(DeviceOrientation::LandscapeLeft).await.unwrap();
    assert_eq!(automatic("user10.").as_deref(), Some("0"));
    assert_eq!(
        device.read("user10.system.user_rotation").as_deref(),
        Some("1")
    );
    assert_eq!(device.read("system.user_rotation"), None);

    // The settings go back to the user they came from, even if another one is on screen by then.
    device.write("user", "11");
    device
        .turn(DeviceOrientation::LandscapeRight)
        .await
        .unwrap();
    device.state.restore(&device.adb, EMULATOR).await;
    assert_eq!(automatic("user10.").as_deref(), Some("1"));
    assert_eq!(device.read("user10.system.user_rotation"), None);
    assert_eq!(automatic("user11."), None);
    assert_eq!(automatic("").as_deref(), Some("0"));

    device.write("no-user", "");
    device.turn(DeviceOrientation::UpsideDown).await.unwrap();
    assert_eq!(device.read("system.user_rotation").as_deref(), Some("2"));
}

#[tokio::test]
async fn the_step_waits_until_the_screen_has_turned_but_not_forever() {
    let device = Device::new("rotation-wait");
    device.write("shown", "90");
    let started = std::time::Instant::now();
    device.turn(DeviceOrientation::LandscapeLeft).await.unwrap();
    assert!(started.elapsed() < ROTATION_WAIT);

    // An app that only supports portrait.
    device.write("shown", "0");
    let started = std::time::Instant::now();
    device
        .turn(DeviceOrientation::LandscapeRight)
        .await
        .unwrap();
    assert!(started.elapsed() >= ROTATION_WAIT);
}

#[tokio::test]
async fn a_failed_restore_is_tried_again_when_the_driver_is_dropped() {
    let device = Device::new("retry");
    device.write("system.accelerometer_rotation", "1");
    device.write("no-rotation", "");
    device.turn(DeviceOrientation::LandscapeLeft).await.unwrap();
    device.write("offline", "");
    device.state.restore(&device.adb, EMULATOR).await;
    assert!(device.state.needs_restore());
    device.remove("offline");
    device.state.restore_blocking(&device.adb, EMULATOR);
    assert!(!device.state.needs_restore());
    assert_eq!(
        device.read("system.accelerometer_rotation").as_deref(),
        Some("1")
    );
}

#[tokio::test]
async fn airplane_mode_is_set_toggled_and_switched_back() {
    let device = Device::new("airplane");
    device.write("global.airplane_mode_on", "0");
    let mode = || device.read("global.airplane_mode_on");
    device.airplane(Some(false)).await.unwrap();
    assert!(!device.state.needs_restore(), "nothing changed");
    device.airplane(Some(true)).await.unwrap();
    assert_eq!(mode().as_deref(), Some("1"));
    device.airplane(None).await.unwrap();
    assert_eq!(mode().as_deref(), Some("0"));
    device.airplane(None).await.unwrap();
    assert_eq!(mode().as_deref(), Some("1"));
    device.state.restore(&device.adb, EMULATOR).await;
    assert_eq!(mode().as_deref(), Some("0"));
}

#[tokio::test]
async fn airplane_mode_before_android_11_needs_root() {
    let device = Device::new("airplane-old");
    device.write("global.airplane_mode_on", "0");
    device.write("no-airplane", "");
    let err = device.airplane(Some(true)).await.unwrap_err();
    assert!(matches!(err, AndroidDriverError::Unsupported(_)), "{err}");
    // Not left half on, where the setting says one thing and the radios do another.
    assert_eq!(device.read("global.airplane_mode_on").as_deref(), Some("0"));
    assert!(!device.state.needs_restore());

    device.write("root", "");
    device.airplane(Some(true)).await.unwrap();
    assert_eq!(device.read("global.airplane_mode_on").as_deref(), Some("1"));
    device.state.restore(&device.adb, EMULATOR).await;
    assert_eq!(device.read("global.airplane_mode_on").as_deref(), Some("0"));
    let log = device.read("log").unwrap();
    assert!(log.ends_with("AIRPLANE_MODE --ez state false"), "{log}");
}

#[tokio::test]
async fn an_emulator_gets_the_location_through_its_console() {
    let device = Device::new("console");
    device.locate(EMULATOR, 37.7749, -122.4194).await.unwrap();
    // The console takes the longitude first.
    assert_eq!(
        device.read("console").as_deref(),
        Some("geo fix -122.4194 37.7749")
    );
    assert!(!device.state.needs_restore());
}

#[tokio::test]
async fn other_devices_get_test_providers_that_are_removed_again() {
    let device = Device::new("providers");
    device.locate(PHONE, -33.8568, 151.2153).await.unwrap();
    device.locate(PHONE, -33.5, 151.25).await.unwrap();
    for provider in ["provider.gps", "provider.network"] {
        assert_eq!(device.read(provider).as_deref(), Some("-33.5,151.25"));
    }
    assert_eq!(device.read("console"), None);
    let log = device.read("log").unwrap();
    assert_eq!(log.matches("add-test-provider gps").count(), 1, "{log}");

    device.state.restore(&device.adb, PHONE).await;
    assert_eq!(device.read("provider.gps"), None);
    assert_eq!(device.read("provider.network"), None);
    assert_eq!(device.read("mock-mode").as_deref(), Some("default"));
}

#[tokio::test]
async fn test_providers_of_other_apps_stay() {
    for provider in ["gps", "network"] {
        let device = Device::new("foreign");
        let file = format!("provider.{provider}");
        device.write(&file, "9,9");
        let err = device.locate(PHONE, 1.0, 2.0).await.unwrap_err();
        assert!(
            matches!(&err, AndroidDriverError::Unsupported(reason)
                if reason.contains(&format!("another app already sets a test location for `{provider}`"))),
            "{err}"
        );
        assert!(!device.state.needs_restore(), "nothing was changed");
        device.state.restore(&device.adb, PHONE).await;
        assert_eq!(device.read(&file).as_deref(), Some("9,9"));
        assert_eq!(device.read("mock-mode"), None);
    }
}

#[tokio::test]
async fn own_test_providers_that_could_not_be_removed_are_used_again() {
    let device = Device::new("own");
    device.locate(PHONE, 1.0, 2.0).await.unwrap();
    device.write("offline", "");
    device.state.restore(&device.adb, PHONE).await;
    device.remove("offline");
    device.locate(PHONE, 3.0, 4.0).await.unwrap();
    assert_eq!(device.read("provider.gps").as_deref(), Some("3,4"));
    device.state.restore(&device.adb, PHONE).await;
    assert_eq!(device.read("provider.gps"), None);
}

#[tokio::test]
async fn the_permission_stays_until_both_test_providers_are_removed() {
    for (stuck, blocking) in [
        ("gps", false),
        ("gps", true),
        ("network", false),
        ("network", true),
    ] {
        let device = Device::new("stuck");
        device.write("mock-mode", "foreground");
        device.locate(PHONE, 1.0, 2.0).await.unwrap();
        let restore = async || {
            if blocking {
                device.state.restore_blocking(&device.adb, PHONE);
            } else {
                device.state.restore(&device.adb, PHONE).await;
            }
        };
        let flag = format!("no-remove.{stuck}");
        device.write(&flag, "");
        restore().await;
        assert!(device.state.needs_restore());
        assert_eq!(device.read("mock-mode").as_deref(), Some("allow"));
        assert!(device.read(&format!("provider.{stuck}")).is_some());

        device.remove(&flag);
        restore().await;
        assert!(!device.state.needs_restore());
        assert_eq!(device.read(&format!("provider.{stuck}")), None);
        assert_eq!(device.read("mock-mode").as_deref(), Some("foreground"));
    }
}

/// Old Android versions refuse to remove providers too. That must not keep the permission forever.
#[tokio::test]
async fn the_permission_goes_back_if_no_test_provider_was_added() {
    let device = Device::new("never-added");
    device.write("no-location", "");
    device.locate(PHONE, 1.0, 2.0).await.unwrap_err();
    device.remove("no-location");
    device.write("no-remove.gps", "");
    device.state.restore(&device.adb, PHONE).await;
    assert!(!device.state.needs_restore());
    assert_eq!(device.read("mock-mode").as_deref(), Some("default"));
}

#[tokio::test]
async fn a_failed_list_of_providers_does_not_prove_that_they_are_gone() {
    // A missing service only leaves the list empty.
    for (exit_code, blocking) in [("1", false), ("1", true), ("0", false), ("0", true)] {
        let device = Device::new("no-list");
        device.locate(PHONE, 1.0, 2.0).await.unwrap();
        let restore = async || {
            if blocking {
                device.state.restore_blocking(&device.adb, PHONE);
            } else {
                device.state.restore(&device.adb, PHONE).await;
            }
        };
        device.write("no-remove.gps", "");
        device.write("no-list", exit_code);
        restore().await;
        assert!(device.state.is_remembered(TEST_PROVIDER_KEYS[0]));
        assert!(!device.state.is_remembered(TEST_PROVIDER_KEYS[1]));
        assert_eq!(device.read("mock-mode").as_deref(), Some("allow"));

        // The next list shows that it is gone.
        device.remove("no-list");
        device.remove("provider.gps");
        restore().await;
        assert!(!device.state.needs_restore());
        assert_eq!(device.read("mock-mode").as_deref(), Some("default"));
    }
}

#[tokio::test]
async fn settings_only_go_back_to_the_phone_they_came_from() {
    let device = Device::new("other-phone");
    device.state.bind("hw-A'1").unwrap();
    device.write("hardware", "A'1");
    device.write("system.accelerometer_rotation", "1");
    device.write("no-rotation", "");
    device.turn(DeviceOrientation::LandscapeLeft).await.unwrap();
    let automatic = || device.read("system.accelerometer_rotation");

    device.write("hardware", "B2");
    assert_eq!(device.state.bind("hw-B2"), Err("hw-A'1".to_string()));
    device.state.restore(&device.adb, PHONE).await;
    device.state.restore_blocking(&device.adb, PHONE);
    assert_eq!(automatic().as_deref(), Some("0"));
    assert!(device.state.needs_restore());

    device.write("hardware", "A'1");
    device.state.restore(&device.adb, PHONE).await;
    assert_eq!(automatic().as_deref(), Some("1"));
    // The flow still wants its orientation, and on the same phone.
    device.state.bind("hw-B2").unwrap_err();
    device.state.forget_wanted();
    device.state.bind("hw-B2").unwrap();
}

#[tokio::test]
async fn an_emulator_without_a_console_uses_test_providers() {
    let device = Device::new("no-console");
    device.write("no-console", "");
    device.write("mock-mode", "allow");
    device.locate(EMULATOR, 1.5, 2.5).await.unwrap();
    assert_eq!(device.read("provider.gps").as_deref(), Some("1.5,2.5"));
    device.state.restore(&device.adb, EMULATOR).await;
    // It was allowed before the run.
    assert_eq!(device.read("mock-mode").as_deref(), Some("allow"));
}

#[tokio::test]
async fn a_device_that_refuses_test_locations_reports_why() {
    let device = Device::new("refused");
    device.write("no-location", "");
    let err = device.locate(PHONE, 1.0, 2.0).await.unwrap_err();
    assert!(
        matches!(&err, AndroidDriverError::Unsupported(reason)
            if reason.contains("Android 12") && reason.ends_with("Unknown command: providers")),
        "{err}"
    );

    device.remove("no-location");
    device.write("mock-mode", "deny");
    let err = run_location_command(
        &device.adb,
        PHONE,
        "cmd location providers add-test-provider gps",
        &device.cancel,
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string()
            .ends_with("java.lang.SecurityException: not allowed to perform MOCK_LOCATION"),
        "{err}"
    );
}

#[tokio::test]
async fn a_restarted_session_gets_the_settings_of_the_flow_again() {
    let device = Device::new("reapply");
    device.write("global.airplane_mode_on", "0");
    device.write("no-rotation", "");
    device.turn(DeviceOrientation::LandscapeLeft).await.unwrap();
    device.airplane(Some(true)).await.unwrap();
    device.locate(PHONE, 1.0, 2.0).await.unwrap();
    device.state.restore(&device.adb, PHONE).await;
    assert_eq!(device.read("system.user_rotation"), None);

    device
        .state
        .reapply(&device.adb, PHONE, &device.cancel)
        .await
        .unwrap();
    assert_eq!(device.read("system.user_rotation").as_deref(), Some("1"));
    assert_eq!(device.read("global.airplane_mode_on").as_deref(), Some("1"));
    assert_eq!(device.read("provider.gps").as_deref(), Some("1,2"));

    device.state.restore(&device.adb, PHONE).await;
    device.state.forget_wanted();
    device
        .state
        .reapply(&device.adb, PHONE, &device.cancel)
        .await
        .unwrap();
    assert!(!device.state.needs_restore());
}

#[tokio::test]
async fn a_cancelled_step_changes_nothing() {
    let device = Device::new("cancelled");
    device.cancel.cancel();
    for result in [
        device.turn(DeviceOrientation::LandscapeLeft).await,
        device.airplane(None).await,
        device.locate(EMULATOR, 1.0, 2.0).await,
    ] {
        assert!(matches!(result, Err(AndroidDriverError::Cancelled)));
    }
    assert!(!device.state.needs_restore());
}

#[test]
fn parses_what_devices_print() {
    for (text, rotation) in [
        ("cur=1x2 mCurrentRotation=ROTATION_90 x", Some("1")),
        ("mCurrentRotation=ROTATION_270", Some("3")),
        ("mCurrentRotation=2\n", Some("2")),
        ("mCurrentRotation=ROTATION_0", Some("0")),
        ("cur=1x2", None),
    ] {
        assert_eq!(parse_display_rotation(text), rotation, "{text}");
    }
    for (text, mode) in [
        ("MOCK_LOCATION: allow; rejectTime=+289ms ago", "allow"),
        ("MOCK_LOCATION: deny", "deny"),
        ("MOCK_LOCATION: foreground; time=+1s ago", "foreground"),
        ("MOCK_LOCATION: default; time=+1s ago", "default"),
        ("No operations.\nDefault mode: deny", "default"),
    ] {
        assert_eq!(parse_mock_location_mode(text), mode, "{text}");
    }
}
