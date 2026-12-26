//! Theme and status bar of an Android device, for `deja shots`. The counterpart of
//! [`deja_driver_ios::ScreenSetup`].

use std::sync::{Mutex, MutexGuard};

use deja_driver_ios::Appearance;

use crate::android_proxy::AdbDevice;
use crate::driver_factory::SimulatorScreen;

/// Whether the status bar listens to [`DEMO_ACTION`].
const DEMO_ALLOWED: &str = "sysui_demo_allowed";
const DEMO_ACTION: &str = "com.android.systemui.demo";
/// 9:41, a full battery, full signal and no notifications.
const DEMO_COMMANDS: [&[&str]; 5] = [
    &["enter"],
    &["clock", "-e", "hhmm", "0941"],
    &["battery", "-e", "level", "100", "-e", "plugged", "false"],
    &[
        "network", "-e", "wifi", "show", "-e", "level", "4", "-e", "fully", "true",
    ],
    &["notifications", "-e", "visible", "false"],
];
const NIGHT_MODES: [&str; 5] = ["no", "yes", "auto", "custom_schedule", "custom_bedtime"];

/// How the device was before.
#[derive(Debug, Default)]
struct Prior {
    night_mode: Option<&'static str>,
    /// The value of [`DEMO_ALLOWED`], if it was changed. The inner one is `None` if it was not set.
    demo_allowed: Option<Option<String>>,
}

#[derive(Debug)]
pub struct AndroidScreen {
    device: AdbDevice,
    prior: Mutex<Prior>,
}

impl AndroidScreen {
    #[must_use]
    pub fn new(device: AdbDevice) -> Self {
        Self {
            device,
            prior: Mutex::default(),
        }
    }

    fn prior(&self) -> MutexGuard<'_, Prior> {
        self.prior.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn demo(&self, command: &[&str]) -> Result<(), String> {
        let start = [
            "shell",
            "am",
            "broadcast",
            "-a",
            DEMO_ACTION,
            "-e",
            "command",
        ];
        self.device.run(&[&start[..], command].concat()).map(drop)
    }

    /// `None` if the device does not say, or has no themes.
    fn night_mode(&self) -> Result<Option<&'static str>, String> {
        let output = self.device.run(&["shell", "cmd", "uimode", "night"])?;
        Ok(parse_night_mode(&output))
    }

    fn set_night_mode(&self, mode: &str) -> Result<(), String> {
        self.device
            .run(&["shell", "cmd", "uimode", "night", mode])?;
        // The command can exit with 0 without an effect.
        match self.night_mode()? {
            Some(now) if now == mode => Ok(()),
            now => Err(format!(
                "{} did not change its night mode to `{mode}` (it is `{}`)",
                self.device.serial,
                now.unwrap_or("unknown")
            )),
        }
    }
}

/// The mode in `Night mode: yes`.
fn parse_night_mode(output: &str) -> Option<&'static str> {
    let mode = output
        .lines()
        .find_map(|line| line.trim().strip_prefix("Night mode:"))?
        .trim();
    NIGHT_MODES.into_iter().find(|known| *known == mode)
}

impl SimulatorScreen for AndroidScreen {
    fn override_status_bar(&self) -> Result<(), String> {
        let allowed = self.device.setting(DEMO_ALLOWED)?;
        // Only the first value is the user's own.
        self.prior().demo_allowed.get_or_insert(allowed);
        self.device.put_setting(DEMO_ALLOWED, "1")?;
        DEMO_COMMANDS
            .into_iter()
            .try_for_each(|command| self.demo(command))
    }

    fn clear_status_bar(&self) -> Result<(), String> {
        let Some(allowed) = self.prior().demo_allowed.clone() else {
            return Ok(());
        };
        // Before the setting, because the status bar ignores this once demo mode is not allowed. If it fails,
        // the setting is still put back.
        let exited = self.demo(&["exit"]);
        match allowed {
            Some(value) => self.device.put_setting(DEMO_ALLOWED, &value)?,
            None => self.device.delete_setting(DEMO_ALLOWED)?,
        }
        exited?;
        self.prior().demo_allowed = None;
        Ok(())
    }

    fn appearance(&self) -> Result<Option<Appearance>, String> {
        let mode = self.night_mode()?;
        let mut prior = self.prior();
        prior.night_mode = prior.night_mode.or(mode);
        // A schedule is neither, but `restore_appearance` knows what it was.
        Ok(mode.map(|mode| match mode {
            "yes" => Appearance::Dark,
            _ => Appearance::Light,
        }))
    }

    fn set_appearance(&self, appearance: Appearance) -> Result<(), String> {
        self.set_night_mode(match appearance {
            Appearance::Light => "no",
            Appearance::Dark => "yes",
        })
    }

    fn restore_appearance(&self, prior: Appearance) -> Result<(), String> {
        let mode = self.prior().night_mode;
        match mode {
            Some(mode) => self.set_night_mode(mode),
            None => self.set_appearance(prior),
        }
    }

    fn restore_hint(&self) -> String {
        let serial = &self.device.serial;
        let mode = self.prior().night_mode.unwrap_or("no");
        format!(
            "could not restore the device's status bar or theme; `adb -s {serial} shell am broadcast -a {DEMO_ACTION} -e command exit` and `adb -s {serial} shell cmd uimode night {mode}` do it by hand"
        )
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::net_ca::TempCaDir as TempDir;
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::Path;

    /// An `adb` that keeps the night mode and settings as files and logs every change. It fails for broadcasts
    /// whose command has a file `<command>.fail`, and ignores a new night mode if there is a file `stuck`.
    fn fake_screen(root: &Path, night_mode: &str) -> AndroidScreen {
        let adb = root.join("adb");
        let script = format!(
            r#"#!/bin/sh
cd "{}" || exit 9
[ "$1 $2 $3" = "-s emulator-5554 shell" ] || exit 8
shift 3
case "$*" in
  "cmd uimode night") echo "Night mode: $(/bin/cat night)" ;;
  "cmd uimode night "*) echo "night $4" >> log; [ -f stuck ] || echo "$4" > night ;;
  "settings get global "*) if [ -f "$4" ]; then /bin/cat "$4"; else echo null; fi ;;
  "settings put global "*) eval "value=$5"; echo "$value" > "$4"; echo "put $4 $value" >> log ;;
  "settings delete global "*) /bin/rm -f "$4"; echo "delete $4" >> log ;;
  "am broadcast -a com.android.systemui.demo -e command "*)
    shift 6; echo "demo $*" >> log
    if [ -f "$1.fail" ]; then echo "no broadcast" >&2; exit 1; fi ;;
  *) echo "unexpected $*" >&2; exit 7 ;;
esac
"#,
            root.display()
        );
        fs::write(&adb, script).unwrap();
        crate::test_executable::make_executable(&adb);
        fs::write(root.join("night"), night_mode).unwrap();
        AndroidScreen::new(AdbDevice {
            adb,
            env: BTreeMap::new(),
            serial: "emulator-5554".to_string(),
        })
    }

    fn log(root: &Path) -> Vec<String> {
        let log = fs::read_to_string(root.join("log")).unwrap_or_default();
        log.lines().map(str::to_string).collect()
    }

    #[test]
    fn every_night_mode_is_put_back() {
        for (mode, appearance) in [
            ("no", Appearance::Light),
            ("yes", Appearance::Dark),
            ("auto", Appearance::Light),
            ("custom_schedule", Appearance::Light),
        ] {
            let root = TempDir::new("screen-night");
            let screen = fake_screen(&root.0, mode);
            assert_eq!(screen.appearance().unwrap(), Some(appearance));
            screen.set_appearance(Appearance::Light).unwrap();
            screen.set_appearance(Appearance::Dark).unwrap();
            // Reading it again must not replace what it was at first.
            assert_eq!(screen.appearance().unwrap(), Some(Appearance::Dark));
            screen.restore_appearance(appearance).unwrap();
            let expected = ["night no", "night yes", &format!("night {mode}")];
            assert_eq!(log(&root.0), expected);
        }
    }

    #[test]
    fn a_night_mode_that_is_unknown_or_does_not_change_is_noticed() {
        let root = TempDir::new("screen-stuck");
        let screen = fake_screen(&root.0, "unknown");
        assert_eq!(screen.appearance().unwrap(), None);
        fs::write(root.0.join("night"), "no").unwrap();
        fs::write(root.0.join("stuck"), "").unwrap();
        let err = screen.set_appearance(Appearance::Dark).unwrap_err();
        assert!(err.contains("did not change its night mode"), "{err}");
    }

    #[test]
    fn demo_mode_shows_a_clean_status_bar_and_ends() {
        for before in [None, Some("0"), Some("1")] {
            let root = TempDir::new("screen-demo");
            let screen = fake_screen(&root.0, "no");
            let setting = root.0.join(DEMO_ALLOWED);
            if let Some(before) = before {
                fs::write(&setting, before).unwrap();
            }
            screen.override_status_bar().unwrap();
            screen.clear_status_bar().unwrap();
            // There is nothing left to undo.
            screen.clear_status_bar().unwrap();
            let restored = match before {
                None => "delete sysui_demo_allowed".to_string(),
                Some(before) => format!("put sysui_demo_allowed {before}"),
            };
            assert_eq!(
                log(&root.0),
                [
                    "put sysui_demo_allowed 1",
                    "demo enter",
                    "demo clock -e hhmm 0941",
                    "demo battery -e level 100 -e plugged false",
                    "demo network -e wifi show -e level 4 -e fully true",
                    "demo notifications -e visible false",
                    "demo exit",
                    &restored,
                ]
            );
            let now = fs::read_to_string(&setting).ok();
            assert_eq!(now.as_deref().map(str::trim), before);
        }
    }

    #[test]
    fn a_half_finished_override_is_undone() {
        let root = TempDir::new("screen-half");
        let screen = fake_screen(&root.0, "no");
        fs::write(root.0.join("battery.fail"), "").unwrap();
        fs::write(root.0.join("exit.fail"), "").unwrap();
        assert!(screen.override_status_bar().is_err());
        // The setting goes back even if the status bar does not answer.
        assert!(screen.clear_status_bar().is_err());
        assert!(!root.0.join(DEMO_ALLOWED).exists());
        fs::remove_file(root.0.join("exit.fail")).unwrap();
        screen.clear_status_bar().unwrap();
        assert_eq!(log(&root.0).last().unwrap(), "delete sysui_demo_allowed");
    }
}
