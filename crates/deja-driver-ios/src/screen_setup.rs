//! Status bar and appearance of a simulator, for screenshots.
//!
//! These calls block: the caller has to be able to undo its changes in a destructor.

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::error::{IosDriverError, Result};
use crate::process::validate_udid;
use crate::simctl::SimctlEnv;

/// These commands normally take well under a second.
const TIMEOUT: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_millis(20);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Appearance {
    Light,
    Dark,
}

impl Appearance {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }
}

/// Runs `xcrun simctl status_bar` and `xcrun simctl ui` for one simulator.
#[derive(Debug, Clone)]
pub struct ScreenSetup {
    env: SimctlEnv,
    udid: String,
}

impl ScreenSetup {
    pub fn new(env: SimctlEnv, udid: &str) -> Result<Self> {
        Ok(Self {
            env,
            udid: validate_udid(udid)?,
        })
    }

    /// 9:41, a full battery and full signal.
    pub fn override_status_bar(&self) -> Result<()> {
        self.run(&status_bar_override_args(&self.udid)).map(|_| ())
    }

    pub fn clear_status_bar(&self) -> Result<()> {
        self.run(&["status_bar", &self.udid, "clear"]).map(|_| ())
    }

    /// `None` if this simulator has no light and dark appearance.
    pub fn appearance(&self) -> Result<Option<Appearance>> {
        let output = self.run(&["ui", &self.udid, "appearance"])?;
        Ok(match output.trim() {
            "light" => Some(Appearance::Light),
            "dark" => Some(Appearance::Dark),
            _ => None,
        })
    }

    pub fn set_appearance(&self, appearance: Appearance) -> Result<()> {
        self.run(&["ui", &self.udid, "appearance", appearance.as_str()])
            .map(|_| ())
    }

    fn run(&self, args: &[&str]) -> Result<String> {
        let mut command = Command::new("xcrun");
        command
            .arg("simctl")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(ref path) = self.env.env_path {
            command.env("PATH", path);
        }
        if let Some(ref dir) = self.env.developer_dir {
            command.env("DEVELOPER_DIR", dir);
        }
        let spawn_error = |source| IosDriverError::CommandSpawn {
            program: "xcrun".to_string(),
            source,
        };
        let failed = |status, stderr: String| IosDriverError::CommandFailed {
            program: "xcrun simctl".to_string(),
            args: args.join(" "),
            status,
            stderr,
        };
        let mut child = command.spawn().map_err(spawn_error)?;
        let deadline = Instant::now() + TIMEOUT;
        // The output is a few words, so it cannot fill the pipe before the process ends.
        let status = loop {
            if let Some(status) = child.try_wait().map_err(spawn_error)? {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(failed(None, format!("no answer in {TIMEOUT:?}")));
            }
            std::thread::sleep(POLL);
        };
        let mut stdout = String::new();
        let mut stderr = String::new();
        if let Some(mut pipe) = child.stdout.take() {
            let _ = pipe.read_to_string(&mut stdout);
        }
        if let Some(mut pipe) = child.stderr.take() {
            let _ = pipe.read_to_string(&mut stderr);
        }
        if status.success() {
            Ok(stdout)
        } else {
            Err(failed(status.code(), stderr.trim().to_string()))
        }
    }
}

fn status_bar_override_args(udid: &str) -> [&str; 13] {
    [
        "status_bar",
        udid,
        "override",
        "--time",
        "9:41",
        "--batteryState",
        "charged",
        "--batteryLevel",
        "100",
        "--wifiBars",
        "3",
        "--cellularBars",
        "4",
    ]
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    const UDID: &str = "11111111-2222-3333-4444-555555555555";

    /// An `xcrun` that logs its arguments, says the appearance is dark, and fails to clear.
    fn fake_xcrun(name: &str) -> (std::path::PathBuf, ScreenSetup) {
        let dir = std::env::temp_dir().join(format!("deja-screen-{name}-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let script = dir.join("xcrun");
        let log = dir.join("log");
        fs::write(
            &script,
            format!(
                "#!/bin/sh\necho \"$*\" >> '{}'\ncase \"$*\" in\n*clear) echo nope >&2; exit 3;;\n*appearance) echo dark;;\nesac\n",
                log.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let env = SimctlEnv {
            env_path: Some(format!("{}:/usr/bin:/bin", dir.display()).into()),
            developer_dir: None,
        };
        (dir, ScreenSetup::new(env, UDID).unwrap())
    }

    #[test]
    fn runs_the_documented_simctl_commands() {
        let (dir, screen) = fake_xcrun("commands");
        screen.override_status_bar().unwrap();
        assert_eq!(screen.appearance().unwrap(), Some(Appearance::Dark));
        screen.set_appearance(Appearance::Light).unwrap();
        let err = screen.clear_status_bar().unwrap_err().to_string();
        assert!(err.contains("nope"), "{err}");
        let log = fs::read_to_string(dir.join("log")).unwrap();
        let _ = fs::remove_dir_all(&dir);
        let expected = [
            "override --time 9:41 --batteryState charged --batteryLevel 100 --wifiBars 3 --cellularBars 4",
            "appearance",
            "appearance light",
            "clear",
        ];
        for (line, end) in log.lines().zip(expected) {
            assert!(line.contains(UDID) && line.ends_with(end), "{line}");
        }
        assert_eq!(log.lines().count(), expected.len());
    }

    #[test]
    fn refuses_an_invalid_udid() {
        assert!(ScreenSetup::new(SimctlEnv::default(), "booted").is_err());
    }
}
