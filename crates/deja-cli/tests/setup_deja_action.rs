//! Static checks on `.github/actions/setup-deja/action.yml`, and offline runs of its install script.
#![cfg(unix)]

#[path = "../../deja-core/tests/support/executable.rs"]
mod executable;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use executable::make_executable;

use deja_core::{YamlValue, parse_yaml_documents};
use sha2::{Digest, Sha256};

fn action() -> YamlValue {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.github/actions/setup-deja/action.yml");
    let mut docs = parse_yaml_documents(&fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(docs.len(), 1);
    docs.remove(0)
}

fn steps(action: &YamlValue) -> &[YamlValue] {
    let runs = action.get("runs").unwrap();
    assert_eq!(text(runs, "using"), "composite");
    runs.get("steps").and_then(YamlValue::as_seq).unwrap()
}

fn text<'a>(value: &'a YamlValue, key: &str) -> &'a str {
    value.get(key).and_then(YamlValue::as_str).unwrap_or("")
}

#[test]
fn inputs_and_outputs_are_the_documented_ones() {
    let action = action();
    let keys = |section: &str| -> Vec<String> {
        let entries = action.get(section).and_then(YamlValue::as_map).unwrap();
        entries.iter().map(|(key, _)| key.clone()).collect()
    };
    assert_eq!(keys("inputs"), ["version", "github-token", "cache-runner"]);
    assert_eq!(
        keys("outputs"),
        ["deja-path", "version", "runner-cache-key"]
    );
}

#[test]
fn scripts_get_values_only_through_env() {
    let action = action();
    let mut scripts = 0;
    for step in steps(&action) {
        let run = text(step, "run");
        if run.is_empty() {
            continue;
        }
        scripts += 1;
        assert_eq!(text(step, "shell"), "bash");
        assert!(run.starts_with("set -euo pipefail\n"), "{run}");
        assert!(!run.contains("${{"), "expression in a script: {run}");
        assert!(!run.contains("eval "), "eval in a script: {run}");
        for shell in ["| sh", "| bash", "|sh", "|bash"] {
            assert!(!run.contains(shell), "download piped to a shell: {run}");
        }
        let syntax = Command::new("bash").args(["-n", "-c", run]).status();
        assert!(syntax.unwrap().success());
    }
    assert_eq!(scripts, 2);
}

/// A runner with a fake `curl` that serves files from `site/` by their name.
struct Runner(PathBuf);

const CURL: &str = r#"#!/bin/sh
for arg; do
  [ "$previous" = --output ] && output="$arg"
  [ "$previous" = --config ] && cat >>"$SITE/stdin"
  previous="$arg"
done
echo "$previous" >>"$SITE/urls"
cp "$SITE/${previous##*/}" "$output" 2>/dev/null || exit 22
"#;

impl Runner {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("deja-setup-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for dir in ["site", "bin", "temp"] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        let runner = Self(root);
        runner.write("bin/curl", CURL);
        make_executable(&runner.0.join("bin/curl"));
        let binary = "#!/bin/sh\necho 'deja 1.2.3'\n";
        runner.write("site/deja-1.2.3-linux-x64", binary);
        let sum = hex::encode(Sha256::digest(binary));
        runner.write("site/SHA256SUMS", &format!("{sum}  deja-1.2.3-linux-x64\n"));
        runner.write(
            "site/latest",
            r#"{"name":"x","tag_name":"v1.2.3","body":"\"tag_name\": \"v9.9.9\""}"#,
        );
        runner
    }

    fn write(&self, rel: &str, contents: &str) {
        fs::write(self.0.join(rel), contents).unwrap();
    }

    fn read(&self, rel: &str) -> String {
        fs::read_to_string(self.0.join(rel)).unwrap_or_default()
    }

    /// Runs the install step. Returns whether it passed, and its log.
    fn install(&self, version: &str, arch: &str) -> (bool, String) {
        let action = action();
        let path = format!(
            "{}:{}",
            self.0.join("bin").display(),
            std::env::var("PATH").unwrap()
        );
        let out = Command::new("bash")
            .args([
                "--noprofile",
                "--norc",
                "-c",
                text(&steps(&action)[0], "run"),
            ])
            .current_dir(&self.0)
            .env("PATH", path)
            .env("SITE", self.0.join("site"))
            .env("INPUT_VERSION", version)
            .env("INPUT_TOKEN", "test-token")
            .env("RUNNER_OS", "Linux")
            .env("RUNNER_ARCH", arch)
            .env("RUNNER_TEMP", self.0.join("temp"))
            .env("GITHUB_PATH", self.0.join("path"))
            .env("GITHUB_OUTPUT", self.0.join("output"))
            .env_remove("GITHUB_SERVER_URL")
            .output()
            .unwrap();
        let log = [out.stdout, out.stderr].concat();
        (out.status.success(), String::from_utf8(log).unwrap())
    }

    fn assert_refused(&self, version: &str, arch: &str, message: &str) {
        let (passed, log) = self.install(version, arch);
        assert!(!passed && log.contains(message), "{log}");
        assert!(!self.0.join("temp/deja").exists(), "installed anyway");
        assert_eq!(self.read("path") + &self.read("output"), "");
        // The scratch folder is gone too.
        assert_eq!(fs::read_dir(self.0.join("temp")).unwrap().count(), 0);
    }
}

impl Drop for Runner {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn installs_a_verified_binary() {
    for version in ["latest", "v1.2.3", "1.2.3"] {
        let runner = Runner::new(&format!("ok-{version}"));
        let (passed, log) = runner.install(version, "X64");
        assert!(passed, "{log}");
        let bin = runner.0.join("temp/deja/bin");
        assert_eq!(runner.read("path"), format!("{}\n", bin.display()));
        assert_eq!(
            runner.read("output"),
            format!("deja-path={}\nversion=1.2.3\n", bin.join("deja").display())
        );
        let urls = runner.read("site/urls");
        assert!(urls.ends_with("/releases/download/v1.2.3/deja-1.2.3-linux-x64\n"));
        // The token goes only to the API, and never in an argument.
        let header = "header = \"Authorization: Bearer test-token\"\n";
        let sent = runner.read("site/stdin");
        assert_eq!(sent, if version == "latest" { header } else { "" });
    }
}

#[test]
fn refuses_what_it_cannot_verify() {
    let runner = Runner::new("bad");
    runner.assert_refused("v1.2.3", "ARM64", "has no binary for linux-arm64");
    runner.assert_refused("v1.2.3", "ARM", "no deja binary for this runner");
    for version in [
        "",
        "main",
        "1.2",
        "../1.2.3",
        "1.2.3; touch pwned",
        "1.2.3\nx",
    ] {
        runner.assert_refused(version, "X64", "The version must be latest");
    }
    assert!(!runner.0.join("pwned").exists());

    runner.write("site/deja-1.2.3-linux-x64", "#!/bin/sh\ntouch pwned\n");
    runner.assert_refused("v1.2.3", "X64", "Checksum mismatch");
    assert!(!runner.0.join("pwned").exists(), "ran an unverified binary");
    fs::remove_file(runner.0.join("site/SHA256SUMS")).unwrap();
    runner.assert_refused("v1.2.3", "X64", "Could not download SHA256SUMS");
}
