//! Runs the offline self-test of `scripts/install.sh` and `scripts/release-notes.sh` in CI.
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
