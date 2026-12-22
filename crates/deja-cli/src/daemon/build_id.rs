//! Identifies which `deja` build a daemon runs, so clients can replace one left over from before an
//! upgrade or rebuild.

use std::fs::{self, Metadata};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::SystemTime;

use deja_core::fingerprint_file;

/// What makes a cached build ID stale: a rebuild or upgrade replaces or rewrites the file.
#[derive(Clone, PartialEq, Eq)]
struct ExeStamp {
    path: PathBuf,
    len: u64,
    modified: Option<SystemTime>,
}

impl ExeStamp {
    fn new(path: &Path, meta: &Metadata) -> Self {
        Self {
            path: path.to_path_buf(),
            len: meta.len(),
            modified: meta.modified().ok(),
        }
    }
}

/// SHA-256 (hex) of the executable at `exe`, or `None` if it cannot be read.
///
/// Cached until the file changes. A long-lived client such as `deja mcp` therefore compares daemons
/// with the binary it would start now, not with the one it was started from; otherwise, after an
/// upgrade, it would keep replacing daemons that are already up to date.
#[must_use]
pub fn build_id_for_exe(exe: &Path) -> Option<String> {
    static CACHE: Mutex<Option<(ExeStamp, String)>> = Mutex::new(None);

    let stamp = ExeStamp::new(exe, &fs::metadata(exe).ok()?);
    let mut cache = CACHE.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((cached, id)) = cache.as_ref()
        && *cached == stamp
    {
        return Some(id.clone());
    }
    let id = fingerprint_file(Path::new(""), exe).ok()?;
    *cache = Some((stamp, id.clone()));
    Some(id)
}

/// Build ID of the running process, computed once.
#[must_use]
pub fn current_build_id() -> Option<String> {
    static CURRENT: OnceLock<Option<String>> = OnceLock::new();
    CURRENT
        .get_or_init(|| build_id_for_exe(&std::env::current_exe().ok()?))
        .clone()
}

/// Whether a daemon reporting `daemon_version` and `daemon_build_id` runs the binary at `exe`.
///
/// The build ID decides, because equal bytes imply an equal version. A daemon that reports none is
/// older than build IDs, so it never matches. Versions are compared only when `exe` cannot be read.
#[must_use]
pub fn daemon_matches_exe(daemon_version: &str, daemon_build_id: Option<&str>, exe: &Path) -> bool {
    matches_build(
        daemon_version,
        daemon_build_id,
        build_id_for_exe(exe).as_deref(),
    )
}

fn matches_build(version: &str, build_id: Option<&str>, expected: Option<&str>) -> bool {
    match (build_id, expected) {
        (None, _) => false,
        (Some(actual), Some(expected)) => actual == expected,
        (Some(_), None) => version == env!("CARGO_PKG_VERSION"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_or_different_build_ids_never_match() {
        let version = env!("CARGO_PKG_VERSION");
        assert!(matches_build(version, Some("a"), Some("a")));
        assert!(!matches_build(version, Some("a"), Some("b")));
        assert!(!matches_build(version, None, Some("a")));
        assert!(!matches_build(version, None, None));
        assert!(matches_build(version, Some("a"), None));
        assert!(!matches_build("0.0.0", Some("a"), None));
    }

    #[test]
    fn build_id_is_the_file_digest_and_follows_rebuilds() {
        let exe = std::env::temp_dir().join(format!("deja-build-id-{}", std::process::id()));
        fs::write(&exe, b"abc").unwrap();
        let first = build_id_for_exe(&exe);
        assert_eq!(
            first.as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        fs::write(&exe, b"rebuilt").unwrap();
        assert_ne!(build_id_for_exe(&exe), first);
        fs::remove_file(&exe).unwrap();
        assert_eq!(build_id_for_exe(&exe), None);
    }

    #[test]
    fn current_build_id_is_stable() {
        let started = std::time::Instant::now();
        let id = current_build_id().expect("own executable is readable");
        eprintln!("hashed own executable in {:?}", started.elapsed());
        assert_eq!(id.len(), 64);
        assert_eq!(current_build_id(), Some(id));
    }
}
