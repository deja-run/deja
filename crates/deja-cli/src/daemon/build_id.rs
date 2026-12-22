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

/// How a daemon's build compares with an executable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildMatch {
    Same,
    /// Confirmed to be another build.
    Different,
    /// The versions agree, but one side could not hash its executable. Not a reason to replace a
    /// daemon: its successor would be just as unknown, so every run would replace it again.
    Unknown,
}

/// Compares a daemon with the binary at `exe`.
///
/// `reports_build_ids` is false for daemons that predate build IDs. They cannot run a binary whose
/// build ID is known, because that binary would report one.
#[must_use]
pub fn compare_daemon_with_exe(
    daemon_version: &str,
    daemon_build_id: Option<&str>,
    reports_build_ids: bool,
    exe: &Path,
) -> BuildMatch {
    compare(
        daemon_version,
        daemon_build_id,
        reports_build_ids,
        build_id_for_exe(exe).as_deref(),
    )
}

fn compare(
    version: &str,
    build_id: Option<&str>,
    reports_build_ids: bool,
    expected: Option<&str>,
) -> BuildMatch {
    match (build_id, expected) {
        (Some(actual), Some(expected)) if actual == expected => BuildMatch::Same,
        (Some(_), Some(_)) => BuildMatch::Different,
        _ if version != env!("CARGO_PKG_VERSION") => BuildMatch::Different,
        (None, Some(_)) if !reports_build_ids => BuildMatch::Different,
        _ => BuildMatch::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_confirmed_differences_count_as_another_build() {
        use BuildMatch::{Different, Same, Unknown};
        let ours = env!("CARGO_PKG_VERSION");
        for (version, build_id, reports_build_ids, expected, result) in [
            (ours, Some("a"), true, Some("a"), Same),
            (ours, Some("a"), true, Some("b"), Different),
            // One side could not read its executable.
            (ours, Some("a"), true, None, Unknown),
            (ours, None, true, Some("a"), Unknown),
            (ours, None, true, None, Unknown),
            ("0.0.0", Some("a"), true, None, Different),
            ("0.0.0", None, true, Some("a"), Different),
            // The daemon predates build IDs.
            (ours, None, false, Some("a"), Different),
            (ours, None, false, None, Unknown),
            ("0.0.0", None, false, None, Different),
        ] {
            assert_eq!(
                compare(version, build_id, reports_build_ids, expected),
                result,
                "{version} {build_id:?} {reports_build_ids} {expected:?}"
            );
        }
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
