//! A short temporary directory for the daemon's browsers, for when the daemon's own is too long.

use std::fs::{self, DirBuilder};
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tracing::warn;

use crate::daemon::paths::MAX_UNIX_SOCKET_PATH_BYTES;
use crate::fs_safe::{FileIdentity, temp_nonce};

/// What Chromium adds to `$TMPDIR` for the socket that guards its profile. Google Chrome uses a
/// shorter name.
const CHROMIUM_SOCKET_SUFFIX: &str = "/.org.chromium.Chromium.XXXXXX/SingletonSocket";
const SHORT_TEMP_ROOT: &str = "/tmp";

/// A private (`0700`) directory directly in `/tmp`, deleted with its contents on drop.
#[derive(Debug)]
pub struct ShortTempDir {
    path: PathBuf,
    created: FileIdentity,
}

impl ShortTempDir {
    /// Creates one if Chromium cannot bind its socket under `temp_dir`. A daemon directory can be up
    /// to 93 bytes long, which leaves too little of the limit for Chromium.
    pub fn if_needed(temp_dir: &Path) -> io::Result<Option<Self>> {
        let socket_len = temp_dir.as_os_str().len() + CHROMIUM_SOCKET_SUFFIX.len();
        if socket_len <= MAX_UNIX_SOCKET_PATH_BYTES {
            return Ok(None);
        }
        Self::create_in(Path::new(SHORT_TEMP_ROOT)).map(Some)
    }

    fn create_in(parent: &Path) -> io::Result<Self> {
        let path = parent.join(format!("deja-browser-{}", temp_nonce()));
        // Fails if there is anything at `path`, so nobody else can own what is there now.
        DirBuilder::new().mode(0o700).create(&path)?;
        let created = FileIdentity::from_metadata(&fs::symlink_metadata(&path)?);
        Ok(Self { path, created })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn is_unchanged(&self) -> bool {
        fs::symlink_metadata(&self.path)
            .is_ok_and(|meta| meta.is_dir() && FileIdentity::from_metadata(&meta) == self.created)
    }
}

impl Drop for ShortTempDir {
    fn drop(&mut self) {
        if !self.is_unchanged() || fs::remove_dir_all(&self.path).is_ok() {
            return;
        }
        // A browser process that is still ending may have added or removed a file meanwhile.
        std::thread::sleep(Duration::from_millis(50));
        if self.is_unchanged()
            && let Err(err) = fs::remove_dir_all(&self.path)
        {
            warn!(error = %err, "could not delete the temporary directory of the daemon's browsers");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt, symlink};

    use super::*;

    #[test]
    fn only_a_temp_dir_too_long_for_chromium_is_replaced() {
        let longest = MAX_UNIX_SOCKET_PATH_BYTES - CHROMIUM_SOCKET_SUFFIX.len();
        let fits = format!("/{}", "d".repeat(longest - 1));
        assert!(ShortTempDir::if_needed(Path::new(&fits)).unwrap().is_none());

        let dir = ShortTempDir::if_needed(Path::new(&format!("{fits}d")))
            .unwrap()
            .expect("one byte too long");
        let path = dir.path().to_path_buf();
        assert!(path.as_os_str().len() <= longest, "{}", path.display());
        let meta = fs::symlink_metadata(&path).unwrap();
        assert!(meta.is_dir());
        assert_eq!(meta.mode() & 0o777, 0o700);
        // The socket Chromium would bind really fits.
        let socket_dir = path.join(".org.chromium.Chromium.abcdef");
        fs::create_dir(&socket_dir).unwrap();
        std::os::unix::net::UnixListener::bind(socket_dir.join("SingletonSocket")).unwrap();

        drop(dir);
        assert!(!path.exists());
    }

    #[test]
    fn a_replaced_directory_is_not_deleted() {
        let dir = ShortTempDir::create_in(&std::env::temp_dir()).unwrap();
        let path = dir.path().to_path_buf();
        let moved = path.with_extension("moved");
        fs::rename(&path, &moved).unwrap();
        fs::write(moved.join("file"), "keep").unwrap();
        symlink(&moved, &path).unwrap();
        drop(dir);
        assert!(moved.join("file").is_file());
        fs::remove_file(&path).unwrap();
        fs::remove_dir_all(&moved).unwrap();
    }
}
