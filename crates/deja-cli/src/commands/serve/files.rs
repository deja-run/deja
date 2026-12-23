//! The only way `deja serve` finds files: below `.deja/`, and never through a symbolic link.

use std::fs;
use std::io::{ErrorKind, Read as _};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::fs_safe::{open_read_nofollow, path_inside};
use crate::trace::html::is_png;

const MAX_PNG_BYTES: u64 = 64 * 1024 * 1024;

/// Why a path is not served. Says nothing about where the workspace is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Refusal {
    /// Not a plain relative path.
    Invalid,
    /// A symbolic link, or a kind of file that is not served.
    Forbidden,
    NotFound,
}

/// The `.deja` directory of a workspace. It may not exist yet.
pub(super) struct DejaDir {
    root: PathBuf,
}

/// Whether `name` is one plain path component on every platform.
fn is_plain_name(name: &str) -> bool {
    !matches!(name, "" | "." | "..")
        && !name.contains(|ch: char| matches!(ch, '/' | '\\' | ':') || ch.is_control())
}

impl DejaDir {
    pub(super) fn new(workspace_root: &Path) -> Self {
        Self {
            root: workspace_root.join(".deja"),
        }
    }

    /// The canonical path of `relative`, which is separated by `/`. Links are refused also if they
    /// stay inside: Déjà creates none.
    pub(super) fn resolve(&self, relative: &str) -> Result<PathBuf, Refusal> {
        if !relative.split('/').all(is_plain_name) {
            return Err(Refusal::Invalid);
        }
        let mut path = self.root.clone();
        check_no_link(&path)?;
        for name in relative.split('/') {
            path.push(name);
            check_no_link(&path)?;
        }
        let canonical = |path: &Path| fs::canonicalize(path).map_err(|_| Refusal::NotFound);
        let (root, path) = (canonical(&self.root)?, canonical(&path)?);
        if path_inside(&root, &path) {
            Ok(path)
        } else {
            Err(Refusal::Forbidden)
        }
    }

    /// Like [`Self::resolve`], for a directory.
    pub(super) fn resolve_dir(&self, relative: &str) -> Result<PathBuf, Refusal> {
        self.resolve(relative).and_then(|path| {
            if path.is_dir() {
                Ok(path)
            } else {
                Err(Refusal::NotFound)
            }
        })
    }

    /// The bytes of a PNG file. Nothing else is served, whatever its name.
    pub(super) fn read_png(&self, relative: &str) -> Result<Vec<u8>, Refusal> {
        // The path first, so that the answer to a traversal does not depend on the extension.
        if !relative.split('/').all(is_plain_name) {
            return Err(Refusal::Invalid);
        }
        if !Path::new(relative)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("png"))
        {
            return Err(Refusal::Forbidden);
        }
        let path = self.resolve(relative)?;
        let file = open_read_nofollow(&path).map_err(|_| Refusal::NotFound)?;
        let mut bytes = Vec::new();
        file.take(MAX_PNG_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Refusal::NotFound)?;
        if bytes.len() as u64 > MAX_PNG_BYTES || !is_png(&bytes) {
            return Err(Refusal::Forbidden);
        }
        Ok(bytes)
    }

    /// Names and modification times of the directories in `relative`. Empty if it cannot be read.
    pub(super) fn directories(&self, relative: &str) -> Vec<(String, SystemTime)> {
        let Some(entries) = self
            .resolve_dir(relative)
            .ok()
            .and_then(|dir| fs::read_dir(dir).ok())
        else {
            return Vec::new();
        };
        entries
            .flatten()
            .filter_map(|entry| {
                // Not followed if it is a symbolic link.
                let meta = entry.metadata().ok().filter(fs::Metadata::is_dir)?;
                let name = entry.file_name().into_string().ok()?;
                is_plain_name(&name).then(|| {
                    let modified = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                    (name, modified)
                })
            })
            .collect()
    }
}

fn check_no_link(path: &Path) -> Result<(), Refusal> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(Refusal::Forbidden),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == ErrorKind::PermissionDenied => Err(Refusal::Forbidden),
        Err(_) => Err(Refusal::NotFound),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trace::test_support::TempDir;

    const PNG: &[u8] = b"\x89PNG\r\n\x1a\npixels";

    #[test]
    fn only_png_files_below_deja_are_read() {
        let ws = TempDir::new();
        let files = DejaDir::new(&ws.0);
        assert_eq!(files.read_png("a.png"), Err(Refusal::NotFound), "no .deja");

        fs::create_dir_all(ws.0.join(".deja/shots")).unwrap();
        for (name, bytes) in [
            (".deja/shots/a.png", PNG),
            (".deja/shots/text.png", b"secret"),
            (".deja/shots/shots.json", b"{}"),
            ("outside.png", PNG),
        ] {
            fs::write(ws.0.join(name), bytes).unwrap();
        }
        assert_eq!(files.read_png("shots/a.png").unwrap(), PNG);
        for (path, refusal) in [
            ("", Refusal::Invalid),
            ("/shots/a.png", Refusal::Invalid),
            ("../outside.png", Refusal::Invalid),
            ("shots/../../outside.png", Refusal::Invalid),
            ("shots/../shots/a.png", Refusal::Invalid),
            ("shots/./a.png", Refusal::Invalid),
            ("shots//a.png", Refusal::Invalid),
            ("..\\outside.png", Refusal::Invalid),
            ("C:/a.png", Refusal::Invalid),
            ("shots/a.png\0", Refusal::Invalid),
            ("shots/shots.json", Refusal::Forbidden),
            ("shots/text.png", Refusal::Forbidden),
            ("shots", Refusal::Forbidden),
            ("shots/b.png", Refusal::NotFound),
        ] {
            assert_eq!(files.read_png(path), Err(refusal), "{path:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn links_are_refused_at_every_level() {
        use std::os::unix::fs::symlink;
        let ws = TempDir::new();
        fs::create_dir_all(ws.0.join(".deja/shots")).unwrap();
        fs::create_dir_all(ws.0.join("outside")).unwrap();
        fs::write(ws.0.join("outside/a.png"), PNG).unwrap();
        fs::write(ws.0.join(".deja/shots/a.png"), PNG).unwrap();
        symlink(ws.0.join("outside"), ws.0.join(".deja/dir")).unwrap();
        symlink(ws.0.join("outside/a.png"), ws.0.join(".deja/file.png")).unwrap();
        symlink("shots/a.png", ws.0.join(".deja/inside.png")).unwrap();
        let files = DejaDir::new(&ws.0);
        for path in ["dir/a.png", "file.png", "inside.png"] {
            assert_eq!(files.read_png(path), Err(Refusal::Forbidden), "{path}");
        }
        assert!(files.directories("dir").is_empty());

        let other = TempDir::new();
        symlink(ws.0.join(".deja"), other.0.join(".deja")).unwrap();
        let files = DejaDir::new(&other.0);
        assert_eq!(files.read_png("shots/a.png"), Err(Refusal::Forbidden));
    }
}
