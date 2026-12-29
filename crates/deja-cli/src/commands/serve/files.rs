//! The only way `deja serve` finds files: below `.deja/`, and never through a symbolic link. The one
//! exception is a JUnit report, which is read from exactly the path that a run report recorded.

use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde::de::DeserializeOwned;
use sha2::{Digest as _, Sha256};

use crate::fs_safe::{FileIdentity, path_inside};
use crate::trace::html::is_png;

const MAX_PNG_BYTES: u64 = 64 * 1024 * 1024;
const MAX_JSON_BYTES: u64 = 64 * 1024 * 1024;
const MAX_JUNIT_BYTES: u64 = 8 * 1024 * 1024;
/// [`deja_store::SQLITE_MEMORY_PATH`], relative to `.deja/`.
const STORE: &str = "memory/walks.sqlite";

/// Why a path is not served. Says nothing about where the workspace is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Refusal {
    /// Not a plain relative path.
    Invalid,
    /// A symbolic link, or a kind of file that is not served.
    Forbidden,
    NotFound,
}

/// A JUnit file as it is now, which may not be as the run that recorded it left it.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Junit {
    pub(super) xml: String,
    pub(super) modified: SystemTime,
    /// Of the whole file.
    pub(super) sha256: String,
}

impl Junit {
    /// Whether no test case failed, had an error or was skipped. `<` is always escaped in text and
    /// attributes, so these can only be elements.
    pub(super) fn passed(&self) -> bool {
        !["<failure", "<error", "<skipped"]
            .iter()
            .any(|element| self.xml.contains(element))
    }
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
        for name in relative.split('/') {
            // Everything on the way has to be a real directory.
            if !metadata_of_no_link(&path)?.is_dir() {
                return Err(Refusal::NotFound);
            }
            path.push(name);
        }
        metadata_of_no_link(&path)?;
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

    /// Opens the file that [`Self::resolve`] found at `path`, and makes sure it is still that file: a
    /// directory on the way could have been replaced by a link since.
    fn open_resolved(&self, relative: &str, path: &Path) -> Result<File, Refusal> {
        // Opening anything else, such as a pipe, could block.
        if !metadata_of_no_link(path)?.is_file() {
            return Err(Refusal::NotFound);
        }
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            // macOS can refuse links in the whole path, other systems only at its end.
            #[cfg(target_os = "macos")]
            options.custom_flags(libc::O_NOFOLLOW_ANY | libc::O_NONBLOCK);
            #[cfg(not(target_os = "macos"))]
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = options.open(path).map_err(|_| Refusal::Forbidden)?;
        self.check_opened(relative, path, &file)?;
        Ok(file)
    }

    /// Whether `file` is what `relative` leads to without any link.
    fn check_opened(&self, relative: &str, path: &Path, file: &File) -> Result<(), Refusal> {
        let opened = file.metadata().map_err(|_| Refusal::Forbidden)?;
        // Linux knows where an open file really is, whatever happened to the path since.
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd as _;
            let link = format!("/proc/self/fd/{}", file.as_raw_fd());
            if fs::read_link(link).is_ok_and(|real| real != path) {
                return Err(Refusal::Forbidden);
            }
        }
        let is_same = self.resolve(relative)? == path
            && FileIdentity::from_metadata(&metadata_of_no_link(path)?)
                == FileIdentity::from_metadata(&opened);
        if opened.is_file() && is_same {
            Ok(())
        } else {
            Err(Refusal::Forbidden)
        }
    }

    /// The contents of a file. Larger ones than `max_bytes` are refused.
    fn read(&self, relative: &str, max_bytes: u64) -> Result<Vec<u8>, Refusal> {
        Ok(self.read_with_time(relative, max_bytes)?.0)
    }

    /// Like [`Self::read`], with the time when that same file was last written.
    fn read_with_time(
        &self,
        relative: &str,
        max_bytes: u64,
    ) -> Result<(Vec<u8>, SystemTime), Refusal> {
        let path = self.resolve(relative)?;
        let file = self.open_resolved(relative, &path)?;
        let meta = file.metadata().map_err(|_| Refusal::Forbidden)?;
        let modified = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        Ok((read_bounded(file, meta.len(), max_bytes)?, modified))
    }

    /// The contents of a JSON file.
    pub(super) fn read_json<T: DeserializeOwned>(&self, relative: &str) -> Option<T> {
        self.read_json_within(relative, MAX_JSON_BYTES)
    }

    /// Like [`Self::read_json`], with another limit.
    pub(super) fn read_json_within<T: DeserializeOwned>(
        &self,
        relative: &str,
        max_bytes: u64,
    ) -> Option<T> {
        serde_json::from_slice(&self.read(relative, max_bytes).ok()?).ok()
    }

    /// Runs `read` on a directory. Its result only counts if the path still leads to the same directory
    /// afterwards, without any link.
    pub(super) fn with_dir<T>(
        &self,
        relative: &str,
        read: impl FnOnce(&Path) -> T,
    ) -> Result<T, Refusal> {
        let identity =
            |path: &Path| metadata_of_no_link(path).map(|meta| FileIdentity::from_metadata(&meta));
        let dir = self.resolve_dir(relative)?;
        let before = identity(&dir)?;
        let result = read(&dir);
        if self.resolve_dir(relative)? == dir && identity(&dir)? == before {
            Ok(result)
        } else {
            Err(Refusal::Forbidden)
        }
    }

    /// Refuses a store that is, or is reached through, a symbolic link. One that does not exist yet is
    /// fine.
    pub(super) fn check_store(&self) -> Result<(), Refusal> {
        for suffix in ["", "-wal", "-shm"] {
            match self.resolve(&format!("{STORE}{suffix}")) {
                Ok(_) | Err(Refusal::NotFound) => {}
                Err(refusal) => return Err(refusal),
            }
        }
        Ok(())
    }

    /// When a file was last written.
    pub(super) fn modified(&self, relative: &str) -> Option<SystemTime> {
        let meta = metadata_of_no_link(&self.resolve(relative).ok()?).ok()?;
        Some(meta.modified().unwrap_or(SystemTime::UNIX_EPOCH))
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
        let bytes = self.read(relative, MAX_PNG_BYTES)?;
        if is_png(&bytes) {
            Ok(bytes)
        } else {
            Err(Refusal::Forbidden)
        }
    }

    /// The JUnit file that a run report recorded as `recorded`, a path relative to the workspace. It
    /// may be outside `.deja/`, so callers must never pass a path that a client sent.
    pub(super) fn read_junit(&self, recorded: &str) -> Result<Junit, Refusal> {
        let (bytes, modified) = self
            .junit_dir(recorded)?
            .read_with_time(recorded, MAX_JUNIT_BYTES)?;
        let sha256 = hex::encode(Sha256::digest(&bytes));
        let xml = String::from_utf8(bytes).map_err(|_| Refusal::Forbidden)?;
        if is_junit(&xml) {
            Ok(Junit {
                xml,
                modified,
                sha256,
            })
        } else {
            Err(Refusal::Forbidden)
        }
    }

    /// When the file that [`Self::read_junit`] would read was last written.
    pub(super) fn junit_modified(&self, recorded: &str) -> Option<SystemTime> {
        self.junit_dir(recorded).ok()?.modified(recorded)
    }

    /// The workspace, if `recorded` can be the path of a JUnit file in it.
    fn junit_dir(&self, recorded: &str) -> Result<Self, Refusal> {
        if !is_junit_path(recorded) {
            return Err(Refusal::Forbidden);
        }
        let workspace = self.root.parent().ok_or(Refusal::NotFound)?;
        Ok(Self {
            root: fs::canonicalize(workspace).map_err(|_| Refusal::NotFound)?,
        })
    }

    /// Names and modification times of the directories in `relative`. Empty if it cannot be read.
    pub(super) fn directories(&self, relative: &str) -> Vec<(String, SystemTime)> {
        self.entries(relative, Metadata::is_dir)
    }

    /// Like [`Self::directories`], for regular files.
    pub(super) fn regular_files(&self, relative: &str) -> Vec<(String, SystemTime)> {
        self.entries(relative, Metadata::is_file)
    }

    fn entries(
        &self,
        relative: &str,
        is_wanted: impl Fn(&Metadata) -> bool,
    ) -> Vec<(String, SystemTime)> {
        let list = |dir: &Path| Some(list_entries(fs::read_dir(dir).ok()?, is_wanted));
        let listed = self.with_dir(relative, list).ok().flatten();
        listed.unwrap_or_default()
    }
}

/// Everything in a file that says it has `len` bytes. One that is too large is refused before any of it
/// is read, and one that grew in the meantime as soon as it goes over `max_bytes`.
fn read_bounded(file: impl Read, len: u64, max_bytes: u64) -> Result<Vec<u8>, Refusal> {
    if len > max_bytes {
        return Err(Refusal::Forbidden);
    }
    let mut bytes = Vec::new();
    file.take(max_bytes + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Refusal::NotFound)?;
    if bytes.len() as u64 > max_bytes {
        return Err(Refusal::Forbidden);
    }
    Ok(bytes)
}

/// Whether a path that a report recorded can be served: a plain path in the workspace to an XML file.
/// Paths outside the workspace are recorded as absolute ones.
pub(super) fn is_junit_path(recorded: &str) -> bool {
    recorded.split('/').all(is_plain_name)
        && Path::new(recorded)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("xml"))
}

/// Whether the root element is one of JUnit. Other XML files stay private, and so does anything with
/// a document type, which Déjà never writes.
fn is_junit(xml: &str) -> bool {
    let mut rest = xml.trim_start_matches('\u{feff}').trim_start();
    loop {
        let end = if rest.starts_with("<?") {
            "?>"
        } else if rest.starts_with("<!--") {
            "-->"
        } else {
            break;
        };
        let Some((_, after)) = rest.split_once(end) else {
            return false;
        };
        rest = after.trim_start();
    }
    ["<testsuites", "<testsuite"].iter().any(|root| {
        rest.strip_prefix(root).is_some_and(|after| {
            after.starts_with(|ch: char| ch.is_whitespace() || "/>".contains(ch))
        })
    })
}

fn list_entries(
    entries: fs::ReadDir,
    is_wanted: impl Fn(&Metadata) -> bool,
) -> Vec<(String, SystemTime)> {
    entries
        .flatten()
        .filter_map(|entry| {
            // Not followed if it is a symbolic link.
            let meta = entry.metadata().ok().filter(|meta| is_wanted(meta))?;
            let name = entry.file_name().into_string().ok()?;
            is_plain_name(&name).then(|| {
                let modified = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                (name, modified)
            })
        })
        .collect()
}

fn metadata_of_no_link(path: &Path) -> Result<Metadata, Refusal> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(Refusal::Forbidden),
        Ok(meta) => Ok(meta),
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
            ("shots/a.png/b.png", Refusal::NotFound),
            ("shots/b.png", Refusal::NotFound),
        ] {
            assert_eq!(files.read_png(path), Err(refusal), "{path:?}");
        }
    }

    #[test]
    fn files_that_are_too_large_are_refused_before_they_are_read() {
        /// Fails the test as soon as anything is read.
        struct Untouchable;
        impl Read for Untouchable {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                panic!("the file was read")
            }
        }
        assert_eq!(read_bounded(Untouchable, 5, 4), Err(Refusal::Forbidden));
        // It grew after its size was looked up.
        let endless = std::io::repeat(0);
        assert_eq!(read_bounded(endless, 1, 4), Err(Refusal::Forbidden));
        assert_eq!(read_bounded(&b"1234"[..], 4, 4).unwrap(), b"1234");

        let ws = TempDir::new();
        fs::create_dir_all(ws.0.join(".deja/shots")).unwrap();
        // Sparse, so it takes no space.
        let huge = File::create(ws.0.join(".deja/shots/huge.png")).unwrap();
        huge.set_len(MAX_PNG_BYTES + 1).unwrap();
        let files = DejaDir::new(&ws.0);
        assert_eq!(files.read_png("shots/huge.png"), Err(Refusal::Forbidden));
    }

    #[test]
    fn only_junit_files_in_the_workspace_are_read_as_junit() {
        const XML: &str = "<?xml version=\"1.0\"?>\n<!-- a -->\n<testsuites tests=\"0\"/>\n";
        let ws = TempDir::new();
        fs::create_dir_all(ws.0.join("ws/out")).unwrap();
        for (name, text) in [
            ("ws/out/junit.xml", XML),
            ("ws/junit.XML", "<testsuite>\n</testsuite>"),
            ("ws/out/junit.txt", XML),
            ("ws/out/pom.xml", "<project><testsuites/></project>"),
            ("ws/out/almost.xml", "<testsuitesX/>"),
            (
                "ws/out/entity.xml",
                "<!DOCTYPE a [<!ENTITY b 'c'>]><testsuites/>",
            ),
            ("ws/out/comment.xml", "<!-- <testsuites/>"),
            ("ws/out/empty.xml", ""),
            ("outside.xml", XML),
        ] {
            fs::write(ws.0.join(name), text).unwrap();
        }
        fs::write(ws.0.join("ws/out/latin1.xml"), b"<testsuites a='\xe9'/>").unwrap();
        // Sparse, so it takes no space. Refused by its length, before it is read.
        let huge = File::create(ws.0.join("ws/out/huge.xml")).unwrap();
        huge.set_len(MAX_JUNIT_BYTES + 1).unwrap();

        let files = DejaDir::new(&ws.0.join("ws"));
        assert_eq!(files.read_junit("out/junit.xml").unwrap().xml, XML);
        assert!(files.read_junit("junit.XML").is_ok());
        let absolute = ws.0.join("ws/out/junit.xml");
        for path in [
            "",
            absolute.to_str().unwrap(),
            "../outside.xml",
            "out/../../outside.xml",
            "out/../out/junit.xml",
            "./out/junit.xml",
            "out//junit.xml",
            "..\\outside.xml",
            "C:/junit.xml",
            "out/junit.xml\0",
            "out/junit.txt",
            "out/pom.xml",
            "out/almost.xml",
            "out/entity.xml",
            "out/comment.xml",
            "out/empty.xml",
            "out/latin1.xml",
            "out/huge.xml",
        ] {
            assert_eq!(files.read_junit(path), Err(Refusal::Forbidden), "{path:?}");
        }
        for path in ["out/missing.xml", "missing/junit.xml"] {
            assert_eq!(files.read_junit(path), Err(Refusal::NotFound), "{path}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn junit_files_behind_links_are_refused() {
        use std::os::unix::fs::symlink;
        let ws = TempDir::new();
        fs::create_dir_all(ws.0.join("ws")).unwrap();
        fs::create_dir_all(ws.0.join("outside")).unwrap();
        for name in ["outside/junit.xml", "ws/junit.xml"] {
            fs::write(ws.0.join(name), "<testsuites/>").unwrap();
        }
        symlink(ws.0.join("outside"), ws.0.join("ws/dir")).unwrap();
        symlink(ws.0.join("outside/junit.xml"), ws.0.join("ws/file.xml")).unwrap();
        symlink("junit.xml", ws.0.join("ws/inside.xml")).unwrap();
        let files = DejaDir::new(&ws.0.join("ws"));
        for path in ["dir/junit.xml", "file.xml", "inside.xml"] {
            assert_eq!(files.read_junit(path), Err(Refusal::Forbidden), "{path}");
        }
        // The workspace itself may be reached through a link.
        symlink(ws.0.join("ws"), ws.0.join("alias")).unwrap();
        let files = DejaDir::new(&ws.0.join("alias"));
        assert!(files.read_junit("junit.xml").is_ok());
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

    /// Another process can swap a directory for a link right after it was checked.
    #[cfg(unix)]
    #[test]
    fn a_directory_swapped_for_a_link_after_the_check_is_refused() {
        let ws = TempDir::new();
        let shots = ws.0.join(".deja/shots");
        let outside = ws.0.join("outside");
        for dir in [&shots, &outside] {
            fs::create_dir_all(dir).unwrap();
            fs::write(dir.join("a.png"), PNG).unwrap();
        }
        let files = DejaDir::new(&ws.0);
        let swap = || {
            fs::rename(&shots, ws.0.join("moved")).unwrap();
            std::os::unix::fs::symlink(&outside, &shots).unwrap();
        };
        let undo = || {
            fs::remove_file(&shots).unwrap();
            fs::rename(ws.0.join("moved"), &shots).unwrap();
        };

        let path = files.resolve("shots/a.png").unwrap();
        assert!(files.open_resolved("shots/a.png", &path).is_ok());
        swap();
        assert_eq!(
            files.open_resolved("shots/a.png", &path).err(),
            Some(Refusal::Forbidden)
        );
        // The same if the link was only there while the file was opened.
        let opened = File::open(&path).unwrap();
        undo();
        assert_eq!(
            files.check_opened("shots/a.png", &path, &opened),
            Err(Refusal::Forbidden)
        );

        assert_eq!(files.with_dir("shots", |_| 1), Ok(1));
        assert_eq!(files.with_dir("shots", |_| swap()), Err(Refusal::Forbidden));
    }

    #[test]
    fn store_path_is_the_one_of_the_store() {
        assert_eq!(format!(".deja/{STORE}"), deja_store::SQLITE_MEMORY_PATH);
    }
}
