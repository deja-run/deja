//! Zero-`unsafe` symlink-safe and atomic filesystem helpers for `deja-cli`.

use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Normalize `.` and `..` path components lexically without hitting the filesystem.
#[must_use]
pub fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::RootDir => out.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() && !out.has_root() {
                    out.push("..");
                }
            }
            Component::Normal(part) => out.push(part),
        }
    }
    out
}

/// Returns `true` when `candidate` is strictly inside `root` (and not equal to `root`).
#[must_use]
pub fn path_inside(root: &Path, candidate: &Path) -> bool {
    candidate != root && candidate.starts_with(root)
}

/// Returns `true` when an I/O error represents `ELOOP` (symlink refused by `O_NOFOLLOW`).
#[must_use]
pub fn is_eloop(err: &io::Error) -> bool {
    #[cfg(unix)]
    {
        if err.raw_os_error() == Some(libc::ELOOP) {
            return true;
        }
    }
    let _ = err;
    false
}

/// Open an existing regular file for reading without following symlinks (`O_NOFOLLOW` on Unix).
pub fn open_read_nofollow(path: &Path) -> io::Result<File> {
    let lmeta = fs::symlink_metadata(path)?;
    if lmeta.file_type().is_symlink() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("refusing to follow symbolic link: {}", path.display()),
        ));
    }
    if !lmeta.file_type().is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("expected a regular file: {}", path.display()),
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path)?;
    let fmeta = file.metadata()?;
    if !fmeta.is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("expected a regular file: {}", path.display()),
        ));
    }
    Ok(file)
}

/// Read an entire file as UTF-8 string using `open_read_nofollow`, bounded to `max_bytes`.
pub fn read_to_string_nofollow_bounded(path: &Path, max_bytes: u64) -> io::Result<String> {
    let file = open_read_nofollow(path)?;
    let meta = file.metadata()?;
    if meta.len() > max_bytes {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!(
                "file {} exceeds maximum size of {max_bytes} bytes",
                path.display()
            ),
        ));
    }
    let mut buf = Vec::with_capacity(usize::try_from(meta.len().min(max_bytes)).unwrap_or(0));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if (buf.len() as u64) > max_bytes {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!(
                "file {} exceeds maximum size of {max_bytes} bytes",
                path.display()
            ),
        ));
    }
    String::from_utf8(buf).map_err(|err| {
        io::Error::new(
            ErrorKind::InvalidData,
            format!("file {} is not valid UTF-8: {err}", path.display()),
        )
    })
}

/// Create a brand-new regular file exclusively (`O_CREAT | O_EXCL | O_NOFOLLOW` on Unix).
pub fn create_new_nofollow(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(path)
}

/// Returns `true` when `path` is a symlink or escapes `canonical_root`.
pub fn is_symlink_or_escapes(canonical_root: &Path, path: &Path) -> io::Result<bool> {
    let normalized = if path.is_absolute() {
        lexical_normalize(path)
    } else {
        lexical_normalize(&canonical_root.join(path))
    };
    if normalized != canonical_root && !path_inside(canonical_root, &normalized) {
        return Ok(true);
    }
    match fs::symlink_metadata(&normalized) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Ok(true);
            }
            let canonical = fs::canonicalize(&normalized)?;
            Ok(canonical != canonical_root && !path_inside(canonical_root, &canonical))
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err),
    }
}

/// The path to open for `path`, which is relative to `canonical_root` or below it. Unlike
/// [`is_symlink_or_escapes`], this refuses every `..` and every symbolic link on the way, so the path that was
/// checked and the one that is opened cannot lead to different files. Whatever does not exist yet is accepted;
/// open the result with [`open_read_nofollow`].
pub fn confined_path(canonical_root: &Path, path: &Path) -> io::Result<PathBuf> {
    let refuse = |why: &str| {
        let message = format!("{why}: {}", path.display());
        Err(io::Error::new(ErrorKind::PermissionDenied, message))
    };
    let Ok(relative) = path.strip_prefix(canonical_root).or_else(|err| {
        if path.is_absolute() {
            Err(err)
        } else {
            Ok(path)
        }
    }) else {
        return refuse("path escapes its directory");
    };
    let mut confined = canonical_root.to_path_buf();
    for component in relative.components() {
        match component {
            Component::Normal(name) => confined.push(name),
            Component::CurDir => continue,
            _ => return refuse("path escapes its directory"),
        }
        match fs::symlink_metadata(&confined) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return refuse("refusing to follow symbolic link");
            }
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }
    Ok(confined)
}

/// Verify that `target.parent()` stays confined inside `canonical_root` before creating any
/// missing directories, then re-verify canonical confinement after creation.
pub fn ensure_confined_parent_dir(canonical_root: &Path, target: &Path) -> io::Result<PathBuf> {
    let normalized_target = lexical_normalize(target);
    if !path_inside(canonical_root, &normalized_target) {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!("path escapes workspace: {}", target.display()),
        ));
    }
    let parent = normalized_target.parent().ok_or_else(|| {
        io::Error::new(
            ErrorKind::InvalidInput,
            format!("target has no parent directory: {}", target.display()),
        )
    })?;

    let mut ancestor = parent.to_path_buf();
    loop {
        match fs::symlink_metadata(&ancestor) {
            Ok(_) => {
                let canonical_ancestor = fs::canonicalize(&ancestor)?;
                if canonical_ancestor != canonical_root
                    && !path_inside(canonical_root, &canonical_ancestor)
                {
                    return Err(io::Error::new(
                        ErrorKind::PermissionDenied,
                        format!(
                            "parent ancestor escapes workspace via symlink: {}",
                            ancestor.display()
                        ),
                    ));
                }
                if !fs::metadata(&canonical_ancestor)?.is_dir() {
                    return Err(io::Error::new(
                        ErrorKind::InvalidInput,
                        format!("parent ancestor is not a directory: {}", ancestor.display()),
                    ));
                }
                break;
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                if ancestor == canonical_root {
                    return Err(io::Error::new(
                        ErrorKind::NotFound,
                        format!(
                            "workspace root does not exist: {}",
                            canonical_root.display()
                        ),
                    ));
                }
                let Some(next) = ancestor.parent() else {
                    return Err(io::Error::new(
                        ErrorKind::PermissionDenied,
                        format!("no safe ancestor inside workspace for {}", parent.display()),
                    ));
                };
                ancestor = next.to_path_buf();
            }
            Err(err) => return Err(err),
        }
    }

    fs::create_dir_all(parent)?;
    let canonical_parent = fs::canonicalize(parent)?;
    if canonical_parent != canonical_root && !path_inside(canonical_root, &canonical_parent) {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "created parent directory escapes workspace: {}",
                parent.display()
            ),
        ));
    }
    Ok(canonical_parent)
}

/// Generate a collision-resistant nonce for temporary sibling files.
pub(crate) fn temp_nonce() -> String {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}.{seq}.{nanos:x}", std::process::id())
}

/// Atomically write `bytes` to `target` using an `O_EXCL | O_NOFOLLOW` sibling temporary file
/// followed by `sync_all` and `rename`. Refuses to replace a symlink or directory.
pub fn write_atomic_nofollow_excl(target: &Path, bytes: &[u8]) -> io::Result<()> {
    write_atomic_nofollow_excl_with_mode(target, bytes, None)
}

/// Atomically write `bytes` to `target` using an `O_EXCL | O_NOFOLLOW` sibling temporary file
/// created with explicit Unix permissions `mode` (when `Some`), followed by `sync_all` and `rename`.
pub fn write_atomic_nofollow_excl_with_mode(
    target: &Path,
    bytes: &[u8],
    unix_mode: Option<u32>,
) -> io::Result<()> {
    write_atomic_tracked(target, bytes, unix_mode).map(drop)
}

/// A file as it was written, to tell it from another one that has the same path later. An inode can be used again, so
/// the size and the time count as well as the [`FileIdentity`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WrittenFile {
    file: FileIdentity,
    len: u64,
    modified: Option<SystemTime>,
}

impl WrittenFile {
    pub(crate) fn from_metadata(meta: &Metadata) -> Self {
        Self {
            file: FileIdentity::from_metadata(meta),
            len: meta.len(),
            modified: meta.modified().ok(),
        }
    }
}

/// Like [`write_atomic_nofollow_excl_with_mode`]. What it returns is taken before the file gets its name, so it is never
/// about a file which another process puts there right after.
pub(crate) fn write_atomic_tracked(
    target: &Path,
    bytes: &[u8],
    unix_mode: Option<u32>,
) -> io::Result<WrittenFile> {
    if let Some(parent) = target.parent()
        && !parent.as_os_str().is_empty()
    {
        // Refuse if parent itself is a symlink (unless it is a system directory outside our control?
        // Only check direct symlink on target; parent directory is created if missing).
        fs::create_dir_all(parent)?;
    }

    if let Ok(lmeta) = fs::symlink_metadata(target) {
        if lmeta.file_type().is_symlink() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!("refusing to overwrite symbolic link: {}", target.display()),
            ));
        }
        if !lmeta.file_type().is_file() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!(
                    "refusing to overwrite non-regular file: {}",
                    target.display()
                ),
            ));
        }
    }

    let file_name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "deja.out".to_string());
    let temp_path = target.with_file_name(format!(".{file_name}.{}.tmp", temp_nonce()));

    let write_res = (|| -> io::Result<WrittenFile> {
        let mut f = create_new_nofollow_with_mode(&temp_path, unix_mode)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(WrittenFile::from_metadata(&f.metadata()?))
    })();
    let written = match write_res {
        Ok(written) => written,
        Err(err) => {
            let _ = fs::remove_file(&temp_path);
            return Err(err);
        }
    };

    // Re-check target immediately before rename to narrow symlink race window.
    if let Ok(lmeta) = fs::symlink_metadata(target)
        && lmeta.file_type().is_symlink()
    {
        let _ = fs::remove_file(&temp_path);
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("refusing to overwrite symbolic link: {}", target.display()),
        ));
    }

    if let Err(err) = fs::rename(&temp_path, target) {
        let _ = fs::remove_file(&temp_path);
        return Err(err);
    }
    Ok(written)
}

fn create_new_nofollow_with_mode(path: &Path, unix_mode: Option<u32>) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
        if let Some(mode) = unix_mode {
            opts.mode(mode);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = unix_mode;
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    if let Some(mode) = unix_mode {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
    }
    Ok(file)
}

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = fs::remove_file(p);
        }
    }
}

/// Fails with [`ErrorKind::InvalidInput`] if there is something other than a regular file at `target`.
pub(crate) fn check_target_not_symlink_or_dir(target: &Path) -> io::Result<()> {
    if let Ok(lmeta) = fs::symlink_metadata(target) {
        if lmeta.file_type().is_symlink() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!("refusing to overwrite symbolic link: {}", target.display()),
            ));
        }
        if !lmeta.file_type().is_file() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!(
                    "refusing to overwrite non-regular file: {}",
                    target.display()
                ),
            ));
        }
    }
    Ok(())
}

fn stage_temp_file(
    target: &Path,
    bytes: &[u8],
    unix_mode: Option<u32>,
) -> io::Result<(PathBuf, TempFileGuard)> {
    if let Some(parent) = target.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    check_target_not_symlink_or_dir(target)?;

    let file_name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "deja.out".to_string());
    let temp_path = target.with_file_name(format!(".{file_name}.{}.tmp", temp_nonce()));
    let mut file = create_new_nofollow_with_mode(&temp_path, unix_mode)?;
    let guard = TempFileGuard::new(temp_path.clone());
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok((temp_path, guard))
}

/// Atomically stage BOTH files via `O_EXCL | O_NOFOLLOW` sibling temporaries first, then publish
/// `first_target` before `second_target`. If staging either file or publishing `first_target` fails,
/// all temporaries are removed and `second_target` is never published.
pub fn write_atomic_pair_nofollow_excl(
    first_target: &Path,
    first_bytes: &[u8],
    second_target: &Path,
    second_bytes: &[u8],
) -> io::Result<()> {
    let (first_tmp, mut first_guard) = stage_temp_file(first_target, first_bytes, None)?;
    let (second_tmp, mut second_guard) = stage_temp_file(second_target, second_bytes, None)?;

    check_target_not_symlink_or_dir(first_target)?;
    check_target_not_symlink_or_dir(second_target)?;

    fs::rename(&first_tmp, first_target)?;
    first_guard.disarm();

    if let Err(err) = fs::rename(&second_tmp, second_target) {
        let _ = fs::remove_file(first_target);
        return Err(err);
    }
    second_guard.disarm();
    Ok(())
}

/// One of two files that belong together.
#[derive(Clone, Copy)]
pub(crate) struct PairFile<'a> {
    pub(crate) target: &'a Path,
    pub(crate) bytes: &'a [u8],
    pub(crate) unix_mode: u32,
}

/// Writes two files that belong together. Existing ones are replaced only with `replace`. Both are staged
/// before the first one is published, and on an error everything is as before. Only one call at a time
/// publishes in a directory, also across processes, so that none undoes or mixes the work of another. The
/// error has the index of the file that could not be written.
///
/// A process that is killed between the two can leave the new first file next to the old second one, since
/// no file system replaces two files at once. Whoever reads them has to check that they match.
pub(crate) fn write_pair_nofollow(
    files: [PairFile<'_>; 2],
    replace: bool,
) -> Result<(), (usize, io::Error)> {
    let stage = |index: usize| {
        let file = files[index];
        stage_temp_file(file.target, file.bytes, Some(file.unix_mode)).map_err(|err| (index, err))
    };
    let (first, _first_guard) = stage(0)?;
    let (second, _second_guard) = stage(1)?;
    publish_pair([&first, &second], files, replace)
}

/// A lock file for directories that cannot be locked themselves.
#[cfg(unix)]
const PAIR_LOCK_FILE: &str = ".deja-pair.lock";

/// Waits for the lock on `file`.
#[cfg(unix)]
fn lock_waiting(file: &File) -> io::Result<()> {
    loop {
        match file.lock() {
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

/// The lock of one directory. It ends when this is dropped.
#[cfg(unix)]
struct DirLock {
    /// Only there for [`Self::with_file`]. Deleted before the lock ends.
    path: Option<PathBuf>,
    _locked: File,
}

#[cfg(unix)]
impl DirLock {
    /// Locks `dir` itself, which leaves no file behind. That needs read permission, or on macOS only the
    /// permission to search it. Where neither works, as with mode `0300` on Linux, a file in it is locked.
    /// All processes of one user take the same way, so they still exclude each other.
    fn acquire(dir: &Path) -> io::Result<Self> {
        let opened = match File::open(dir) {
            Err(err) if err.kind() == ErrorKind::PermissionDenied => Self::open_search_only(dir),
            result => result.map(Some),
        }?;
        let Some(file) = opened else {
            return Self::with_file(dir);
        };
        lock_waiting(&file)?;
        Ok(Self {
            path: None,
            _locked: file,
        })
    }

    #[cfg(target_os = "macos")]
    fn open_search_only(dir: &Path) -> io::Result<Option<File>> {
        use std::os::unix::fs::OpenOptionsExt;
        let mut options = OpenOptions::new();
        options.read(true).custom_flags(libc::O_SEARCH);
        options.open(dir).map(Some)
    }

    /// Linux has `O_PATH`, but such a file cannot be locked.
    #[cfg(not(target_os = "macos"))]
    fn open_search_only(_dir: &Path) -> io::Result<Option<File>> {
        Ok(None)
    }

    /// The file is deleted while its lock is still held. Whoever waited for it then has the lock of a file
    /// that is gone, sees that, and starts again. One that a killed process left behind is used again.
    fn with_file(dir: &Path) -> io::Result<Self> {
        use std::os::unix::fs::OpenOptionsExt;
        let path = dir.join(PAIR_LOCK_FILE);
        loop {
            let file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&path)?;
            lock_waiting(&file)?;
            let locked = FileIdentity::from_metadata(&file.metadata()?);
            match fs::symlink_metadata(&path) {
                Ok(meta) if FileIdentity::from_metadata(&meta) == locked => {
                    return Ok(Self {
                        path: Some(path),
                        _locked: file,
                    });
                }
                Err(err) if err.kind() != ErrorKind::NotFound => return Err(err),
                _ => {}
            }
        }
    }
}

#[cfg(unix)]
impl Drop for DirLock {
    fn drop(&mut self) {
        if let Some(path) = &self.path {
            let _ = fs::remove_file(path);
        }
    }
}

/// Locks the directories of `targets` until the result is dropped. Everyone locks in the same order, so
/// two calls never wait for each other.
#[cfg(unix)]
fn lock_parents(targets: [&Path; 2]) -> Result<Vec<DirLock>, (usize, io::Error)> {
    let mut dirs = std::collections::BTreeMap::new();
    for (index, target) in targets.into_iter().enumerate() {
        let parent = match target.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        let dir = parent.canonicalize().map_err(|err| (index, err))?;
        // Locking the same directory twice would wait forever.
        dirs.entry(dir).or_insert(index);
    }
    let lock = |(dir, index): (PathBuf, usize)| DirLock::acquire(&dir).map_err(|err| (index, err));
    dirs.into_iter().map(lock).collect()
}

/// Other systems cannot open a directory like a file.
#[cfg(not(unix))]
fn lock_parents(_targets: [&Path; 2]) -> Result<(), (usize, io::Error)> {
    Ok(())
}

/// The part of [`write_pair_nofollow`] that only one call at a time can do.
fn publish_pair(
    staged: [&Path; 2],
    files: [PairFile<'_>; 2],
    replace: bool,
) -> Result<(), (usize, io::Error)> {
    let _locks = lock_parents(files.map(|file| file.target))?;
    for (index, file) in files.iter().enumerate() {
        check_target_not_symlink_or_dir(file.target).map_err(|err| (index, err))?;
    }
    let publish = |index: usize| {
        let file = files[index];
        if replace {
            fs::rename(staged[index], file.target)
        } else {
            publish_new(staged[index], file.target, file.bytes, Some(file.unix_mode))
        }
        .map_err(|err| (index, err))
    };
    let first = files[0].target;
    let backup = staged[0].with_extension("old");
    let _backup_guard = TempFileGuard::new(backup.clone());
    let has_backup = replace && first.symlink_metadata().is_ok();
    if has_backup {
        // Some file systems have no hard links.
        fs::hard_link(first, &backup)
            .or_else(|_| fs::copy(first, &backup).map(drop))
            .map_err(|err| (0, err))?;
    }
    publish(0)?;
    publish(1).inspect_err(|_| {
        let _ = if has_backup {
            fs::rename(&backup, first)
        } else {
            fs::remove_file(first)
        };
    })
}

/// Atomically write `bytes` to `target` strictly inside `canonical_root` with full ancestor
/// symlink confinement and `O_EXCL | O_NOFOLLOW` staging.
pub fn write_atomic_confined(canonical_root: &Path, target: &Path, bytes: &[u8]) -> io::Result<()> {
    let canonical_parent = ensure_confined_parent_dir(canonical_root, target)?;
    let file_name = target.file_name().ok_or_else(|| {
        io::Error::new(
            ErrorKind::InvalidInput,
            format!("target path has no file name: {}", target.display()),
        )
    })?;
    let confined_target = canonical_parent.join(file_name);
    write_atomic_nofollow_excl(&confined_target, bytes)
}

/// Publishes `bytes` as the new file `target` strictly inside `canonical_root`. Fails with
/// [`ErrorKind::AlreadyExists`] if there is anything at `target`, also if it appeared only just now.
pub fn write_new_confined(canonical_root: &Path, target: &Path, bytes: &[u8]) -> io::Result<()> {
    write_new_confined_with_mode(canonical_root, target, bytes, None)
}

/// [`write_new_confined`] with explicit Unix permissions `unix_mode` (when `Some`).
pub fn write_new_confined_with_mode(
    canonical_root: &Path,
    target: &Path,
    bytes: &[u8],
    unix_mode: Option<u32>,
) -> io::Result<()> {
    let canonical_parent = ensure_confined_parent_dir(canonical_root, target)?;
    let file_name = target.file_name().ok_or_else(|| {
        io::Error::new(
            ErrorKind::InvalidInput,
            format!("target path has no file name: {}", target.display()),
        )
    })?;
    let target = canonical_parent.join(file_name);
    if fs::symlink_metadata(&target).is_ok() {
        return Err(ErrorKind::AlreadyExists.into());
    }
    let (staged, _guard) = stage_temp_file(&target, bytes, unix_mode)?;
    publish_new(&staged, &target, bytes, unix_mode)
}

/// Unlike a rename, a hard link never replaces what is at `target`.
fn publish_new(
    staged: &Path,
    target: &Path,
    bytes: &[u8],
    unix_mode: Option<u32>,
) -> io::Result<()> {
    match fs::hard_link(staged, target) {
        Err(err) if err.kind() != ErrorKind::AlreadyExists => {
            // Some file systems have no hard links.
            let mut file = create_new_nofollow_with_mode(target, unix_mode)?;
            let mut guard = TempFileGuard::new(target.to_path_buf());
            file.write_all(bytes)?;
            file.sync_all()?;
            guard.disarm();
            Ok(())
        }
        result => result,
    }
}

/// Creates `dir` strictly inside `canonical_root`, readable only by the current user (`0700` on
/// Unix), and returns its canonical path. An existing directory is tightened to the same mode.
/// Missing parents get the default mode.
pub fn create_private_dir_confined(canonical_root: &Path, dir: &Path) -> io::Result<PathBuf> {
    let parent = ensure_confined_parent_dir(canonical_root, dir)?;
    let name = dir.file_name().ok_or_else(|| {
        io::Error::new(
            ErrorKind::InvalidInput,
            format!("directory path has no name: {}", dir.display()),
        )
    })?;
    let path = parent.join(name);
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(&path) {
        Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
        other => other?,
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        // Fails for a symlink or anything else that is not a directory.
        let opened = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .open(&path)?;
        if opened.metadata()?.permissions().mode() & 0o777 != 0o700 {
            opened.set_permissions(fs::Permissions::from_mode(0o700))?;
        }
    }
    #[cfg(not(unix))]
    if !fs::symlink_metadata(&path)?.is_dir() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("not a directory: {}", path.display()),
        ));
    }
    Ok(path)
}

/// Platform file identity used to verify a file has not been swapped between check and delete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileIdentity {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(not(unix))]
    len: u64,
}

impl FileIdentity {
    #[must_use]
    pub fn from_metadata(meta: &Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Self {
                dev: meta.dev(),
                ino: meta.ino(),
            }
        }
        #[cfg(not(unix))]
        {
            Self { len: meta.len() }
        }
    }
}

/// Deletes a file this process created at `path`, a canonical path inside `canonical_root`.
///
/// Refuses if a directory on the way became a symlink, or if the file is no longer the one recorded
/// as `created`. A file that is already gone is fine. Errors never name `path`, so they can be logged.
pub fn remove_created_file(
    canonical_root: &Path,
    path: &Path,
    created: FileIdentity,
) -> io::Result<()> {
    match confined_created_entry(canonical_root, path, created)? {
        None => Ok(()),
        Some(meta) if meta.is_file() => fs::remove_file(path),
        Some(_) => Err(refuse_removal("it is not a regular file")),
    }
}

/// Deletes the directory recorded as `created` at `dir`, a canonical path inside `canonical_root`,
/// if it is empty. Refuses in the same cases as [`remove_created_file`]. A directory that is already
/// gone or not empty is fine.
pub fn remove_created_dir(
    canonical_root: &Path,
    dir: &Path,
    created: FileIdentity,
) -> io::Result<()> {
    match confined_created_entry(canonical_root, dir, created)? {
        None => Ok(()),
        Some(meta) if meta.is_dir() => match fs::remove_dir(dir) {
            Err(err)
                if !matches!(
                    err.kind(),
                    ErrorKind::DirectoryNotEmpty | ErrorKind::NotFound
                ) =>
            {
                Err(err)
            }
            _ => Ok(()),
        },
        Some(_) => Err(refuse_removal("it is not a directory")),
    }
}

fn refuse_removal(why: &str) -> io::Error {
    io::Error::new(
        ErrorKind::PermissionDenied,
        format!("not deleting it: {why}"),
    )
}

/// Metadata of what is at `path`, or `None` if nothing is. Fails unless it is still the entry recorded
/// as `created` and no directory on the way became a symlink.
fn confined_created_entry(
    canonical_root: &Path,
    path: &Path,
    created: FileIdentity,
) -> io::Result<Option<Metadata>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    let Some(parent) = path.parent() else {
        return Err(refuse_removal("it has no parent directory"));
    };
    if !path_inside(canonical_root, path) || fs::canonicalize(parent)? != parent {
        return Err(refuse_removal(
            "its directory moved or leaves the workspace",
        ));
    }
    if FileIdentity::from_metadata(&meta) != created {
        return Err(refuse_removal("it was replaced by something else"));
    }
    Ok(Some(meta))
}

/// Error returned when validating or removing gate evidence paths.
#[derive(Debug, thiserror::Error)]
pub enum GateEvidenceError {
    /// Policy / safety refusal -> CLI exit `2`.
    #[error("{0}")]
    Refused(String),
    /// Filesystem write/delete error -> CLI exit `11`.
    #[error("{0}")]
    Io(String),
}

/// Verified existing gate evidence files recorded prior to deletion.
#[derive(Debug, Clone)]
pub struct GateEvidencePrecheck {
    pub json_path: PathBuf,
    pub txt_path: PathBuf,
    pub existing_json: Option<FileIdentity>,
    pub existing_txt: Option<FileIdentity>,
}

/// Compute the sibling `.txt` evidence table path for a given JSON evidence path.
#[must_use]
pub fn sibling_evidence_txt_path(evidence_json: &Path) -> PathBuf {
    let raw = evidence_json.to_string_lossy();
    if let Some(stem) = raw.strip_suffix(".json") {
        PathBuf::from(format!("{stem}.txt"))
    } else {
        PathBuf::from(format!("{raw}.txt"))
    }
}

/// Validate gate evidence JSON and sibling `.txt` paths before touching anything on disk.
///
/// Enforces:
/// - refuses any path inside `<workspace>/.deja/` outside `<workspace>/.deja/gate/`,
/// - refuses overwriting any forbidden path (goals file, manifest file),
/// - refuses symlinks or non-regular files at either target path,
/// - refuses clobbering any existing `.json` file that does not have `"kind": "deja-gate-evidence"`,
/// - refuses clobbering any existing `.txt` file unless the sibling `.json` exists, is valid
///   evidence, and re-rendering its table via `render_table` matches the `.txt` file byte-for-byte.
pub fn precheck_gate_evidence_paths<F>(
    canonical_workspace: &Path,
    evidence_json: &Path,
    evidence_txt: &Path,
    forbidden_paths: &[PathBuf],
    render_table: F,
) -> Result<GateEvidencePrecheck, GateEvidenceError>
where
    F: Fn(&serde_json::Value) -> Result<String, String>,
{
    let norm_json = lexical_normalize(evidence_json);
    let norm_txt = lexical_normalize(evidence_txt);

    let deja_dir = canonical_workspace.join(".deja");
    let gate_dir = deja_dir.join("gate");

    for target in [&norm_json, &norm_txt] {
        // Resolve nearest existing ancestor to detect symlinks inside workspace pointing into `.deja/`.
        let check_path = resolve_with_nearest_ancestor(target).unwrap_or_else(|_| target.clone());
        for candidate in [target.as_path(), check_path.as_path()] {
            if (candidate == deja_dir || path_inside(&deja_dir, candidate))
                && !path_inside(&gate_dir, candidate)
            {
                return Err(GateEvidenceError::Refused(format!(
                    "refusing to write gate evidence inside .deja/ outside .deja/gate/: {}",
                    target.display()
                )));
            }
        }
        for forbidden in forbidden_paths {
            let norm_forbidden = lexical_normalize(forbidden);
            let canon_forbidden = fs::canonicalize(forbidden).ok();
            if target == &norm_forbidden
                || canon_forbidden.as_deref() == Some(check_path.as_path())
                || canon_forbidden.as_deref() == Some(target.as_path())
            {
                return Err(GateEvidenceError::Refused(format!(
                    "refusing to overwrite protected input file as gate evidence: {}",
                    target.display()
                )));
            }
        }
        // Reject symlinked in-workspace ancestors so `.deja/gate/evil -> /etc` is caught.
        check_no_symlink_under_workspace(canonical_workspace, target)?;
    }

    let (existing_json, previous_json_val) = match fs::symlink_metadata(&norm_json) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(GateEvidenceError::Refused(format!(
                    "refusing to replace symbolic link gate evidence path: {}",
                    norm_json.display()
                )));
            }
            if !meta.file_type().is_file() {
                return Err(GateEvidenceError::Refused(format!(
                    "refusing to replace non-file gate evidence path: {}",
                    norm_json.display()
                )));
            }
            let text =
                read_to_string_nofollow_bounded(&norm_json, 8 * 1024 * 1024).map_err(|err| {
                    GateEvidenceError::Refused(format!(
                        "cannot read existing evidence file {}: {err}",
                        norm_json.display()
                    ))
                })?;
            let val: serde_json::Value = serde_json::from_str(&text).map_err(|_| {
                GateEvidenceError::Refused(format!(
                    "refusing to clobber non-evidence file (invalid JSON): {}",
                    norm_json.display()
                ))
            })?;
            let kind = val.get("kind").and_then(serde_json::Value::as_str);
            if kind != Some("deja-gate-evidence") {
                return Err(GateEvidenceError::Refused(format!(
                    "refusing to clobber existing file that is not deja-gate-evidence: {}",
                    norm_json.display()
                )));
            }
            (Some(FileIdentity::from_metadata(&meta)), Some(val))
        }
        Err(err) if err.kind() == ErrorKind::NotFound => (None, None),
        Err(err) => {
            return Err(GateEvidenceError::Refused(format!(
                "cannot inspect gate evidence path {}: {err}",
                norm_json.display()
            )));
        }
    };

    let existing_txt = match fs::symlink_metadata(&norm_txt) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(GateEvidenceError::Refused(format!(
                    "refusing to replace symbolic link gate text table: {}",
                    norm_txt.display()
                )));
            }
            if !meta.file_type().is_file() {
                return Err(GateEvidenceError::Refused(format!(
                    "refusing to replace non-file gate text table: {}",
                    norm_txt.display()
                )));
            }
            let Some(ref prev_json) = previous_json_val else {
                return Err(GateEvidenceError::Refused(format!(
                    "refusing to clobber existing text file without matching evidence JSON: {}",
                    norm_txt.display()
                )));
            };
            let expected_table = render_table(prev_json).map_err(|err| {
                GateEvidenceError::Refused(format!(
                    "existing evidence JSON cannot render text table ({err}); refusing to clobber {}",
                    norm_txt.display()
                ))
            })?;
            let actual_table = read_to_string_nofollow_bounded(&norm_txt, 8 * 1024 * 1024)
                .map_err(|err| {
                    GateEvidenceError::Refused(format!(
                        "cannot read existing evidence text table {}: {err}",
                        norm_txt.display()
                    ))
                })?;
            if actual_table != expected_table {
                return Err(GateEvidenceError::Refused(format!(
                    "refusing to clobber modified or unrelated text file beside gate evidence: {}",
                    norm_txt.display()
                )));
            }
            Some(FileIdentity::from_metadata(&meta))
        }
        Err(err) if err.kind() == ErrorKind::NotFound => None,
        Err(err) => {
            return Err(GateEvidenceError::Refused(format!(
                "cannot inspect gate text table path {}: {err}",
                norm_txt.display()
            )));
        }
    };

    Ok(GateEvidencePrecheck {
        json_path: norm_json,
        txt_path: norm_txt,
        existing_json,
        existing_txt,
    })
}

/// Delete previously verified evidence files only after confirming their `(dev, ino)` identity
/// has not changed and neither became a symlink.
pub fn remove_verified_gate_evidence(
    precheck: &GateEvidencePrecheck,
) -> Result<(), GateEvidenceError> {
    for (path, expected_id) in [
        (&precheck.json_path, precheck.existing_json),
        (&precheck.txt_path, precheck.existing_txt),
    ] {
        let Some(expected) = expected_id else {
            continue;
        };
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(GateEvidenceError::Io(format!(
                    "cannot verify gate evidence before deletion ({}): {err}",
                    path.display()
                )));
            }
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(GateEvidenceError::Refused(format!(
                "gate evidence target changed to a symlink or non-file before deletion: {}",
                path.display()
            )));
        }
        if FileIdentity::from_metadata(&meta) != expected {
            return Err(GateEvidenceError::Refused(format!(
                "gate evidence file changed on disk between check and deletion: {}",
                path.display()
            )));
        }
        fs::remove_file(path).map_err(|err| {
            GateEvidenceError::Io(format!(
                "failed to remove previous gate evidence {}: {err}",
                path.display()
            ))
        })?;
    }
    Ok(())
}

pub fn resolve_with_nearest_ancestor(target: &Path) -> io::Result<PathBuf> {
    let mut cur = target.to_path_buf();
    let mut tail = Vec::new();
    loop {
        match fs::canonicalize(&cur) {
            Ok(mut base) => {
                for seg in tail.into_iter().rev() {
                    base.push(seg);
                }
                return Ok(base);
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let Some(name) = cur.file_name().map(std::ffi::OsStr::to_os_string) else {
                    return Err(err);
                };
                tail.push(name);
                let Some(parent) = cur.parent() else {
                    return Err(err);
                };
                cur = parent.to_path_buf();
            }
            Err(err) => return Err(err),
        }
    }
}

fn check_no_symlink_under_workspace(
    canonical_workspace: &Path,
    target: &Path,
) -> Result<(), GateEvidenceError> {
    if let Ok(rel) = target.strip_prefix(canonical_workspace) {
        let mut cursor = canonical_workspace.to_path_buf();
        for comp in rel.components() {
            cursor.push(comp);
            match fs::symlink_metadata(&cursor) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(GateEvidenceError::Refused(format!(
                        "refusing to traverse symbolic link for gate evidence: {}",
                        cursor.display()
                    )));
                }
                Ok(_) => {}
                Err(err) if err.kind() == ErrorKind::NotFound => break,
                Err(err) => {
                    return Err(GateEvidenceError::Refused(format!(
                        "cannot inspect gate evidence path {}: {err}",
                        cursor.display()
                    )));
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("deja-fs-safe-{label}-{}", temp_nonce()));
        fs::create_dir_all(&dir).unwrap();
        fs::canonicalize(&dir).unwrap()
    }

    #[test]
    fn a_pair_of_files_is_written_whole_or_not_at_all() {
        let dir = std::env::temp_dir().join(format!("deja-pair-{}", std::process::id()));
        let paths = [dir.join("first"), dir.join("second")];
        let staged = [dir.join("staged-1.tmp"), dir.join("staged-2.tmp")];
        let files = [0, 1].map(|index: usize| PairFile {
            target: &paths[index],
            bytes: b"new",
            unix_mode: 0o600,
        });
        let start = || {
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
        };
        let left = || fs::read_dir(&dir).unwrap().count();

        // Someone else wrote the second file after the caller looked.
        start();
        fs::write(&paths[1], "other").unwrap();
        let (index, err) = write_pair_nofollow(files, false).unwrap_err();
        assert_eq!((index, err.kind()), (1, ErrorKind::AlreadyExists));
        assert!(!paths[0].exists(), "half a pair is left");
        assert_eq!(fs::read_to_string(&paths[1]).unwrap(), "other");
        assert_eq!(left(), 1);

        // The second file cannot be published, because it is no longer staged.
        for old in [None, Some("old")] {
            start();
            fs::write(&staged[0], "new").unwrap();
            if let Some(old) = old {
                fs::write(&paths[0], old).unwrap();
            }
            let (index, _) = publish_pair([&staged[0], &staged[1]], files, true).unwrap_err();
            assert_eq!(index, 1);
            assert_eq!(fs::read_to_string(&paths[0]).ok().as_deref(), old);
            assert_eq!(left(), usize::from(old.is_some()));
        }

        for replace in [false, true] {
            start();
            if replace {
                fs::write(&paths[0], "old").unwrap();
            }
            write_pair_nofollow(files, replace).unwrap();
            for path in &paths {
                assert_eq!(fs::read_to_string(path).unwrap(), "new");
            }
            assert_eq!(left(), 2);
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_pair_waits_for_the_lock_of_its_directories() {
        use std::sync::mpsc::{RecvTimeoutError, channel};
        use std::time::Duration;

        let dir = make_temp_dir("pair-lock");
        let (a, b) = (dir.join("a"), dir.join("b"));
        fs::create_dir_all(&a).unwrap();
        fs::create_dir_all(&b).unwrap();
        // In the same directory, and in two, in either order.
        for (first, second) in [(&a, &a), (&a, &b), (&b, &a)] {
            let paths = [first.join("first"), second.join("second")];
            let held = File::open(&a).unwrap();
            held.lock().unwrap();
            let (done, result) = channel();
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    let files = [0, 1].map(|index: usize| PairFile {
                        target: &paths[index],
                        bytes: b"new",
                        unix_mode: 0o600,
                    });
                    done.send(write_pair_nofollow(files, false).is_ok())
                        .unwrap();
                });
                let early = result.recv_timeout(Duration::from_millis(200));
                let written = paths.iter().any(|path| path.exists());
                held.unlock().unwrap();
                assert_eq!(early, Err(RecvTimeoutError::Timeout));
                assert!(!written, "a file was published without the lock");
                assert_eq!(result.recv_timeout(Duration::from_secs(20)), Ok(true));
            });
            for path in &paths {
                fs::remove_file(path).unwrap();
            }
            for dir in [&a, &b] {
                assert_eq!(fs::read_dir(dir).unwrap().count(), 0, "a file was left");
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_pair_is_written_into_a_directory_that_cannot_be_listed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = make_temp_dir("pair-0300");
        let paths = [dir.join("first"), dir.join("second")];
        let mode = |mode| fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).unwrap();
        mode(0o300);
        let written = std::thread::scope(|scope| {
            let write = |name: &'static str| {
                let paths = &paths;
                scope.spawn(move || {
                    let files = [0, 1].map(|index: usize| PairFile {
                        target: &paths[index],
                        bytes: name.as_bytes(),
                        unix_mode: 0o600,
                    });
                    (0..50).try_for_each(|_| write_pair_nofollow(files, true))
                })
            };
            ["a", "b"].map(write).map(|writer| writer.join().unwrap())
        });
        mode(0o700);
        for result in written {
            result.unwrap();
        }
        let [first, second] = [0, 1].map(|index: usize| fs::read(&paths[index]).unwrap());
        assert_eq!(first, second);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2, "a file was left");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// What Linux uses for such a directory.
    #[cfg(unix)]
    #[test]
    fn a_lock_file_excludes_others_and_is_gone_afterwards() {
        use std::sync::atomic::AtomicBool;
        let dir = make_temp_dir("pair-lock-file");
        // Left behind by a killed process.
        fs::write(dir.join(PAIR_LOCK_FILE), "").unwrap();
        let is_held = AtomicBool::new(false);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..200 {
                        let lock = DirLock::with_file(&dir).unwrap();
                        assert!(!is_held.swap(true, Ordering::SeqCst), "two have the lock");
                        std::thread::yield_now();
                        is_held.store(false, Ordering::SeqCst);
                        drop(lock);
                    }
                });
            }
        });
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0, "a file was left");
        let target = dir.join("target");
        std::os::unix::fs::symlink(&target, dir.join(PAIR_LOCK_FILE)).unwrap();
        assert!(DirLock::with_file(&dir).is_err());
        assert!(!target.exists(), "a link was followed");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn racing_writers_never_break_a_pair() {
        let dir = make_temp_dir("pair-race");
        let paths = [dir.join("first"), dir.join("second")];
        // Staging takes long and spreads the writers out, so most rounds only publish.
        let write = |name: &str, replace: bool, staged: Option<&[PathBuf; 2]>| {
            let files = [0, 1].map(|index: usize| PairFile {
                target: &paths[index],
                bytes: name.as_bytes(),
                unix_mode: 0o600,
            });
            match staged {
                Some([first, second]) => publish_pair([first, second], files, replace),
                None => write_pair_nofollow(files, replace),
            }
        };
        for round in 0..2_000 {
            let staged = |name: &str| {
                let staged = ["1", "2"].map(|file| dir.join(format!("{name}-{file}.tmp")));
                (round >= 50).then(|| {
                    for path in &staged {
                        fs::write(path, name).unwrap();
                    }
                    staged
                })
            };
            let start = std::sync::Barrier::new(3);
            std::thread::scope(|scope| {
                let [new, forced @ ..] = ["new", "forced-1", "forced-2"].map(|name| {
                    let (start, write, staged) = (&start, &write, staged(name));
                    scope.spawn(move || {
                        start.wait();
                        write(name, name != "new", staged.as_ref())
                    })
                });
                if let Err((_, err)) = new.join().unwrap() {
                    assert_eq!(err.kind(), ErrorKind::AlreadyExists, "round {round}");
                }
                for forced in forced {
                    forced.join().unwrap().unwrap();
                }
            });
            let [first, second] = [0, 1].map(|index: usize| {
                fs::read_to_string(&paths[index])
                    .unwrap_or_else(|err| panic!("round {round}, file {index}: {err}"))
            });
            assert_eq!(first, second, "round {round}: the files do not match");
            assert!(first.starts_with("forced"), "round {round}: {first}");
            // The caller removes what it staged, which a new file is linked to.
            for name in ["new-1.tmp", "new-2.tmp"] {
                let _ = fs::remove_file(dir.join(name));
            }
            assert_eq!(fs::read_dir(&dir).unwrap().count(), 2, "round {round}");
            for path in &paths {
                fs::remove_file(path).unwrap();
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_atomic_and_read_nofollow_round_trip() {
        let dir = make_temp_dir("roundtrip");
        let file = dir.join("sub/test.json");
        write_atomic_confined(&dir, &file, br#"{"ok":true}"#).unwrap();
        let got = read_to_string_nofollow_bounded(&file, 1024).unwrap();
        assert_eq!(got, r#"{"ok":true}"#);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_new_never_replaces_a_file() {
        let dir = make_temp_dir("write-new");
        let file = dir.join("sub/flow.yaml");
        write_new_confined(&dir, &file, b"first").unwrap();
        let err = write_new_confined(&dir, &file, b"second").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);

        // Someone creates the file after the check, while the new one is being staged.
        let raced = dir.join("sub/raced.yaml");
        let (staged, guard) = stage_temp_file(&raced, b"ours", None).unwrap();
        fs::write(&raced, b"theirs").unwrap();
        let err = publish_new(&staged, &raced, b"ours", None).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        drop(guard);

        // Without hard links: a missing source makes linking fail in the same way.
        let missing = dir.join("sub/missing.tmp");
        let err = publish_new(&missing, &raced, b"ours", None).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        let copied = dir.join("sub/copied.yaml");
        publish_new(&missing, &copied, b"ours", None).unwrap();

        for (path, content) in [(&file, "first"), (&raced, "theirs"), (&copied, "ours")] {
            assert_eq!(fs::read_to_string(path).unwrap(), content);
        }
        assert_eq!(fs::read_dir(dir.join("sub")).unwrap().count(), 3);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_confined_path_has_no_links_and_no_parents() {
        let base = std::env::temp_dir().join(format!("deja-confined-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("root/dir")).unwrap();
        fs::create_dir_all(base.join("outside/sub")).unwrap();
        let root = fs::canonicalize(base.join("root")).unwrap();
        let ok = |path: &str| confined_path(&root, Path::new(path)).ok();
        assert_eq!(ok("dir/./new/x"), Some(root.join("dir/new/x")));
        let below = root.join("dir/x");
        assert_eq!(confined_path(&root, &below).unwrap(), below);
        for path in ["dir/../dir/x", "../root/dir", "/etc/passwd"] {
            assert_eq!(ok(path), None, "{path}");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(base.join("outside/sub"), root.join("link")).unwrap();
            for path in ["link", "link/x", "link/../dir/x"] {
                assert_eq!(ok(path), None, "{path}");
            }
        }
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn open_read_and_write_atomic_refuse_symlinks() {
        use std::os::unix::fs::symlink;
        let dir = make_temp_dir("symlink");
        let real = dir.join("real.txt");
        let link = dir.join("link.txt");
        fs::write(&real, b"hello").unwrap();
        symlink(&real, &link).unwrap();

        assert!(open_read_nofollow(&link).is_err());
        assert!(write_atomic_nofollow_excl(&link, b"new").is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
