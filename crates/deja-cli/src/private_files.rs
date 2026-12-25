//! A directory of files that only the current user can read, written while a flow runs.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::{fs, io};

use tracing::warn;

use crate::fs_safe::{
    FileIdentity, create_private_dir_confined, remove_created_dir, remove_created_file,
    write_atomic_nofollow_excl_with_mode,
};

/// What to delete, by canonical path.
#[derive(Default)]
struct Created {
    files: Vec<(PathBuf, FileIdentity)>,
    dir: Option<(PathBuf, FileIdentity)>,
}

/// Dropping this deletes the files it created, so a run that is cancelled or never reports them leaves
/// nothing behind. [`Self::keep`] keeps them.
pub struct PrivateFiles {
    workspace_root: PathBuf,
    parent: PathBuf,
    dir: PathBuf,
    /// Whether `parent` is Déjà's own, and so may be made private too.
    owns_parent: bool,
    created: Mutex<Created>,
    keep: AtomicBool,
}

impl PrivateFiles {
    /// Nothing is created before the first [`Self::create`]. `parent` must be in `workspace_root`,
    /// which is canonical.
    #[must_use]
    pub fn new(workspace_root: &Path, parent: PathBuf, name: &std::ffi::OsStr) -> Self {
        Self {
            workspace_root: workspace_root.to_path_buf(),
            dir: parent.join(name),
            owns_parent: parent.starts_with(workspace_root.join(".deja")),
            parent,
            created: Mutex::default(),
            keep: AtomicBool::new(false),
        }
    }

    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Writes a new file, readable only by the current user, and records it for deletion.
    pub fn create(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        let root = &self.workspace_root;
        if self.owns_parent || !self.parent.exists() {
            create_private_dir_confined(root, &self.parent)?;
        }
        let dir = create_private_dir_confined(root, &self.dir)?;
        let path = dir.join(name);
        if fs::symlink_metadata(&path).is_ok() {
            // Not ours, so neither replace it now nor delete it later.
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        write_atomic_nofollow_excl_with_mode(&path, bytes, Some(0o600))?;
        let file = FileIdentity::from_metadata(&fs::symlink_metadata(&path)?);
        let dir_identity = FileIdentity::from_metadata(&fs::symlink_metadata(&dir)?);
        let mut created = self.lock_created();
        created.files.push((path, file));
        created.dir.get_or_insert((dir, dir_identity));
        Ok(())
    }

    /// Deletes the file `name`, if this created it.
    pub fn remove(&self, name: &str) {
        let files = &mut self.lock_created().files;
        if let Some(at) = files
            .iter()
            .position(|(path, _)| path.file_name() == Some(name.as_ref()))
        {
            let (path, file) = files.swap_remove(at);
            self.delete(&path, file);
        }
    }

    pub fn keep(&self) {
        self.keep.store(true, Ordering::SeqCst);
    }

    fn lock_created(&self) -> MutexGuard<'_, Created> {
        self.created.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn delete(&self, path: &Path, file: FileIdentity) {
        // The error has no path: it would show where the workspace is.
        if let Err(err) = remove_created_file(&self.workspace_root, path, file) {
            warn!(error = %err, "could not delete a file of a run that was not reported");
        }
    }

    /// Deletes exactly the files this created, and the directory if nothing else is in there.
    pub fn discard(&self) {
        let created = std::mem::take(&mut *self.lock_created());
        for (path, file) in &created.files {
            self.delete(path, *file);
        }
        if let Some((dir, identity)) = created.dir
            && let Err(err) = remove_created_dir(&self.workspace_root, &dir, identity)
        {
            warn!(error = %err, "could not delete the directory of a run that was not reported");
        }
    }
}

impl Drop for PrivateFiles {
    fn drop(&mut self) {
        if !self.keep.load(Ordering::SeqCst) {
            self.discard();
        }
    }
}
