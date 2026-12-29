//! Tells which store ids name the same database, so that its runs are counted once.

use std::fs;
use std::path::{Path, PathBuf};

use deja_store::{
    SQLITE_MEMORY_PATH, SqliteStoreOptions, SqliteWalkStore, StoreError, canonical_metadata_target,
    store_metadata_path,
};

use crate::fs_safe::FileIdentity;

/// A store to read, and what tells whether another store id names the same database.
struct StoreFile {
    id: String,
    path: PathBuf,
    /// Equal for hard links. `None` where the platform cannot tell.
    file: Option<FileIdentity>,
    /// The write-ahead log, if it holds anything. SQLite finds it by the database's path, so each
    /// hard link has its own.
    wal: Option<FileIdentity>,
}

impl StoreFile {
    fn new(base: &SqliteStoreOptions, id: String) -> Result<Self, StoreError> {
        let relative = store_metadata_path(SQLITE_MEMORY_PATH, Some(&id))?;
        let path = canonical_metadata_target(&base.workspace_root, Path::new(&relative))?.path;
        let path = fs::canonicalize(&path).unwrap_or(path);
        let mut wal = path.clone().into_os_string();
        wal.push("-wal");
        let identity = |path: &Path| {
            let meta = fs::symlink_metadata(path).ok()?;
            (meta.is_file() && meta.len() > 0).then(|| FileIdentity::from_metadata(&meta))
        };
        Ok(Self {
            id,
            file: identity(&path).filter(|_| cfg!(unix)),
            wal: identity(Path::new(&wal)),
            path,
        })
    }

    fn is_same_database(&self, other: &Self) -> bool {
        self.path == other.path || (self.file.is_some() && self.file == other.file)
    }
}

/// The stores named by `ids`, each database once: ids can differ only by case or lead to hard links.
/// Of two hard links, keeps the one whose write-ahead log can hold runs the database does not.
pub(crate) fn distinct_store_ids(
    base: &SqliteStoreOptions,
    ids: Vec<String>,
) -> Result<Vec<String>, StoreError> {
    let mut stores: Vec<StoreFile> = Vec::new();
    for id in ids {
        let store = StoreFile::new(base, id)?;
        let Some(kept) = stores.iter_mut().find(|kept| kept.is_same_database(&store)) else {
            stores.push(store);
            continue;
        };
        if store.wal.is_none() || store.wal == kept.wal {
            continue;
        }
        if kept.wal.is_some() {
            return Err(StoreError::InvalidWalkMemory(format!(
                "stores `{}` and `{}` are links to one database, but each has its own `-wal` file \
                 with changes; read them one at a time",
                kept.id, store.id
            )));
        }
        *kept = store;
    }
    Ok(stores.into_iter().map(|store| store.id).collect())
}

/// The same for open stores, which have different ids.
pub(crate) fn distinct_open_stores<'a>(
    workspace_root: &Path,
    stores: &[&'a SqliteWalkStore],
) -> Result<Vec<&'a SqliteWalkStore>, StoreError> {
    if stores.len() < 2 {
        return Ok(stores.to_vec());
    }
    let ids = stores.iter().map(|store| store.store_label()).collect();
    let kept = distinct_store_ids(&SqliteStoreOptions::new(workspace_root), ids)?;
    Ok(stores
        .iter()
        .copied()
        .filter(|store| kept.contains(&store.store_label()))
        .collect())
}
