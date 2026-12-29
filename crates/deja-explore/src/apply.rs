//! Writes a verified repair to the workspace and records it.

use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Write as _};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use deja_core::{RepairProvenance, SourceDiff, WalkIdentity, WalkOrigin, collect_flow_closure};
use deja_store::{
    ConsumerFlows, PersistVerifiedCandidateOptions, RecordValidationInput, SaveManifestWalkOptions,
    SqliteWalkStore, StoreError, now_iso8601,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::heal::{PatchedFile, VerifiedPatch};
use crate::target::{FlowOwner, ResolvedFlow, stored_closure, stored_walk};

/// Why a repair was not applied. The workspace is then as it was before.
#[derive(Debug, Error)]
pub enum ApplyError {
    #[error("the flow changed after it was verified; nothing was written")]
    FlowChanged,

    #[error("cannot write {path}: {source}")]
    Write { path: String, source: io::Error },

    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Where a repair is recorded.
#[derive(Clone, Copy)]
pub struct ApplyContext<'a> {
    pub workspace_root: &'a Path,
    /// Its goal is replaced by [`ResolvedFlow::goal`].
    pub identity: &'a WalkIdentity,
    /// The OS or browser version that the store keeps validations for.
    pub runtime: Option<&'a str>,
    /// `None` leaves the store and the manifest alone, for an app that has no build to record.
    pub store: Option<&'a SqliteWalkStore>,
    pub consumer: Option<&'a ConsumerFlows>,
    pub duration_ms: u64,
}

/// What [`apply_heal`] wrote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppliedHeal {
    pub attempt_id: String,
    pub patch_path: String,
    /// Flow files that were changed. Empty if only Déjà's own copy of the flow was replaced.
    pub written_files: Vec<String>,
    /// Whether the store has the repair in its history.
    pub recorded: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

/// Start of the attempt id of every heal that produced the closure `closure_sha256`.
fn attempt_prefix(closure_sha256: &str) -> String {
    let short: String = closure_sha256.chars().take(16).collect();
    format!("heal-{short}-")
}

/// Whether the flow that `repairs` belongs to is, with the given closure, the result of a heal.
#[must_use]
pub fn is_healed_closure(repairs: Option<&[RepairProvenance]>, closure_sha256: &str) -> bool {
    let prefix = attempt_prefix(closure_sha256);
    repairs
        .unwrap_or_default()
        .iter()
        .any(|repair| repair.attempt_id.starts_with(&prefix))
}

/// Writes the repaired files atomically, saves the diff under `.deja/patches/`, and records the repair.
///
/// `diff` must be the redacted diff of the repair. Refuses if any file changed since the repair was
/// verified, and never follows a symbolic link or leaves the workspace.
pub fn apply_heal(
    context: &ApplyContext<'_>,
    flow: &ResolvedFlow,
    patch: &VerifiedPatch,
    diff: &SourceDiff,
) -> Result<AppliedHeal, ApplyError> {
    let root = fs::canonicalize(context.workspace_root).map_err(|source| ApplyError::Write {
        path: ".".to_string(),
        source,
    })?;
    let live = collect_flow_closure(&root, Path::new(&flow.flow_path)).map_err(StoreError::Core)?;
    if !live.accepts(&patch.original_closure_sha256) {
        return Err(ApplyError::FlowChanged);
    }

    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let attempt_id = format!("{}{millis}", attempt_prefix(&patch.closure.sha256));
    let patch_path = format!(".deja/patches/{attempt_id}.diff");
    create_confined(&root, &patch_path, diff.contents.as_bytes())?;
    let undo_patch = || {
        let _ = fs::remove_file(root.join(&patch_path));
    };

    let in_place = !matches!(flow.owner, FlowOwner::Stored(_));
    let mut written: Vec<&PatchedFile> = Vec::new();
    let roll_back = |written: &[&PatchedFile]| {
        for file in written {
            // Fails, as it should, if somebody has changed the file in the meantime.
            let _ = replace_confined(&root, &file.source, &file.healed, &file.original);
        }
        undo_patch();
    };
    if in_place {
        for file in &patch.files {
            if let Err(source) = replace_confined(&root, &file.source, &file.original, &file.healed)
            {
                roll_back(&written);
                return Err(ApplyError::Write {
                    path: file.source.clone(),
                    source,
                });
            }
            written.push(file);
        }
    }

    let recorded = match context.store {
        Some(store) => match record(context, store, &root, flow, patch, &attempt_id, &patch_path) {
            Ok(recorded) => recorded,
            Err(err) => {
                roll_back(&written);
                return Err(err);
            }
        },
        None if in_place => Recorded {
            attempt_id,
            warning: None,
            saved: false,
        },
        None => {
            undo_patch();
            return Err(ApplyError::Store(StoreError::ConsumerFlow(
                "a remembered flow cannot be healed without its store".to_string(),
            )));
        }
    };
    Ok(AppliedHeal {
        attempt_id: recorded.attempt_id,
        patch_path,
        written_files: written.iter().map(|file| file.source.clone()).collect(),
        recorded: recorded.saved,
        warning: recorded.warning,
    })
}

struct Recorded {
    attempt_id: String,
    /// Set if the walk was saved, but not the history of its repair.
    warning: Option<String>,
    saved: bool,
}

fn record(
    context: &ApplyContext<'_>,
    store: &SqliteWalkStore,
    root: &Path,
    flow: &ResolvedFlow,
    patch: &VerifiedPatch,
    attempt_id: &str,
    patch_path: &str,
) -> Result<Recorded, ApplyError> {
    let identity = WalkIdentity {
        goal: flow.goal.clone(),
        ..context.identity.clone()
    };
    let previous_build = stored_walk(store, &identity)?.map_or_else(
        || identity.build_fingerprint.clone(),
        |walk| walk.build_fingerprint,
    );
    let main = |files: &[deja_core::ClosureFile], main: &str| {
        let file = files.iter().find(|f| f.path == main);
        file.map(|f| f.sha256.clone()).unwrap_or_default()
    };
    let previous_flow_sha256 = main(&flow.closure.files, &flow.closure.main);

    let mut validation = RecordValidationInput::new(true, now_iso8601())
        .with_origin(WalkOrigin::Repair)
        .with_duration_ms(context.duration_ms);
    if let Some(runtime) = context.runtime {
        validation = validation.with_runtime(runtime);
    }
    let persist = |candidate_path: PathBuf, validation| {
        store.persist_verified_candidate(
            &identity,
            &PersistVerifiedCandidateOptions {
                candidate_path,
                validation,
                expected_flow_sha256: None,
                expected_closure_sha256: Some(patch.closure.sha256.clone()),
                exploration: None,
                repair_history: None,
            },
        )
    };
    let mut attempt_id = attempt_id.to_string();
    match (&flow.owner, context.consumer) {
        (FlowOwner::Manifest(entry), Some(consumer)) => {
            consumer.save_verified_manifest_walk(
                store,
                &SaveManifestWalkOptions {
                    identity: identity.clone(),
                    flow_path: entry.flow.clone(),
                    expected_closure_sha256: patch.closure.sha256.clone(),
                    expected_assertions_sha256: Some(patch.assertions_sha256.clone()),
                    validation,
                    accept_assertion_change: false,
                },
            )?;
        }
        (FlowOwner::Manifest(_), None) => {
            return Err(ApplyError::Store(StoreError::ConsumerFlow(
                "a manifest flow cannot be healed without its manifest".to_string(),
            )));
        }
        (FlowOwner::File, _) => {
            persist(root.join(&flow.flow_path), validation)?;
        }
        (FlowOwner::Stored(_), _) => {
            let dir = format!(".deja/attempts/{attempt_id}");
            let staged = patch
                .closure
                .files
                .iter()
                .try_for_each(|file| {
                    create_confined(root, &format!("{dir}/{}", file.path), &file.bytes)
                })
                .and_then(|()| {
                    let main = root.join(&dir).join(&patch.closure.main);
                    persist(main, validation).map_err(ApplyError::Store)
                });
            let _ = fs::remove_dir_all(root.join(&dir));
            let walk = staged?;
            // The new copy has a new name, and so a new closure hash.
            let copy = stored_closure(root, &walk)?;
            attempt_id = attempt_id.replacen(
                &attempt_prefix(&patch.closure.sha256),
                &attempt_prefix(&copy.sha256),
                1,
            );
        }
    }

    let repair = RepairProvenance {
        attempt_id: attempt_id.clone(),
        patch_path: patch_path.to_string(),
        previous_build_fingerprint: previous_build,
        previous_flow_sha256,
    };
    // The walk is saved and correct, so do not undo it for this.
    let warning = store
        .append_repair_history(&identity, &repair)
        .err()
        .map(|err| format!("the repair was applied, but its history was not saved: {err}"));
    Ok(Recorded {
        attempt_id,
        saved: warning.is_none(),
        warning,
    })
}

fn denied(message: &str) -> io::Error {
    io::Error::new(ErrorKind::PermissionDenied, message.to_string())
}

/// `root`/`relative` if that path has only plain names and no symbolic link. `root` must be canonical.
/// Creates missing directories if `create_dirs` is set.
fn confined(root: &Path, relative: &str, create_dirs: bool) -> io::Result<PathBuf> {
    let mut names = Vec::new();
    for component in Path::new(relative).components() {
        match component {
            Component::Normal(name) => names.push(name),
            _ => return Err(denied("the path leaves the workspace")),
        }
    }
    let name = names
        .pop()
        .ok_or_else(|| denied("the path names no file"))?;
    let mut dir = root.to_path_buf();
    for part in names {
        dir.push(part);
        match fs::symlink_metadata(&dir) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => return Err(denied("the path goes through a symbolic link or a file")),
            Err(err) if err.kind() == ErrorKind::NotFound && create_dirs => {
                fs::create_dir(&dir).or_else(|err| match err.kind() {
                    ErrorKind::AlreadyExists => Ok(()),
                    _ => Err(err),
                })?;
            }
            Err(err) => return Err(err),
        }
    }
    if fs::canonicalize(&dir)? != dir {
        return Err(denied("the path leaves the workspace"));
    }
    Ok(dir.join(name))
}

/// A new file next to `target`, with its bytes on disk.
fn stage(target: &Path, bytes: &[u8], permissions: Option<fs::Permissions>) -> io::Result<PathBuf> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let name = target.file_name().unwrap_or_default().to_string_lossy();
    let staged = target.with_file_name(format!(
        ".{name}.{}.{}.tmp",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    write_new(&staged, bytes, permissions)?;
    Ok(staged)
}

/// Writes a file that does not exist yet, and removes it again if that fails.
fn write_new(path: &Path, bytes: &[u8], permissions: Option<fs::Permissions>) -> io::Result<()> {
    let mut options = OpenOptions::new();
    // `create_new` also refuses to follow a symbolic link.
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    let written = (|| {
        file.write_all(bytes)?;
        if let Some(permissions) = permissions {
            file.set_permissions(permissions)?;
        }
        file.sync_all()
    })();
    written.inspect_err(|_| {
        let _ = fs::remove_file(path);
    })
}

fn publish(staged: &Path, target: &Path) -> io::Result<()> {
    fs::rename(staged, target).inspect_err(|_| {
        let _ = fs::remove_file(staged);
    })
}

/// Like [`publish`], but fails with [`ErrorKind::AlreadyExists`] if there is anything at `target`, also
/// if it appeared only just now. Unlike a rename, a hard link never replaces a file. It fails on a file
/// system without hard links: writing to `target` itself could leave a part of the file there.
fn publish_new(staged: &Path, target: &Path) -> io::Result<()> {
    let linked = fs::hard_link(staged, target);
    let _ = fs::remove_file(staged);
    linked
}

fn create_confined(root: &Path, relative: &str, bytes: &[u8]) -> Result<(), ApplyError> {
    let create = || {
        let target = confined(root, relative, true)?;
        if fs::symlink_metadata(&target).is_ok() {
            return Err(ErrorKind::AlreadyExists.into());
        }
        publish_new(&stage(&target, bytes, None)?, &target)
    };
    create().map_err(|source| ApplyError::Write {
        path: relative.to_string(),
        source,
    })
}

/// Replaces a regular file that still has the contents `expected`.
fn replace_confined(root: &Path, relative: &str, expected: &[u8], new: &[u8]) -> io::Result<()> {
    let target = confined(root, relative, false)?;
    let meta = fs::symlink_metadata(&target)?;
    if !meta.is_file() {
        return Err(denied("it is not a regular file"));
    }
    let staged = stage(&target, new, Some(meta.permissions()))?;
    // As late as possible, so an edit made in the meantime is not lost.
    let unchanged = fs::symlink_metadata(&target)
        .and_then(|meta| Ok(meta.is_file() && fs::read(&target)? == expected));
    match unchanged {
        Ok(true) => publish(&staged, &target),
        other => {
            let _ = fs::remove_file(&staged);
            other?;
            Err(io::Error::other("the file changed in the meantime"))
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    use super::*;

    #[test]
    fn writes_stay_inside_the_workspace() {
        let base = std::env::temp_dir().join(format!("deja-apply-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("ws/flows")).unwrap();
        fs::create_dir_all(base.join("outside")).unwrap();
        let root = fs::canonicalize(base.join("ws")).unwrap();
        let outside = base.join("outside/a.yaml");
        for file in [&root.join("flows/a.yaml"), &outside] {
            fs::write(file, "old").unwrap();
        }
        fs::set_permissions(root.join("flows/a.yaml"), fs::Permissions::from_mode(0o640)).unwrap();
        symlink(base.join("outside"), root.join("linked")).unwrap();
        symlink(&outside, root.join("flows/link.yaml")).unwrap();

        let absolute = outside.to_string_lossy().into_owned();
        for refused in [
            "../outside/a.yaml",
            "flows/../../outside/a.yaml",
            "linked/a.yaml",
            "flows/link.yaml",
            &absolute,
            "",
        ] {
            assert!(
                replace_confined(&root, refused, b"old", b"new").is_err(),
                "{refused}"
            );
            assert!(
                create_confined(&root, refused, b"new").is_err(),
                "{refused}"
            );
        }
        assert_eq!(fs::read(&outside).unwrap(), b"old");

        assert!(replace_confined(&root, "flows/a.yaml", b"other", b"new").is_err());
        assert_eq!(fs::read(root.join("flows/a.yaml")).unwrap(), b"old");
        replace_confined(&root, "flows/a.yaml", b"old", b"new").unwrap();
        assert_eq!(fs::read(root.join("flows/a.yaml")).unwrap(), b"new");
        let mode = fs::metadata(root.join("flows/a.yaml"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o640);
        create_confined(&root, "new/dir/b.diff", b"x").unwrap();
        // No staged file is left over.
        assert_eq!(fs::read_dir(root.join("flows")).unwrap().count(), 2);
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn a_new_file_never_replaces_one_that_appeared_in_the_meantime() {
        let base = std::env::temp_dir().join(format!("deja-apply-new-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let root = fs::canonicalize(&base).unwrap();

        // After the check that nothing is there, and before the publication.
        let target = root.join("a.diff");
        let staged = stage(&target, b"mine", None).unwrap();
        fs::write(&target, "theirs").unwrap();
        let err = publish_new(&staged, &target).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&target).unwrap(), b"theirs");
        assert!(!staged.exists());

        // Of many writers, one wins and the others are told.
        let start = std::sync::Barrier::new(8);
        let winners: Vec<u8> = std::thread::scope(|scope| {
            let writers: Vec<_> = (0..8)
                .map(|id| {
                    let (start, root) = (&start, &root);
                    scope.spawn(move || {
                        start.wait();
                        create_confined(root, "b.diff", &[id]).ok().map(|()| id)
                    })
                })
                .collect();
            let results = writers.into_iter().map(|writer| writer.join().unwrap());
            results.flatten().collect()
        });
        assert_eq!(winners.len(), 1);
        assert_eq!(fs::read(root.join("b.diff")).unwrap(), winners);
        // No staged file is left over.
        assert_eq!(fs::read_dir(&root).unwrap().count(), 2);
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn a_failed_publication_leaves_nothing_behind() {
        let base = std::env::temp_dir().join(format!("deja-apply-link-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        // Any error but `AlreadyExists`, as on a file system without hard links.
        let staged = stage(&base.join("a.diff"), b"mine", None).unwrap();
        let target = base.join("missing/a.diff");
        let err = publish_new(&staged, &target).unwrap_err();
        assert_ne!(err.kind(), ErrorKind::AlreadyExists);
        assert_eq!(fs::read_dir(&base).unwrap().count(), 0);

        // The same if the target could have been written directly.
        let target = base.join("b.diff");
        assert!(publish_new(&staged, &target).is_err());
        assert_eq!(fs::read_dir(&base).unwrap().count(), 0);
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn knows_the_closure_that_a_heal_made() {
        let (healed, other) = ("a".repeat(64), "b".repeat(64));
        let repair = RepairProvenance {
            attempt_id: format!("{}123", attempt_prefix(&healed)),
            patch_path: ".deja/patches/x.diff".to_string(),
            previous_build_fingerprint: other.clone(),
            previous_flow_sha256: other.clone(),
        };
        assert!(is_healed_closure(
            Some(std::slice::from_ref(&repair)),
            &healed
        ));
        assert!(!is_healed_closure(Some(&[repair]), &other));
        assert!(!is_healed_closure(None, &healed));
    }
}
