//! Run traces: collecting the steps of a run (`--trace`), and turning a trace into one HTML file.

pub mod bundle;
pub mod html;
pub mod load;

pub use bundle::RunTrace;

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use deja_core::{CassetteRedactor, NetworkTimeline, RunTraceDocument};

use crate::fs_safe::{lexical_normalize, path_inside, resolve_with_nearest_ancestor};
use crate::output::RedactionContext;

/// Default parent of the trace bundles, relative to the workspace.
pub const TRACE_ROOT: &str = ".deja/reports/traces";
pub const TRACE_JSON: &str = "trace.json";
/// The requests of the run, if they went through the proxy of `deja net`.
pub const NETWORK_JSON: &str = "network.json";
pub const TRACE_HTML: &str = "trace.html";

const MAX_TEXT_CHARS: usize = 4 * 1024;
const MAX_CRASH_REPORT_CHARS: usize = 256 * 1024;

/// Redacts every text of `doc`, then shortens it. Never the other way round: a secret that was cut in
/// half would no longer be recognized.
pub fn redact_document(doc: &mut RunTraceDocument, redaction: &RedactionContext) {
    let crash_report = doc.crash_report.take();
    doc.map_text(|text| shorten(&redaction.redact_str(text), MAX_TEXT_CHARS));
    doc.crash_report =
        crash_report.map(|text| shorten(&redaction.redact_str(&text), MAX_CRASH_REPORT_CHARS));
}

/// Like [`redact_document`], for the requests.
pub fn redact_network(network: &mut NetworkTimeline, redaction: &RedactionContext) {
    let redactor = CassetteRedactor {
        redactor: &redaction.redactor,
        provider: &redaction.provider,
    };
    for event in &mut network.events {
        event.method = shorten(&redaction.redact_str(&event.method), MAX_TEXT_CHARS);
        event.url = shorten(&redactor.url(&event.url), MAX_TEXT_CHARS);
    }
}

pub(crate) fn shorten(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.to_string(),
    }
}

/// Resolves an output path given on the command line. It must stay in one of `roots`, which are
/// canonical, with no symbolic link below that root, and out of Déjà's memory and Git's own files.
pub fn confine_output_path(cwd: &Path, path: &Path, roots: &[&Path]) -> Result<PathBuf, String> {
    let refuse = |why: &str| Err(format!("refusing to write to {}: {why}", path.display()));
    let cwd = fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    let find_root = |candidate: &Path| {
        roots
            .iter()
            .copied()
            .find(|root| candidate == *root || path_inside(root, candidate))
    };
    let mut target = lexical_normalize(&cwd.join(path));
    if find_root(&target).is_none() {
        // The same place may have another name, such as `/tmp` on macOS. The last component stays as it
        // is, so that a link there is still refused.
        if let (Some(parent), Some(name)) = (target.parent(), target.file_name())
            && let Ok(parent) = resolve_with_nearest_ancestor(parent)
        {
            target = parent.join(name);
        }
    }
    let Some(root) = find_root(&target) else {
        return refuse("it is outside the workspace");
    };
    let mut cursor = root.to_path_buf();
    for part in target.strip_prefix(root).unwrap_or(Path::new("")) {
        cursor.push(part);
        match fs::symlink_metadata(&cursor) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return refuse("there is a symbolic link on the way");
            }
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => break,
            Err(err) => return refuse(&err.to_string()),
        }
    }
    for reserved in [".deja/memory", ".deja/flows", ".git"] {
        let reserved = root.join(reserved);
        if target == reserved || path_inside(&reserved, &target) {
            return refuse("that directory is reserved");
        }
    }
    Ok(target)
}

/// Where the bundles of a run with `--trace[=DIR]` go: one directory per flow below the result.
pub fn resolve_trace_root(
    trace: Option<&Option<PathBuf>>,
    cwd: &Path,
    workspace_root: &Path,
) -> Result<Option<PathBuf>, String> {
    match trace {
        None => Ok(None),
        Some(None) => Ok(Some(workspace_root.join(TRACE_ROOT))),
        Some(Some(dir)) => {
            let dir = confine_output_path(cwd, dir, &[workspace_root])
                .map_err(|err| format!("`--trace`: {err}"))?;
            if fs::symlink_metadata(&dir).is_ok_and(|meta| !meta.is_dir()) {
                return Err(format!("`--trace`: {} is not a directory", dir.display()));
            }
            Ok(Some(dir))
        }
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    use deja_core::RunTraceDocument;

    /// A canonical temporary directory, deleted on drop.
    pub struct TempDir(pub PathBuf);

    impl TempDir {
        pub fn new() -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let dir = std::env::temp_dir().join(format!(
                "deja-trace-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(std::fs::canonicalize(dir).unwrap())
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A failed run of `steps` steps, each with the screenshot `<index>.png`.
    pub fn document(steps: u32) -> RunTraceDocument {
        let steps: Vec<_> = (1..=steps)
            .map(|index| {
                serde_json::json!({
                    "index": index, "attempt": 1, "command": "Tap on \"Buy\"", "action": "tapOn",
                    "status": if index == steps { "failed" } else { "passed" },
                    "startedAtMs": index * 10, "durationMs": 10,
                    "screenshot": format!("{index}.png"),
                })
            })
            .collect();
        serde_json::from_value(serde_json::json!({
            "schemaVersion": 1, "kind": "deja-trace", "goal": "checkout", "outcome": "failed",
            "passed": false, "durationMs": 100, "failingStep": steps.len(), "steps": steps,
        }))
        .unwrap()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::test_support::{TempDir, document};
    use super::*;

    #[test]
    fn secrets_are_redacted_before_text_is_shortened() {
        let secrets = ["hunter2-secret".to_string()];
        let redaction =
            RedactionContext::new(Path::new("/work/app"), None, &secrets, &BTreeMap::new());
        let mut doc = document(1);
        doc.steps[0].command = format!("{}hunter2-secret", "x".repeat(MAX_TEXT_CHARS - 4));
        doc.logs = vec!["token hunter2-secret".to_string()];
        doc.crash_report = Some("y".repeat(MAX_CRASH_REPORT_CHARS + 9));
        redact_document(&mut doc, &redaction);
        let text = serde_json::to_string(&doc).unwrap();
        assert!(!text.contains("hunt"), "{}", doc.steps[0].command);
        assert_eq!(doc.steps[0].command.chars().count(), MAX_TEXT_CHARS + 1);
        assert_eq!(
            doc.crash_report.unwrap().chars().count(),
            MAX_CRASH_REPORT_CHARS + 1
        );
    }

    #[test]
    fn output_paths_stay_in_the_workspace() {
        let (ws, outside) = (TempDir::new(), TempDir::new());
        let sub = ws.0.join("sub");
        fs::create_dir(&sub).unwrap();
        let resolve = |path: &Path| confine_output_path(&sub, path, &[&ws.0]);

        assert_eq!(resolve(Path::new("a/b")).unwrap(), sub.join("a/b"));
        assert_eq!(resolve(Path::new("../a")).unwrap(), ws.0.join("a"));
        for bad in [
            Path::new("../../a"),
            &outside.0,
            Path::new("../.deja/memory"),
            Path::new("../.git/hooks"),
        ] {
            assert!(resolve(bad).is_err(), "{}", bad.display());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink(&outside.0, sub.join("out")).unwrap();
            symlink(&ws.0, sub.join("in")).unwrap();
            for bad in ["out", "out/x", "in/x"] {
                assert!(resolve(Path::new(bad)).is_err(), "{bad}");
            }
        }

        let file = Some(PathBuf::from("file"));
        fs::write(sub.join("file"), "").unwrap();
        assert!(resolve_trace_root(Some(&file), &sub, &ws.0).is_err());
        assert_eq!(resolve_trace_root(None, &sub, &ws.0), Ok(None));
        assert_eq!(
            resolve_trace_root(Some(&None), &sub, &ws.0),
            Ok(Some(ws.0.join(TRACE_ROOT)))
        );
    }
}
