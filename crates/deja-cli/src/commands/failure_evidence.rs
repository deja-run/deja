//! Evidence saved for every failed attempt: a screenshot, the last UI hierarchy, a trace of what
//! failed, and the crash report if the app crashed.
//!
//! Saving is best effort. Nothing here changes how the attempt failed or how it is classified.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use deja_core::{ArtifactKind, FailureCategory, RunArtifact, is_json_secret_key};
use deja_driver_ios::default_crash_report_dir;
use deja_flow::{
    FailedStepReport, FlowExecutionOutcome, PlatformDriver, StepFailureKind, UiHierarchy,
    VisibleContext, capture,
};
use serde::Serialize;
use serde_json::{Map, Number, Value};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::commands::exec_common::ExecutedAttempt;
use crate::config::LoadedConfig;
use crate::fs_safe::read_to_string_nofollow_bounded;
use crate::output::{RedactionContext, workspace_relative_display};
use crate::private_files::PrivateFiles;
use crate::trace::RunTrace;

/// Same limit as the `.ips` scanner that found the report.
const MAX_CRASH_REPORT_BYTES: u64 = 8 * 1024 * 1024;
const EVIDENCE_SCHEMA_VERSION: u32 = 1;

const EVIDENCE_ROOT: &str = ".deja/reports/failures";

/// The evidence files of one run, over all its attempts, and its trace if there is one.
///
/// Dropping this deletes them, so a run that is cancelled or never reports them leaves nothing
/// behind. [`Self::settle`] keeps the evidence, and [`RunTrace::save`] the trace.
pub struct RunEvidence {
    files: PrivateFiles,
    trace: Option<Arc<RunTrace>>,
}

impl RunEvidence {
    /// For the run whose report is saved at `report_rel_path`. With a `trace_root`, every step is
    /// recorded for a trace in there.
    #[must_use]
    pub fn new(workspace_root: &Path, report_rel_path: &str, trace_root: Option<&Path>) -> Self {
        let run = Path::new(report_rel_path).file_stem().unwrap_or_default();
        Self {
            files: PrivateFiles::new(workspace_root, workspace_root.join(EVIDENCE_ROOT), run),
            trace: trace_root
                .map(|root| Arc::new(RunTrace::new(workspace_root, root, report_rel_path))),
        }
    }

    #[must_use]
    pub fn trace(&self) -> Option<&Arc<RunTrace>> {
        self.trace.as_ref()
    }

    /// Call once, right before `attempts` go into a report that lists their artifacts. Keeps the
    /// files, or if the run was cancelled, deletes them and removes them from `attempts`.
    pub fn settle(&mut self, attempts: &mut [ExecutedAttempt], cancel: &CancellationToken) {
        if !cancel.is_cancelled() {
            self.files.keep();
            return;
        }
        for attempt in attempts {
            if let Some(failure) = attempt.failure.as_mut()
                && attempt.artifacts.iter().any(|artifact| {
                    artifact.attempt.is_some()
                        && Some(&artifact.path) == failure.raw_artifact_path.as_ref()
                })
            {
                failure.raw_artifact_path = None;
            }
            attempt
                .artifacts
                .retain(|artifact| artifact.attempt.is_none());
        }
        self.files.discard();
        self.trace = None;
    }
}

/// `failure-attempt-<n>-trace.json`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FailureTrace<'a> {
    schema_version: u32,
    attempt: u32,
    failed_step: Option<FailedStepReport>,
    command: Option<&'a str>,
    failure_category: Option<FailureCategory>,
    error_code: Option<StepFailureKind>,
    error_message: Option<&'a str>,
    visible_context: Option<&'a VisibleContext>,
    duration_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    crash_report_path: Option<&'a str>,
}

/// `failure-attempt-<n>-hierarchy.json`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FailureHierarchy<'a> {
    schema_version: u32,
    attempt: u32,
    hierarchy: Option<&'a UiHierarchy>,
    visible_context: Option<&'a VisibleContext>,
}

/// Where and for which attempt evidence is saved.
pub struct FailureEvidence<'a> {
    pub config: &'a LoadedConfig,
    pub redaction: &'a RedactionContext,
    pub run: &'a RunEvidence,
    /// 1-based.
    pub attempt: u32,
    /// Once this fires, nothing more is captured or written.
    pub cancel: &'a CancellationToken,
}

impl FailureEvidence<'_> {
    /// Saves everything available about a failed attempt and returns one artifact per file written.
    ///
    /// Sets `rawArtifactPath` of a crash failure to the saved copy of its report.
    pub async fn save(
        &self,
        driver: &dyn PlatformDriver,
        outcome: &mut FlowExecutionOutcome,
        duration_ms: u64,
    ) -> Vec<RunArtifact> {
        let mut artifacts = Vec::new();
        let app_id = outcome
            .failed_step
            .as_ref()
            .and_then(|step| step.failed_app_id.as_deref())
            .filter(|id| !id.is_empty())
            .unwrap_or(&self.config.app_id)
            .to_string();

        // After `onFlowFailure` steps the device no longer shows the failure, so if there is no earlier
        // screenshot, there is none at all.
        let png = match outcome.failure_screenshot.take() {
            Some(taken) => taken.ok(),
            None => {
                capture(self.cancel, |cancel| async move {
                    driver.take_screenshot(&app_id, &cancel).await
                })
                .await
            }
        };
        if let Some(png) = png.filter(|png| !png.is_empty()) {
            artifacts.extend(self.write(ArtifactKind::FailureScreenshot, ".png", &png));
        }
        if let Some(mismatch) = outcome.visual_mismatch.take() {
            artifacts.extend(self.write(
                ArtifactKind::FailureScreenshot,
                "-current.png",
                &mismatch.current,
            ));
            if let Some(ref diff) = mismatch.diff {
                artifacts.extend(self.write(ArtifactKind::Diff, "-diff.png", diff));
            }
        }
        if self.cancel.is_cancelled() {
            return artifacts;
        }

        let visible_context = outcome
            .failed_step
            .as_ref()
            .and_then(|step| step.visible_context.as_ref());
        artifacts.extend(self.write_json(
            ArtifactKind::FailureHierarchy,
            "-hierarchy.json",
            &FailureHierarchy {
                schema_version: EVIDENCE_SCHEMA_VERSION,
                attempt: self.attempt,
                hierarchy: outcome.last_hierarchy.as_ref(),
                visible_context,
            },
        ));

        let crash_report = self.save_crash_report(outcome);
        let step = outcome.failed_step.as_ref();
        artifacts.extend(self.write_json(
            ArtifactKind::FailureTrace,
            "-trace.json",
            &FailureTrace {
                schema_version: EVIDENCE_SCHEMA_VERSION,
                attempt: self.attempt,
                failed_step: step.map(|step| self.redaction.redact_failed_step(&step.to_report())),
                command: step.map(|step| step.command.as_str()),
                failure_category: outcome.failure.as_ref().map(|failure| failure.category),
                error_code: step.map(|step| step.kind),
                error_message: step.map(|step| step.message.as_str()),
                visible_context,
                duration_ms,
                crash_report_path: crash_report.as_ref().map(|report| report.path.as_str()),
            },
        ));

        if let Some(ref report) = crash_report
            && let Some(ref mut failure) = outcome.failure
        {
            failure
                .raw_artifact_path
                .get_or_insert_with(|| report.path.clone());
        }
        artifacts.extend(crash_report);
        artifacts
    }

    /// Copies the crash report next to the other evidence, redacted, so the run stays complete after
    /// the system removes the original.
    fn save_crash_report(&self, outcome: &FlowExecutionOutcome) -> Option<RunArtifact> {
        let file = outcome
            .failure
            .as_ref()?
            .crash
            .as_ref()?
            .report_file
            .as_deref()?;
        // Drivers report a bare file name; never follow anything else out of the directory.
        if Path::new(file).file_name() != Some(file.as_ref()) {
            return None;
        }
        let source = self
            .config
            .crash_report_directory
            .clone()
            .or_else(default_crash_report_dir)?
            .join(file);
        let text = match read_to_string_nofollow_bounded(&source, MAX_CRASH_REPORT_BYTES) {
            Ok(text) => text,
            Err(err) => {
                debug!(error = %err, "could not read the crash report");
                return None;
            }
        };
        let Some(redacted) = redact_crash_report(&text, self.redaction) else {
            warn!("the crash report is not in the expected JSON format, so no copy was saved");
            return None;
        };
        self.write(ArtifactKind::CrashReport, "-crash.ips", redacted.as_bytes())
    }

    fn write_json(
        &self,
        kind: ArtifactKind,
        suffix: &str,
        value: &impl Serialize,
    ) -> Option<RunArtifact> {
        let json = serde_json::to_value(value)
            .map(|value| self.redaction.redact_json(&value))
            .and_then(|value| serde_json::to_string_pretty(&value));
        match json {
            Ok(text) => self.write(kind, suffix, format!("{text}\n").as_bytes()),
            Err(err) => {
                debug!(error = %err, ?kind, "could not serialize failure evidence");
                None
            }
        }
    }

    fn write(&self, kind: ArtifactKind, suffix: &str, bytes: &[u8]) -> Option<RunArtifact> {
        if self.cancel.is_cancelled() {
            return None;
        }
        let name = format!("failure-attempt-{}{suffix}", self.attempt);
        if let Err(err) = self.run.files.create(&name, bytes) {
            debug!(error = %err, ?kind, "could not write failure evidence");
            return None;
        }
        Some(RunArtifact {
            kind,
            path: workspace_relative_display(
                &self.config.workspace_root,
                &self.run.files.dir().join(&name),
            ),
            sha256: None,
            unavailable: false,
            attempt: Some(self.attempt),
        })
    }
}

/// Redacts the decoded contents of an `.ips` report, so JSON escapes cannot hide a secret. The report
/// is a header object followed by a payload object, or a single object; anything else gives `None`.
fn redact_crash_report(text: &str, redaction: &RedactionContext) -> Option<String> {
    let records = serde_json::Deserializer::from_str(text)
        .into_iter::<Value>()
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    if !matches!(records.len(), 1 | 2) || !records.iter().all(Value::is_object) {
        return None;
    }
    // One line per record: readers expect the header alone on the first line.
    Some(
        records
            .iter()
            .map(|record| format!("{}\n", redact_crash_json(record, redaction)))
            .collect(),
    )
}

/// Like [`RedactionContext::redact_json`], and also redacts object keys and numbers. Déjà's own
/// reports have fixed keys and numeric fields, but other programs decide what a crash report holds.
fn redact_crash_json(value: &Value, redaction: &RedactionContext) -> Value {
    match value {
        Value::String(text) => redaction.redact_str(text).into(),
        Value::Number(number) if number_may_hold_secret(number, redaction) => "[REDACTED]".into(),
        Value::Array(items) => items
            .iter()
            .map(|item| redact_crash_json(item, redaction))
            .collect(),
        Value::Object(fields) => {
            let mut redacted = Map::with_capacity(fields.len());
            let mut next_copy = HashMap::new();
            for (key, field) in fields {
                let field = if is_json_secret_key(key) && (field.is_string() || field.is_number()) {
                    "<redacted>".into()
                } else {
                    redact_crash_json(field, redaction)
                };
                let key = unique_key(&redacted, redaction.redact_str(key), &mut next_copy);
                redacted.insert(key, field);
            }
            Value::Object(redacted)
        }
        Value::Number(_) | Value::Bool(_) | Value::Null => value.clone(),
    }
}

/// Keys that differ only in the secret become equal; this numbers them to keep every field.
///
/// `next_copy` holds the next number to try for each key that collided. Starting over at 2 every time
/// would take quadratic time in a report with many such keys.
fn unique_key(
    fields: &Map<String, Value>,
    key: String,
    next_copy: &mut HashMap<String, usize>,
) -> String {
    if !fields.contains_key(&key) {
        return key;
    }
    let mut copy = next_copy.get(&key).copied().unwrap_or(2);
    let unique = loop {
        let candidate = format!("{key} ({copy})");
        copy += 1;
        if !fields.contains_key(&candidate) {
            break candidate;
        }
    };
    next_copy.insert(key, copy);
    unique
}

fn number_may_hold_secret(number: &Number, redaction: &RedactionContext) -> bool {
    /// From 2^53 on, `f64` skips integers, so the original digits are lost and cannot be compared.
    const FIRST_INEXACT: f64 = 9_007_199_254_740_992.0;
    let text = number.to_string();
    redaction.redact_str(&text) != text
        || (number.is_f64()
            && number
                .as_f64()
                .is_none_or(|value| value.abs() >= FIRST_INEXACT))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::json;

    use super::*;

    fn redact(text: &str) -> Value {
        let secrets = ["hunter2-horse", "4815162342"].map(str::to_string);
        let env = BTreeMap::from([("API_TOKEN".to_string(), "99887766".to_string())]);
        let redaction = RedactionContext::new(Path::new("/work/app"), None, &secrets, &env);
        let redacted = redact_crash_report(text, &redaction).expect("valid report");
        for secret in ["hunter2-horse", "4815162342", "99887766"] {
            assert!(!redacted.contains(secret), "{secret} in {redacted}");
        }
        serde_json::from_str(&redacted).expect("valid JSON")
    }

    #[test]
    fn crash_report_keys_are_redacted_without_losing_fields() {
        let mask = "<redacted-fixture-value>";
        let report = redact(
            r#"{"as hunter2-horse": 1, "as hunter2\u002dhorse!": {"4815162342": true},
                "hunter2-horse": "a", "4815162342": "b", "<redacted-fixture-value>": "c",
                "authToken": "abc", "tokenId": 7, "hunter2-horse password": "abc"}"#,
        );
        assert_eq!(report[format!("as {mask}")], 1);
        assert_eq!(report[format!("as {mask}!")], json!({mask: true}));
        let mut collided = [mask, &format!("{mask} (2)"), &format!("{mask} (3)")]
            .map(|key| report[key].as_str().unwrap().to_string());
        collided.sort();
        assert_eq!(collided, ["a", "b", "c"]);
        assert_eq!(report["authToken"], "<redacted>");
        assert_eq!(report["tokenId"], "<redacted>");
        assert_eq!(report[format!("{mask} password")], "<redacted>");
        assert_eq!(report.as_object().unwrap().len(), 8);
    }

    #[test]
    fn crash_report_numbers_are_redacted() {
        let report = redact(
            r#"{"secret numbers": [4815162342, -4815162342, 4815162342.0, 4.815162342e9, 14815162342, 99887766],
                "too large to compare": [48151623424815162342481516234200, -1e300],
                "harmless": [0, 42, -7, 1.5, 18446744073709551615, true, null]}"#,
        );
        for (key, count) in [("secret numbers", 6), ("too large to compare", 2)] {
            assert_eq!(report[key], json!(vec!["[REDACTED]"; count]), "{key}");
        }
        assert_eq!(
            report["harmless"],
            json!([0, 42, -7, 1.5, u64::MAX, true, null])
        );
    }

    #[test]
    fn colliding_keys_continue_numbering_instead_of_starting_over() {
        let mut next_copy = HashMap::new();
        let mut fields = Map::new();
        let mut add = |fields: &mut Map<String, Value>, key: &str| {
            let unique = unique_key(fields, key.to_string(), &mut next_copy);
            fields.insert(unique.clone(), Value::Null);
            unique
        };
        fields.insert("k (3)".to_string(), Value::Null);
        assert_eq!(add(&mut fields, "k"), "k");
        assert_eq!(add(&mut fields, "k"), "k (2)");
        assert_eq!(add(&mut fields, "k"), "k (4)", "taken by a real key");
        // A search from 2 would find the gap again.
        fields.remove("k (2)");
        assert_eq!(add(&mut fields, "k"), "k (5)");
        // Every key has its own numbers.
        assert_eq!(add(&mut fields, "other"), "other");
        assert_eq!(add(&mut fields, "other"), "other (2)");
    }

    #[test]
    fn many_colliding_crash_report_keys_all_keep_their_fields() {
        // Each key spells a number in two secrets that are masked alike.
        const BITS: usize = 11;
        let fields: Map<String, Value> = (0..1_usize << BITS)
            .map(|n| {
                let words: Vec<_> = (0..BITS)
                    .map(|bit| ["hunter2-horse", "4815162342"][n >> bit & 1])
                    .collect();
                (words.join(" "), true.into())
            })
            .collect();
        let report = redact(&Value::Object(fields).to_string());
        let mask = ["<redacted-fixture-value>"; BITS].join(" ");
        assert_eq!(report.as_object().unwrap().len(), 1 << BITS);
        assert_eq!(report[&mask], true);
        assert_eq!(report[format!("{mask} ({})", 1 << BITS)], true);
    }

    /// A workspace with the evidence of one run in `.deja/reports/failures/run/`.
    #[cfg(unix)]
    struct EvidenceWorkspace {
        base: std::path::PathBuf,
        root: std::path::PathBuf,
        evidence: RunEvidence,
    }

    #[cfg(unix)]
    impl EvidenceWorkspace {
        fn new(tag: &str) -> Self {
            let base = std::env::temp_dir().join(format!(
                "deja-evidence-{tag}-{}",
                crate::fs_safe::temp_nonce()
            ));
            std::fs::create_dir_all(base.join("workspace")).unwrap();
            let base = base.canonicalize().unwrap();
            let root = base.join("workspace");
            let evidence = RunEvidence::new(&root, ".deja/reports/run.json", None);
            evidence
                .files
                .create("failure-attempt-1-trace.json", b"{}")
                .unwrap();
            Self {
                base,
                root,
                evidence,
            }
        }

        /// Cancels the run and returns what was logged.
        fn cancel(&mut self) -> String {
            let log = Arc::new(std::sync::Mutex::new(Vec::new()));
            let writer = Arc::clone(&log);
            let subscriber = tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(move || LogWriter(Arc::clone(&writer)))
                .finish();
            let cancel = CancellationToken::new();
            cancel.cancel();
            tracing::subscriber::with_default(subscriber, || {
                self.evidence.settle(&mut [], &cancel);
            });
            let bytes = log.lock().unwrap().clone();
            String::from_utf8(bytes).unwrap()
        }
    }

    #[cfg(unix)]
    impl Drop for EvidenceWorkspace {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.base);
        }
    }

    #[cfg(unix)]
    struct LogWriter(Arc<std::sync::Mutex<Vec<u8>>>);

    #[cfg(unix)]
    impl std::io::Write for LogWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[cfg(unix)]
    #[test]
    fn cancelling_removes_the_evidence_and_its_directory() {
        let mut ws = EvidenceWorkspace::new("clean");
        assert!(ws.root.join(EVIDENCE_ROOT).join("run").is_dir());
        assert_eq!(ws.cancel(), "");
        assert!(ws.root.join(EVIDENCE_ROOT).is_dir());
        assert!(!ws.root.join(EVIDENCE_ROOT).join("run").exists());

        // Someone else's file keeps the directory, silently.
        let mut ws = EvidenceWorkspace::new("shared");
        let other = ws.root.join(EVIDENCE_ROOT).join("run/notes.txt");
        std::fs::write(&other, "mine").unwrap();
        assert_eq!(ws.cancel(), "");
        assert_eq!(
            std::fs::read_dir(other.parent().unwrap()).unwrap().count(),
            1
        );
    }

    #[cfg(unix)]
    #[test]
    fn cancelling_never_removes_a_directory_behind_a_swapped_ancestor() {
        let mut ws = EvidenceWorkspace::new("swap");
        let outside = ws.base.join("outside");
        std::fs::create_dir_all(outside.join("run")).unwrap();
        let failures = ws.root.join(EVIDENCE_ROOT);
        std::fs::rename(&failures, ws.base.join("moved")).unwrap();
        std::os::unix::fs::symlink(&outside, &failures).unwrap();

        let log = ws.cancel();
        assert!(outside.join("run").is_dir(), "deleted outside: {log}");
        assert!(log.contains("leaves the workspace"), "{log}");
        assert!(!log.contains(ws.base.to_str().unwrap()), "{log}");
    }

    #[cfg(unix)]
    #[test]
    fn cancelling_keeps_replaced_entries_and_logs_no_paths() {
        let mut ws = EvidenceWorkspace::new("replaced");
        let run = ws.root.join(EVIDENCE_ROOT).join("run");
        std::fs::rename(&run, ws.base.join("moved")).unwrap();
        // The same names, but not what this run created.
        std::fs::create_dir(&run).unwrap();

        let log = ws.cancel();
        assert!(run.is_dir(), "deleted a directory of someone else: {log}");
        assert!(log.contains("replaced by something else"), "{log}");

        std::fs::remove_dir(&run).unwrap();
        let mut ws = EvidenceWorkspace::new("replaced-file");
        let file = ws
            .root
            .join(EVIDENCE_ROOT)
            .join("run/failure-attempt-1-trace.json");
        std::fs::rename(&file, ws.base.join("moved.json")).unwrap();
        std::fs::write(&file, "someone else's").unwrap();
        let log = ws.cancel();
        assert!(file.is_file());
        assert!(log.contains("could not delete a file"), "{log}");
        for private in [ws.base.to_str().unwrap(), "/Users/", "/home/", "/Volumes/"] {
            assert!(!log.contains(private), "{private} in {log}");
        }
    }
}
