//! Evidence saved for every failed attempt: a screenshot, the last UI hierarchy, a trace of what
//! failed, and the crash report if the app crashed.
//!
//! Saving is best effort. Nothing here changes how the attempt failed or how it is classified.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use deja_core::{ArtifactKind, FailureCategory, RunArtifact};
use deja_driver_ios::default_crash_report_dir;
use deja_flow::{
    FailedStepReport, FlowExecutionOutcome, PlatformDriver, StepFailureKind, UiHierarchy,
    VisibleContext,
};
use serde::Serialize;
use serde_json::Value;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::commands::exec_common::ExecutedAttempt;
use crate::config::LoadedConfig;
use crate::fs_safe::{
    create_private_dir_confined, is_symlink_or_escapes, read_to_string_nofollow_bounded,
    write_atomic_nofollow_excl_with_mode,
};
use crate::output::{RedactionContext, workspace_relative_display};

/// Limit for each device call made to collect evidence.
const CAPTURE_TIMEOUT: Duration = Duration::from_secs(3);
/// Same limit as the `.ips` scanner that found the report.
const MAX_CRASH_REPORT_BYTES: u64 = 8 * 1024 * 1024;
const EVIDENCE_SCHEMA_VERSION: u32 = 1;

const EVIDENCE_ROOT: &str = ".deja/reports/failures";
const EVIDENCE_FILE_PREFIX: &str = "failure-attempt-";

/// The evidence files of one run, over all its attempts.
///
/// Dropping this deletes them, so a run that is cancelled or never reports them leaves nothing
/// behind. [`Self::settle`] keeps them.
pub struct RunEvidence {
    workspace_root: PathBuf,
    dir: PathBuf,
    keep: bool,
}

impl RunEvidence {
    /// For the run whose report is saved at `report_rel_path`.
    #[must_use]
    pub fn new(workspace_root: &Path, report_rel_path: &str) -> Self {
        let run = Path::new(report_rel_path).file_stem().unwrap_or_default();
        Self {
            workspace_root: workspace_root.to_path_buf(),
            dir: workspace_root.join(EVIDENCE_ROOT).join(run),
            keep: false,
        }
    }

    /// Call once, right before `attempts` go into a report that lists their artifacts. Keeps the
    /// files, or if the run was cancelled, deletes them and removes them from `attempts`.
    pub fn settle(&mut self, attempts: &mut [ExecutedAttempt], cancel: &CancellationToken) {
        if !cancel.is_cancelled() {
            self.keep = true;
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
        self.discard();
    }

    fn discard(&self) {
        // Never delete through a symlink that leaves the workspace.
        if !matches!(
            is_symlink_or_escapes(&self.workspace_root, &self.dir),
            Ok(false)
        ) {
            return;
        }
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            // A leading dot marks a file that was still being written.
            let ours = name.to_str().is_some_and(|name| {
                name.trim_start_matches('.')
                    .starts_with(EVIDENCE_FILE_PREFIX)
            });
            if ours && let Err(err) = fs::remove_file(entry.path()) {
                warn!(error = %err, "could not delete the failure evidence of a cancelled run");
            }
        }
        // Fails if anything else is in there, which then stays.
        let _ = fs::remove_dir(&self.dir);
    }
}

impl Drop for RunEvidence {
    fn drop(&mut self) {
        if !self.keep {
            self.discard();
        }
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

        if let Some(png) = capture(self.cancel, |cancel| async move {
            driver.take_screenshot(&app_id, &cancel).await
        })
        .await
        .filter(|png| !png.is_empty())
        {
            artifacts.extend(self.write(ArtifactKind::FailureScreenshot, ".png", &png));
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
        let name = format!("{EVIDENCE_FILE_PREFIX}{}{suffix}", self.attempt);
        let root = &self.config.workspace_root;
        let written = create_private_dir_confined(root, &root.join(EVIDENCE_ROOT))
            .and_then(|_| create_private_dir_confined(root, &self.run.dir))
            .and_then(|dir| {
                write_atomic_nofollow_excl_with_mode(&dir.join(&name), bytes, Some(0o600))
            });
        if let Err(err) = written {
            debug!(error = %err, ?kind, "could not write failure evidence");
            return None;
        }
        Some(RunArtifact {
            kind,
            path: workspace_relative_display(root, &self.run.dir.join(&name)),
            sha256: None,
            attempt: Some(self.attempt),
        })
    }
}

/// Redacts the decoded values of an `.ips` report, so JSON escapes cannot hide a secret. The report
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
            .map(|record| format!("{}\n", redaction.redact_json(record)))
            .collect(),
    )
}

/// Runs one device call within [`CAPTURE_TIMEOUT`], telling the driver to stop when time is up or
/// `cancel` fires.
async fn capture<T, F>(
    cancel: &CancellationToken,
    call: impl FnOnce(CancellationToken) -> F,
) -> Option<T>
where
    F: Future<Output = Result<T, deja_flow::DriverError>>,
{
    let call_cancel = cancel.child_token();
    let _stop = call_cancel.clone().drop_guard();
    let result = tokio::select! {
        biased;
        () = cancel.cancelled() => return None,
        result = tokio::time::timeout(CAPTURE_TIMEOUT, call(call_cancel)) => result,
    };
    match result {
        Ok(Ok(value)) => Some(value),
        Ok(Err(err)) => {
            debug!(error = %err, "could not capture failure evidence");
            None
        }
        Err(_) => {
            debug!("timed out capturing failure evidence");
            None
        }
    }
}
