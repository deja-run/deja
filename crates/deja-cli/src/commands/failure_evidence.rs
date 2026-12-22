//! Evidence saved for every failed attempt: a screenshot, the last UI hierarchy, a trace of what
//! failed, and the crash report if the app crashed.
//!
//! Saving is best effort. Nothing here changes how the attempt failed or how it is classified.

use std::path::{Path, PathBuf};
use std::time::Duration;

use deja_core::{ArtifactKind, FailureCategory, RunArtifact};
use deja_driver_ios::default_crash_report_dir;
use deja_flow::{
    FailedStepReport, FlowExecutionOutcome, PlatformDriver, StepFailureKind, UiHierarchy,
    VisibleContext,
};
use serde::Serialize;
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::config::LoadedConfig;
use crate::fs_safe::{read_to_string_nofollow_bounded, write_atomic_confined};
use crate::output::{RedactionContext, workspace_relative_display};

/// Limit for each device call made to collect evidence.
const CAPTURE_TIMEOUT: Duration = Duration::from_secs(3);
/// Same limit as the `.ips` scanner that found the report.
const MAX_CRASH_REPORT_BYTES: u64 = 8 * 1024 * 1024;
const EVIDENCE_SCHEMA_VERSION: u32 = 1;

/// Directory for the evidence of the run whose report is saved at `report_rel_path`.
#[must_use]
pub fn failure_evidence_dir(workspace_root: &Path, report_rel_path: &str) -> PathBuf {
    let run = Path::new(report_rel_path).file_stem().unwrap_or_default();
    workspace_root.join(".deja/reports/failures").join(run)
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
    /// See [`failure_evidence_dir`].
    pub dir: &'a Path,
    /// 1-based.
    pub attempt: u32,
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
        cancel: &CancellationToken,
    ) -> Vec<RunArtifact> {
        let mut artifacts = Vec::new();
        let app_id = outcome
            .failed_step
            .as_ref()
            .and_then(|step| step.failed_app_id.as_deref())
            .filter(|id| !id.is_empty())
            .unwrap_or(&self.config.app_id)
            .to_string();

        if let Some(png) = capture(cancel, |cancel| async move {
            driver.take_screenshot(&app_id, &cancel).await
        })
        .await
        .filter(|png| !png.is_empty())
        {
            artifacts.extend(self.write(ArtifactKind::FailureScreenshot, ".png", &png));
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
        match read_to_string_nofollow_bounded(&source, MAX_CRASH_REPORT_BYTES) {
            Ok(text) => self.write(
                ArtifactKind::CrashReport,
                "-crash.ips",
                self.redaction.redact_str(&text).as_bytes(),
            ),
            Err(err) => {
                debug!(error = %err, "could not read the crash report");
                None
            }
        }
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
        let path = self
            .dir
            .join(format!("failure-attempt-{}{suffix}", self.attempt));
        let root = &self.config.workspace_root;
        if let Err(err) = write_atomic_confined(root, &path, bytes) {
            debug!(error = %err, ?kind, "could not write failure evidence");
            return None;
        }
        Some(RunArtifact {
            kind,
            path: workspace_relative_display(root, &path),
            sha256: None,
            attempt: Some(self.attempt),
        })
    }
}

/// Runs one device call within [`CAPTURE_TIMEOUT`], telling the driver to stop when time is up.
async fn capture<T, F>(
    cancel: &CancellationToken,
    call: impl FnOnce(CancellationToken) -> F,
) -> Option<T>
where
    F: Future<Output = Result<T, deja_flow::DriverError>>,
{
    let cancel = cancel.child_token();
    let _stop = cancel.clone().drop_guard();
    match tokio::time::timeout(CAPTURE_TIMEOUT, call(cancel)).await {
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
