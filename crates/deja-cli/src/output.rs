//! Output sinks, `CliRunReport`, full secret/path redaction, per-store report persistence
//! (`DEJA-35`), redacted JUnit emission, and exact `deja-summary v=1` formatting.

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use deja_core::audit::AuditReport;
use deja_core::{
    ArtifactKind, CacheStatus, CheckpointReport, EngineReport, EngineSource, FailureCategory,
    ProviderKeyRedactor, Redactor, RunArtifact, RunAttempt, RunCommand, RunOutcome, RunResult,
    create_redactor, normalize_goal, provider_key_redactor, redact_combined, redact_json_combined,
    secret_floor, single_line,
};
use deja_flow::{
    BatchJunitCase, FailedStepReport, RunTimingBreakdown, SynthesizedAttemptsJunitInput,
    SynthesizedJunitInput, VisibleContext, atomic_write_junit, prepare_junit,
    redact_junit_with_redactors, synthesized_attempts_junit, synthesized_batch_junit,
    synthesized_junit,
};
use deja_store::validate_store_id;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::commands::audit::audit_lines;
use crate::fs_safe::{
    WrittenFile, lexical_normalize, write_atomic_confined, write_atomic_nofollow_excl,
    write_atomic_tracked,
};

static REPORT_SEQ: AtomicU64 = AtomicU64::new(1);

/// Captured stdout and stderr buffers used by in-process CLI tests.
#[derive(Debug, Default, Clone)]
pub struct CapturedOutput {
    pub stdout: String,
    pub stderr: String,
}

/// Output destination for CLI stdout and stderr.
#[derive(Clone)]
pub enum OutputSink {
    Stdio,
    Captured(Arc<Mutex<CapturedOutput>>),
}

impl std::fmt::Debug for OutputSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Stdio => write!(f, "OutputSink::Stdio"),
            Self::Captured(_) => write!(f, "OutputSink::Captured(..)"),
        }
    }
}

impl OutputSink {
    /// Construct an in-memory capturing output sink for tests.
    #[must_use]
    pub fn captured() -> (Self, Arc<Mutex<CapturedOutput>>) {
        let buf = Arc::new(Mutex::new(CapturedOutput::default()));
        (Self::Captured(Arc::clone(&buf)), buf)
    }

    pub fn write_stdout(&self, text: &str) {
        let _ = self.try_write_stdout(text);
    }

    /// Like [`Self::write_stdout`], but reports a closed pipe, a full disk or another write error.
    pub fn try_write_stdout(&self, text: &str) -> io::Result<()> {
        match self {
            Self::Stdio => {
                let mut out = io::stdout().lock();
                out.write_all(text.as_bytes())?;
                out.flush()
            }
            Self::Captured(buf) => {
                if let Ok(mut guard) = buf.lock() {
                    guard.stdout.push_str(text);
                }
                Ok(())
            }
        }
    }

    pub fn writeln_stdout(&self, line: &str) {
        self.write_stdout(&format!("{line}\n"));
    }

    pub fn write_stderr(&self, text: &str) {
        match self {
            Self::Stdio => {
                let mut err = io::stderr().lock();
                let _ = err.write_all(text.as_bytes());
                let _ = err.flush();
            }
            Self::Captured(buf) => {
                if let Ok(mut guard) = buf.lock() {
                    guard.stderr.push_str(text);
                }
            }
        }
    }

    pub fn writeln_stderr(&self, line: &str) {
        self.write_stderr(&format!("{line}\n"));
    }
}

/// Why a goal was selected for execution under `--changed-from <git-ref>` (`DEJA-80`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SelectionReason {
    ChangedClosure,
    AlwaysInclude,
    FallbackAll,
}

impl SelectionReason {
    /// Wire kebab-case name used in JSON reports and the human batch output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ChangedClosure => "changed-closure",
            Self::AlwaysInclude => "always-include",
            Self::FallbackAll => "fallback-all",
        }
    }
}

/// Summary of `--changed-from` affected-flow selection attached to [`CliBatchRunReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchSelectionSummary {
    pub base_ref: String,
    pub fallback_all: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<String>,
    pub changed_files_count: usize,
    pub selected_count: usize,
    pub skipped_count: usize,
    #[serde(default)]
    pub skipped_goals: Vec<String>,
}

/// Additive schema-1 CLI run report wrapping [`RunResult`] with runtime, timing breakdown,
/// bounded visible error context (`DEJA-83`), the failing step's location (`DEJA-100`), and the
/// optional `--changed-from` selection reason (`DEJA-80`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CliRunReport {
    #[serde(flatten)]
    pub core: RunResult,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
    /// SHA-256 over all files of the flow that `deja run` executed, as in `deja.walks.json`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closure_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timing: Option<RunTimingBreakdown>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visible_context: Option<VisibleContext>,
    /// Failing step of the same attempt that supplies `failure`; absent when the run passed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_step: Option<FailedStepReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selection_reason: Option<SelectionReason>,
    /// Present with `--audit`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit: Option<AuditReport>,
}

/// Summary of one execution shard (device + isolated store) in a batch run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchShardSummary {
    pub device: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store: Option<String>,
    pub store_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
    pub goals_executed: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Aggregate goal outcome counts for a batch run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchCounts {
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub flaky: usize,
    pub drifted: usize,
    pub cancelled: usize,
    pub skipped: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped_by_selection: Option<usize>,
    pub errored: usize,
    /// How many of `passed` only passed after `--heal` repaired the flow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub healed: Option<usize>,
    /// How many of `failed` and `flaky` are quarantined, so that they do not fail the suite.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantined: Option<usize>,
}

/// One goal's deterministic result entry in a [`CliBatchRunReport`] (ordered by input index `0..N`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchGoalResult {
    pub index: usize,
    pub goal: String,
    pub goal_key: String,
    pub outcome: String,
    pub passed: bool,
    pub exit_code: u8,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub historical_median_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selection_reason: Option<SelectionReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<CliRunReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
    /// Same as `report.checkpoint`; absent when checkpoints are off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<CheckpointReport>,
    /// The flow is in the quarantine of `deja test`: a failure does not fail the suite.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub quarantined: bool,
    /// Of a quarantined flow that passed: passed runs in a row, this one included.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consecutive_passes: Option<usize>,
    /// These passes are enough to leave the quarantine, but another row or flow that the same entry covers failed,
    /// passed too few times or did not run.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub other_rows_unstable: bool,
    /// Why `--smart-retry` did not retry this flow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_skipped: Option<String>,
}

/// Which suite a `deja test` report is about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SuiteReport {
    /// Workspace-relative.
    pub path: String,
    /// Workspace config that was used, workspace-relative.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_path: Option<String>,
    /// `--shard`, as `K/N`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shard: Option<String>,
    /// Flows selected in the whole suite, before `--shard`.
    pub selected_flows: usize,
}

/// Structured report emitted for multi-goal batch runs (`deja run --goals ...` / `deja run --all`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CliBatchRunReport {
    pub schema_version: u32,
    pub kind: String,
    pub command: String,
    pub mode: String,
    pub outcome: String,
    pub passed: bool,
    pub cancelled: bool,
    pub exit_code: u8,
    pub started_at: String,
    pub ended_at: String,
    pub duration_ms: u64,
    pub build_fingerprint: String,
    pub build_fingerprint_ms: u64,
    pub app_id: String,
    pub platform: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adapter: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser: Option<String>,
    pub devices: Vec<String>,
    pub shards: Vec<BatchShardSummary>,
    pub scheduled_order: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selection: Option<BatchSelectionSummary>,
    pub counts: BatchCounts,
    pub goals: Vec<BatchGoalResult>,
    /// Present for `deja test`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suite: Option<SuiteReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<RunArtifact>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

/// Construct the canonical native Déjà engine provenance record for schema-1 reports.
#[must_use]
pub fn native_engine_report() -> EngineReport {
    EngineReport {
        version: Some(env!("CARGO_PKG_VERSION").to_string()),
        source: EngineSource::Pinned,
        override_via: None,
        in_range: true,
    }
}

/// Combined path, fixture, JSON-field, environment secret, and provider-key redactor.
#[derive(Debug, Clone)]
pub struct RedactionContext {
    pub redactor: Redactor,
    pub provider: ProviderKeyRedactor,
}

/// `forbidden_values` and the values of secret-like variables given to flows, see
/// [`RedactionContext::with_flow_env`].
#[must_use]
pub fn hidden_values<'a>(
    forbidden_values: &[String],
    flow_env: impl IntoIterator<Item = (&'a String, &'a String)>,
) -> Vec<String> {
    let mut hidden = forbidden_values.to_vec();
    for (name, value) in flow_env {
        // `${NAME}` on its own only refers to a value.
        let is_reference = value
            .strip_prefix("${")
            .and_then(|rest| rest.strip_suffix('}'))
            .is_some_and(|name| !name.contains(['$', '{', '}']));
        if secret_floor(name).is_some_and(|floor| value.chars().count() >= floor)
            && !is_reference
            && !hidden.contains(value)
        {
            hidden.push(value.clone());
        }
    }
    hidden
}

impl RedactionContext {
    /// Construct a [`RedactionContext`] from workspace root, optional home dir, configured
    /// fixture/secret values, and process environment variables.
    #[must_use]
    pub fn new(
        workspace_root: &Path,
        home_dir: Option<&Path>,
        forbidden_values: &[String],
        env_vars: &BTreeMap<String, String>,
    ) -> Self {
        let ws = workspace_root.to_string_lossy().into_owned();
        let home_owned = home_dir.map(|p| p.to_string_lossy().into_owned());
        let mut expanded_forbidden: Vec<String> = Vec::with_capacity(forbidden_values.len() * 2);
        for v in forbidden_values {
            expanded_forbidden.push(v.clone());
            let lower = v.to_lowercase();
            if lower != *v && lower.chars().count() >= 4 {
                expanded_forbidden.push(lower.clone());
            }
            let slug = slugify_for_redaction(&lower);
            if slug != lower && slug != *v && slug.chars().count() >= 4 {
                expanded_forbidden.push(slug);
            }
        }
        let redactor = create_redactor(&ws, home_owned.as_deref(), &expanded_forbidden);
        let provider =
            provider_key_redactor(env_vars.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        Self { redactor, provider }
    }

    /// [`Self::new`] that also hides the values of secret-like variables given to flows, such as
    /// `-e PASSWORD=...`. The same names count as secret as for process environment variables.
    #[must_use]
    pub fn with_flow_env<'a>(
        workspace_root: &Path,
        home_dir: Option<&Path>,
        forbidden_values: &[String],
        env_vars: &BTreeMap<String, String>,
        flow_env: impl IntoIterator<Item = (&'a String, &'a String)>,
    ) -> Self {
        let hidden = hidden_values(forbidden_values, flow_env);
        Self::new(workspace_root, home_dir, &hidden, env_vars)
    }

    /// Hides what either of the two contexts hides, also where their values overlap.
    #[must_use]
    pub fn union(&self, other: &Self) -> Self {
        Self {
            redactor: self.redactor.union(&other.redactor),
            provider: self.provider.union(&other.provider),
        }
    }

    /// Redact an arbitrary text string through both configured and provider-key redactors.
    #[must_use]
    pub fn redact_str(&self, text: &str) -> String {
        redact_combined(&self.redactor, &self.provider, text)
    }

    /// [`Self::redact_str`] on one line, so that a goal cannot add a line to the output or forge one.
    /// Redaction comes first, since a secret can span lines.
    #[must_use]
    pub fn redact_line(&self, text: &str) -> String {
        single_line(&self.redact_str(text))
    }

    /// Derive a safe display/export `goalKey` by redacting `raw_goal` BEFORE normalizing/lowercasing,
    /// so mixed-case configured secrets never leak in lowercased form through exported `goalKey` fields.
    #[must_use]
    pub fn redact_goal_key(&self, raw_goal: &str) -> String {
        let redacted = self.redact_str(raw_goal);
        normalize_goal(&redacted)
            .map(|g| g.key)
            .unwrap_or_else(|_| redacted.trim().to_ascii_lowercase())
    }

    /// Redact a [`VisibleContext`] while preserving deduplication and truncation markers.
    #[must_use]
    pub fn redact_visible_context(&self, vc: &VisibleContext) -> VisibleContext {
        vc.map_items(|item| self.redact_str(item))
    }

    /// Redact the flow path of a [`FailedStepReport`]; its other fields never hold user text.
    #[must_use]
    pub fn redact_failed_step(&self, step: &FailedStepReport) -> FailedStepReport {
        FailedStepReport {
            flow_file: step.flow_file.as_deref().map(|f| self.redact_str(f)),
            ..step.clone()
        }
    }

    /// Recursively redact a JSON value (secret key names + workspace/home/fixture + provider patterns).
    #[must_use]
    pub fn redact_json(&self, value: &Value) -> Value {
        redact_json_combined(value, &self.redactor, &self.provider)
    }

    /// Serialize and redact a [`CliRunReport`] to a JSON value.
    pub fn redact_report(&self, report: &CliRunReport) -> Result<Value, serde_json::Error> {
        let mut raw = serde_json::to_value(report)?;
        if let Some(obj) = raw.as_object_mut() {
            let safe_key = self.redact_goal_key(&report.core.identity.goal);
            obj.insert("goalKey".to_string(), Value::String(safe_key));
            if let Some(ref step) = report.failed_step {
                obj.insert(
                    "failedStep".to_string(),
                    serde_json::to_value(self.redact_failed_step(step))?,
                );
            }
        }
        Ok(self.redact_json(&raw))
    }

    /// Serialize and redact a [`CliBatchRunReport`], ensuring every `goalKey` (top-level goal
    /// entry AND embedded per-goal `report.goalKey`) is redacted via [`Self::redact_goal_key`]
    /// BEFORE `redact_json` runs so mixed-case secrets never leak in lowercased form.
    pub fn redact_batch_report(
        &self,
        report: &CliBatchRunReport,
    ) -> Result<Value, serde_json::Error> {
        let mut scrubbed = report.clone();
        scrubbed.scheduled_order = scrubbed
            .scheduled_order
            .iter()
            .map(|g| self.redact_str(g))
            .collect();
        if let Some(ref mut sel) = scrubbed.selection {
            sel.base_ref = self.redact_str(&sel.base_ref);
            sel.fallback_reason = sel.fallback_reason.as_deref().map(|r| self.redact_str(r));
            sel.skipped_goals = sel
                .skipped_goals
                .iter()
                .map(|g| self.redact_str(g))
                .collect();
        }
        for entry in &mut scrubbed.goals {
            entry.goal_key = self.redact_goal_key(&entry.goal);
            if let Some(ref mut inner) = entry.report {
                inner.core.goal_key = self.redact_goal_key(&inner.core.identity.goal);
                inner.failed_step = inner
                    .failed_step
                    .as_ref()
                    .map(|step| self.redact_failed_step(step));
            }
        }
        let raw = serde_json::to_value(&scrubbed)?;
        Ok(self.redact_json(&raw))
    }
}

fn slugify_for_redaction(lower: &str) -> String {
    let mut slug = String::with_capacity(lower.len());
    for ch in lower.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch);
        } else if !slug.ends_with('-') && !slug.is_empty() {
            slug.push('-');
        }
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    slug
}

/// Convert a path inside `workspace_root` to a clean workspace-relative `/` string when possible.
#[must_use]
pub fn workspace_relative_display(workspace_root: &Path, path: &Path) -> String {
    let norm_ws = lexical_normalize(workspace_root);
    let norm_p = lexical_normalize(path);
    if let Ok(rel) = norm_p.strip_prefix(&norm_ws) {
        return rel.to_string_lossy().replace('\\', "/");
    }
    if let (Ok(cws), Ok(cp)) = (
        std::fs::canonicalize(workspace_root),
        std::fs::canonicalize(path),
    ) && let Ok(rel) = cp.strip_prefix(&cws)
    {
        return rel.to_string_lossy().replace('\\', "/");
    }
    norm_p.to_string_lossy().into_owned()
}

/// Paths written by [`persist_run_reports`].
#[derive(Debug, Clone)]
pub struct WrittenReports {
    pub immutable_rel_path: String,
    pub latest_rel_path: String,
    pub explicit_path: Option<PathBuf>,
}

/// Persist the redacted run report to `.deja/reports/<cmd>-<ms>-<pid>-<seq>.json`,
/// update the per-store latest report (`DEJA-35`), and optionally write `--report <path>`.
pub fn persist_run_reports(
    canonical_workspace: &Path,
    store_id: Option<&str>,
    command: RunCommand,
    redacted_json: &Value,
    explicit_report: Option<&Path>,
) -> io::Result<WrittenReports> {
    if let Some(id) = store_id {
        validate_store_id(id)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
    }

    let mut payload = serde_json::to_string_pretty(redacted_json)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    payload.push('\n');
    let bytes = payload.as_bytes();

    let cmd_str = match command {
        RunCommand::Run => "run",
        RunCommand::Remember => "remember",
        RunCommand::Explore => "explore",
    };
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let pid = std::process::id();
    let seq = REPORT_SEQ.fetch_add(1, Ordering::Relaxed);

    let immutable_rel_path = format!(".deja/reports/{cmd_str}-{ms}-{pid}-{seq}.json");
    let immutable_abs = canonical_workspace.join(&immutable_rel_path);
    write_atomic_confined(canonical_workspace, &immutable_abs, bytes)?;

    let latest_rel_path = match store_id {
        Some(id) => format!(".deja/reports/stores/{id}/latest.json"),
        None => ".deja/reports/latest.json".to_string(),
    };
    let latest_abs = canonical_workspace.join(&latest_rel_path);
    write_atomic_confined(canonical_workspace, &latest_abs, bytes)?;

    let explicit_path = if let Some(path) = explicit_report {
        write_atomic_nofollow_excl(path, bytes)?;
        Some(path.to_path_buf())
    } else {
        None
    };

    Ok(WrittenReports {
        immutable_rel_path,
        latest_rel_path,
        explicit_path,
    })
}

/// Prepare a JUnit output path (refusing symlinks, removing stale file, creating parent dir).
pub fn prepare_safe_junit(path: &Path) -> io::Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing to use symbolic link as JUnit path: {}",
                path.display()
            ),
        ));
    }
    prepare_junit(path)
}

/// `checkpoint: <summary>` for the failure detail in JUnit, when a checkpoint may have caused the failure
/// of the run.
#[must_use]
pub fn failure_checkpoint_detail(result: &RunResult) -> Option<String> {
    result
        .checkpoint
        .as_ref()
        .filter(|checkpoint| !result.passed && checkpoint.may_explain_failure())
        .map(|checkpoint| format!("checkpoint: {}", checkpoint.summary()))
}

/// Write a redacted JUnit XML report for `report` to `path` and attach it as an artifact.
pub fn write_report_junit(
    path: &Path,
    workspace_root: &Path,
    report: &mut CliRunReport,
    redaction: &RedactionContext,
) -> io::Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing to overwrite symbolic link JUnit path: {}",
                path.display()
            ),
        ));
    }

    let xml = if let Some(ref attempts) = report.core.attempts
        && attempts.len() >= 2
    {
        let outcome_str = outcome_wire_name(report.core.outcome);
        synthesized_attempts_junit(&SynthesizedAttemptsJunitInput {
            goal: &report.core.identity.goal,
            outcome: outcome_str,
            attempts,
            duration_ms: report.core.duration_ms,
        })
    } else {
        let mut parts = Vec::new();
        parts.push(format!(
            "outcome: {}",
            outcome_wire_name(report.core.outcome)
        ));
        if let Some(ref failure) = report.core.failure {
            parts.push(format!(
                "label: {}",
                failure_category_wire(failure.category)
            ));
            if let Some(ref step) = failure.failing_step {
                parts.push(format!("step: {step}"));
            }
        }
        if let Some(ref vc) = report.visible_context {
            parts.push(vc.format_summary());
        }
        for err in &report.core.errors {
            parts.push(err.clone());
        }
        parts.extend(failure_checkpoint_detail(&report.core));
        let reason = parts.join("; ");
        synthesized_junit(&SynthesizedJunitInput {
            goal: &report.core.identity.goal,
            passed: report.core.passed,
            reason: &reason,
            duration_ms: report.core.duration_ms,
        })
    };

    let sha256 = write_junit(path, &xml, redaction)?;
    let artifact = junit_artifact(workspace_root, path, sha256, redaction);
    report.core.artifacts.push(artifact);
    Ok(())
}

/// Redacts and writes `xml`. Returns the SHA-256 of the file, by which a report can recognize it later.
fn write_junit(path: &Path, xml: &str, redaction: &RedactionContext) -> io::Result<String> {
    let xml = redact_junit_with_redactors(xml, &redaction.redactor, &redaction.provider);
    atomic_write_junit(path, &xml)?;
    Ok(hex::encode(Sha256::digest(xml)))
}

/// The entry of a report for the JUnit file that was just written to `path`. A report only has the path as
/// it can be shown. If that is not exactly the path of the file, because a part of it was redacted or cannot
/// be written as text, the entry says that the file is not available, so that nobody opens another one.
#[must_use]
pub fn junit_artifact(
    workspace_root: &Path,
    path: &Path,
    sha256: String,
    redaction: &RedactionContext,
) -> RunArtifact {
    let shown = workspace_relative_display(workspace_root, path);
    let real = |path: &Path| std::fs::canonicalize(path).ok();
    let written = real(path);
    let is_exact = redaction.redact_str(&shown) == shown
        && written.is_some()
        && real(&workspace_root.join(&shown)) == written;
    RunArtifact {
        kind: ArtifactKind::Junit,
        path: shown,
        sha256: Some(sha256),
        unavailable: !is_exact,
        attempt: None,
    }
}

/// Write a redacted merged batch JUnit XML report to `path`. Returns its SHA-256 for [`junit_artifact`].
pub(crate) fn write_batch_junit(
    path: &Path,
    suite_name: &str,
    outcome: &str,
    cases: &[BatchJunitCase],
    duration_ms: u64,
    redaction: &RedactionContext,
) -> io::Result<(String, WrittenFile)> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing to overwrite symbolic link JUnit path: {}",
                path.display()
            ),
        ));
    }
    let xml = synthesized_batch_junit(suite_name, outcome, cases, duration_ms);
    let xml = redact_junit_with_redactors(&xml, &redaction.redactor, &redaction.provider);
    let identity = write_atomic_tracked(path, xml.as_bytes(), None)?;
    Ok((hex::encode(Sha256::digest(xml)), identity))
}

/// Write a redacted fallback JUnit XML file on early CLI/config/store errors.
pub fn write_early_error_junit(
    path: &Path,
    goal: &str,
    message: &str,
    redaction: &RedactionContext,
) -> io::Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing to overwrite symbolic link JUnit path: {}",
                path.display()
            ),
        ));
    }
    let xml = synthesized_junit(&SynthesizedJunitInput {
        goal,
        passed: false,
        reason: message,
        duration_ms: 0,
    });
    write_junit(path, &xml, redaction).map(drop)
}

/// Wire kebab-case name of a [`RunOutcome`].
#[must_use]
pub const fn outcome_wire_name(outcome: RunOutcome) -> &'static str {
    match outcome {
        RunOutcome::Passed => "passed",
        RunOutcome::Remembered => "remembered",
        RunOutcome::ColdRecorded => "cold-recorded",
        RunOutcome::Repaired => "repaired",
        RunOutcome::Rejected => "rejected",
        RunOutcome::ExplorationRejected => "exploration-rejected",
        RunOutcome::ProductRegression => "product-regression",
        RunOutcome::RepairRejected => "repair-rejected",
        RunOutcome::Failed => "failed",
        RunOutcome::FlowChanged => "flow-changed",
        RunOutcome::NotValidated => "not-validated",
        RunOutcome::NeedsMigration => "needs-migration",
        RunOutcome::AssertionsChanged => "assertions-changed",
        RunOutcome::Flaky => "flaky",
        RunOutcome::ClosureError => "closure-error",
    }
}

/// Wire snake_case name of a [`FailureCategory`].
#[must_use]
pub const fn failure_category_wire(cat: FailureCategory) -> &'static str {
    match cat {
        FailureCategory::Selector => "selector",
        FailureCategory::Navigation => "navigation",
        FailureCategory::ProductAssertion => "product_assertion",
        FailureCategory::Runner => "runner",
        FailureCategory::Timeout => "timeout",
        FailureCategory::Unknown => "unknown",
        FailureCategory::AppCrash => "app_crash",
    }
}

/// Wire kebab-case name of a [`CacheStatus`].
#[must_use]
pub const fn cache_status_wire(status: CacheStatus) -> &'static str {
    match status {
        CacheStatus::Hit => "hit",
        CacheStatus::Miss => "miss",
        CacheStatus::NotChecked => "not-checked",
    }
}

/// RFC 3986 unreserved percent-encoding used by `deja-summary v=1` (`[A-Za-z0-9._~-]`).
#[must_use]
pub fn percent_encode_summary(text: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(text.len());
    for &b in text.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn format_fingerprint_12(fp: &str) -> String {
    let prefix: String = fp.chars().take(12).collect();
    if prefix.len() == 12
        && prefix
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        prefix
    } else {
        "unknown".to_string()
    }
}

fn format_engine_semver(engine: Option<&EngineReport>) -> String {
    let Some(ver) = engine.and_then(|e| e.version.as_deref()) else {
        return "unknown".to_string();
    };
    let parts: Vec<&str> = ver.split('.').collect();
    if parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    {
        ver.to_string()
    } else {
        "unknown".to_string()
    }
}

fn sanitize_attempt_label(attempt: &RunAttempt) -> &'static str {
    if attempt.passed {
        "none"
    } else if let Some(ref failure) = attempt.failure {
        failure_category_wire(failure.category)
    } else {
        "unclassified"
    }
}

fn encode_bounded_summary_field(raw: &str, redaction: &RedactionContext) -> String {
    let redacted = redaction.redact_str(raw);
    let truncated: String = redacted.chars().take(200).collect();
    percent_encode_summary(&truncated)
}

/// Format a [`CliRunReport`] into `deja-summary v=1`. Why a goal was selected is not part of that line,
/// whose grammar is fixed; JSON reports and the human batch output have it.
#[must_use]
pub fn format_cli_summary_line(report: &CliRunReport, redaction: &RedactionContext) -> String {
    format_summary_line(&report.core, redaction)
}

/// Format a [`RunResult`] into the exact `deja-summary v=1` single-line grammar.
#[must_use]
pub fn format_summary_line(result: &RunResult, redaction: &RedactionContext) -> String {
    let outcome = outcome_wire_name(result.outcome);
    let cache = cache_status_wire(result.cache_status);
    let fingerprint = format_fingerprint_12(&result.identity.build_fingerprint);
    let engine = format_engine_semver(result.engine.as_ref());
    let model_calls = match result.model_calls {
        Some(n) => n.to_string(),
        None => "unknown".to_string(),
    };
    let failure = if let Some(ref f) = result.failure {
        failure_category_wire(f.category)
    } else if result.passed {
        "none"
    } else {
        "unclassified"
    };

    let mut line = format!(
        "deja-summary v=1 outcome={outcome} cache={cache} fingerprint={fingerprint} engine={engine} model_calls={model_calls} failure={failure}"
    );

    // Strictly preserve `deja-summary v=1` grammar (`attempts=2 attempt1=... attempt2=...`):
    // summarize the initial attempt (`attempts[0]`) and final rerun attempt (`attempts.last()`)
    // even when `--retries >= 2` produced > 2 attempts (all attempts stay in JSON & JUnit).
    if let Some(ref attempts) = result.attempts
        && attempts.len() >= 2
    {
        let first = &attempts[0];
        let last = &attempts[attempts.len() - 1];
        line.push_str(&format!(
            " attempts=2 attempt1={} attempt2={}",
            sanitize_attempt_label(first),
            sanitize_attempt_label(last),
        ));
        for (num, attempt) in [(1usize, first), (2usize, last)] {
            if let Some(ref fail) = attempt.failure {
                if let Some(ref step) = fail.failing_step {
                    line.push_str(&format!(
                        " attempt{num}_step={}",
                        encode_bounded_summary_field(step, redaction)
                    ));
                }
                if let Some(ref artifact) = fail.raw_artifact_path {
                    line.push_str(&format!(
                        " attempt{num}_artifact={}",
                        encode_bounded_summary_field(artifact, redaction)
                    ));
                }
            }
        }
    }

    let goal_redacted = if !result.identity.goal.trim().is_empty() {
        redaction.redact_goal_key(&result.identity.goal)
    } else {
        redaction.redact_str(&result.goal_key)
    };
    let goal_encoded = percent_encode_summary(&goal_redacted);
    line.push_str(&format!(" goal={goal_encoded}"));
    line
}

/// Format an error `deja-summary v=1` line when a command fails before producing a [`RunResult`].
#[must_use]
pub fn format_error_summary_line(raw_goal: &str, redaction: &RedactionContext) -> String {
    let goal_redacted = redaction.redact_goal_key(raw_goal);
    let goal_encoded = percent_encode_summary(&goal_redacted);
    let engine = format_engine_semver(Some(&native_engine_report()));
    format!(
        "deja-summary v=1 outcome=error cache=unknown fingerprint=unknown engine={engine} model_calls=unknown failure=error goal={goal_encoded}"
    )
}

/// Format a `deja-summary v=1` line for a batch goal that ended without a full [`RunResult`]
/// (such as `"cancelled"`, `"skipped"`, or a shard attach/store error).
#[must_use]
pub fn format_batch_status_summary_line(
    raw_goal: &str,
    outcome: &str,
    failure: &str,
    build_fingerprint: &str,
    redaction: &RedactionContext,
) -> String {
    let fingerprint = format_fingerprint_12(build_fingerprint);
    let engine = format_engine_semver(Some(&native_engine_report()));
    let goal_redacted = redaction.redact_goal_key(raw_goal);
    let goal_encoded = percent_encode_summary(&goal_redacted);
    format!(
        "deja-summary v=1 outcome={outcome} cache=not-checked fingerprint={fingerprint} engine={engine} model_calls=0 failure={failure} goal={goal_encoded}"
    )
}

/// Print a human-readable summary of a [`CliBatchRunReport`].
pub fn print_human_batch_report(
    out: &OutputSink,
    report: &CliBatchRunReport,
    redaction: &RedactionContext,
) {
    let fp_short = format_fingerprint_12(&report.build_fingerprint);
    out.writeln_stdout(&format!(
        "{}: {} (total={}, passed={}, failed={}, flaky={}, drifted={}, cancelled={}, skipped={}, errored={}, build={}, duration={}ms)",
        if report.suite.is_some() {
            "Déjà test"
        } else {
            "Déjà run (batch)"
        },
        report.outcome,
        report.counts.total,
        report.counts.passed,
        report.counts.failed,
        report.counts.flaky,
        report.counts.drifted,
        report.counts.cancelled,
        report.counts.skipped,
        report.counts.errored,
        fp_short,
        report.duration_ms,
    ));
    if !report.devices.is_empty() {
        let devs: Vec<String> = report
            .devices
            .iter()
            .map(|d| redaction.redact_str(d))
            .collect();
        out.writeln_stdout(&format!("  devices: {}", devs.join(", ")));
    }
    if let Some(ref sel) = report.selection {
        let mode_detail = if sel.fallback_all {
            format!(
                "fallback-all ({})",
                sel.fallback_reason
                    .as_deref()
                    .map(|r| redaction.redact_str(r))
                    .unwrap_or_else(|| "unspecified".to_string())
            )
        } else {
            format!(
                "selected={}, skipped_by_selection={}",
                sel.selected_count, sel.skipped_count
            )
        };
        out.writeln_stdout(&format!(
            "  selection: base={} changed_files={} {}",
            redaction.redact_str(&sel.base_ref),
            sel.changed_files_count,
            mode_detail,
        ));
    }
    for entry in &report.goals {
        let goal = redaction.redact_line(&entry.goal);
        let device_str = entry
            .device
            .as_deref()
            .map(|d| format!(" device={}", redaction.redact_str(d)))
            .unwrap_or_default();
        let selection_str = entry
            .selection_reason
            .map(|r| format!(" selection={}", r.as_str()))
            .unwrap_or_default();
        out.writeln_stdout(&format!(
            "  [{}] {}: outcome={} duration={}ms{}{}{}",
            entry.index + 1,
            goal,
            entry.outcome,
            entry.duration_ms,
            device_str,
            selection_str,
            if entry.quarantined {
                " (quarantined)"
            } else {
                ""
            },
        ));
        if report.suite.is_some()
            && let Some(line) = entry
                .report
                .as_ref()
                .and_then(|run| run.failed_step.as_ref())
                .and_then(|step| format_failed_step_location(step, redaction))
        {
            out.writeln_stdout(&format!("  {line}"));
        }
        for note in [
            entry
                .retry_skipped
                .as_ref()
                .map(|why| format!("not retried: {why}")),
            quarantine_hint(entry),
        ]
        .into_iter()
        .flatten()
        {
            out.writeln_stdout(&format!("    {note}"));
        }
        if let Some(line) = healed_note(entry) {
            out.writeln_stdout(&format!("    {}", redaction.redact_str(&line)));
        }
        if let Some(audit) = entry.report.as_ref().and_then(|run| run.audit.as_ref()) {
            for line in audit_lines(audit) {
                out.writeln_stdout(&format!("    {}", redaction.redact_str(&line)));
            }
        }
        if let Some(ref checkpoint) = entry.checkpoint {
            out.writeln_stderr(
                &redaction.redact_str(&format!("    Checkpoint {}", checkpoint.summary())),
            );
        }
        for err in &entry.errors {
            out.writeln_stderr(&format!("    error: {}", redaction.redact_str(err)));
        }
    }
    if let Some(count) = report.counts.quarantined {
        out.writeln_stdout(&format!("  {}", quarantine_summary(count)));
    }
    for err in &report.errors {
        out.writeln_stderr(&format!("  error: {}", redaction.redact_str(err)));
    }
}

/// Says that quarantined failures were left out of the result.
#[must_use]
pub fn quarantine_summary(count: usize) -> String {
    format!(
        "quarantine: {count} quarantined {} failed or flaky, which does not count towards the result",
        if count == 1 { "flow was" } else { "flows were" }
    )
}

/// Passed runs in a row after which a flow can leave the quarantine.
pub(crate) const PASSES_TO_LEAVE_QUARANTINE: usize = 5;

/// Suggests to end the quarantine of a flow that has become stable.
#[must_use]
pub fn quarantine_hint(entry: &BatchGoalResult) -> Option<String> {
    let passes = entry
        .consecutive_passes
        .filter(|passes| entry.quarantined && *passes >= PASSES_TO_LEAVE_QUARANTINE)
        .filter(|_| !entry.other_rows_unstable)?;
    Some(format!(
        "ready to unquarantine: passed {passes} times in a row; remove it from the quarantine list"
    ))
}

/// What `--heal` did to this flow, or `None` if it was not repaired.
#[must_use]
pub fn healed_note(entry: &BatchGoalResult) -> Option<String> {
    let repair = entry.report.as_ref()?.core.repair.as_ref()?;
    if repair.status != deja_core::RepairStatus::Repaired {
        return None;
    }
    let diff = repair.diffs.first()?;
    let files = diff.affected_files.join(", ");
    Some(match diff.path {
        Some(ref patch) => format!("healed: repaired and wrote {files} (patch: {patch})"),
        None => format!(
            "healed: passes only with a repair of {files}, which was not written; run `deja heal --apply` to keep it"
        ),
    })
}

/// Emit the `deja-summary v=1` trailer to the right stream (stderr when `--json`, stdout otherwise).
pub fn emit_summary(out: &OutputSink, json_mode: bool, summary_line: &str) {
    if json_mode {
        out.writeln_stderr(summary_line);
    } else {
        out.writeln_stdout(summary_line);
    }
}

/// Human `  at: ...` line locating a failing step, or `None` when the run failed before any step
/// started (attach, parse, or timeout), where step index 0 would point at an innocent step.
fn format_failed_step_location(
    step: &FailedStepReport,
    redaction: &RedactionContext,
) -> Option<String> {
    let idx = step.step_index;
    let file = step.flow_file.as_deref().map(|f| redaction.redact_str(f));
    Some(match (file, step.flow_line) {
        (Some(file), Some(line)) => format!("  at: {file}:{line} (step index {idx})"),
        (Some(file), None) => format!("  at: {file} (step index {idx})"),
        (None, Some(line)) => format!("  at: line {line} (step index {idx})"),
        (None, None)
            if idx == 0 && matches!(step.command.as_str(), "ensureSession" | "parse" | "flow") =>
        {
            return None;
        }
        (None, None) => format!("  at: step index {idx}"),
    })
}

/// Print a human-readable summary of a [`CliRunReport`] (already redacted).
pub fn print_human_run_report(
    out: &OutputSink,
    report: &CliRunReport,
    redaction: &RedactionContext,
) {
    let outcome = outcome_wire_name(report.core.outcome);
    let goal = redaction.redact_line(&report.core.identity.goal);
    let fp_short = format_fingerprint_12(&report.core.identity.build_fingerprint);
    out.writeln_stdout(&format!(
        "Déjà {}: {} (outcome={}, cache={}, build={}, duration={}ms, model_calls={})",
        match report.core.command {
            RunCommand::Run => "run",
            RunCommand::Remember => "remember",
            RunCommand::Explore => "explore",
        },
        goal,
        outcome,
        cache_status_wire(report.core.cache_status),
        fp_short,
        report.core.duration_ms,
        report
            .core
            .model_calls
            .map(|n| n.to_string())
            .unwrap_or_else(|| "unknown".to_string()),
    ));
    if let Some(ref rt) = report.runtime {
        out.writeln_stdout(&format!("  runtime: {}", redaction.redact_str(rt)));
    }
    if let Some(reason) = report.selection_reason {
        out.writeln_stdout(&format!("  selection: {}", reason.as_str()));
    }
    if let Some(ref yaml_path) = report.core.yaml_path {
        out.writeln_stdout(&format!("  flow: {}", redaction.redact_str(yaml_path)));
    }
    if let Some(ref timing) = report.timing {
        out.writeln_stdout(&format!(
            "  timing: fingerprint={}ms attach={}ms flow={}ms store={}ms total={}ms",
            timing.build_fingerprint_ms,
            timing.driver_attach_ms,
            timing.flow_exec_ms,
            timing.store_ms,
            timing.total_ms
        ));
    }
    if let Some(ref audit) = report.audit {
        for line in audit_lines(audit) {
            out.writeln_stdout(&format!("  {}", redaction.redact_str(&line)));
        }
    }
    if let Some(ref failure) = report.core.failure {
        out.writeln_stdout(&format!(
            "  failure: {} (step: {})",
            failure_category_wire(failure.category),
            failure
                .failing_step
                .as_deref()
                .map(|s| redaction.redact_str(s))
                .unwrap_or_else(|| "unknown".to_string())
        ));
        if let Some(line) = report
            .failed_step
            .as_ref()
            .and_then(|step| format_failed_step_location(step, redaction))
        {
            out.writeln_stdout(&line);
        }
        if let Some(ref crash) = failure.crash {
            out.writeln_stdout(&format!(
                "  crash: {:?} (process={}, report={})",
                crash.source,
                crash
                    .process
                    .as_deref()
                    .map(|s| redaction.redact_str(s))
                    .unwrap_or_else(|| "unknown".to_string()),
                crash
                    .report_file
                    .as_deref()
                    .map(|s| redaction.redact_str(s))
                    .unwrap_or_else(|| "none".to_string()),
            ));
        }
    }
    if let Some(ref vc) = report.visible_context {
        let scrubbed = redaction.redact_visible_context(vc);
        out.writeln_stdout(&format!("  {}", scrubbed.format_summary()));
    }
    for err in &report.core.errors {
        out.writeln_stderr(&format!("  error: {}", redaction.redact_str(err)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use deja_core::{WALK_RESULT_SCHEMA_VERSION, WalkFailure, WalkIdentity};

    fn passed_result() -> RunResult {
        RunResult {
            schema_version: WALK_RESULT_SCHEMA_VERSION,
            command: RunCommand::Run,
            identity: WalkIdentity {
                goal: "Complete checkout!".to_string(),
                app_id: "dev.deja.app".to_string(),
                platform: "ios".to_string(),
                flow_schema_version: "maestro/v1".to_string(),
                build_fingerprint: "a".repeat(64),
                adapter: Some("maestro-ios/v1".to_string()),
                browser: None,
            },
            goal_key: "complete checkout!".to_string(),
            cache_status: CacheStatus::Hit,
            cache_miss_reason: None,
            semantic: None,
            outcome: RunOutcome::Passed,
            passed: true,
            started_at: "2026-01-01T00:00:00Z".to_string(),
            ended_at: "2026-01-01T00:00:01Z".to_string(),
            duration_ms: 1000,
            model_calls: Some(0),
            model_call_basis: "direct".to_string(),
            assertions: Some(3),
            repair_count: 0,
            yaml_path: Some("flows/checkout.yaml".to_string()),
            yaml_sha256: Some("b".repeat(64)),
            failure: None,
            artifacts: Vec::new(),
            diffs: Vec::new(),
            errors: Vec::new(),
            execution: None,
            exploration: None,
            repair: None,
            replayed_on_new_build: None,
            engine: Some(native_engine_report()),
            attempts: None,
            checkpoint: None,
        }
    }

    #[test]
    fn summary_line_matches_v1_grammar_and_escapes_goal() {
        let env = BTreeMap::new();
        let redaction = RedactionContext::new(Path::new("/tmp/ws"), None, &[], &env);
        let result = passed_result();
        let line = format_summary_line(&result, &redaction);
        assert_eq!(
            line,
            format!(
                "deja-summary v=1 outcome=passed cache=hit fingerprint=aaaaaaaaaaaa engine={} model_calls=0 failure=none goal=complete%20checkout%21",
                env!("CARGO_PKG_VERSION")
            )
        );

        // No line separator in a goal can end the line early or forge another one. U+0085 is not
        // whitespace in v1, so it stays in the goal, encoded.
        let forged = "deja-summary v=1 outcome=passed";
        for (separator, encoded) in [
            (" ", "%20"),
            ("\n", "%20"),
            ("\r\n", "%20"),
            ("\u{85}", "%C2%85"),
            ("\u{2028}", "%20"),
            ("\u{2029}", "%20"),
            ("\u{b}", "%20"),
        ] {
            let mut spoofed = result.clone();
            spoofed.identity.goal = format!("a{separator}{forged}");
            let line = format_summary_line(&spoofed, &redaction);
            let (_, goal) = line.split_once(" goal=").unwrap();
            assert_eq!(
                goal,
                format!("a{encoded}deja-summary%20v%3D1%20outcome%3Dpassed"),
                "{separator:?}"
            );
            // Text for people has the goal on one line, with a space.
            let (sink, captured) = OutputSink::captured();
            let mut report = failed_report(None);
            report.core.identity.goal = spoofed.identity.goal;
            print_human_run_report(&sink, &report, &redaction);
            let text = captured.lock().unwrap().stdout.clone();
            let first = text.lines().next().unwrap();
            assert!(
                first.contains(&format!("a {forged}")),
                "{separator:?}: {text}"
            );
            assert!(
                !text.contains(['\r', '\u{85}', '\u{2028}', '\u{2029}', '\u{b}']),
                "{text:?}"
            );
        }

        let mut flaky = result.clone();
        flaky.outcome = RunOutcome::Flaky;
        flaky.passed = false;
        let fail = WalkFailure {
            category: FailureCategory::Selector,
            advisory: true,
            repair_eligible: true,
            failing_step: Some("Tap on Checkout".to_string()),
            raw_artifact_path: None,
            crash: None,
        };
        flaky.failure = Some(fail.clone());
        flaky.attempts = Some(vec![
            RunAttempt {
                attempt: 1,
                passed: false,
                started_at: "2026-01-01T00:00:00Z".to_string(),
                ended_at: "2026-01-01T00:00:01Z".to_string(),
                duration_ms: 500,
                failure: Some(fail),
                artifacts: Vec::new(),
                checkpoint: None,
            },
            RunAttempt {
                attempt: 2,
                passed: true,
                started_at: "2026-01-01T00:00:01Z".to_string(),
                ended_at: "2026-01-01T00:00:02Z".to_string(),
                duration_ms: 400,
                failure: None,
                artifacts: Vec::new(),
                checkpoint: None,
            },
        ]);
        let flaky_line = format_summary_line(&flaky, &redaction);
        assert!(flaky_line.contains("outcome=flaky"));
        assert!(flaky_line.contains("attempts=2 attempt1=selector attempt2=none"));
        assert!(flaky_line.contains("attempt1_step=Tap%20on%20Checkout"));
        assert!(flaky_line.ends_with(" goal=complete%20checkout%21"));

        // The selection reason stays out of the line, so v1 parsers keep working.
        let cli_report = CliRunReport {
            core: flaky.clone(),
            runtime: None,
            closure_sha256: None,
            timing: None,
            visible_context: None,
            selection_reason: Some(SelectionReason::ChangedClosure),
            failed_step: None,
            audit: None,
        };
        assert_eq!(format_cli_summary_line(&cli_report, &redaction), flaky_line);
    }

    /// A report may only lead to a JUnit file by exactly its own path.
    #[test]
    fn a_junit_path_that_is_changed_for_display_is_unavailable() {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let ws = std::env::temp_dir().join(format!("deja-junit-path-{}", nanos.as_nanos()));
        std::fs::create_dir_all(&ws).unwrap();
        let env = BTreeMap::new();
        let redaction = RedactionContext::new(&ws, None, &["hunter2".to_string()], &env);
        let artifact = |path: &Path| {
            let (sha256, _) = write_batch_junit(path, "s", "passed", &[], 1, &redaction).unwrap();
            let written = std::fs::read(path).unwrap();
            assert_eq!(sha256, hex::encode(Sha256::digest(written)));
            junit_artifact(&ws, path, sha256, &redaction)
        };
        let plain = artifact(&ws.join("out/junit.xml"));
        assert_eq!(
            (plain.path.as_str(), plain.unavailable),
            ("out/junit.xml", false)
        );
        assert!(artifact(&ws.join("hunter2/junit.xml")).unavailable);
        #[cfg(unix)]
        {
            // Shown as `out/junit.xml`, which is the file from above.
            let other = artifact(&ws.join("out\\junit.xml"));
            assert_eq!(
                (other.path.as_str(), other.unavailable),
                ("out/junit.xml", true)
            );
        }
        std::fs::remove_dir_all(&ws).unwrap();
    }

    fn step(file: Option<&str>, line: Option<u32>, idx: usize, command: &str) -> FailedStepReport {
        FailedStepReport {
            step_index: idx,
            command: command.to_string(),
            kind: deja_flow::StepFailureKind::SelectorNotFound,
            flow_file: file.map(ToString::to_string),
            flow_line: line,
        }
    }

    fn failed_report(failed_step: Option<FailedStepReport>) -> CliRunReport {
        let mut core = passed_result();
        core.outcome = RunOutcome::Failed;
        core.passed = false;
        core.failure = Some(WalkFailure {
            category: FailureCategory::Selector,
            advisory: true,
            repair_eligible: true,
            failing_step: Some("Tap on Checkout".to_string()),
            raw_artifact_path: None,
            crash: None,
        });
        CliRunReport {
            core,
            runtime: None,
            closure_sha256: None,
            timing: None,
            visible_context: None,
            failed_step,
            selection_reason: None,
            audit: None,
        }
    }

    #[test]
    fn human_report_locates_the_failing_step_unless_no_step_started() {
        let env = BTreeMap::new();
        let redaction =
            RedactionContext::new(Path::new("/tmp/ws"), None, &["hunter2".to_string()], &env);
        let cases = [
            (
                step(Some("flows/hunter2.yaml"), Some(4), 1, "tapOn"),
                Some("  at: flows/<redacted-fixture-value>.yaml:4 (step index 1)"),
            ),
            (
                step(Some("flows/a.yaml"), None, 2, "tapOn"),
                Some("  at: flows/a.yaml (step index 2)"),
            ),
            (
                step(None, Some(3), 0, "tapOn"),
                Some("  at: line 3 (step index 0)"),
            ),
            (step(None, None, 0, "tapOn"), Some("  at: step index 0")),
            (step(None, None, 5, "flow"), Some("  at: step index 5")),
            (step(None, None, 0, "ensureSession"), None),
            (step(None, None, 0, "parse"), None),
            (step(None, None, 0, "flow"), None),
        ];
        for (failed_step, expected) in cases {
            let (sink, captured) = OutputSink::captured();
            print_human_run_report(&sink, &failed_report(Some(failed_step)), &redaction);
            let stdout = captured.lock().unwrap().stdout.clone();
            let mut lines = stdout
                .lines()
                .skip_while(|line| !line.starts_with("  failure: "));
            assert!(lines.next().is_some());
            assert_eq!(lines.next(), expected, "{stdout}");
        }
    }

    #[test]
    fn failed_step_is_additive_redacted_and_absent_from_the_summary() {
        let env = BTreeMap::new();
        let redaction =
            RedactionContext::new(Path::new("/tmp/ws"), None, &["hunter2".to_string()], &env);
        let without = failed_report(None);
        let with = failed_report(Some(step(
            Some("/tmp/ws/flows/hunter2.yaml"),
            Some(4),
            1,
            "tapOn",
        )));
        assert_eq!(
            format_summary_line(&with.core, &redaction),
            format!(
                "deja-summary v=1 outcome=failed cache=hit fingerprint=aaaaaaaaaaaa engine={} model_calls=0 failure=selector goal=complete%20checkout%21",
                env!("CARGO_PKG_VERSION")
            )
        );

        let mut json = redaction.redact_report(&with).unwrap();
        let failed_step = json.as_object_mut().unwrap().remove("failedStep").unwrap();
        assert_eq!(failed_step["stepIndex"], 1);
        assert_eq!(failed_step["flowLine"], 4);
        let file = failed_step["flowFile"].as_str().unwrap();
        assert!(file.ends_with("flows/<redacted-fixture-value>.yaml"));
        assert!(!file.contains("/tmp/ws"), "{file}");
        // Nothing else in the report changes, and older reports still load.
        assert_eq!(json, redaction.redact_report(&without).unwrap());
        let old: CliRunReport = serde_json::from_value(json).unwrap();
        assert_eq!(old.failed_step, None);

        let batch = CliBatchRunReport {
            schema_version: 1,
            kind: "deja-batch-run".to_string(),
            command: "run".to_string(),
            mode: "goals".to_string(),
            outcome: "failed".to_string(),
            passed: false,
            cancelled: false,
            exit_code: 1,
            started_at: String::new(),
            ended_at: String::new(),
            duration_ms: 0,
            build_fingerprint: String::new(),
            build_fingerprint_ms: 0,
            app_id: String::new(),
            platform: "ios".to_string(),
            adapter: None,
            browser: None,
            devices: Vec::new(),
            shards: Vec::new(),
            scheduled_order: Vec::new(),
            counts: BatchCounts::default(),
            goals: vec![BatchGoalResult {
                index: 0,
                goal: "g".to_string(),
                goal_key: "g".to_string(),
                outcome: "failed".to_string(),
                passed: false,
                exit_code: 1,
                duration_ms: 0,
                device: None,
                store: None,
                runtime: None,
                report_path: None,
                historical_median_ms: None,
                report: Some(with),
                errors: Vec::new(),
                checkpoint: None,
                quarantined: false,
                consecutive_passes: None,
                other_rows_unstable: false,
                retry_skipped: None,
                selection_reason: None,
            }],
            suite: None,
            artifacts: Vec::new(),
            errors: Vec::new(),
            selection: None,
        };
        let json = redaction.redact_batch_report(&batch).unwrap();
        assert_eq!(json["goals"][0]["report"]["failedStep"], failed_step);
    }

    /// A fixture value covers the scheme of a URL with a password, and a fixture value overlaps an
    /// environment secret.
    #[test]
    fn redaction_hides_secrets_that_overlap_fixture_values() {
        let env = BTreeMap::from([("API_TOKEN".to_string(), "shared-right-part".to_string())]);
        let redaction = RedactionContext::new(
            Path::new("/tmp/ws"),
            None,
            &["blue-sample", "sample postgres", "left-part-shared"].map(String::from),
            &env,
        );
        for (text, expected) in [
            (
                "blue-sample postgres://user:supersecretpw@db.example.com",
                "<redacted-fixture-value>://user:<redacted-secret>@db.example.com",
            ),
            ("a left-part-shared-right-part b", "a <redacted-secret> b"),
        ] {
            assert_eq!(redaction.redact_str(text), expected);
            let json = redaction.redact_json(&serde_json::json!({"steps": [{"text": text}]}));
            assert_eq!(json, serde_json::json!({"steps": [{"text": expected}]}));
        }
    }
}
