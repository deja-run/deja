//! `--audit` for `deja run` and `deja test`: turns what a run captured into an [`AuditReport`].

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use deja_core::audit::{
    AuditCategories, AuditCategory, AuditReport, AuditSeverity, MIN_BASELINE_RUNS,
    audit_flow_duration, audit_step_duration, baseline_p95,
};
use deja_core::{RunOutcome, WalkIdentity};
use deja_store::{RunEventFilter, RunEventStatus, SqliteWalkStore, StoreError};

use super::exec_common::ExecutedAttempt;
use crate::cli::AuditArgs;
use crate::output::CliRunReport;

/// How far back runs count towards the baseline; the same as the default of `deja stats --days`.
pub(crate) const BASELINE_DAYS: i64 = 30;
pub(crate) const SECS_PER_DAY: i64 = 86_400;

/// What to audit, from the command line.
#[derive(Debug, Clone, PartialEq)]
pub struct AuditSettings {
    pub categories: AuditCategories,
    pub strict: bool,
    pub slow_step_ms: u64,
    pub budget_pct: f64,
}

impl AuditArgs {
    /// `None` without `--audit`.
    #[must_use]
    pub fn settings(&self) -> Option<AuditSettings> {
        Some(AuditSettings {
            categories: self.audit.clone()?,
            strict: self.audit_strict,
            slow_step_ms: self.audit_slow_step_ms,
            budget_pct: self.budget_pct,
        })
    }
}

/// Durations of the goal's passed runs in the last [`BASELINE_DAYS`]. Read this before recording the
/// current run. `None` when the audit does not need them.
pub(crate) fn earlier_passed_ms(
    settings: Option<&AuditSettings>,
    store: &SqliteWalkStore,
    identity: &WalkIdentity,
) -> Option<Result<Vec<u64>, StoreError>> {
    if !settings?.categories.contains(AuditCategory::Perf) {
        return None;
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64);
    let events = store.list_run_events(&RunEventFilter {
        app_id: &identity.app_id,
        platform: &identity.platform,
        adapter: identity.adapter.as_deref(),
        browser: identity.browser.as_deref(),
        goal: Some(&identity.goal),
        since_unix_secs: Some(now - BASELINE_DAYS * SECS_PER_DAY),
    });
    Some(events.map(|events| {
        events
            .iter()
            .filter(|run| run.event.status == RunEventStatus::Passed)
            .map(|run| run.event.duration_ms)
            .collect()
    }))
}

/// How long a run took since `started`, and then what `read` returns. In this order, so that reading the
/// history does not count as part of the run.
pub(crate) fn elapsed_ms_before<T>(started: Instant, read: impl FnOnce() -> T) -> (u64, T) {
    let elapsed_ms = started.elapsed().as_millis() as u64;
    (elapsed_ms, read())
}

/// Adds the audit of the first attempt, which the report is about, to `report`.
///
/// When a strict audit fails a run that passed, only the report and exit code say so: the flow itself
/// is still validated.
pub(crate) fn attach_audit(
    report: &mut CliRunReport,
    settings: Option<&AuditSettings>,
    first: &ExecutedAttempt,
    earlier_ms: Option<Result<Vec<u64>, StoreError>>,
    duration_ms: u64,
) {
    let Some(settings) = settings else {
        return;
    };
    let mut findings = first.audit.findings.clone();
    let mut notes = first.audit.notes.clone();
    if settings.categories.contains(AuditCategory::Perf) {
        findings.extend(first.timing.steps.iter().filter_map(|step| {
            audit_step_duration(
                step.step_index,
                &step.command,
                step.duration_ms,
                settings.slow_step_ms,
            )
        }));
    }
    match earlier_ms {
        // The duration of a run that failed or was retried says nothing about how fast the flow is.
        Some(_) if !report.core.passed => {}
        Some(Ok(earlier)) => match baseline_p95(&earlier) {
            Some(baseline) => {
                findings.extend(audit_flow_duration(
                    duration_ms,
                    baseline,
                    settings.budget_pct,
                ));
            }
            None => notes.push(format!(
                "perf.regression was not checked: it needs {MIN_BASELINE_RUNS} earlier passed runs, and there are {}",
                earlier.len()
            )),
        },
        Some(Err(_)) => {
            notes.push("perf.regression was not checked: cannot read earlier runs".to_string());
        }
        None => {}
    }

    let audit = AuditReport::new(
        settings.categories.clone(),
        settings.strict,
        findings,
        first.audit.omitted,
        notes,
    );
    if !audit.passed && report.core.passed {
        report.core.passed = false;
        report.core.outcome = RunOutcome::Failed;
        let mut rules: Vec<&str> = audit
            .findings
            .iter()
            .filter(|finding| finding.severity == AuditSeverity::Error)
            .map(|finding| finding.rule_id.as_str())
            .collect();
        rules.sort_unstable();
        rules.dedup();
        report.core.errors.push(format!(
            "strict audit failed with {} error(s): {}",
            audit.error_count,
            rules.join(", ")
        ));
    }
    report.audit = Some(audit);
}

/// Findings printed for one run before the rest is only counted.
const MAX_PRINTED_FINDINGS: usize = 10;

/// The audit for people, one line each, without indentation. Not redacted.
#[must_use]
pub fn audit_lines(audit: &AuditReport) -> Vec<String> {
    let mut lines = vec![format!(
        "audit ({}): {}, {} error(s), {} warning(s)",
        audit.categories,
        if audit.passed { "passed" } else { "failed" },
        audit.error_count,
        audit.warning_count,
    )];
    for finding in audit.findings.iter().take(MAX_PRINTED_FINDINGS) {
        let step = finding
            .step_index
            .map_or(String::new(), |index| format!(" step {index}:"));
        lines.push(format!(
            "  {} {}:{step} {}",
            finding.severity.as_str(),
            finding.rule_id,
            finding.summary
        ));
    }
    if audit.findings.len() > MAX_PRINTED_FINDINGS {
        lines.push(format!(
            "  and {} more in the JSON report",
            audit.findings.len() - MAX_PRINTED_FINDINGS
        ));
    }
    lines.extend(audit.notes.iter().map(|note| format!("  note: {note}")));
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn reading_the_history_does_not_count_as_run_time() {
        let (elapsed_ms, read) = elapsed_ms_before(Instant::now(), || {
            std::thread::sleep(Duration::from_millis(300));
            "history"
        });
        assert_eq!(read, "history");
        assert!(elapsed_ms < 300, "{elapsed_ms}");
    }
}
