//! What is kept of each goal, and the outcome of the whole batch.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::Ordering;

use deja_core::FailureCategory;
use deja_flow::{BatchJunitAttemptSummary, BatchJunitCase, BatchJunitCaseStatus};

use super::worker::WorkerSharedContext;
use super::{BatchGoal, SuiteBatchFlow};
use crate::commands::exec_common::{ExecutedAttempt, write_internal_reports};
use crate::commands::quarantine::quarantine_key;
use crate::exit_codes::{
    EXIT_EXPLORATION_REJECTED, EXIT_FAILURE, EXIT_FLAKY, EXIT_INVALID_MEMORY, EXIT_MANIFEST_DRIFT,
    EXIT_OK, EXIT_STORE_LOCKED, EXIT_USAGE_OR_CONFIG, exit_code_for_cancel_signal,
    exit_code_for_outcome,
};
use crate::output::{
    BatchGoalResult, CliRunReport, PASSES_TO_LEAVE_QUARANTINE, RedactionContext,
    failure_category_wire, failure_checkpoint_detail, outcome_wire_name, quarantine_hint,
};

/// Why `--smart-retry` did not retry a flow.
const NEVER_PASSED: &str = "no prior pass in history — skipped smart retry";

#[derive(Debug, Clone)]
pub(super) struct BatchGoalOutcomeRecord {
    pub(super) result: BatchGoalResult,
    pub(super) junit_case: BatchJunitCase,
    /// Every failed attempt got to run its flow, see [`failed_in_flow`]. `false` without an attempt.
    pub(super) failed_in_flow: bool,
}

/// Compute the exact prioritized exit code for a batch run:
/// `143` (SIGTERM) / `130` (SIGINT) / `1` (token-cancel) >
/// `2` (explicit artifact write failure) >
/// `4` (corrupt) >
/// `5` (lock) >
/// `2` (usage-closure) >
/// `1` (fail) >
/// `3` (explore-rejected) >
/// `6` (drift) >
/// `7` (flaky-only) >
/// `0` (all passed).
#[must_use]
pub fn compute_batch_exit_code(
    cancelled: bool,
    cancel_signal: u8,
    explicit_artifact_failed: bool,
    goal_exit_codes: &[u8],
) -> u8 {
    if cancelled {
        return exit_code_for_cancel_signal(cancel_signal);
    }
    if explicit_artifact_failed {
        return EXIT_USAGE_OR_CONFIG;
    }
    if goal_exit_codes.contains(&EXIT_INVALID_MEMORY) {
        return EXIT_INVALID_MEMORY;
    }
    if goal_exit_codes.contains(&EXIT_STORE_LOCKED) {
        return EXIT_STORE_LOCKED;
    }
    if goal_exit_codes.contains(&EXIT_USAGE_OR_CONFIG) {
        return EXIT_USAGE_OR_CONFIG;
    }
    if goal_exit_codes.contains(&EXIT_FAILURE) {
        return EXIT_FAILURE;
    }
    if goal_exit_codes.contains(&EXIT_EXPLORATION_REJECTED) {
        return EXIT_EXPLORATION_REJECTED;
    }
    if goal_exit_codes.contains(&EXIT_MANIFEST_DRIFT) {
        return EXIT_MANIFEST_DRIFT;
    }
    if goal_exit_codes.contains(&EXIT_FLAKY) {
        return EXIT_FLAKY;
    }
    if goal_exit_codes.iter().any(|&c| c != EXIT_OK) {
        return EXIT_FAILURE;
    }
    EXIT_OK
}

pub(super) fn derive_batch_outcome(
    cancelled: bool,
    exit_code: u8,
    goals: &[BatchGoalResult],
) -> String {
    if cancelled {
        return "cancelled".to_string();
    }
    match exit_code {
        EXIT_OK => "passed".to_string(),
        EXIT_FLAKY => "flaky".to_string(),
        EXIT_EXPLORATION_REJECTED => "exploration-rejected".to_string(),
        EXIT_MANIFEST_DRIFT => {
            let mut drift_outcomes = goals
                .iter()
                .filter(|g| g.exit_code == EXIT_MANIFEST_DRIFT)
                .map(|g| g.outcome.as_str());
            if let Some(first) = drift_outcomes.next()
                && drift_outcomes.all(|o| o == first)
            {
                return first.to_string();
            }
            "flow-changed".to_string()
        }
        EXIT_USAGE_OR_CONFIG | EXIT_INVALID_MEMORY | EXIT_STORE_LOCKED => "error".to_string(),
        _ => "failed".to_string(),
    }
}

/// Whether a failed attempt says something about the flow or the app. It does not if the flow never
/// began, for example because the driver had no session, or if the runner or the device failed.
pub(super) fn failed_in_flow(attempt: &ExecutedAttempt) -> bool {
    attempt.flow_started
        && attempt
            .failure
            .as_ref()
            .is_some_and(|failure| failure.category != FailureCategory::Runner)
}

/// Whether a quarantined flow ran and failed or was flaky, which does not count. An error that kept it
/// from running, such as a lost device or a broken store, still does.
pub(super) fn is_quarantined_failure(rec: &BatchGoalOutcomeRecord) -> bool {
    rec.result.quarantined
        && rec.failed_in_flow
        && matches!(rec.result.exit_code, EXIT_FAILURE | EXIT_FLAKY)
}

/// Of a quarantined goal that passed: passed runs in a row, this one included.
fn consecutive_passes(rec: &BatchGoalOutcomeRecord, bg: &BatchGoal) -> Option<usize> {
    (bg.quarantined && rec.result.outcome == "passed").then_some(bg.earlier_passes + 1)
}

/// The keys of the entries that have to stay in the quarantine, since an entry covers every row of a flow, and every
/// flow whose path differs only in case. One that did not run, also because of tags, `--row` or `--shard`, is not
/// known to be stable.
pub(super) fn unstable_entries(
    quarantine_runs: &BTreeMap<String, usize>,
    flows: &[SuiteBatchFlow],
    goals: &[BatchGoal],
    results: &[Option<BatchGoalOutcomeRecord>],
) -> BTreeSet<String> {
    let mut unproven = quarantine_runs.clone();
    for bg in goals {
        let is_stable = results[bg.index]
            .as_ref()
            .and_then(|rec| consecutive_passes(rec, bg))
            .is_some_and(|passes| passes >= PASSES_TO_LEAVE_QUARANTINE);
        if is_stable
            && let Some(left) = unproven.get_mut(&quarantine_key(&flows[bg.index].flow_name))
        {
            *left = left.saturating_sub(1);
        }
    }
    unproven.retain(|_, left| *left > 0);
    unproven.into_keys().collect()
}

/// Adds what earlier runs mean for this result, and labels its JUnit case. `is_unstable` is whether the entry of the
/// flow is one of [`unstable_entries`].
pub(super) fn annotate_goal_record(
    rec: &mut BatchGoalOutcomeRecord,
    bg: &BatchGoal,
    is_unstable: bool,
) {
    let passes = consecutive_passes(rec, bg);
    let result = &mut rec.result;
    let failed_at_first = result
        .report
        .as_ref()
        .and_then(|report| report.core.execution.as_ref())
        .is_some_and(|first| !first.passed);
    if bg.never_passed && failed_at_first && !result.passed {
        result.retry_skipped = Some(NEVER_PASSED.to_string());
    }
    result.consecutive_passes = passes;
    result.other_rows_unstable =
        is_unstable && passes.is_some_and(|passes| passes >= PASSES_TO_LEAVE_QUARANTINE);
    let mut property = |name: &str, value: String| {
        let property = (name.to_string(), value);
        rec.junit_case.properties.push(property);
    };
    if result.quarantined {
        property("quarantined", "true".to_string());
    }
    if let Some(hint) = quarantine_hint(result) {
        property("quarantine-hint", hint);
    }
    if let Some(reason) = &result.retry_skipped {
        property("retry-skipped", reason.clone());
    }
}

pub(super) async fn store_goal_record(
    ctx: &WorkerSharedContext,
    index: usize,
    rec: BatchGoalOutcomeRecord,
) {
    if !rec.result.passed
        && rec.result.exit_code != EXIT_FLAKY
        && !is_quarantined_failure(&rec)
        && ctx.suite.as_ref().is_some_and(|s| !s.continue_on_failure)
    {
        ctx.stopped.store(true, Ordering::SeqCst);
    }
    let mut guard = ctx.results.lock().await;
    guard[index] = Some(rec);
}

pub(super) fn persist_per_goal_internal_report(
    workspace_root: &Path,
    store_id: Option<&str>,
    immutable_rel_path: &str,
    report: &CliRunReport,
    redaction: &RedactionContext,
) {
    if let Ok(redacted_json) = redaction.redact_report(report) {
        let _ =
            write_internal_reports(workspace_root, store_id, immutable_rel_path, &redacted_json);
    }
}

pub(super) fn make_report_goal_record(
    bg: &BatchGoal,
    report: CliRunReport,
    report_path: Option<String>,
    device: &str,
    store_id: Option<&str>,
    runtime: Option<&str>,
    redaction: &RedactionContext,
) -> BatchGoalOutcomeRecord {
    let outcome_str = outcome_wire_name(report.core.outcome).to_string();
    let passed = report.core.passed;
    let exit_code = exit_code_for_outcome(report.core.outcome);
    let duration_ms = report.core.duration_ms;

    let mut detail_parts = Vec::new();
    if let Some(ref failure) = report.core.failure {
        detail_parts.push(format!(
            "label: {}",
            failure_category_wire(failure.category)
        ));
        if let Some(ref step) = failure.failing_step {
            detail_parts.push(format!("step: {step}"));
        }
    }
    if let Some(ref vc) = report.visible_context {
        detail_parts.push(vc.format_summary());
    }
    for err in &report.core.errors {
        detail_parts.push(err.clone());
    }
    detail_parts.extend(failure_checkpoint_detail(&report.core));
    let detail = if detail_parts.is_empty() {
        None
    } else {
        Some(detail_parts.join("; "))
    };

    let attempts = report
        .core
        .attempts
        .as_ref()
        .map(|list| list.iter().map(BatchJunitAttemptSummary::from).collect())
        .unwrap_or_default();

    let junit_case = BatchJunitCase {
        goal: bg.goal.text.clone(),
        status: if passed {
            BatchJunitCaseStatus::Passed
        } else {
            BatchJunitCaseStatus::Failed
        },
        outcome: outcome_str.clone(),
        duration_ms,
        detail,
        device: Some(device.to_string()),
        error_type: None,
        attempts,
        properties: Vec::new(),
    };

    let errors = report.core.errors.clone();
    let checkpoint = report.core.checkpoint.clone();
    let safe_goal_key = redaction.redact_goal_key(&bg.goal.text);

    BatchGoalOutcomeRecord {
        result: BatchGoalResult {
            index: bg.index,
            goal: bg.goal.text.clone(),
            goal_key: safe_goal_key,
            outcome: outcome_str,
            passed,
            exit_code,
            duration_ms,
            device: Some(device.to_string()),
            store: store_id.map(ToString::to_string),
            runtime: runtime.map(ToString::to_string),
            report_path,
            historical_median_ms: bg.historical_median_ms,
            selection_reason: bg.selection_reason,
            report: Some(report),
            errors,
            checkpoint,
            quarantined: bg.quarantined,
            consecutive_passes: None,
            other_rows_unstable: false,
            retry_skipped: None,
        },
        junit_case,
        failed_in_flow: false,
    }
}

pub(super) fn make_cancelled_goal_record(
    bg: &BatchGoal,
    duration_ms: u64,
    device: &str,
    store_id: Option<&str>,
    runtime: Option<&str>,
    detail: &str,
    redaction: &RedactionContext,
) -> BatchGoalOutcomeRecord {
    let safe_detail = redaction.redact_str(detail);
    let safe_goal_key = redaction.redact_goal_key(&bg.goal.text);
    BatchGoalOutcomeRecord {
        result: BatchGoalResult {
            index: bg.index,
            goal: bg.goal.text.clone(),
            goal_key: safe_goal_key,
            outcome: "cancelled".to_string(),
            passed: false,
            exit_code: EXIT_FAILURE,
            duration_ms,
            device: Some(device.to_string()),
            store: store_id.map(ToString::to_string),
            runtime: runtime.map(ToString::to_string),
            report_path: None,
            historical_median_ms: bg.historical_median_ms,
            selection_reason: bg.selection_reason,
            report: None,
            errors: vec![safe_detail.clone()],
            checkpoint: None,
            quarantined: bg.quarantined,
            consecutive_passes: None,
            other_rows_unstable: false,
            retry_skipped: None,
        },
        junit_case: BatchJunitCase {
            goal: bg.goal.text.clone(),
            status: BatchJunitCaseStatus::Errored,
            outcome: "cancelled".to_string(),
            duration_ms,
            detail: Some(safe_detail),
            device: Some(device.to_string()),
            error_type: Some("Cancelled".to_string()),
            attempts: Vec::new(),
            properties: Vec::new(),
        },
        failed_in_flow: false,
    }
}

pub(super) fn make_skipped_goal_record(
    bg: &BatchGoal,
    reason: &str,
    redaction: &RedactionContext,
) -> BatchGoalOutcomeRecord {
    let safe_goal_key = redaction.redact_goal_key(&bg.goal.text);
    let reason = reason.to_string();
    BatchGoalOutcomeRecord {
        result: BatchGoalResult {
            index: bg.index,
            goal: bg.goal.text.clone(),
            goal_key: safe_goal_key,
            outcome: "skipped".to_string(),
            passed: false,
            exit_code: EXIT_FAILURE,
            duration_ms: 0,
            device: None,
            store: None,
            runtime: None,
            report_path: None,
            historical_median_ms: bg.historical_median_ms,
            selection_reason: bg.selection_reason,
            report: None,
            errors: vec![reason.clone()],
            checkpoint: None,
            quarantined: bg.quarantined,
            consecutive_passes: None,
            other_rows_unstable: false,
            retry_skipped: None,
        },
        junit_case: BatchJunitCase {
            goal: bg.goal.text.clone(),
            status: BatchJunitCaseStatus::Skipped,
            outcome: "skipped".to_string(),
            duration_ms: 0,
            detail: Some(reason),
            device: None,
            error_type: None,
            attempts: Vec::new(),
            properties: Vec::new(),
        },
        failed_in_flow: false,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn make_error_goal_record(
    bg: &BatchGoal,
    exit_code: u8,
    detail: &str,
    device: Option<String>,
    store_id: Option<String>,
    runtime: Option<String>,
    error_type: &str,
    redaction: &RedactionContext,
) -> BatchGoalOutcomeRecord {
    let safe_detail = redaction.redact_str(detail);
    let safe_goal_key = redaction.redact_goal_key(&bg.goal.text);
    BatchGoalOutcomeRecord {
        result: BatchGoalResult {
            index: bg.index,
            goal: bg.goal.text.clone(),
            goal_key: safe_goal_key,
            outcome: "error".to_string(),
            passed: false,
            exit_code,
            duration_ms: 0,
            device: device.clone(),
            store: store_id,
            runtime,
            report_path: None,
            historical_median_ms: bg.historical_median_ms,
            selection_reason: bg.selection_reason,
            report: None,
            errors: vec![safe_detail.clone()],
            checkpoint: None,
            quarantined: bg.quarantined,
            consecutive_passes: None,
            other_rows_unstable: false,
            retry_skipped: None,
        },
        junit_case: BatchJunitCase {
            goal: bg.goal.text.clone(),
            status: BatchJunitCaseStatus::Errored,
            outcome: "error".to_string(),
            duration_ms: 0,
            detail: Some(safe_detail),
            device,
            error_type: Some(error_type.to_string()),
            attempts: Vec::new(),
            properties: Vec::new(),
        },
        failed_in_flow: false,
    }
}

#[cfg(test)]
mod quarantine_tests {
    use std::path::PathBuf;

    use deja_core::normalize_goal;
    use deja_flow::DataRow;

    use super::super::quarantine_runs;
    use super::*;

    /// The hint and `otherRowsUnstable` of each of `runs`: the path of the flow, its passes before, and whether it
    /// passes now. All flows of the suite, `covered`, are in the quarantine.
    fn advice(covered: &[&str], runs: &[(&str, usize, bool)]) -> Vec<(bool, bool)> {
        let redaction = RedactionContext::new(&PathBuf::from("/ws"), None, &[], &BTreeMap::new());
        let flows: Vec<SuiteBatchFlow> = runs
            .iter()
            .map(|(path, ..)| SuiteBatchFlow {
                name: (*path).to_string(),
                flow_name: (*path).to_string(),
                path: PathBuf::from(path),
                quarantined: true,
                row_env: DataRow::default(),
                flow_rows: 1,
                inline_data: None,
            })
            .collect();
        let goals: Vec<BatchGoal> = runs
            .iter()
            .enumerate()
            .map(|(index, (path, earlier_passes, _))| BatchGoal {
                index,
                goal: normalize_goal(path).unwrap(),
                historical_median_ms: None,
                selection_reason: None,
                eligible_shards: None,
                order_rank: 0,
                max_extra_retries: 0,
                never_passed: false,
                quarantined: true,
                earlier_passes: *earlier_passes,
            })
            .collect();
        let mut results: Vec<Option<BatchGoalOutcomeRecord>> = goals
            .iter()
            .zip(runs)
            .map(|(bg, (_, _, passed))| {
                let mut rec = make_skipped_goal_record(bg, "", &redaction);
                rec.result.passed = *passed;
                rec.result.outcome = if *passed { "passed" } else { "failed" }.to_string();
                Some(rec)
            })
            .collect();
        let covered = covered
            .iter()
            .map(|path| (PathBuf::from(path), quarantine_key(path)))
            .collect();
        let unstable =
            unstable_entries(&quarantine_runs(covered, &flows), &flows, &goals, &results);
        goals
            .iter()
            .zip(&mut results)
            .map(|(bg, rec)| {
                let rec = rec.as_mut().unwrap();
                let key = quarantine_key(&flows[bg.index].flow_name);
                annotate_goal_record(rec, bg, unstable.contains(&key));
                let hint = quarantine_hint(&rec.result).is_some();
                (hint, rec.result.other_rows_unstable)
            })
            .collect()
    }

    /// Paths that differ only in case are different flows on some systems, but one entry covers both.
    #[test]
    fn an_entry_stays_until_every_flow_it_covers_is_stable() {
        let (upper, lower) = ("suite/A.yaml", "suite/a.yaml");
        let both = [upper, lower];
        let ready = (true, false);
        let held_back = (false, true);
        let not_yet = (false, false);
        assert_eq!(
            advice(&both, &[(upper, 4, true), (lower, 9, false)]),
            [held_back, not_yet]
        );
        assert_eq!(
            advice(&both, &[(upper, 4, true), (lower, 3, true)]),
            [held_back, not_yet]
        );
        // The other one did not run.
        assert_eq!(advice(&both, &[(upper, 4, true)]), [held_back]);
        assert_eq!(
            advice(&both, &[(upper, 4, true), (lower, 4, true)]),
            [ready, ready]
        );
        // A flow of another entry does not matter.
        let other = "suite/b.yaml";
        assert_eq!(
            advice(&[upper, other], &[(upper, 4, true), (other, 0, false)]),
            [ready, not_yet]
        );
    }
}
