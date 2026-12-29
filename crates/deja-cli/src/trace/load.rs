//! Reads what `deja trace` accepts: a trace bundle, the saved evidence of a failed run, or a run report.

use std::fs;
use std::path::{Path, PathBuf};

use deja_core::{
    ArtifactKind, FailureCategory, NetworkTimeline, RUN_TRACE_KIND, RUN_TRACE_SCHEMA_VERSION,
    RunTraceDocument, StepTraceError, StepTraceRecord, StepTraceStatus, WALK_RESULT_SCHEMA_VERSION,
};
use deja_flow::{UiHierarchy, summarize_hierarchy};
use serde_json::Value;

use super::bundle::document_for;
use super::html::{canonical_parent, is_safe_screenshot_path};
use super::{NETWORK_JSON, TRACE_HTML, TRACE_JSON};
use crate::fs_safe::{is_symlink_or_escapes, read_to_string_nofollow_bounded};
use crate::output::CliRunReport;

/// Every `trace.json` that is written must stay within this too.
pub(super) const MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;
/// For `network.json`.
pub(crate) const MAX_NETWORK_BYTES: u64 = 16 * 1024 * 1024;
const MAX_CRASH_REPORT_BYTES: u64 = 8 * 1024 * 1024;
const EVIDENCE_PREFIX: &str = "failure-attempt-";

/// A trace that is not redacted again yet.
#[derive(Debug)]
pub struct LoadedTrace {
    pub doc: RunTraceDocument,
    /// Canonical directory that the screenshot paths are relative to.
    pub dir: PathBuf,
    /// Where the HTML file goes by default, next to the input.
    pub default_out: PathBuf,
}

/// Loads `input`, an absolute path. Artifact paths in a report are relative to `workspace_root`.
pub fn load(input: &Path, workspace_root: &Path) -> Result<LoadedTrace, String> {
    let meta =
        fs::symlink_metadata(input).map_err(|err| format!("cannot read the input: {err}"))?;
    if meta.file_type().is_symlink() {
        return Err("the input is a symbolic link".to_string());
    }
    let canonical = fs::canonicalize(input).map_err(|err| err.to_string())?;
    if meta.is_dir() {
        return load_dir(&canonical);
    }

    let value = read_json(&canonical)?;
    let dir = canonical_parent(&canonical).map_err(|err| err.to_string())?;
    if value["kind"] == RUN_TRACE_KIND {
        return Ok(LoadedTrace {
            doc: parse_document(value)?,
            default_out: dir.join(TRACE_HTML),
            dir,
        });
    }
    let report = parse_report(value)?;
    let mut loaded = load_report(&report, workspace_root)?;
    let stem = canonical.file_stem().unwrap_or_default().to_string_lossy();
    loaded.default_out = dir.join(format!("{stem}.trace.html"));
    if loaded.dir.as_os_str().is_empty() {
        loaded.dir = dir;
    }
    Ok(loaded)
}

fn load_dir(dir: &Path) -> Result<LoadedTrace, String> {
    let default_out = dir.join(TRACE_HTML);
    let trace = dir.join(TRACE_JSON);
    let doc = if fs::symlink_metadata(&trace).is_ok() {
        parse_document(read_json(&trace)?)?
    } else {
        let attempts = read_evidence(dir)?;
        if attempts.is_empty() {
            return Err(format!(
                "the directory has neither a {TRACE_JSON} nor failure evidence"
            ));
        }
        // The report of the same run knows its goal and the steps before the failure.
        let name = dir.file_name().unwrap_or_default().to_string_lossy();
        let report = dir
            .parent()
            .filter(|parent| parent.ends_with("reports/failures"))
            .and_then(Path::parent)
            .and_then(|reports| read_json(&reports.join(format!("{name}.json"))).ok())
            .and_then(|value| parse_report(value).ok());
        synthesize(report.as_ref(), &name, attempts)
    };
    Ok(LoadedTrace {
        doc,
        dir: dir.to_path_buf(),
        default_out,
    })
}

/// The requests in the trace bundle `dir`. `None` if it has none that this version can read. They must be
/// redacted before use, like the trace.
#[must_use]
pub fn load_network(dir: &Path) -> Option<NetworkTimeline> {
    let text = read_to_string_nofollow_bounded(&dir.join(NETWORK_JSON), MAX_NETWORK_BYTES).ok()?;
    serde_json::from_str(&text)
        .ok()
        .filter(NetworkTimeline::is_supported)
}

/// `dir` of the result is empty if the report refers to no evidence.
pub(crate) fn load_report(
    report: &CliRunReport,
    workspace_root: &Path,
) -> Result<LoadedTrace, String> {
    // Existing directory of an artifact, without following a path out of the workspace.
    let directory = |kinds: &[ArtifactKind]| {
        report
            .core
            .artifacts
            .iter()
            .filter(|artifact| kinds.contains(&artifact.kind))
            .find_map(|artifact| {
                let path = workspace_root.join(&artifact.path);
                let is_safe = matches!(is_symlink_or_escapes(workspace_root, &path), Ok(false));
                canonical_parent(&path).ok().filter(|_| is_safe)
            })
    };
    if let Some(dir) = directory(&[ArtifactKind::Trace])
        && dir.join(TRACE_JSON).is_file()
    {
        return load_dir(&dir);
    }
    let dir = directory(&[
        ArtifactKind::FailureTrace,
        ArtifactKind::FailureHierarchy,
        ArtifactKind::FailureScreenshot,
    ]);
    let attempts = match dir {
        Some(ref dir) => read_evidence(dir)?,
        None => Vec::new(),
    };
    Ok(LoadedTrace {
        doc: synthesize(Some(report), "", attempts),
        dir: dir.unwrap_or_default(),
        default_out: PathBuf::new(),
    })
}

fn read_json(path: &Path) -> Result<Value, String> {
    let text = read_to_string_nofollow_bounded(path, MAX_INPUT_BYTES)
        .map_err(|err| format!("cannot read the input: {err}"))?;
    serde_json::from_str(&text).map_err(|err| format!("the input is not valid JSON: {err}"))
}

fn parse_document(value: Value) -> Result<RunTraceDocument, String> {
    let version = &value["schemaVersion"];
    if *version != RUN_TRACE_SCHEMA_VERSION {
        return Err(format!(
            "unsupported trace schemaVersion {version} (expected {RUN_TRACE_SCHEMA_VERSION})"
        ));
    }
    let mut doc: RunTraceDocument =
        serde_json::from_value(value).map_err(|err| format!("invalid trace: {err}"))?;
    for step in &mut doc.steps {
        step.screenshot = step
            .screenshot
            .take()
            .filter(|path| is_safe_screenshot_path(path));
    }
    Ok(doc)
}

fn parse_report(mut value: Value) -> Result<CliRunReport, String> {
    if let Some(goals) = value.get_mut("goals").and_then(Value::as_array_mut) {
        let [goal] = goals.as_mut_slice() else {
            return Err(format!(
                "this report has {} flows; use the `reportPath` of one of them",
                goals.len()
            ));
        };
        value = goal["report"].take();
        if value.is_null() {
            return Err("the flow of this report did not run".to_string());
        }
    }
    let report: CliRunReport = serde_json::from_value(value)
        .map_err(|err| format!("the input is neither a trace nor a run report: {err}"))?;
    if report.core.schema_version != WALK_RESULT_SCHEMA_VERSION {
        return Err(format!(
            "unsupported report schemaVersion {} (expected {WALK_RESULT_SCHEMA_VERSION})",
            report.core.schema_version
        ));
    }
    Ok(report)
}

/// The evidence files of one failed attempt.
#[derive(Debug, Default)]
struct AttemptEvidence {
    attempt: u32,
    /// `failure-attempt-<n>-trace.json`, or null.
    trace: Value,
    hierarchy: Option<UiHierarchy>,
    screenshot: Option<String>,
    crash_report: Option<String>,
}

fn read_evidence(dir: &Path) -> Result<Vec<AttemptEvidence>, String> {
    let mut numbers: Vec<u32> = fs::read_dir(dir)
        .map_err(|err| format!("cannot read the directory: {err}"))?
        .filter_map(|entry| {
            let name = entry.ok()?.file_name().into_string().ok()?;
            let rest = name.strip_prefix(EVIDENCE_PREFIX)?;
            let digits = rest.split(['-', '.']).next()?;
            digits.parse().ok()
        })
        .collect();
    numbers.sort_unstable();
    numbers.dedup();
    Ok(numbers
        .into_iter()
        .map(|attempt| {
            let name = |suffix: &str| format!("{EVIDENCE_PREFIX}{attempt}{suffix}");
            let json = |suffix: &str| read_json(&dir.join(name(suffix))).unwrap_or_default();
            let screenshot = name(".png");
            AttemptEvidence {
                attempt,
                trace: json("-trace.json"),
                hierarchy: serde_json::from_value(json("-hierarchy.json")["hierarchy"].take()).ok(),
                screenshot: dir.join(&screenshot).is_file().then_some(screenshot),
                crash_report: read_to_string_nofollow_bounded(
                    &dir.join(name("-crash.ips")),
                    MAX_CRASH_REPORT_BYTES,
                )
                .ok(),
            }
        })
        .collect())
}

/// Builds a trace from what a run without `--trace` leaves behind: step timings in the report, and one
/// screen per failed attempt.
fn synthesize(
    report: Option<&CliRunReport>,
    name: &str,
    attempts: Vec<AttemptEvidence>,
) -> RunTraceDocument {
    let mut doc = match report {
        Some(report) => document_for(report),
        None => RunTraceDocument {
            schema_version: RUN_TRACE_SCHEMA_VERSION,
            kind: RUN_TRACE_KIND.to_string(),
            goal: name.to_string(),
            outcome: "failed".to_string(),
            passed: false,
            platform: None,
            runtime: None,
            app_id: None,
            build_fingerprint: None,
            started_at: None,
            duration_ms: attempts.iter().filter_map(evidence_duration).sum(),
            failing_step: None,
            steps: Vec::new(),
            dropped_steps: 0,
            errors: Vec::new(),
            logs: Vec::new(),
            crash_report: None,
        },
    };

    let failed_step = report.and_then(|report| report.failed_step.as_ref());
    let mut clock = 0;
    for timing in report
        .and_then(|report| report.timing.as_ref())
        .into_iter()
        .flat_map(|timing| &timing.steps)
    {
        let is_failure = failed_step.is_some_and(|step| step.step_index == timing.step_index);
        doc.steps.push(StepTraceRecord {
            status: if is_failure {
                StepTraceStatus::Failed
            } else {
                StepTraceStatus::Passed
            },
            started_at_ms: clock,
            duration_ms: timing.duration_ms,
            ..bare_step(1, &timing.command)
        });
        clock += timing.duration_ms;
    }
    // The report describes attempt 1. Its failure may be in no step that ran, such as a missing subflow.
    if let Some(step) = failed_step {
        let label = report
            .and_then(|report| report.core.failure.as_ref())
            .and_then(|failure| failure.failing_step.clone());
        let record = failed_record(&mut doc.steps, 1, &step.command, clock);
        record.command = label.unwrap_or_else(|| step.command.clone());
        record.flow_file.clone_from(&step.flow_file);
        record.flow_line = step.flow_line;
        record.error = report.and_then(|report| {
            Some(StepTraceError {
                message: report.core.errors.first()?.clone(),
                category: report.core.failure.as_ref().map(|f| f.category),
            })
        });
    }

    for evidence in attempts {
        let trace = &evidence.trace;
        let text = |value: &Value| value.as_str().map(str::to_string);
        let action = text(&trace["command"]).unwrap_or_else(|| "flow".to_string());
        let known_steps = doc.steps.len();
        let record = failed_record(&mut doc.steps, evidence.attempt, &action, clock);
        if record.duration_ms == 0 && evidence.attempt > 1 || known_steps == 0 {
            // Only the length of the whole attempt is known.
            record.duration_ms = evidence_duration(&evidence).unwrap_or_default();
            clock += record.duration_ms;
        }
        let source = &trace["failedStep"];
        if let Some(file) = text(&source["flowFile"]) {
            record.flow_file = Some(file);
            record.flow_line = source["flowLine"].as_u64().and_then(|n| n.try_into().ok());
        }
        if let Some(message) = text(&trace["errorMessage"]) {
            let category = trace["failureCategory"].clone();
            record.error = Some(StepTraceError {
                message,
                category: serde_json::from_value::<FailureCategory>(category).ok(),
            });
        }
        record.screenshot = evidence.screenshot;
        record.hierarchy = evidence.hierarchy.as_ref().map(summarize_hierarchy);
        if doc.crash_report.is_none() {
            doc.crash_report = evidence.crash_report;
        }
    }
    for (index, step) in (1..).zip(&mut doc.steps) {
        step.index = index;
    }
    if !doc.passed {
        doc.failing_step = doc
            .steps
            .iter()
            .find(|step| step.status == StepTraceStatus::Failed)
            .map(|step| step.index);
    }
    doc
}

fn evidence_duration(evidence: &AttemptEvidence) -> Option<u64> {
    evidence.trace["durationMs"].as_u64()
}

/// The failed step of `attempt`, added at the end if it is not in `steps` yet.
fn failed_record<'a>(
    steps: &'a mut Vec<StepTraceRecord>,
    attempt: u32,
    action: &str,
    started_at_ms: u64,
) -> &'a mut StepTraceRecord {
    let is_failure =
        |step: &StepTraceRecord| step.attempt == attempt && step.status == StepTraceStatus::Failed;
    let at = steps.iter().position(is_failure).unwrap_or_else(|| {
        steps.push(StepTraceRecord {
            status: StepTraceStatus::Failed,
            started_at_ms,
            ..bare_step(attempt, action)
        });
        steps.len() - 1
    });
    &mut steps[at]
}

fn bare_step(attempt: u32, action: &str) -> StepTraceRecord {
    StepTraceRecord {
        index: 0,
        attempt,
        command: action.to_string(),
        action: action.to_string(),
        status: StepTraceStatus::Passed,
        started_at_ms: 0,
        duration_ms: 0,
        flow_file: None,
        flow_line: None,
        tap_point: None,
        screenshot: None,
        hierarchy: None,
        error: None,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::test_support::{TempDir, document};
    use super::*;

    #[test]
    fn failure_evidence_alone_becomes_one_step_per_attempt() {
        let dir = TempDir::new();
        let write = |name: &str, text: &str| fs::write(dir.0.join(name), text).unwrap();
        for attempt in [1, 2] {
            let trace = json!({
                "schemaVersion": 1, "attempt": attempt, "command": "tapOn", "durationMs": 40,
                "failedStep": {"stepIndex": 3, "command": "tapOn", "kind": "selector_not_found",
                    "flowFile": "flows/a.yaml", "flowLine": 7},
                "failureCategory": "selector", "errorMessage": "element not found",
            });
            write(
                &format!("failure-attempt-{attempt}-trace.json"),
                &trace.to_string(),
            );
        }
        let hierarchy = json!({"hierarchy": {"nodes": [
            {"index": 0, "elementType": "Button", "identifier": "buy",
             "frame": {"x": 1.0, "y": 2.0, "width": 3.0, "height": 4.0}}
        ]}});
        write("failure-attempt-1-hierarchy.json", &hierarchy.to_string());
        write("failure-attempt-1.png", "png");
        write("failure-attempt-1-crash.ips", "{\"app_name\":\"App\"}");

        let loaded = load(&dir.0, &dir.0).unwrap();
        let doc = loaded.doc;
        assert_eq!(loaded.default_out, dir.0.join(TRACE_HTML));
        assert_eq!((doc.passed, doc.duration_ms), (false, 80));
        assert_eq!(doc.failing_step, Some(1));
        assert_eq!(doc.steps.len(), 2);
        let first = &doc.steps[0];
        assert_eq!((first.attempt, first.duration_ms), (1, 40));
        assert_eq!(first.flow_file.as_deref(), Some("flows/a.yaml"));
        assert_eq!(first.flow_line, Some(7));
        assert_eq!(first.screenshot.as_deref(), Some("failure-attempt-1.png"));
        let nodes = &first.hierarchy.as_ref().unwrap().nodes;
        assert_eq!(nodes[0].id.as_deref(), Some("buy"));
        let error = first.error.as_ref().unwrap();
        assert_eq!(error.category, Some(FailureCategory::Selector));
        assert_eq!(doc.steps[1].attempt, 2);
        assert_eq!(doc.steps[1].started_at_ms, 40);
        assert!(doc.crash_report.unwrap().contains("app_name"));
    }

    #[test]
    fn invalid_inputs_are_refused() {
        let dir = TempDir::new();
        assert!(load(&dir.0, &dir.0).is_err(), "empty directory");
        assert!(load(&dir.0.join("missing"), &dir.0).is_err());
        let file = dir.0.join("trace.json");
        for text in [
            "{",
            "{}",
            "[]",
            r#"{"kind": "deja-trace", "schemaVersion": 2}"#,
            r#"{"kind": "deja-trace", "schemaVersion": 1}"#,
            r#"{"goals": []}"#,
        ] {
            fs::write(&file, text).unwrap();
            assert!(load(&file, &dir.0).is_err(), "{text}");
        }

        let mut doc = document(2);
        doc.steps[0].screenshot = Some("../secret.png".to_string());
        fs::write(&file, serde_json::to_string(&doc).unwrap()).unwrap();
        let loaded = load(&dir.0, &dir.0).unwrap();
        assert_eq!(loaded.doc.steps[0].screenshot, None);
        assert_eq!(loaded.doc.steps[1].screenshot.as_deref(), Some("2.png"));

        #[cfg(unix)]
        {
            let link = dir.0.join("link.json");
            std::os::unix::fs::symlink(&file, &link).unwrap();
            assert!(load(&link, &dir.0).is_err());
        }
    }
}
