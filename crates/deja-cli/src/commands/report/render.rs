//! Turns run reports into one HTML file that needs no network and no other file.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use deja_core::{ArtifactKind, RunArtifact, StepTraceRecord, StepTraceStatus};
use serde::Serialize;

use super::{Source, read_run_report};
use crate::output::{
    BatchGoalResult, CliBatchRunReport, CliRunReport, RedactionContext, failure_category_wire,
    format_batch_status_summary_line, format_cli_summary_line, healed_note, outcome_wire_name,
    quarantine_hint,
};
use crate::page::{compose, fill, script_json};
use crate::trace::html::{EmbeddedPng, embed_png};
use crate::trace::load::load_report;
use crate::trace::shorten;

const DATA_SLOT: &str = "__DEJA_REPORT_DATA__";
const IMAGES_SLOT: &str = "__DEJA_REPORT_IMAGES__";

const MAX_NAME_CHARS: usize = 500;
const MAX_MESSAGE_CHARS: usize = 4 * 1024;
const MAX_MESSAGES: usize = 20;
/// Per flow. The step that failed the run and the last ones are kept: cleanup steps can follow the failure.
const MAX_STEPS: usize = 300;
/// Per flow.
const MAX_FINDINGS: usize = 100;

/// The page, without data.
#[must_use]
pub fn report_page() -> &'static str {
    static PAGE: LazyLock<String> = LazyLock::new(|| compose(include_str!("report.html")));
    &PAGE
}

/// A finished page, and what is in it.
#[derive(Debug)]
pub struct Rendered {
    pub html: String,
    pub flows: usize,
    pub embedded_images: usize,
    /// Images that did not fit.
    pub omitted_images: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Status {
    // In the order in which flows get room for their images.
    Failed,
    Flaky,
    Passed,
    Skipped,
}

impl Status {
    fn of(outcome: &str, passed: bool) -> Self {
        match outcome {
            "flaky" => Self::Flaky,
            "skipped" | "cancelled" => Self::Skipped,
            _ if passed => Self::Passed,
            _ => Self::Failed,
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Page {
    title: String,
    outcome: String,
    status: Status,
    duration_ms: u64,
    counts: Counts,
    /// Names and values.
    about: Vec<(&'static str, String)>,
    errors: Vec<String>,
    omitted_images: usize,
    flows: Vec<Flow>,
}

#[derive(Debug, Default, Serialize)]
struct Counts {
    total: usize,
    passed: usize,
    flaky: usize,
    failed: usize,
    skipped: usize,
}

impl Counts {
    fn of(flows: &[Flow]) -> Self {
        let count = |status| flows.iter().filter(|flow| flow.status == status).count();
        Self {
            total: flows.len(),
            passed: count(Status::Passed),
            flaky: count(Status::Flaky),
            failed: count(Status::Failed),
            skipped: count(Status::Skipped),
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Flow {
    goal: String,
    status: Status,
    outcome: String,
    duration_ms: u64,
    device: Option<String>,
    category: Option<&'static str>,
    errors: Vec<String>,
    failures: Vec<FailedStep>,
    attempts: Vec<Attempt>,
    steps: Vec<Step>,
    dropped_steps: u64,
    audit: Option<Audit>,
    images: Vec<Image>,
    visible: Vec<String>,
    notes: Vec<String>,
    /// Paths of the files with more.
    evidence: Vec<String>,
    summary: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Attempt {
    attempt: u8,
    passed: bool,
    duration_ms: u64,
    category: Option<&'static str>,
    step: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Step {
    index: u32,
    command: String,
    status: StepTraceStatus,
    started_at_ms: u64,
    duration_ms: u64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct FailedStep {
    attempt: u32,
    command: String,
    /// `file:line`
    place: Option<String>,
    category: Option<&'static str>,
    message: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Audit {
    error_count: usize,
    warning_count: usize,
    findings: Vec<Finding>,
    notes: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Finding {
    severity: &'static str,
    rule_id: String,
    step: Option<usize>,
    element: String,
    summary: String,
    remediation: String,
}

#[derive(Debug, Serialize)]
struct Image {
    attempt: u32,
    kind: ImageKind,
    /// In the images of the page. A generated one, since a file name can hold a secret.
    key: String,
    /// Relative to the root of the report.
    #[serde(skip)]
    path: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
enum ImageKind {
    Screenshot,
    /// The screen that `assertScreenshot` compared.
    Current,
    Diff,
}

/// Everything that goes into a page passes through here.
struct Cleaner<'a>(&'a RedactionContext);

impl Cleaner<'_> {
    /// Redacts first: a secret that was cut in half would no longer be recognized.
    fn text(&self, text: &str, max: usize) -> String {
        shorten(&self.0.redact_str(text), max)
    }

    fn name(&self, text: &str) -> String {
        self.text(text, MAX_NAME_CHARS)
    }

    fn messages<'t>(&self, texts: impl IntoIterator<Item = &'t String>) -> Vec<String> {
        let texts = texts.into_iter().take(MAX_MESSAGES);
        texts
            .map(|text| self.text(text, MAX_MESSAGE_CHARS))
            .collect()
    }
}

/// Renders `source`. The paths in it are relative to `root`, which is canonical. All images together take
/// at most `max_image_bytes` as text, those of failed flows first.
#[must_use]
pub fn render(
    source: &Source,
    root: &Path,
    redaction: &RedactionContext,
    title: Option<&str>,
    max_image_bytes: usize,
) -> Rendered {
    match source {
        Source::Batch(report) => render_batch(report, root, redaction, title, max_image_bytes),
        Source::Run(report) => {
            let page = run_page(report, root, &Cleaner(redaction), title);
            with_images(page, root, max_image_bytes)
        }
    }
}

/// Like [`render`], for the report of a batch.
pub(super) fn render_batch(
    report: &CliBatchRunReport,
    root: &Path,
    redaction: &RedactionContext,
    title: Option<&str>,
    max_image_bytes: usize,
) -> Rendered {
    let page = batch_page(report, root, &Cleaner(redaction), title);
    with_images(page, root, max_image_bytes)
}

fn page_title(title: Option<&str>, clean: &Cleaner<'_>) -> String {
    clean.name(title.unwrap_or("Déjà test report"))
}

fn batch_page(
    report: &CliBatchRunReport,
    root: &Path,
    clean: &Cleaner<'_>,
    title: Option<&str>,
) -> Page {
    let title = page_title(title, clean);
    let flows: Vec<Flow> = report
        .goals
        .iter()
        .map(|entry| batch_flow(entry, &report.build_fingerprint, root, clean))
        .collect();
    let mut about = about(clean, &report.platform, &report.app_id);
    about.push(("Build", build(clean, &report.build_fingerprint)));
    if let Some(suite) = &report.suite {
        about.push(("Suite", clean.name(&suite.path)));
        if let Some(shard) = &suite.shard {
            about.push(("Shard", clean.name(shard)));
        }
    }
    if !report.devices.is_empty() {
        about.push(("Devices", clean.name(&report.devices.join(", "))));
    }
    // They are not among the flows.
    if let Some(count) = report
        .counts
        .skipped_by_selection
        .filter(|count| *count > 0)
    {
        about.push(("Not affected", count.to_string()));
    }
    if let Some(count) = report.counts.quarantined {
        let text = format!("{count} failed or flaky, not counted in the result");
        about.push(("Quarantined", text));
    }
    about.push(("Started", clean.name(&report.started_at)));
    Page {
        title,
        outcome: clean.name(&report.outcome),
        status: Status::of(&report.outcome, report.passed),
        duration_ms: report.duration_ms,
        counts: Counts::of(&flows),
        about,
        errors: clean.messages(&report.errors),
        omitted_images: 0,
        flows,
    }
}

fn run_page(report: &CliRunReport, root: &Path, clean: &Cleaner<'_>, title: Option<&str>) -> Page {
    let title = page_title(title, clean);
    let flow = run_flow(report, root, clean);
    let run = &report.core;
    let mut about = about(clean, &run.identity.platform, &run.identity.app_id);
    about.push(("Build", build(clean, &run.identity.build_fingerprint)));
    if let Some(runtime) = &report.runtime {
        about.push(("Runtime", clean.name(runtime)));
    }
    about.push(("Started", clean.name(&run.started_at)));
    Page {
        title,
        outcome: flow.outcome.clone(),
        status: flow.status,
        duration_ms: run.duration_ms,
        counts: Counts::of(std::slice::from_ref(&flow)),
        about,
        errors: Vec::new(),
        omitted_images: 0,
        flows: vec![flow],
    }
}

fn with_images(mut page: Page, root: &Path, max_image_bytes: usize) -> Rendered {
    let (images, omitted) = load_images(&mut page.flows, root, max_image_bytes);
    page.omitted_images = omitted;
    finish(&page, &images)
}

/// The page of a run that stopped before it had results.
#[must_use]
pub fn render_error(message: &str, redaction: &RedactionContext) -> String {
    let clean = Cleaner(redaction);
    let page = Page {
        title: "Déjà test report".to_string(),
        outcome: "error".to_string(),
        status: Status::Failed,
        duration_ms: 0,
        counts: Counts::default(),
        about: Vec::new(),
        errors: vec![clean.text(message, MAX_MESSAGE_CHARS)],
        omitted_images: 0,
        flows: Vec::new(),
    };
    finish(&page, &BTreeMap::new()).html
}

fn finish(page: &Page, images: &BTreeMap<String, String>) -> Rendered {
    let slots = [
        (DATA_SLOT, script_json(page)),
        (IMAGES_SLOT, script_json(images)),
    ];
    Rendered {
        html: fill(report_page(), &slots),
        flows: page.flows.len(),
        embedded_images: images.len(),
        omitted_images: page.omitted_images,
    }
}

fn about(clean: &Cleaner<'_>, platform: &str, app_id: &str) -> Vec<(&'static str, String)> {
    vec![
        ("Platform", clean.name(platform)),
        ("App", clean.name(app_id)),
    ]
}

fn build(clean: &Cleaner<'_>, fingerprint: &str) -> String {
    clean.name(fingerprint).chars().take(12).collect()
}

fn batch_flow(entry: &BatchGoalResult, build: &str, root: &Path, clean: &Cleaner<'_>) -> Flow {
    // A report without the runs in it still says where they are.
    let loaded = match (&entry.report, &entry.report_path) {
        (None, Some(path)) => read_run_report(root, path).ok(),
        _ => None,
    };
    let mut flow = match entry.report.as_ref().or(loaded.as_ref()) {
        Some(report) => run_flow(report, root, clean),
        None => Flow {
            goal: String::new(),
            status: Status::Failed,
            outcome: String::new(),
            duration_ms: 0,
            device: None,
            category: None,
            errors: Vec::new(),
            failures: Vec::new(),
            attempts: Vec::new(),
            steps: Vec::new(),
            dropped_steps: 0,
            audit: None,
            images: Vec::new(),
            visible: Vec::new(),
            notes: Vec::new(),
            evidence: Vec::new(),
            summary: format_batch_status_summary_line(
                &entry.goal,
                "error",
                "error",
                build,
                clean.0,
            ),
        },
    };
    flow.goal = clean.name(&entry.goal);
    flow.status = Status::of(&entry.outcome, entry.passed);
    flow.outcome = clean.name(&entry.outcome);
    if entry.quarantined {
        flow.outcome.push_str(" (quarantined)");
    }
    flow.duration_ms = entry.duration_ms;
    flow.device = entry.device.as_deref().map(|device| clean.name(device));
    if !entry.errors.is_empty() {
        flow.errors = clean.messages(&entry.errors);
    }
    flow.notes
        .extend(healed_note(entry).map(|note| clean.text(&note, MAX_MESSAGE_CHARS)));
    let retry_skipped = entry.retry_skipped.clone();
    flow.notes.extend(
        [quarantine_hint(entry), retry_skipped]
            .into_iter()
            .flatten()
            .map(|note| clean.text(&note, MAX_MESSAGE_CHARS)),
    );
    if let Some(path) = &entry.report_path {
        flow.evidence.insert(0, clean.name(path));
    }
    flow
}

fn run_flow(report: &CliRunReport, root: &Path, clean: &Cleaner<'_>) -> Flow {
    let run = &report.core;
    let outcome = outcome_wire_name(run.outcome);
    let KnownSteps {
        mut steps,
        failing_step,
        mut dropped_steps,
    } = steps_of(report, root);
    let place = |step: &StepTraceRecord| {
        let file = step.flow_file.as_deref()?;
        let line = step.flow_line.map_or(String::new(), |n| format!(":{n}"));
        Some(clean.name(&format!("{file}{line}")))
    };
    let is_failing = |step: &StepTraceRecord| Some(step.index) == failing_step;
    // From all steps, and the one that failed the run first.
    let failures = steps
        .iter()
        .filter(|step| is_failing(step))
        .chain(
            steps
                .iter()
                .filter(|step| step.status == StepTraceStatus::Failed && !is_failing(step)),
        )
        .take(MAX_MESSAGES)
        .map(|step| FailedStep {
            attempt: step.attempt,
            command: clean.name(&step.command),
            place: place(step),
            category: step
                .error
                .as_ref()
                .and_then(|error| error.category)
                .map(failure_category_wire),
            message: step
                .error
                .as_ref()
                // The first error of the run is shown above already.
                .filter(|error| run.errors.first() != Some(&error.message))
                .map(|error| clean.text(&error.message, MAX_MESSAGE_CHARS)),
        })
        .collect();
    dropped_steps += trim_steps(&mut steps, failing_step);
    Flow {
        goal: clean.name(&run.identity.goal),
        status: Status::of(outcome, run.passed),
        outcome: outcome.to_string(),
        duration_ms: run.duration_ms,
        device: None,
        category: run
            .failure
            .as_ref()
            .map(|failure| failure_category_wire(failure.category)),
        errors: clean.messages(&run.errors),
        failures,
        attempts: run
            .attempts
            .iter()
            .flatten()
            .map(|attempt| {
                let failure = attempt.failure.as_ref();
                Attempt {
                    attempt: attempt.attempt,
                    passed: attempt.passed,
                    duration_ms: attempt.duration_ms,
                    category: failure.map(|failure| failure_category_wire(failure.category)),
                    step: failure
                        .and_then(|failure| failure.failing_step.as_deref())
                        .map(|step| clean.name(step)),
                }
            })
            .collect(),
        steps: steps
            .iter()
            .map(|step| Step {
                index: step.index,
                command: clean.name(&step.command),
                status: step.status,
                started_at_ms: step.started_at_ms,
                duration_ms: step.duration_ms,
            })
            .collect(),
        dropped_steps,
        audit: report.audit.as_ref().map(|audit| Audit {
            error_count: audit.error_count,
            warning_count: audit.warning_count,
            findings: audit
                .findings
                .iter()
                .take(MAX_FINDINGS)
                .map(|finding| Finding {
                    severity: finding.severity.as_str(),
                    rule_id: clean.name(&finding.rule_id),
                    step: finding.step_index,
                    element: clean.name(&finding.element_key),
                    summary: clean.name(&finding.summary),
                    remediation: clean.name(&finding.remediation),
                })
                .collect(),
            notes: clean.messages(&audit.notes),
        }),
        images: run.artifacts.iter().filter_map(image).collect(),
        visible: report
            .visible_context
            .iter()
            .flat_map(|context| context.items())
            .map(|item| clean.name(item))
            .collect(),
        notes: Vec::new(),
        evidence: run
            .artifacts
            .iter()
            .filter(|artifact| artifact.attempt.is_some() || artifact.kind == ArtifactKind::Trace)
            .map(|artifact| clean.name(&artifact.path))
            .collect(),
        summary: format_cli_summary_line(report, clean.0),
    }
}

/// The steps of a run as far as they are known.
#[derive(Default)]
struct KnownSteps {
    steps: Vec<StepTraceRecord>,
    /// [`StepTraceRecord::index`] of the step that failed the run.
    failing_step: Option<u32>,
    /// How many are missing.
    dropped_steps: u64,
}

/// Leaves at most [`MAX_STEPS`], and returns how many it removed.
fn trim_steps(steps: &mut Vec<StepTraceRecord>, failing_step: Option<u32>) -> u64 {
    let extra = steps.len().saturating_sub(MAX_STEPS);
    let failing = steps[..extra]
        .iter()
        .position(|step| Some(step.index) == failing_step);
    // Room for that step is made at the start of the others.
    let kept = failing.map(|at| steps[at].clone());
    steps.drain(..extra + usize::from(kept.is_some()));
    if let Some(step) = kept {
        steps.insert(0, step);
    }
    extra as u64
}

/// A trace knows more than a report.
fn steps_of(report: &CliRunReport, root: &Path) -> KnownSteps {
    let loaded = load_report(report, root).or_else(|_| {
        // Its evidence cannot be used. The report itself still has the times.
        let mut report = report.clone();
        report.core.artifacts.clear();
        load_report(&report, root)
    });
    let Ok(loaded) = loaded else {
        return KnownSteps::default();
    };
    KnownSteps {
        steps: loaded.doc.steps,
        failing_step: loaded.doc.failing_step,
        dropped_steps: loaded.doc.dropped_steps,
    }
}

/// A picture among the evidence of a failed attempt.
fn image(artifact: &RunArtifact) -> Option<Image> {
    let attempt = artifact.attempt.filter(|_| !artifact.unavailable)?;
    let kind = match artifact.kind {
        ArtifactKind::Diff => ImageKind::Diff,
        ArtifactKind::FailureScreenshot if artifact.path.ends_with("-current.png") => {
            ImageKind::Current
        }
        ArtifactKind::FailureScreenshot => ImageKind::Screenshot,
        _ => return None,
    };
    Some(Image {
        attempt,
        kind,
        key: String::new(),
        path: PathBuf::from(&artifact.path),
    })
}

/// Reads the images of all flows, and returns them by their keys, with the number of those that did not
/// fit. Files that are missing, unsafe or no PNG are left out.
fn load_images(
    flows: &mut [Flow],
    root: &Path,
    max_bytes: usize,
) -> (BTreeMap<String, String>, usize) {
    let mut left = max_bytes;
    let mut omitted = 0;
    let mut sources = BTreeMap::new();
    let mut by_status: Vec<&mut Flow> = flows.iter_mut().collect();
    by_status.sort_by_key(|flow| flow.status);
    let images = by_status.into_iter().flat_map(|flow| &mut flow.images);
    for (number, image) in (1..).zip(images) {
        image.key = format!("image-{number}");
        match embed_png(root, &image.path, &mut left) {
            EmbeddedPng::Uri(uri) => {
                sources.insert(image.key.clone(), uri);
            }
            EmbeddedPng::TooLarge => omitted += 1,
            EmbeddedPng::Unusable => {}
        }
    }
    (sources, omitted)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::page::test_support::{assert_self_contained, embedded};

    #[test]
    fn the_report_is_self_contained_and_never_parses_markup() {
        assert_self_contained(report_page());
    }

    #[test]
    fn a_long_cleanup_does_not_hide_the_step_that_failed() {
        let steps = |count: u32| -> Vec<StepTraceRecord> {
            (1..=count)
                .map(|index| {
                    serde_json::from_value(serde_json::json!({
                        "index": index, "attempt": 1, "command": "back", "action": "back",
                        "status": "passed", "startedAtMs": index, "durationMs": 1,
                    }))
                    .unwrap()
                })
                .collect()
        };
        let trimmed = |count, failing| {
            let mut steps = steps(count);
            let dropped = trim_steps(&mut steps, failing);
            let ends = [steps[0].index, steps[1].index, steps[steps.len() - 1].index];
            (ends, steps.len(), dropped)
        };
        assert_eq!(trimmed(300, Some(2)), ([1, 2, 300], 300, 0));
        assert_eq!(trimmed(350, Some(2)), ([2, 52, 350], 300, 50));
        assert_eq!(trimmed(350, Some(51)), ([51, 52, 350], 300, 50));
        assert_eq!(trimmed(350, None), ([51, 52, 350], 300, 50));
    }

    #[test]
    fn text_is_redacted_before_it_is_cut_and_cannot_leave_its_element() {
        let secret = "s3cret-".repeat(8);
        let env = BTreeMap::new();
        let redaction = RedactionContext::new(
            Path::new("/work"),
            None,
            std::slice::from_ref(&secret),
            &env,
        );
        let message = format!("{}{secret}</script><b>", "x".repeat(MAX_MESSAGE_CHARS - 20));
        let html = render_error(&message, &redaction);
        assert!(!html.contains("s3cret"));
        let empty = render_error("", &redaction);
        let html = render_error("</script><b>__DEJA_REPORT_IMAGES__", &redaction);
        assert_eq!(
            html.matches("</script").count(),
            empty.matches("</script").count()
        );
        let data = embedded(&html, "deja-report-data");
        assert_eq!(data["errors"][0], "</script><b>__DEJA_REPORT_IMAGES__");
        assert_eq!(embedded(&html, "deja-report-images"), serde_json::json!({}));
    }
}
