//! Collects the steps of one run while it executes, and saves them as a trace bundle: `trace.json`,
//! one PNG per step, `trace.html`, and `network.json` if the run used the proxy of `deja net`.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;
use std::{fmt, io};

use deja_core::{
    ArtifactKind, RUN_TRACE_KIND, RUN_TRACE_SCHEMA_VERSION, RunTraceDocument, StepTraceError,
    StepTraceRecord, StepTraceStatus, TraceHierarchy, TraceNode,
};
use deja_flow::{FlowExecutionOutcome, RuntimeSecrets, StepTrace, StepTraceSink};
use tracing::debug;

use super::html::{is_png, load_images, render_html};
use super::load::MAX_INPUT_BYTES;
use super::{NETWORK_JSON, TRACE_HTML, TRACE_JSON, redact_document, shorten};
use crate::fs_safe::read_to_string_nofollow_bounded;
use crate::net_proxy::NetLog;
use crate::output::{
    CliRunReport, RedactionContext, outcome_wire_name, workspace_relative_display,
};
use crate::private_files::PrivateFiles;

/// Limits of one bundle, so that a flow with a long `repeat` cannot fill the memory or the disk.
#[derive(Debug, Clone, Copy)]
struct Limits {
    steps: usize,
    nodes: usize,
    /// Of all hierarchies in memory while the flow runs, by [`hierarchy_size`].
    hierarchy_bytes: usize,
    screenshot_bytes: usize,
    /// Of `trace.json`.
    json_bytes: usize,
}

const LIMITS: Limits = Limits {
    steps: 2_000,
    nodes: 200_000,
    hierarchy_bytes: 64 * 1024 * 1024,
    screenshot_bytes: 256 * 1024 * 1024,
    json_bytes: MAX_INPUT_BYTES as usize,
};
const MAX_CRASH_REPORT_BYTES: u64 = 8 * 1024 * 1024;
/// What is left of the texts, logs and errors if a trace is too large even without hierarchies.
const MAX_CUT_TEXT_CHARS: usize = 256;
const MAX_CUT_LINES: usize = 1_000;

/// The trace of one run, over all its attempts. Dropping it before [`Self::save`] deletes its files.
pub struct RunTrace {
    files: PrivateFiles,
    started: Instant,
    limits: Limits,
    state: Mutex<State>,
}

impl fmt::Debug for RunTrace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Not the steps: they are not redacted yet.
        f.debug_struct("RunTrace").finish_non_exhaustive()
    }
}

#[derive(Default)]
struct State {
    steps: Vec<RecordedStep>,
    /// Steps left out, per attempt.
    dropped: BTreeMap<u32, u64>,
    nodes: usize,
    hierarchy_bytes: usize,
    screenshot_bytes: usize,
    secrets: Vec<RuntimeSecrets>,
    logs: Vec<String>,
    crash_detail: Option<String>,
}

struct RecordedStep {
    step_index: usize,
    /// It is what made its attempt fail.
    is_failure: bool,
    record: StepTraceRecord,
    screenshot_bytes: usize,
    /// [`hierarchy_size`] of its hierarchy.
    hierarchy_bytes: usize,
}

impl RecordedStep {
    fn nodes(&self) -> usize {
        self.record.hierarchy.as_ref().map_or(0, |h| h.nodes.len())
    }
}

/// Approximate memory that `tree` uses.
fn hierarchy_size(tree: &TraceHierarchy) -> usize {
    let text = |text: &Option<String>| text.as_ref().map_or(0, String::len);
    tree.nodes
        .iter()
        .map(|node| {
            size_of::<TraceNode>()
                + node.element_type.len()
                + text(&node.id)
                + text(&node.label)
                + text(&node.value)
        })
        .sum()
}

impl State {
    /// Adds a finished step. If the hierarchies exceed their limits then, the oldest ones go, those of
    /// failed steps last.
    fn push(&mut self, mut step: RecordedStep, limits: &Limits) {
        step.hierarchy_bytes = step.record.hierarchy.as_ref().map_or(0, hierarchy_size);
        self.nodes += step.nodes();
        self.hierarchy_bytes += step.hierarchy_bytes;
        self.screenshot_bytes += step.screenshot_bytes;
        self.steps.push(step);
        for failed in [false, true] {
            for step in &mut self.steps {
                if self.nodes <= limits.nodes && self.hierarchy_bytes <= limits.hierarchy_bytes {
                    return;
                }
                if (step.record.status == StepTraceStatus::Failed) == failed {
                    self.nodes -= step.nodes();
                    self.hierarchy_bytes -= std::mem::take(&mut step.hierarchy_bytes);
                    step.record.hierarchy = None;
                }
            }
        }
    }
}

impl RunTrace {
    /// For the run whose report is saved at `report_rel_path`. `trace_root` comes from
    /// [`super::resolve_trace_root`].
    #[must_use]
    pub fn new(workspace_root: &Path, trace_root: &Path, report_rel_path: &str) -> Self {
        let name = Path::new(report_rel_path).file_stem().unwrap_or_default();
        Self {
            files: PrivateFiles::new(workspace_root, trace_root.to_path_buf(), name),
            started: Instant::now(),
            limits: LIMITS,
            state: Mutex::default(),
        }
    }

    /// The sink for one attempt, 1-based.
    #[must_use]
    pub fn attempt(self: &Arc<Self>, attempt: u32) -> Arc<AttemptTrace> {
        Arc::new(AttemptTrace {
            run: Arc::clone(self),
            attempt,
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Writes the bundle for the run that `report` describes and returns the path of `trace.html`. `requests`
    /// are those of the proxy, also from before this run.
    pub fn save(
        &self,
        report: &CliRunReport,
        workspace_root: &Path,
        redaction: &RedactionContext,
        requests: Option<&NetLog>,
    ) -> io::Result<String> {
        let mut state = std::mem::take(&mut *self.state());
        // Scripts can have learned secrets in one attempt that another attempt already showed.
        let redaction = RedactionContext {
            redactor: redaction.redactor.clone(),
            provider: state
                .secrets
                .iter()
                .fold(redaction.provider.clone(), |all, more| more.add_to(&all)),
        };
        state.steps.sort_by_key(|step| step.record.attempt);
        for (index, step) in (1..).zip(&mut state.steps) {
            step.record.index = index;
        }
        let failing_step = state
            .steps
            .iter()
            .find(|step| step.is_failure && !report.core.passed)
            .map(|step| step.record.index);
        let crash_report = report
            .core
            .artifacts
            .iter()
            .find(|artifact| artifact.kind == ArtifactKind::CrashReport)
            .and_then(|artifact| {
                let path = workspace_root.join(&artifact.path);
                read_to_string_nofollow_bounded(&path, MAX_CRASH_REPORT_BYTES).ok()
            })
            .or(state.crash_detail);
        let mut doc = RunTraceDocument {
            steps: state.steps.into_iter().map(|step| step.record).collect(),
            failing_step,
            dropped_steps: state.dropped.values().sum(),
            logs: state.logs,
            crash_report,
            ..document_for(report)
        };
        // These names were generated by `record` and are those of the files, so they stay.
        let screenshots: Vec<_> = doc.steps.iter().map(|s| s.screenshot.clone()).collect();
        redact_document(&mut doc, &redaction);
        for (step, name) in doc.steps.iter_mut().zip(screenshots) {
            step.screenshot = name;
        }

        let json = serialize_within(&mut doc, self.limits.json_bytes)?;
        self.files.create(TRACE_JSON, &json)?;
        let network = requests
            .map(|log| log.since(self.started, &redaction))
            .filter(|network| !network.events.is_empty());
        if let Some(network) = &network {
            self.files
                .create(NETWORK_JSON, &serde_json::to_vec(network)?)?;
        }
        let dir = self.files.dir();
        let images = load_images(&doc, dir, |_| true);
        let html = render_html(&doc, &images, network.as_ref());
        self.files.create(TRACE_HTML, html.as_bytes())?;
        self.files.keep();
        Ok(workspace_relative_display(
            workspace_root,
            &dir.join(TRACE_HTML),
        ))
    }
}

/// Serializes `doc`, which is redacted, into at most `max` bytes. If it is larger, it loses the
/// hierarchies of its oldest steps, those of failed steps last, and then most of its longer texts.
fn serialize_within(doc: &mut RunTraceDocument, max: usize) -> io::Result<Vec<u8>> {
    // Not indented, which would take the room of the hierarchies.
    let json = serde_json::to_vec(doc)?;
    let mut size = json.len();
    if size <= max {
        return Ok(json);
    }
    drop(json);
    let failing_step = doc.failing_step;
    let rank = |step: &StepTraceRecord| {
        if Some(step.index) == failing_step {
            2
        } else {
            u8::from(step.status == StepTraceStatus::Failed)
        }
    };
    let mut steps: Vec<_> = doc.steps.iter_mut().collect();
    steps.sort_by_key(|step| rank(step));
    for step in steps {
        if size <= max {
            break;
        }
        if let Some(hierarchy) = step.hierarchy.take() {
            size -= serde_json::to_vec(&hierarchy)?.len();
        }
    }
    if size > max {
        let crash_report = doc.crash_report.take();
        doc.map_text(|text| shorten(text, MAX_CUT_TEXT_CHARS));
        doc.crash_report = crash_report;
        // The last log lines are the closest to the end of the run.
        doc.logs
            .drain(..doc.logs.len().saturating_sub(MAX_CUT_LINES));
        doc.errors.truncate(MAX_CUT_LINES);
    }
    debug!(max, "shortened a trace that was too large");
    let json = serde_json::to_vec(doc)?;
    if json.len() > max {
        return Err(io::Error::other("the trace is too large"));
    }
    Ok(json)
}

/// A document with everything `report` knows about the run, and no steps.
pub(super) fn document_for(report: &CliRunReport) -> RunTraceDocument {
    let run = &report.core;
    RunTraceDocument {
        schema_version: RUN_TRACE_SCHEMA_VERSION,
        kind: RUN_TRACE_KIND.to_string(),
        goal: run.identity.goal.clone(),
        outcome: outcome_wire_name(run.outcome).to_string(),
        passed: run.passed,
        platform: Some(run.identity.platform.clone()),
        runtime: report.runtime.clone(),
        app_id: Some(run.identity.app_id.clone()),
        build_fingerprint: Some(run.identity.build_fingerprint.clone()),
        started_at: Some(run.started_at.clone()),
        duration_ms: run.duration_ms,
        failing_step: None,
        steps: Vec::new(),
        dropped_steps: 0,
        errors: run.errors.clone(),
        logs: Vec::new(),
        crash_report: None,
    }
}

/// Records the steps of one attempt.
#[derive(Debug)]
pub struct AttemptTrace {
    run: Arc<RunTrace>,
    attempt: u32,
}

impl AttemptTrace {
    /// Call when the attempt is over. `secrets` are those that its scripts came to know.
    pub fn finish(&self, outcome: &FlowExecutionOutcome, secrets: &RuntimeSecrets) {
        let mut state = self.run.state();
        state.secrets.push(secrets.clone());
        state.logs.extend(outcome.script_logs.iter().cloned());
        let Some(failed) = outcome.failed_step.as_ref().filter(|_| !outcome.passed) else {
            return;
        };
        if state.crash_detail.is_none() {
            state.crash_detail = failed.crash_signal.as_ref().and_then(|s| s.detail.clone());
        }
        let error = StepTraceError {
            message: failed.message.clone(),
            category: outcome.failure.as_ref().map(|failure| failure.category),
        };
        let recorded = state.steps.iter_mut().rfind(|step| {
            step.record.attempt == self.attempt
                && step.step_index == failed.step_index
                && step.record.status == StepTraceStatus::Failed
        });
        if let Some(step) = recorded {
            step.is_failure = true;
            step.record.error = Some(error);
            return;
        }
        // Not every failure belongs to a step that ran, such as a missing subflow or a timeout.
        let source = failed.source.clone().unwrap_or_default();
        let now = self.run.started.elapsed().as_millis() as u64;
        let step = RecordedStep {
            step_index: failed.step_index,
            is_failure: true,
            screenshot_bytes: 0,
            hierarchy_bytes: 0,
            record: StepTraceRecord {
                index: 0,
                attempt: self.attempt,
                command: failed.label.clone(),
                action: failed.command.clone(),
                status: StepTraceStatus::Failed,
                started_at_ms: now,
                duration_ms: 0,
                flow_file: source.flow_file,
                flow_line: source.flow_line,
                tap_point: None,
                screenshot: None,
                hierarchy: outcome
                    .last_hierarchy
                    .as_ref()
                    .map(deja_flow::summarize_hierarchy),
                error: Some(error),
            },
        };
        state.push(step, &self.run.limits);
    }
}

impl StepTraceSink for AttemptTrace {
    fn begin(&self) {
        let mut state = self.run.state();
        state.dropped.remove(&self.attempt);
        let steps = std::mem::take(&mut state.steps);
        let (stale, kept): (Vec<_>, Vec<_>) = steps
            .into_iter()
            .partition(|step| step.record.attempt == self.attempt);
        state.steps = kept;
        for step in stale {
            state.nodes -= step.nodes();
            state.hierarchy_bytes -= step.hierarchy_bytes;
            state.screenshot_bytes -= step.screenshot_bytes;
            if let Some(name) = step.record.screenshot {
                self.run.files.remove(&name);
            }
        }
    }

    fn is_full(&self) -> bool {
        self.run.state().steps.len() >= self.run.limits.steps
    }

    fn wants_screenshots(&self) -> bool {
        self.run.state().screenshot_bytes < self.run.limits.screenshot_bytes
    }

    fn record(&self, step: StepTrace) {
        let mut state = self.run.state();
        if state.steps.len() >= self.run.limits.steps {
            *state.dropped.entry(self.attempt).or_default() += 1;
            return;
        }
        let mut recorded = RecordedStep {
            step_index: step.step_index,
            is_failure: false,
            record: step.record,
            screenshot_bytes: 0,
            hierarchy_bytes: 0,
        };
        let record = &mut recorded.record;
        record.attempt = self.attempt;
        record.started_at_ms = step
            .started
            .saturating_duration_since(self.run.started)
            .as_millis() as u64;
        if let Some(png) = step.screenshot.filter(|png| {
            is_png(png) && state.screenshot_bytes + png.len() <= self.run.limits.screenshot_bytes
        }) {
            let number = state
                .steps
                .iter()
                .filter(|step| step.record.attempt == self.attempt)
                .count()
                + 1;
            let name = format!("attempt-{}-step-{number:04}.png", self.attempt);
            match self.run.files.create(&name, &png) {
                Ok(()) => {
                    recorded.screenshot_bytes = png.len();
                    recorded.record.screenshot = Some(name);
                }
                Err(err) => debug!(error = %err, "could not save the screenshot of a step"),
            }
        }
        state.push(recorded, &self.run.limits);
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use deja_core::{NetworkCassette, NetworkEventMode};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use super::super::load::{load, load_network};
    use super::super::test_support::{TempDir, document};
    use super::*;
    use crate::net_proxy::{NetMode, NetProxy, NetProxyOptions};

    const PNG: &[u8] = b"\x89PNG\r\n\x1a\n";

    fn step(step_index: usize) -> StepTrace {
        StepTrace {
            step_index,
            started: Instant::now(),
            record: document(2).steps.remove(0),
            screenshot: Some(PNG.to_vec()),
        }
    }

    fn files(dir: &Path) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn limits_apply_and_a_restarted_attempt_leaves_nothing() {
        let ws = TempDir::new();
        let root = ws.0.join("traces");
        let mut run = RunTrace::new(&ws.0, &root, "run-1.json");
        run.limits = Limits {
            steps: 4,
            nodes: 0,
            screenshot_bytes: PNG.len() * 3,
            ..LIMITS
        };
        let run = Arc::new(run);
        let (first, second) = (run.attempt(1), run.attempt(2));

        first.begin();
        first.record(step(0));
        second.begin();
        for index in 0..5 {
            second.record(step(index));
        }
        assert!(second.is_full() && !second.wants_screenshots());
        assert_eq!(run.state().dropped[&2], 2);
        let dir = root.join("run-1");
        assert_eq!(
            files(&dir),
            [
                "attempt-1-step-0001.png",
                "attempt-2-step-0001.png",
                "attempt-2-step-0002.png"
            ]
        );

        second.begin();
        assert!(!second.is_full() && second.wants_screenshots());
        assert!(run.state().dropped.is_empty());
        assert_eq!(files(&dir), ["attempt-1-step-0001.png"]);

        drop((first, second));
        drop(run);
        assert!(!dir.exists(), "an unsaved trace deletes its files");
    }

    #[test]
    fn anything_but_a_png_is_not_saved() {
        let ws = TempDir::new();
        let run = Arc::new(RunTrace::new(&ws.0, &ws.0.join("t"), "run.json"));
        let sink = run.attempt(1);
        sink.record(StepTrace {
            screenshot: Some(b"<html>".to_vec()),
            ..step(0)
        });
        assert!(!ws.0.join("t").exists());
    }

    fn full_hierarchy(label: &str) -> TraceHierarchy {
        let node = TraceNode {
            depth: 3,
            element_type: "StaticText".to_string(),
            id: None,
            label: Some(label.to_string()),
            value: None,
            frame: None,
            disabled: false,
            focused: false,
            selected: false,
        };
        TraceHierarchy {
            viewport_width: 390.0,
            viewport_height: 844.0,
            total_nodes: 500,
            truncated: false,
            nodes: vec![node; 500],
        }
    }

    #[test]
    fn hierarchies_stay_within_their_limits_while_the_flow_runs() {
        let ws = TempDir::new();
        let hierarchy = full_hierarchy(&"x".repeat(600));
        let size = hierarchy_size(&hierarchy);
        assert!(size > 500 * 600);
        let by_bytes = Limits {
            hierarchy_bytes: 3 * size,
            ..LIMITS
        };
        let by_nodes = Limits {
            nodes: 3 * 500,
            ..LIMITS
        };
        for limits in [by_bytes, by_nodes] {
            let mut run = RunTrace::new(&ws.0, &ws.0.join("t"), "run.json");
            run.limits = limits;
            let run = Arc::new(run);
            let sink = run.attempt(1);
            let kept = || -> Vec<usize> {
                let state = run.state();
                assert!(state.hierarchy_bytes <= limits.hierarchy_bytes);
                assert!(state.nodes <= limits.nodes);
                let with_tree = state.steps.iter().filter(|s| s.record.hierarchy.is_some());
                with_tree.map(|step| step.step_index).collect()
            };
            let record = |index: usize, status| {
                let mut step = step(index);
                step.screenshot = None;
                step.record.status = status;
                step.record.hierarchy = Some(hierarchy.clone());
                sink.record(step);
            };
            record(0, StepTraceStatus::Failed);
            for index in 1..6 {
                record(index, StepTraceStatus::Passed);
                kept();
            }
            assert_eq!(kept(), [0, 4, 5], "the oldest go first, a failed one stays");
            for index in 6..10 {
                record(index, StepTraceStatus::Failed);
            }
            assert_eq!(kept(), [7, 8, 9]);

            sink.begin();
            assert_eq!(kept(), [0; 0]);
            let state = run.state();
            assert_eq!((state.nodes, state.hierarchy_bytes), (0, 0));
        }
    }

    #[tokio::test]
    async fn requests_are_saved_next_to_the_steps() {
        let ws = TempDir::new();
        let run = Arc::new(RunTrace::new(&ws.0, &ws.0.join("t"), "run.json"));
        run.attempt(1).record(step(0));
        let redaction = RedactionContext::new(&ws.0, None, &[], &BTreeMap::new());
        let log = Arc::new(NetLog::new(false, redaction.clone()));
        run.save(&report(), &ws.0, &redaction, Some(&log)).unwrap();
        let dir = ws.0.join("t/run");
        assert!(!dir.join(NETWORK_JSON).exists(), "there were no requests");

        let run = Arc::new(RunTrace::new(&ws.0, &ws.0.join("t"), "other.json"));
        run.attempt(1).record(step(0));
        let proxy = NetProxy::start(NetProxyOptions {
            mode: NetMode::Replay(NetworkCassette::new(String::new(), Vec::new())),
            faults: Vec::new(),
            port: 0,
            redaction: redaction.clone(),
            ca: None,
            server_roots: Vec::new(),
            log: Some(Arc::clone(&log)),
        })
        .await
        .unwrap();
        let mut app = TcpStream::connect(("127.0.0.1", proxy.port()))
            .await
            .unwrap();
        app.write_all(b"GET http://shop.example/cart?token=abc HTTP/1.1\r\nHost: shop.example\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        app.read_to_end(&mut Vec::new()).await.unwrap();
        proxy.stop().await;
        run.save(&report(), &ws.0, &redaction, Some(&log)).unwrap();
        let dir = ws.0.join("t/other");
        let network = load_network(&dir).unwrap();
        assert_eq!(network.events.len(), 1);
        assert_eq!(
            network.events[0].url,
            "http://shop.example/cart?token=REDACTED"
        );
        assert_eq!(network.events[0].status, Some(502));
        let html = fs::read_to_string(dir.join(TRACE_HTML)).unwrap();
        assert!(html.contains("shop.example/cart"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = fs::metadata(dir.join(NETWORK_JSON)).unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        }
    }

    /// Only the run knows the secret, which starts before the place where a long URL is cut.
    #[tokio::test]
    async fn a_secret_at_the_end_of_a_shortened_url_leaves_nothing_behind() {
        let ws = TempDir::new();
        let secret = "zq7-run-only-secret-value-91";
        let known = RedactionContext::new(&ws.0, None, &[], &BTreeMap::new());
        let redaction = RedactionContext::new(&ws.0, None, &[secret.to_string()], &BTreeMap::new());
        let log = Arc::new(NetLog::new(false, known.clone()));
        let run = Arc::new(RunTrace::new(&ws.0, &ws.0.join("t"), "run.json"));
        run.attempt(1).record(step(0));
        let proxy = NetProxy::start(NetProxyOptions {
            mode: NetMode::Replay(NetworkCassette::new(String::new(), Vec::new())),
            faults: Vec::new(),
            port: 0,
            redaction: known,
            ca: None,
            server_roots: Vec::new(),
            log: Some(Arc::clone(&log)),
        })
        .await
        .unwrap();
        let start = "http://shop.example/";
        // Where the text is cut in the page, and where a URL is too long to be kept.
        for limit in [2_048, 8 * 1024] {
            for shown in [1, 4, secret.len() - 1] {
                let path = "a".repeat(limit - start.len() - shown);
                let request = format!(
                    "GET {start}{path}{secret} HTTP/1.1\r\nHost: shop.example\r\nConnection: close\r\n\r\n"
                );
                let mut app = TcpStream::connect(("127.0.0.1", proxy.port()))
                    .await
                    .unwrap();
                app.write_all(request.as_bytes()).await.unwrap();
                app.read_to_end(&mut Vec::new()).await.unwrap();
            }
        }
        proxy.stop().await;
        run.save(&report(), &ws.0, &redaction, Some(&log)).unwrap();
        let dir = ws.0.join("t/run");
        let events = load_network(&dir).unwrap().events;
        assert_eq!(events.len(), 6);
        for event in &events[..3] {
            let rest = event.url.strip_prefix(start).unwrap();
            let rest = rest.trim_start_matches('a').trim_end_matches('…');
            assert!("REDACTED".starts_with(rest), "{rest}");
        }
        assert!(events[3..].iter().all(|event| event.url.starts_with('[')));
        for file in [NETWORK_JSON, TRACE_HTML] {
            let text = fs::read_to_string(dir.join(file)).unwrap();
            assert!(!text.contains("zq7") && !text.contains("aaz"), "{file}");
        }
    }

    /// The shorter value is a part of the longer one or overlaps it, and each side knows only one of them.
    #[tokio::test]
    async fn overlapping_secrets_of_the_run_and_the_proxy_leave_nothing_behind() {
        let ws = TempDir::new();
        let context = |secret: &str| {
            RedactionContext::new(&ws.0, None, &[secret.to_string()], &BTreeMap::new())
        };
        let long = "kq1-wv2-xj3-zp4";
        // In the middle, at the start, past the end, and the other way around.
        for (name, run_secret, proxy_secret, path) in [
            ("middle", "wv2-xj3", long, long),
            ("start", "kq1-wv2", long, long),
            ("past", "zp4-yh5", long, "kq1-wv2-xj3-zp4-yh5"),
            ("proxy", long, "wv2-xj3", long),
        ] {
            let log = Arc::new(NetLog::new(false, context(proxy_secret)));
            let trace = Arc::new(RunTrace::new(
                &ws.0,
                &ws.0.join("t"),
                &format!("{name}.json"),
            ));
            trace.attempt(1).record(step(0));
            let url = format!("http://shop.example/{path}/cart?next={path}");
            drop(log.begin(Instant::now(), "GET", &url, NetworkEventMode::Replay));
            trace
                .save(&report(), &ws.0, &context(run_secret), Some(&log))
                .unwrap();
            let dir = ws.0.join("t").join(name);
            let event = load_network(&dir).unwrap().events.remove(0);
            assert_eq!(
                event.url, "http://shop.example/REDACTED/cart?next=REDACTED",
                "{name}"
            );
            for file in [NETWORK_JSON, TRACE_HTML] {
                let text = fs::read_to_string(dir.join(file)).unwrap();
                for part in ["kq1", "wv2", "xj3", "zp4", "yh5"] {
                    assert!(!text.contains(part), "{name}: {part} in {file}");
                }
            }
        }
    }

    fn report() -> CliRunReport {
        serde_json::from_value(serde_json::json!({
            "schemaVersion": 1, "identity": {
                "goal": "checkout", "appId": "dev.deja.shop", "platform": "ios",
                "buildFingerprint": "a".repeat(64), "flowSchemaVersion": "maestro/v1",
            },
            "command": "run", "goalKey": "checkout", "cacheStatus": "hit", "outcome": "failed",
            "passed": false, "startedAt": "2026-01-01T00:00:00Z", "endedAt": "", "durationMs": 1,
            "modelCallBasis": "", "repairCount": 0, "artifacts": [], "diffs": [], "errors": [],
        }))
        .unwrap()
    }

    #[test]
    fn a_huge_trace_can_be_opened_again() {
        let ws = TempDir::new();
        let run = Arc::new(RunTrace::new(&ws.0, &ws.0.join("t"), "run.json"));
        let sink = run.attempt(1);
        let label = "x".repeat(600);
        for index in 0..250 {
            let mut step = step(index);
            step.screenshot = None;
            step.record.hierarchy = Some(full_hierarchy(&label));
            if index == 0 {
                step.record.status = StepTraceStatus::Failed;
            }
            sink.record(step);
        }
        let redaction = RedactionContext::new(&ws.0, None, &[], &BTreeMap::new());
        run.save(&report(), &ws.0, &redaction, None).unwrap();

        let dir = ws.0.join("t/run");
        let size = fs::metadata(dir.join(TRACE_JSON)).unwrap().len();
        assert!(size <= MAX_INPUT_BYTES, "{size}");
        let steps = load(&dir, &ws.0).unwrap().doc.steps;
        assert_eq!(steps.len(), 250);
        let kept: Vec<_> = steps.iter().map(|step| step.hierarchy.is_some()).collect();
        assert!(kept[0], "the failed step is cut last");
        let first_kept = kept[1..].iter().position(|kept| *kept).unwrap();
        assert!(first_kept > 0);
        assert!(kept[1 + first_kept..].iter().all(|kept| *kept));
    }

    #[test]
    fn a_trace_without_hierarchies_is_cut_too() {
        let mut doc = document(50);
        for step in &mut doc.steps {
            step.command = "\u{1}".repeat(4_000);
        }
        doc.logs = (0..5_000).map(|line| format!("line {line}")).collect();
        let json = serialize_within(&mut doc, 150_000).unwrap();
        assert!(json.len() <= 150_000);
        let read: RunTraceDocument = serde_json::from_slice(&json).unwrap();
        assert_eq!((read.steps.len(), read.failing_step), (50, Some(50)));
        assert_eq!(read.logs.last().unwrap(), "line 4999");
        assert!(serialize_within(&mut doc, 100).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_linked_bundle_directory_is_refused() {
        let (ws, outside) = (TempDir::new(), TempDir::new());
        fs::create_dir(ws.0.join("t")).unwrap();
        std::os::unix::fs::symlink(&outside.0, ws.0.join("t/run")).unwrap();
        let run = Arc::new(RunTrace::new(&ws.0, &ws.0.join("t"), "run.json"));
        run.attempt(1).record(step(0));
        assert!(run.state().steps[0].screenshot_bytes == 0);
        assert!(files(&outside.0).is_empty());
    }
}
