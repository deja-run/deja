//! The JSON API of `deja serve`. Every answer goes through the project's redaction as a whole, right
//! before it is sent.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use deja_core::audit::p95;
use deja_core::{NetworkTimeline, RunTraceDocument, UiTransitionGraph, format_fix_markdown};
use deja_explore::{diagnose_failure, load_failure};
use deja_flow::redact_junit_with_redactors;
use deja_store::{
    RunEventFilter, RunEventStatus, SqliteStoreOptions, SqliteWalkStore, StoreError, StoredRunEvent,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::files::{DejaDir, Junit, Refusal, is_junit_path};
use super::http::Response;
use crate::commands::stats::{goal_stats, median, rate};
use crate::config::LoadedConfig;
use crate::output::RedactionContext;
use crate::trace::html::step_snippets;
use crate::trace::load::MAX_NETWORK_BYTES;
use crate::trace::{NETWORK_JSON, TRACE_JSON, load, redact_document, redact_network};

const API_SCHEMA_VERSION: u32 = 1;
const SECS_PER_DAY: i64 = 86_400;
const DEFAULT_DAYS: u32 = 30;
const MAX_DAYS: u32 = 36_500;
const DEFAULT_PAGE: u32 = 50;
const MAX_PAGE: u32 = 200;
const MAX_LISTED_FAILURES: usize = 10;
const MAX_FLAKY_GOALS: usize = 10;
const MAX_SHOT_SETS: usize = 50;
const MAX_JUNIT_REPORTS: usize = 50;
/// How many run reports, newest first, are searched for JUnit files.
const MAX_SEARCHED_REPORTS: usize = 500;

/// Relative to `.deja/`.
const REPORTS: &str = "reports";
const TRACES: &str = "reports/traces";
const FAILURES: &str = "reports/failures";
/// Where screenshot sets are, directly or one directory below. The first is the default of `deja shots`.
const SHOTS: [&str; 2] = ["shots", "reports/shots"];

const SHOTS_JSON: &str = "shots.json";

type Query = [(String, String)];

struct ApiError {
    status: u16,
    code: &'static str,
    message: String,
}

impl ApiError {
    fn new(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }
}

impl From<StoreError> for ApiError {
    fn from(err: StoreError) -> Self {
        Self::new(500, err.code(), err.to_string())
    }
}

impl From<Refusal> for ApiError {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Invalid => Self::new(400, "INVALID_PATH", "this is not a plain relative path"),
            Refusal::Forbidden => Self::new(403, "FORBIDDEN", "this file is not served"),
            Refusal::NotFound => Self::new(404, "NOT_FOUND", "there is no such file"),
        }
    }
}

pub(super) struct Api {
    config: LoadedConfig,
    redaction: RedactionContext,
    files: DejaDir,
}

impl Api {
    pub(super) fn new(config: LoadedConfig, redaction: RedactionContext) -> Self {
        Self {
            files: DejaDir::new(&config.workspace_root),
            config,
            redaction,
        }
    }

    /// `path` is decoded.
    pub(super) fn answer(&self, path: &str, query: &Query) -> Response {
        let route = path.strip_prefix("/api/").unwrap_or_default();
        let result = match route.split_once('/') {
            Some(("artifacts", file)) => match self.files.read_png(file) {
                Ok(bytes) => return Response::png(bytes),
                Err(refusal) => Err(refusal.into()),
            },
            Some(("traces", id)) => self.trace(id),
            Some(("junit", id)) => self.junit(id),
            Some(_) => Err(unknown_route()),
            None => match route {
                "overview" => self.overview(query),
                "runs" => self.runs(query),
                "graph" => self.graph(),
                "traces" => self.traces(query),
                "shots" => Ok(self.shots()),
                "junit" => Ok(self.junit_reports()),
                _ => Err(unknown_route()),
            },
        };
        match result {
            Ok(mut value) => {
                value["schemaVersion"] = json!(API_SCHEMA_VERSION);
                Response::json(200, &self.redaction.redact_json(&value))
            }
            Err(err) => Response::error(
                err.status,
                err.code,
                &self.redaction.redact_str(&err.message),
            ),
        }
    }

    /// SQLite opens files by path, so the path is checked before and after.
    fn store(&self) -> Result<SqliteWalkStore, ApiError> {
        let check = || {
            self.files.check_store().map_err(|_| {
                let message = "the local store in .deja/memory is, or is behind, a symbolic link";
                ApiError::new(403, "STORE_REFUSED", message)
            })
        };
        check()?;
        let options = SqliteStoreOptions::new(&self.config.workspace_root);
        let store = SqliteWalkStore::open_readonly(options)?;
        check()?;
        Ok(store)
    }

    /// Runs of the configured app in the last `days`, oldest first.
    fn events(
        &self,
        store: &SqliteWalkStore,
        days: u32,
    ) -> Result<Vec<StoredRunEvent>, StoreError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs() as i64);
        store.list_run_events(&RunEventFilter {
            app_id: &self.config.app_id,
            platform: &self.config.platform,
            adapter: self.config.adapter.as_deref(),
            browser: self.config.browser.as_deref(),
            goal: None,
            since_unix_secs: Some(now - i64::from(days) * SECS_PER_DAY),
        })
    }

    /// Redacted here already: a secret has to go before texts are combined or normalized.
    fn load_graph(&self, store: &SqliteWalkStore) -> Result<UiTransitionGraph, StoreError> {
        let graph = store.load_graph(&self.config.app_id, &self.config.platform, None)?;
        Ok(graph.redacted(&|text| self.redaction.redact_str(text)))
    }

    /// Whether a file name can be sent as it is. One that redaction would change could not be asked for
    /// afterwards, so such files are left out.
    fn is_public(&self, name: &str) -> bool {
        self.redaction.redact_str(name) == name
    }

    fn overview(&self, query: &Query) -> Result<Value, ApiError> {
        let days = number(query, "days", DEFAULT_DAYS, 1, MAX_DAYS)?;
        let store = self.store()?;
        let events = self.events(&store, days)?;
        let graph = self.load_graph(&store)?;
        let walks = store.list_walks()?;

        let mut goals = goal_stats(&events);
        goals.retain(|goal| goal.flaky + goal.failed > 0);
        goals.sort_by(|a, b| {
            let by_rate = b.flake_rate.total_cmp(&a.flake_rate);
            by_rate.then_with(|| (b.flaky, b.failed).cmp(&(a.flaky, a.failed)))
        });
        goals.truncate(MAX_FLAKY_GOALS);
        for goal in &mut goals {
            goal.goal_key = self.redaction.redact_goal_key(&goal.goal);
        }

        let failures: Vec<Value> = newest_runs(&events)
            .into_iter()
            .filter(|row| row.run.event.status == RunEventStatus::Failed)
            .take(MAX_LISTED_FAILURES)
            .map(|row| self.run_json(&row))
            .collect();

        let mut by_day: BTreeMap<&str, Vec<&StoredRunEvent>> = BTreeMap::new();
        for run in &events {
            let day = run.event.created_at.get(..10).unwrap_or_default();
            by_day.entry(day).or_default().push(run);
        }
        let trend: Vec<Value> = by_day
            .into_iter()
            .map(|(day, runs)| {
                let mut summary = summarize(&runs);
                summary["date"] = json!(day);
                summary
            })
            .collect();

        Ok(json!({
            "appId": self.config.app_id,
            "platform": self.config.platform,
            "days": days,
            "walks": walks.len(),
            "runs": summarize(&events.iter().collect::<Vec<_>>()),
            "trend": trend,
            "flakyGoals": goals,
            "recentFailures": failures,
            "graph": {
                "screens": graph.nodes.len(),
                "actions": graph.edges.len(),
                "unexplored": unexplored(&graph),
            },
        }))
    }

    fn run_json(&self, row: &RunRow<'_>) -> Value {
        let RunRow { run, previous } = *row;
        let event = &run.event;
        let change = previous.filter(|previous| *previous > 0).map(|previous| {
            let change = (event.duration_ms as f64 / previous as f64 - 1.0) * 100.0;
            (change * 10.0).round() / 10.0
        });
        let steps: Vec<Value> = event
            .failed_steps
            .iter()
            .map(|step| {
                json!({
                    "attempt": step.attempt,
                    "failureCategory": step.failure_category,
                    "flowFile": step.flow_file,
                    "flowLine": step.flow_line,
                    "stepIndex": step.step_index,
                    "command": step.command,
                    "durationMs": step.duration_ms,
                })
            })
            .collect();
        json!({
            "goal": run.goal,
            "goalKey": self.redaction.redact_goal_key(&run.goal),
            "status": event.status.as_str(),
            "flaky": event.status == RunEventStatus::Flaky,
            "failureCategory": event.failure_category,
            "runtime": event.runtime,
            "createdAt": event.created_at,
            "durationMs": event.duration_ms,
            "previousDurationMs": previous,
            "durationChangePct": change,
            "failedSteps": steps,
        })
    }

    fn runs(&self, query: &Query) -> Result<Value, ApiError> {
        let days = number(query, "days", DEFAULT_DAYS, 1, MAX_DAYS)?;
        let status = param(query, "status").filter(|status| !status.is_empty());
        if status.is_some_and(|status| !matches!(status, "passed" | "flaky" | "failed")) {
            return Err(bad_query("`status` must be passed, flaky or failed"));
        }
        let events = self.events(&self.store()?, days)?;
        let mut rows = newest_runs(&events);
        rows.retain(|row| status.is_none_or(|status| row.run.event.status.as_str() == status));
        // Only the rows of this page are redacted and made into JSON.
        page(query, "runs", rows, |row| self.run_json(&row))
    }

    fn graph(&self) -> Result<Value, ApiError> {
        let graph = self.load_graph(&self.store()?)?;
        let frontier: Vec<Value> = graph
            .nodes
            .iter()
            .map(|node| {
                json!({
                    "screenFingerprint": node.screen_fingerprint,
                    "elements": graph.frontier_candidates(&node.screen_fingerprint),
                })
            })
            .collect();
        Ok(json!({
            "graph": graph,
            "mermaid": graph.to_mermaid(),
            "frontier": frontier,
        }))
    }

    /// One entry per run, newest first. A run can have a trace, evidence of its failure, or both.
    fn traces(&self, query: &Query) -> Result<Value, ApiError> {
        struct Entry {
            id: String,
            modified: SystemTime,
            has_trace: bool,
            has_failure: bool,
        }
        let mut entries: BTreeMap<String, Entry> = BTreeMap::new();
        for (parent, is_trace) in [(TRACES, true), (FAILURES, false)] {
            for (id, modified) in self.files.directories(parent) {
                if !self.is_public(&id) {
                    continue;
                }
                let entry = entries.entry(id.clone()).or_insert(Entry {
                    id,
                    modified,
                    has_trace: false,
                    has_failure: false,
                });
                entry.modified = entry.modified.max(modified);
                entry.has_trace |= is_trace;
                entry.has_failure |= !is_trace;
            }
        }
        let mut entries: Vec<Entry> = entries.into_values().collect();
        entries.sort_by(|a, b| (b.modified, &b.id).cmp(&(a.modified, &a.id)));
        // Only the entries of this page are read.
        page(query, "traces", entries, |entry| {
            let head = self.trace_head(&entry.id, entry.has_trace);
            let modified = entry.modified.duration_since(UNIX_EPOCH);
            json!({
                "id": entry.id,
                "hasTrace": entry.has_trace,
                "hasFailure": entry.has_failure,
                "modifiedUnixMs": modified.map_or(0, |time| time.as_millis() as u64),
                "goal": head.as_ref().map(|head| &head.goal),
                "outcome": head.as_ref().map(|head| &head.outcome),
                "passed": head.as_ref().map(|head| head.passed),
                "durationMs": head.as_ref().map(|head| head.duration_ms),
            })
        })
    }

    /// `None` if the files cannot be read.
    fn trace_head(&self, id: &str, has_trace: bool) -> Option<TraceHead> {
        if has_trace {
            let head = self.files.read_json(&format!("{TRACES}/{id}/{TRACE_JSON}"));
            if head.is_some() {
                return head;
            }
        }
        let doc = self.load_trace(FAILURES, id).ok()?;
        Some(TraceHead {
            goal: doc.goal,
            outcome: doc.outcome,
            passed: doc.passed,
            duration_ms: doc.duration_ms,
        })
    }

    fn load_trace(&self, parent: &str, id: &str) -> Result<RunTraceDocument, ApiError> {
        let load = |dir: &Path| load::load(dir, &self.config.workspace_root);
        match self.files.with_dir(&format!("{parent}/{id}"), load)? {
            Ok(trace) => Ok(trace.doc),
            Err(err) => Err(ApiError::new(500, "INVALID_TRACE", err)),
        }
    }

    fn trace(&self, id: &str) -> Result<Value, ApiError> {
        // The id is one directory name.
        if id.contains('/') {
            return Err(Refusal::Invalid.into());
        }
        let mut problem = None;
        let mut loaded = None;
        for parent in [TRACES, FAILURES] {
            match self.load_trace(parent, id) {
                Ok(doc) => {
                    loaded = Some((parent, doc));
                    break;
                }
                // Anything says more than that one of the two does not exist.
                Err(err) if problem.is_none() || err.status != 404 => problem = Some(err),
                Err(_) => {}
            }
        }
        let Some((parent, mut doc)) = loaded else {
            return Err(problem.unwrap_or_else(|| Refusal::NotFound.into()));
        };
        for step in &mut doc.steps {
            step.screenshot = step.screenshot.take().filter(|name| self.is_public(name));
        }
        redact_document(&mut doc, &self.redaction);
        let mut network: Option<NetworkTimeline> = self
            .files
            .read_json_within(&format!("{parent}/{id}/{NETWORK_JSON}"), MAX_NETWORK_BYTES)
            .filter(NetworkTimeline::is_supported);
        if let Some(network) = &mut network {
            redact_network(network, &self.redaction);
        }

        let root = &self.config.workspace_root;
        let failure = self.files.with_dir(&format!("{FAILURES}/{id}"), |dir| {
            load_failure(root, Some(dir)).ok()
        });
        let packet = failure.ok().flatten().map(|bundle| {
            let redact = |value: &Value| self.redaction.redact_json(value);
            diagnose_failure(root, &bundle, &redact)
        });
        Ok(json!({
            "id": id,
            "artifactBase": format!("{parent}/{id}"),
            // The evidence of a failure alone does not say what it ran on.
            "snippets": step_snippets(&doc, doc.platform.as_deref().or(Some(&self.config.platform))),
            "network": network,
            "trace": doc,
            "fixMarkdown": packet.as_ref().map(format_fix_markdown),
            "fixPacket": packet,
        }))
    }

    /// Whether a run report is of the configured app, platform, adapter and browser, like everything else that
    /// is shown. Reports are redacted, so the config is compared in the same form.
    fn is_configured_target(&self, target: &ReportTarget) -> bool {
        let is_same = |recorded: &Option<String>, configured: Option<&str>| {
            let recorded = recorded.as_deref();
            recorded == configured
                || recorded
                    == configured
                        .map(|text| self.redaction.redact_str(text))
                        .as_deref()
        };
        is_same(&target.app_id, Some(&self.config.app_id))
            && is_same(&target.platform, Some(&self.config.platform))
            && is_same(&target.adapter, self.config.adapter.as_deref())
            && is_same(&target.browser, self.config.browser.as_deref())
    }

    /// The JUnit file that the run report `id` recorded, also if the report is of another target.
    fn recorded_junit(&self, id: &str) -> Option<JunitReport> {
        let relative = format!("{REPORTS}/{id}.json");
        let head: ReportHead = self.files.read_json(&relative)?;
        let target = head.identity.as_ref().map(|identity| &identity.target);
        let is_ours = self.is_configured_target(target.unwrap_or(&head.target));
        let artifact = head
            .artifacts
            .iter()
            .find(|artifact| artifact.kind == "junit")?;
        Some(JunitReport {
            id: id.to_string(),
            is_ours,
            reported: self.files.modified(&relative)?,
            path: artifact.path.clone(),
            sha256: artifact.sha256.clone(),
            unavailable: artifact.unavailable,
            head,
        })
    }

    /// Whether the JUnit file of `report` can be served.
    fn is_servable(&self, report: &JunitReport) -> bool {
        // The path of an unavailable file was redacted or changed for display, and can be the one of
        // another file.
        report.is_ours
            && !report.unavailable
            && is_junit_path(&report.path)
            && self.is_public(&report.path)
    }

    /// What the newest `limit` run reports of all targets recorded, newest first.
    fn recorded_junits(&self, limit: usize) -> Vec<JunitReport> {
        let mut reports: Vec<(SystemTime, String)> = self
            .files
            .regular_files(REPORTS)
            .into_iter()
            .filter_map(|(name, modified)| {
                let id = name.strip_suffix(".json")?;
                // Copies of other reports.
                let is_copy = matches!(id, "latest" | "batch-latest");
                (!is_copy).then(|| (modified, id.to_string()))
            })
            .collect();
        reports.sort_unstable_by(|a, b| b.cmp(a));
        reports
            .iter()
            .take(limit)
            .filter_map(|(_, id)| self.recorded_junit(id))
            .collect()
    }

    /// The JUnit files that can be shown, last written first. Runs overwrite them, so each file is listed
    /// once, with the run that wrote its present contents. A file that a run of another target wrote is not
    /// listed. A command that fails early replaces the file without a run report. Then nobody knows which
    /// run the file is from, and it gets no goal and the outcome `unknown`.
    fn junit_reports(&self) -> Value {
        let recorded = self.recorded_junits(MAX_SEARCHED_REPORTS);
        // By path, the newest report of each.
        let mut newest: HashMap<&str, &JunitReport> = HashMap::new();
        for report in &recorded {
            if self.is_servable(report) && self.is_public(&report.id) {
                newest.entry(&report.path).or_insert(report);
            }
        }
        let mut files: Vec<(SystemTime, &JunitReport)> = newest
            .into_values()
            .filter_map(|report| Some((self.files.junit_modified(&report.path)?, report)))
            .collect();
        files.sort_unstable_by(|a, b| (b.0, &a.1.path).cmp(&(a.0, &b.1.path)));
        // Lazy: no XML is read after the last file that is shown.
        let listed: Vec<Value> = files
            .iter()
            .filter_map(|(_, newest)| {
                let junit = self.files.read_junit(&newest.path).ok()?;
                let owner = junit_owner(&recorded, &newest.path, &junit);
                if owner.is_some_and(|owner| !owner.is_ours) {
                    return None;
                }
                let owner = owner.filter(|owner| self.is_public(&owner.id));
                let head = owner.map(|report| &report.head);
                let modified = junit.modified.duration_since(UNIX_EPOCH);
                Some(json!({
                    "id": owner.unwrap_or(newest).id,
                    "path": newest.path,
                    "isCurrent": owner.is_some(),
                    "outcome": head.map_or("unknown", |head| head.outcome.as_str()),
                    "passed": head.map(|head| head.passed),
                    "goal": head.and_then(|head| head.identity.as_ref()).map(|identity| &identity.goal),
                    "modifiedUnixMs": modified.map_or(0, |time| time.as_millis() as u64),
                }))
            })
            .take(MAX_JUNIT_REPORTS)
            .collect();
        json!({ "reports": listed })
    }

    /// The JUnit file of the run report `id`, unless a run of another target wrote its present contents. A
    /// client can only name a report, never a path. The XML is sent inside JSON, so that no browser takes it
    /// for a document.
    fn junit(&self, id: &str) -> Result<Value, ApiError> {
        if id.contains('/') {
            return Err(Refusal::Invalid.into());
        }
        let report = self
            .recorded_junit(id)
            .filter(|report| self.is_servable(report))
            .ok_or(Refusal::NotFound)?;
        let junit = self.files.read_junit(&report.path)?;
        let is_current = report.has_digest_of(&junit) || {
            // All of them, since `id` can be older than the reports that the list is made from.
            let recorded = self.recorded_junits(usize::MAX);
            let owner = junit_owner(&recorded, &report.path, &junit);
            if owner.is_some_and(|owner| !owner.is_ours) {
                return Err(Refusal::NotFound.into());
            }
            owner.is_some_and(|owner| owner.id == id)
        };
        // With the current config, and also for text that is escaped as XML. The file can be from another
        // program, so this also checks the fields that a report of Déjà has numbers and fixed words in.
        let redaction = &self.redaction;
        let xml = redact_junit_with_redactors(&junit.xml, &redaction.redactor, &redaction.provider);
        Ok(json!({"id": id, "path": report.path, "isCurrent": is_current, "xml": xml}))
    }

    /// The results of `deja shots`, newest first.
    fn shots(&self) -> Value {
        let mut dirs = Vec::new();
        for root in SHOTS {
            dirs.push(root.to_string());
            let children = self.files.directories(root);
            dirs.extend(
                children
                    .into_iter()
                    .map(|(name, _)| format!("{root}/{name}")),
            );
        }
        let mut candidates: Vec<(SystemTime, String)> = dirs
            .into_iter()
            .filter(|dir| self.is_public(dir))
            .filter_map(|dir| {
                // Of the report, since the time of a directory changes with anything put into it.
                let modified = self.files.modified(&format!("{dir}/{SHOTS_JSON}"))?;
                Some((modified, dir))
            })
            .collect();
        candidates.sort_unstable_by(|a, b| b.cmp(a));
        // Lazy: nothing is read after the last set that is shown.
        let sets: Vec<Value> = candidates
            .iter()
            .filter_map(|(_, dir)| {
                let report = self.files.read_json(&format!("{dir}/{SHOTS_JSON}"))?;
                self.shot_set(dir, &report)
            })
            .take(MAX_SHOT_SETS)
            .collect();
        json!({ "sets": sets })
    }

    fn shot_set(&self, dir: &str, report: &Value) -> Option<Value> {
        if report["kind"] != "deja-shots" {
            return None;
        }
        let shots: Vec<Value> = report["shots"]
            .as_array()?
            .iter()
            .map(|shot| {
                let images: Vec<Value> = shot["images"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|image| {
                        // Only data, so it is checked again when the file is asked for.
                        let artifact = image["path"].as_str()?.strip_prefix(".deja/")?;
                        self.is_public(artifact).then(|| {
                            json!({
                                "theme": image["theme"],
                                "artifact": artifact,
                                "baseline": image["baseline"],
                            })
                        })
                    })
                    .collect();
                json!({
                    "flow": shot["flow"],
                    "name": shot["name"],
                    "lightVsDark": shot["lightVsDark"],
                    "images": images,
                })
            })
            .collect();
        Some(json!({
            "id": dir,
            "passed": report["passed"],
            "runtime": report["runtime"],
            "shots": shots,
        }))
    }
}

/// The few fields of a `trace.json` that the list needs.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TraceHead {
    goal: String,
    outcome: String,
    passed: bool,
    duration_ms: u64,
}

/// A run report and the JUnit file that it recorded.
struct JunitReport {
    id: String,
    /// Whether it is of the configured target.
    is_ours: bool,
    /// When the report was written.
    reported: SystemTime,
    path: String,
    sha256: Option<String>,
    unavailable: bool,
    head: ReportHead,
}

impl JunitReport {
    fn has_digest_of(&self, junit: &Junit) -> bool {
        self.sha256.as_ref() == Some(&junit.sha256)
    }

    /// Whether this report of an older version, which recorded no digest, can be of the run that wrote
    /// `junit` to `path`. A run writes its report after the JUnit file.
    fn may_have_written(&self, path: &str, junit: &Junit) -> bool {
        let names_target = |target: &ReportTarget| target.app_id.is_some();
        let has_target = self.head.identity.as_ref().map_or_else(
            || names_target(&self.head.target),
            |identity| names_target(&identity.target),
        );
        self.sha256.is_none()
            && !self.unavailable
            && has_target
            && self.path == path
            && junit.modified <= self.reported
            && junit.passed() == self.head.passed
    }
}

/// The report of the run that wrote the present contents of the JUnit file at `path`. `reports` are of all
/// targets, newest first. A digest is proof, so reports without one only count if no digest fits.
fn junit_owner<'a>(
    reports: &'a [JunitReport],
    path: &str,
    junit: &Junit,
) -> Option<&'a JunitReport> {
    let ours = |report: &&JunitReport| report.is_ours && report.path == path;
    let with_digest = || reports.iter().filter(|report| report.has_digest_of(junit));
    with_digest()
        .find(ours)
        // At any path, since the same file can have another name in the report of another target.
        .or_else(|| with_digest().find(|report| !report.is_ours))
        .or_else(|| reports.iter().find(|r| r.may_have_written(path, junit)))
}

/// The few fields of a run or batch report that the list of JUnit files needs.
#[derive(Debug, Deserialize)]
struct ReportHead {
    /// Batch reports have none, and their target at the top.
    identity: Option<ReportIdentity>,
    #[serde(flatten)]
    target: ReportTarget,
    outcome: String,
    passed: bool,
    #[serde(default)]
    artifacts: Vec<ReportArtifact>,
}

#[derive(Debug, Deserialize)]
struct ReportIdentity {
    goal: String,
    #[serde(flatten)]
    target: ReportTarget,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReportTarget {
    app_id: Option<String>,
    platform: Option<String>,
    adapter: Option<String>,
    browser: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ReportArtifact {
    kind: String,
    path: String,
    sha256: Option<String>,
    #[serde(default)]
    unavailable: bool,
}

/// A run, and how long the passed run of the same goal before it took. Only set for a passed run.
#[derive(Clone, Copy)]
struct RunRow<'a> {
    run: &'a StoredRunEvent,
    previous: Option<u64>,
}

/// `events` are oldest first, the rows newest first.
fn newest_runs(events: &[StoredRunEvent]) -> Vec<RunRow<'_>> {
    let mut last_passed: HashMap<&str, u64> = HashMap::new();
    let mut rows: Vec<RunRow<'_>> = events
        .iter()
        .map(|run| {
            let passed = run.event.status == RunEventStatus::Passed;
            let previous = passed
                .then(|| last_passed.insert(&run.goal_key, run.event.duration_ms))
                .flatten();
            RunRow { run, previous }
        })
        .collect();
    rows.reverse();
    rows
}

fn unknown_route() -> ApiError {
    ApiError::new(404, "NOT_FOUND", "there is no such page")
}

fn bad_query(message: impl Into<String>) -> ApiError {
    ApiError::new(400, "INVALID_QUERY", message)
}

fn param<'a>(query: &'a Query, name: &str) -> Option<&'a str> {
    let (_, value) = query.iter().find(|(key, _)| key == name)?;
    Some(value)
}

fn number(query: &Query, name: &str, default: u32, min: u32, max: u32) -> Result<u32, ApiError> {
    let Some(raw) = param(query, name) else {
        return Ok(default);
    };
    raw.parse()
        .ok()
        .filter(|value| (min..=max).contains(value))
        .ok_or_else(|| bad_query(format!("`{name}` must be a number from {min} to {max}")))
}

/// The part of `items` that `limit` and `offset` select, under the key `name`.
fn page<T>(
    query: &Query,
    name: &str,
    items: Vec<T>,
    show: impl FnMut(T) -> Value,
) -> Result<Value, ApiError> {
    let limit = number(query, "limit", DEFAULT_PAGE, 1, MAX_PAGE)?;
    let offset = number(query, "offset", 0, 0, u32::MAX)?;
    let total = items.len();
    let shown: Vec<Value> = items
        .into_iter()
        .skip(offset as usize)
        .take(limit as usize)
        .map(show)
        .collect();
    let mut value = json!({"total": total, "limit": limit, "offset": offset});
    value[name] = json!(shown);
    Ok(value)
}

/// Counts, rates and durations as in `deja stats`. Rates and durations are null without runs.
fn summarize(runs: &[&StoredRunEvent]) -> Value {
    let count = |status| runs.iter().filter(|run| run.event.status == status).count();
    let (passed, flaky) = (count(RunEventStatus::Passed), count(RunEventStatus::Flaky));
    let mut durations: Vec<u64> = runs.iter().map(|run| run.event.duration_ms).collect();
    durations.sort_unstable();
    let has_runs = !runs.is_empty();
    json!({
        "total": runs.len(),
        "passed": passed,
        "flaky": flaky,
        "failed": count(RunEventStatus::Failed),
        "passRate": has_runs.then(|| rate(passed, runs.len())),
        "flakeRate": has_runs.then(|| rate(flaky, runs.len())),
        "p50DurationMs": has_runs.then(|| median(&durations)),
        "p95DurationMs": p95(&durations),
    })
}

/// How many elements no action has used yet, over all screens.
fn unexplored(graph: &UiTransitionGraph) -> usize {
    let nodes = graph.nodes.iter();
    nodes
        .map(|node| graph.frontier_candidates(&node.screen_fingerprint).len())
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_rows_of_the_page_are_rendered() {
        let query = [("limit", "2"), ("offset", "3")].map(|(k, v)| (k.to_string(), v.to_string()));
        let mut rendered = Vec::new();
        let value = page(&query, "rows", (0..100).collect(), |row: u32| {
            rendered.push(row);
            json!(row)
        });
        assert_eq!(rendered, [3, 4]);
        let expected = json!({"total": 100, "limit": 2, "offset": 3, "rows": [3, 4]});
        assert_eq!(value.ok(), Some(expected));
    }
}
