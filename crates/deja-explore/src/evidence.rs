//! Reads the evidence of a failed run (`.deja/reports/failures/`) and turns it into a [`FixPacket`].

use std::fs;
use std::io::{ErrorKind, Read as _};
use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;

use deja_core::{FailureCategory, FixInput, FixPacket, build_fix_packet};
use deja_flow::{UiHierarchy, VisibleContext};
use serde::Deserialize;
use serde_json::Value;
use thiserror::Error;

use crate::screen::{candidate_elements, landmarks};

/// Where runs save their evidence.
pub const FAILURES_DIR: &str = ".deja/reports/failures";

const REPORTS_DIR: &str = ".deja/reports";
const TRACE_SUFFIX: &str = "-trace.json";
const MAX_EVIDENCE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_FLOW_BYTES: u64 = 1024 * 1024;
const MAX_CRASH_FRAMES: usize = 3;

#[derive(Debug, Error)]
pub enum EvidenceError {
    #[error("no failure evidence found in {FAILURES_DIR}; run a failing flow first")]
    NoFailure,

    #[error("no failure evidence found at {0}")]
    NotFound(String),

    #[error("cannot read {path}: {detail}")]
    Unreadable { path: String, detail: String },
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Trace {
    failed_step: Option<FailedStep>,
    command: Option<String>,
    failure_category: Option<FailureCategory>,
    error_code: Option<String>,
    error_message: Option<String>,
    visible_context: Option<VisibleContext>,
    report_path: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct FailedStep {
    step_index: usize,
    command: String,
    flow_file: Option<String>,
    flow_line: Option<u32>,
}

/// The evidence of one failed attempt.
#[derive(Debug)]
pub struct FailureBundle {
    trace: Trace,
    hierarchy: Option<UiHierarchy>,
    crash: Option<CrashReport>,
    goal: Option<String>,
    flow_path: Option<String>,
    /// The trace, relative to the workspace if it is in there.
    pub trace_path: String,
}

fn read_text(path: &Path, max_bytes: u64) -> Result<String, String> {
    let is_file = fs::symlink_metadata(path)
        .map_err(|err| err.kind().to_string())?
        .is_file();
    if !is_file {
        return Err("it is not a regular file".to_string());
    }
    let mut text = String::new();
    fs::File::open(path)
        .and_then(|file| file.take(max_bytes + 1).read_to_string(&mut text))
        .map_err(|err| err.kind().to_string())?;
    if text.len() as u64 > max_bytes {
        return Err("it is too large".to_string());
    }
    Ok(text)
}

/// Failure traces directly in `dir`, with the attempt number and the time they were written.
fn traces_in(dir: &Path) -> Vec<(SystemTime, u32, PathBuf)> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let attempt = name
                .strip_prefix("failure-attempt-")?
                .strip_suffix(TRACE_SUFFIX)?
                .parse()
                .ok()?;
            // Not followed if it is a symbolic link.
            let meta = entry.metadata().ok().filter(|meta| meta.is_file())?;
            let written = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
            Some((written, attempt, entry.path()))
        })
        .collect()
}

fn latest_trace(workspace_root: &Path) -> Option<PathBuf> {
    let runs = fs::read_dir(workspace_root.join(FAILURES_DIR)).ok()?;
    runs.flatten()
        .filter(|run| run.file_type().is_ok_and(|kind| kind.is_dir()))
        .flat_map(|run| traces_in(&run.path()))
        .max()
        .map(|(_, _, path)| path)
}

/// The report that a trace names. The trace is only data, so this has to be the report of the same run,
/// inside the directory for reports.
fn recorded_report(root: &Path, trace_path: &Path, recorded: &str) -> Option<PathBuf> {
    let run = trace_path.parent()?.file_name()?.to_str()?;
    let relative = Path::new(recorded);
    let is_plain = relative
        .components()
        .all(|part| matches!(part, Component::Normal(_)));
    if !is_plain
        || !relative.starts_with(REPORTS_DIR)
        || relative.extension()? != "json"
        || relative.file_stem()? != run
    {
        return None;
    }
    let path = root.join(relative);
    let dir = fs::canonicalize(path.parent()?).ok()?;
    dir.starts_with(root.join(REPORTS_DIR)).then_some(path)
}

/// Loads the last failed attempt of a run directory, one given trace, or, with `None`, the latest
/// failure in the workspace.
pub fn load_failure(
    workspace_root: &Path,
    path: Option<&Path>,
) -> Result<FailureBundle, EvidenceError> {
    let root = fs::canonicalize(workspace_root).map_err(|err| EvidenceError::Unreadable {
        path: ".".to_string(),
        detail: err.kind().to_string(),
    })?;
    let display = |path: &Path| {
        let relative = path
            .strip_prefix(workspace_root)
            .or_else(|_| path.strip_prefix(&root));
        // Do not reveal where the workspace, or anything else, is.
        match relative {
            Ok(relative) => relative.to_string_lossy().replace('\\', "/"),
            Err(_) => path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned(),
        }
    };
    let trace_path = match path {
        None => latest_trace(&root).ok_or(EvidenceError::NoFailure)?,
        Some(path) if path.is_dir() => traces_in(path)
            .into_iter()
            .max_by_key(|(_, attempt, _)| *attempt)
            .map(|(_, _, path)| path)
            .ok_or_else(|| EvidenceError::NotFound(display(path)))?,
        Some(path) => path.to_path_buf(),
    };
    let unreadable = |detail: String| EvidenceError::Unreadable {
        path: display(&trace_path),
        detail,
    };
    let text = read_text(&trace_path, MAX_EVIDENCE_BYTES).map_err(|detail| {
        if detail == ErrorKind::NotFound.to_string() {
            EvidenceError::NotFound(display(&trace_path))
        } else {
            unreadable(detail)
        }
    })?;
    let value: Value =
        serde_json::from_str(&text).map_err(|_| unreadable("it is not JSON".to_string()))?;
    if value.get("schemaVersion").and_then(Value::as_u64) != Some(1)
        || value.get("failedStep").is_none()
    {
        return Err(unreadable("it is not a failure trace".to_string()));
    }
    let trace: Trace = serde_json::from_value(value)
        .map_err(|_| unreadable("it is not a failure trace".to_string()))?;

    // Everything else is optional, and next to the trace.
    let sibling = |suffix: &str| {
        let name = trace_path.file_name()?.to_str()?;
        let stem = name.strip_suffix(TRACE_SUFFIX)?;
        let path = trace_path.with_file_name(format!("{stem}{suffix}"));
        read_text(&path, MAX_EVIDENCE_BYTES).ok()
    };
    let hierarchy = sibling("-hierarchy.json")
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .and_then(|mut value| serde_json::from_value(value["hierarchy"].take()).ok());
    let crash = sibling("-crash.ips").and_then(|text| CrashReport::parse(&text));

    // `.deja/reports/failures/<run>/` belongs to `.deja/reports/<run>.json`, unless the trace names the
    // report of a store of its own.
    let recorded = trace.report_path.as_deref();
    let report: Option<Value> = recorded
        .and_then(|recorded| recorded_report(&root, &trace_path, recorded))
        .or_else(|| {
            let run = trace_path.parent()?;
            let name = run.file_name()?.to_str()?;
            Some(run.parent()?.parent()?.join(format!("{name}.json")))
        })
        .and_then(|path| read_text(&path, MAX_EVIDENCE_BYTES).ok())
        .and_then(|text| serde_json::from_str(&text).ok());
    let text_at = |pointer: &str| {
        let value = report.as_ref()?.pointer(pointer)?;
        value.as_str().map(str::to_string)
    };
    let goal = text_at("/identity/goal");
    let flow_path = text_at("/yamlPath")
        .or_else(|| trace.failed_step.as_ref().and_then(|s| s.flow_file.clone()));
    Ok(FailureBundle {
        // `deja test` uses the path as the goal.
        goal: goal.filter(|goal| Some(goal) != flow_path.as_ref()),
        flow_path,
        trace_path: display(&trace_path),
        trace,
        hierarchy,
        crash,
    })
}

/// Reads a flow that a trace names. The trace is only data, so the path is not trusted.
fn read_flow(workspace_root: &Path, relative: &str) -> Option<String> {
    let path = Path::new(relative);
    if !path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml"))
    {
        return None;
    }
    let root = fs::canonicalize(workspace_root).ok()?;
    let path = fs::canonicalize(root.join(path)).ok()?;
    if !path.starts_with(&root) {
        return None;
    }
    read_text(&path, MAX_FLOW_BYTES).ok()
}

/// Explains a failure. `redact` runs over the whole packet, because it quotes the flow, which the
/// evidence files do not.
#[must_use]
pub fn diagnose_failure(
    workspace_root: &Path,
    bundle: &FailureBundle,
    redact: &dyn Fn(&Value) -> Value,
) -> FixPacket {
    let step = bundle.trace.failed_step.as_ref();
    let flow_file = step.and_then(|step| step.flow_file.as_deref());
    let flow_yaml = flow_file
        .or(bundle.flow_path.as_deref())
        .and_then(|path| read_flow(workspace_root, path));
    let candidates = bundle
        .hierarchy
        .as_ref()
        .map(candidate_elements)
        .unwrap_or_default();
    let landmarks = match &bundle.hierarchy {
        Some(hierarchy) => landmarks(hierarchy),
        None => bundle
            .trace
            .visible_context
            .as_ref()
            .map(|context| context.items().to_vec())
            .unwrap_or_default(),
    };
    let crash = bundle.crash.as_ref();
    let crash_summary = crash.map(CrashReport::summary).or_else(|| {
        (bundle.trace.failure_category == Some(FailureCategory::AppCrash))
            .then(|| "the app crashed; there is no crash report".to_string())
    });
    let packet = build_fix_packet(&FixInput {
        goal: bundle.goal.as_deref(),
        flow_path: bundle.flow_path.as_deref(),
        failed_flow_file: flow_file,
        flow_yaml: flow_yaml.as_deref(),
        failed_step_index: step.map_or(0, |step| step.step_index),
        failed_line: step.and_then(|step| step.flow_line),
        failed_command: step
            .map(|step| step.command.as_str())
            .or(bundle.trace.command.as_deref())
            .unwrap_or("unknown"),
        failure_category: bundle.trace.failure_category,
        error_code: bundle.trace.error_code.as_deref(),
        error_message: bundle.trace.error_message.as_deref().unwrap_or(""),
        candidates: &candidates,
        landmarks: &landmarks,
        crash_summary: crash_summary.as_deref(),
        crash_symbols: crash.map_or(&[], |crash| crash.symbols.as_slice()),
    });
    redact_packet(&packet, redact)
}

fn redact_packet(packet: &FixPacket, redact: &dyn Fn(&Value) -> Value) -> FixPacket {
    let redacted = serde_json::to_value(packet)
        .map(|value| redact(&value))
        .and_then(serde_json::from_value);
    // Redaction only replaces strings. If it ever did more, show nothing rather than a secret.
    redacted.unwrap_or_else(|_| build_fix_packet(&FixInput::default()))
}

/// The parts of an Apple `.ips` report that say what crashed.
#[derive(Debug, Default, PartialEq, Eq)]
struct CrashReport {
    process: Option<String>,
    exception: Option<String>,
    message: Option<String>,
    /// Functions of the crashed thread, the app's own ones first.
    symbols: Vec<String>,
}

impl CrashReport {
    fn parse(text: &str) -> Option<Self> {
        // A header object and then the report, or only the report.
        let report = serde_json::Deserializer::from_str(text)
            .into_iter::<Value>()
            .map_while(Result::ok)
            .last()?;
        let text = |value: &Value| value.as_str().map(str::to_string);
        let process = text(&report["procName"]);
        let exception = &report["exception"];
        let exception = match (text(&exception["type"]), text(&exception["signal"])) {
            (Some(kind), Some(signal)) => Some(format!("{kind} ({signal})")),
            (kind, signal) => kind.or(signal),
        };
        let message = report["asi"].as_object().and_then(|libraries| {
            let mut messages = libraries.values().filter_map(Value::as_array).flatten();
            messages.find_map(Value::as_str).map(str::to_string)
        });

        let thread = report["faultingThread"]
            .as_u64()
            .and_then(|i| usize::try_from(i).ok())
            .map_or(&Value::Null, |i| &report["threads"][i]);
        let is_app = |frame: &Value| {
            let image = frame["imageIndex"]
                .as_u64()
                .and_then(|i| usize::try_from(i).ok())
                .and_then(|i| report["usedImages"][i]["name"].as_str());
            image.is_some() && image == process.as_deref()
        };
        let mut symbols: Vec<(bool, String)> = thread["frames"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|frame| Some((!is_app(frame), text(&frame["symbol"])?)))
            .collect();
        symbols.sort_by_key(|(is_system, _)| *is_system);
        if symbols.first().is_some_and(|(is_system, _)| !is_system) {
            symbols.retain(|(is_system, _)| !is_system);
        }
        let mut names: Vec<String> = Vec::new();
        for (_, name) in symbols {
            if !names.contains(&name) {
                names.push(name);
            }
        }
        names.truncate(MAX_CRASH_FRAMES);
        let crash = Self {
            process,
            exception,
            message,
            symbols: names,
        };
        (crash != Self::default()).then_some(crash)
    }

    fn summary(&self) -> String {
        let mut text = format!("{} crashed", self.process.as_deref().unwrap_or("the app"));
        if let Some(ref exception) = self.exception {
            text.push_str(&format!(" with {exception}"));
        }
        if let Some(function) = self.symbols.first() {
            text.push_str(&format!(" in {function}"));
        }
        if let Some(ref message) = self.message {
            text.push_str(&format!(": {message}"));
        }
        text
    }
}

#[cfg(test)]
mod tests {
    use deja_core::{FixCategory, create_redactor, format_fix_markdown, redact_json};
    use serde_json::json;

    use super::*;

    struct Workspace(PathBuf);

    impl Workspace {
        fn new(name: &str) -> Self {
            let root =
                std::env::temp_dir().join(format!("deja-evidence-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(&root).unwrap();
            Self(root)
        }

        fn write(&self, path: &str, contents: &str) {
            let path = self.0.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, contents).unwrap();
        }

        fn trace(&self, run: &str, attempt: u32, category: &str, step: Value, message: &str) {
            let trace = json!({
                "schemaVersion": 1, "attempt": attempt, "failedStep": step,
                "command": step["command"], "failureCategory": category,
                "errorCode": "selector_not_found", "errorMessage": message,
                "visibleContext": null, "durationMs": 5
            });
            self.write(
                &format!("{FAILURES_DIR}/{run}/failure-attempt-{attempt}-trace.json"),
                &trace.to_string(),
            );
        }

        fn diagnose(&self, path: Option<&str>, secrets: &[&str]) -> FixPacket {
            let secrets: Vec<String> = secrets.iter().map(|s| (*s).to_string()).collect();
            let redactor = create_redactor(&self.0.to_string_lossy(), None, &secrets);
            let path = path.map(|path| self.0.join(path));
            let bundle = load_failure(&self.0, path.as_deref()).unwrap();
            diagnose_failure(&self.0, &bundle, &|value| redact_json(value, &redactor))
        }
    }

    impl Drop for Workspace {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn step(command: &str, index: usize, line: u32) -> Value {
        json!({
            "stepIndex": index, "command": command, "kind": "selector_not_found",
            "flowFile": "flows/save.yaml", "flowLine": line
        })
    }

    fn hierarchy(nodes: &[(&str, &str, &str)]) -> String {
        let nodes: Vec<Value> = nodes
            .iter()
            .enumerate()
            .map(|(i, (kind, id, label))| {
                json!({
                    "index": i, "elementType": kind, "identifier": id, "label": label,
                    "enabled": true, "hittable": true, "isOnScreen": true,
                    "frame": { "x": 10.0, "y": 50.0 * i as f64, "width": 100.0, "height": 40.0 }
                })
            })
            .collect();
        json!({
            "schemaVersion": 1, "attempt": 1, "visibleContext": null,
            "hierarchy": { "appId": "com.example.notes",
                "viewport": { "width": 400.0, "height": 800.0 }, "nodes": nodes }
        })
        .to_string()
    }

    const FLOW: &str = "appId: com.example.notes\n---\n- launchApp\n- tapOn: Save\n- assertVisible: \"Hello hunter2-horse\"\n";

    #[test]
    fn diagnoses_the_latest_selector_drift_with_a_patch() {
        let ws = Workspace::new("drift");
        ws.write("flows/save.yaml", FLOW);
        ws.write(
            ".deja/reports/run-1.json",
            r#"{"identity":{"goal":"save a note"},"yamlPath":"flows/save.yaml"}"#,
        );
        ws.trace(
            "run-1",
            1,
            "selector",
            step("tapOn", 1, 4),
            "\"Save\" not found",
        );
        ws.write(
            &format!("{FAILURES_DIR}/run-1/failure-attempt-1-hierarchy.json"),
            &hierarchy(&[
                ("NavigationBar", "", "New note"),
                ("Button", "save_note", "Save note"),
                ("Button", "", "Cancel"),
            ]),
        );
        let packet = ws.diagnose(None, &["hunter2-horse"]);
        assert_eq!(packet.category, FixCategory::SelectorDrift);
        assert_eq!(packet.goal.as_deref(), Some("save a note"));
        assert_eq!(packet.failed_line, Some(4));
        let patch = &packet.proposed_patch.as_ref().unwrap().contents;
        assert!(
            patch.contains("-- tapOn: Save\n+- tapOn: Save note\n"),
            "{patch}"
        );
        assert_eq!(packet.code_search_hints[..2], ["Save", "New note"]);
        // The flow is quoted in the diff, so its secret must be hidden there.
        let json = serde_json::to_string(&packet).unwrap();
        assert!(!json.contains("hunter2-horse"), "{json}");
        assert!(!format_fix_markdown(&packet).contains("hunter2-horse"));
    }

    #[test]
    fn a_trace_names_the_report_of_its_store() {
        let ws = Workspace::new("store-report");
        let stored = ".deja/flows/save-1234.yaml";
        let report = |goal: &str| json!({"identity": {"goal": goal}, "yamlPath": stored});
        let trace = |report_path: &str| {
            let mut step = step("tapOn", 1, 4);
            step["flowFile"] = json!(stored);
            let trace = json!({
                "schemaVersion": 1, "attempt": 1, "failedStep": step, "command": "tapOn",
                "failureCategory": "selector", "errorCode": "selector_not_found",
                "errorMessage": "gone", "reportPath": report_path,
            });
            let path = format!("{FAILURES_DIR}/run-1/failure-attempt-1-trace.json");
            ws.write(&path, &trace.to_string());
            ws.diagnose(None, &[])
        };
        ws.write(
            ".deja/reports/stores/ci/run-1.json",
            &report("save a note").to_string(),
        );
        let packet = trace(".deja/reports/stores/ci/run-1.json");
        assert_eq!(packet.goal.as_deref(), Some("save a note"));
        assert!(packet.recommended_command.contains("save a note"));
        assert!(!packet.recommended_command.contains(".deja/"));

        // Only the report of this run, and only where reports are.
        let other = report("somebody else's goal").to_string();
        for path in [
            ".deja/reports/stores/ci/run-2.json",
            ".deja/run-1.json",
            "run-1.json",
        ] {
            ws.write(path, &other);
            assert_eq!(trace(path).goal, None, "{path}");
        }
        let outside = ".deja/reports/../run-1.json";
        assert_eq!(trace(outside).goal, None);
        let absolute = ws.0.join(".deja/run-1.json");
        assert_eq!(trace(&absolute.to_string_lossy()).goal, None);
    }

    #[test]
    fn a_failed_assertion_gets_hints_and_no_patch() {
        let ws = Workspace::new("assertion");
        ws.write("flows/save.yaml", FLOW);
        ws.trace(
            "run-1",
            2,
            "product_assertion",
            step("assertVisible", 2, 5),
            "not visible",
        );
        let packet = ws.diagnose(Some(&format!("{FAILURES_DIR}/run-1")), &[]);
        assert_eq!(packet.category, FixCategory::ProductAssertion);
        assert!(packet.proposed_patch.is_none() && !packet.repairable_flow);
        assert_eq!(packet.code_search_hints, ["Hello hunter2-horse"]);
    }

    #[test]
    fn a_crash_report_gives_the_clue() {
        let ws = Workspace::new("crash");
        ws.trace("run-1", 1, "app_crash", step("tapOn", 1, 4), "gone");
        let payload = json!({
            "procName": "Notes", "faultingThread": 1,
            "exception": { "type": "EXC_BREAKPOINT", "signal": "SIGTRAP" },
            "asi": { "libswiftCore.dylib": ["Fatal error: Index out of range"] },
            "usedImages": [{ "name": "libswiftCore.dylib" }, { "name": "Notes" }],
            "threads": [{ "frames": [] }, { "frames": [
                { "imageIndex": 0, "symbol": "_assertionFailure" },
                { "imageIndex": 1, "symbol": "NoteStore.save()" },
                { "imageIndex": 1 },
            ]}]
        });
        ws.write(
            &format!("{FAILURES_DIR}/run-1/failure-attempt-1-crash.ips"),
            &format!("{{\"app_name\":\"Notes\"}}\n{payload}\n"),
        );
        let packet = ws.diagnose(None, &[]);
        assert_eq!(packet.category, FixCategory::AppCrash);
        assert!(packet.proposed_patch.is_none());
        assert_eq!(
            packet.error_summary,
            "Notes crashed with EXC_BREAKPOINT (SIGTRAP) in NoteStore.save(): Fatal error: Index out of range; gone"
        );
        assert_eq!(packet.code_search_hints[0], "NoteStore.save()");
    }

    #[test]
    fn refuses_what_is_not_evidence() {
        let ws = Workspace::new("refuse");
        assert!(matches!(
            load_failure(&ws.0, None),
            Err(EvidenceError::NoFailure)
        ));
        ws.write("other.json", "{\"schemaVersion\":1}");
        ws.write("empty/readme.txt", "");
        for path in ["other.json", "empty", "missing"] {
            let err = load_failure(&ws.0, Some(&ws.0.join(path))).unwrap_err();
            assert!(!err.to_string().contains(&*ws.0.to_string_lossy()), "{err}");
        }
        // A trace cannot make Déjà read files that are not flows of this workspace.
        ws.write("secret.txt", "x");
        for path in ["../x.yaml", "/etc/hosts", "secret.txt"] {
            assert!(read_flow(&ws.0, path).is_none(), "{path}");
        }
    }
}
