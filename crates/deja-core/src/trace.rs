//! Per-step run traces: the data behind `trace.json` and the HTML trace viewer.
//!
//! These types only describe a trace. Capturing one is up to `deja-flow`, and redacting, storing and
//! rendering it is up to `deja-cli`.

use serde::{Deserialize, Serialize};

use crate::contracts::FailureCategory;

/// `schemaVersion` of [`RunTraceDocument`].
pub const RUN_TRACE_SCHEMA_VERSION: u32 = 1;

/// `kind` of [`RunTraceDocument`], which tells it apart from the other JSON files Déjà writes.
pub const RUN_TRACE_KIND: &str = "deja-trace";

/// How one step ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StepTraceStatus {
    Passed,
    Failed,
    /// It did nothing, or its failure was ignored because the step is optional.
    Skipped,
}

/// Where a tap or gesture started, in the coordinates of a viewport of the given size.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraceTapPoint {
    pub x: f64,
    pub y: f64,
    pub viewport_width: f64,
    pub viewport_height: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraceRect {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

/// One element of a [`TraceHierarchy`]. `depth` gives its place in the tree.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraceNode {
    pub depth: usize,
    #[serde(rename = "type")]
    pub element_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame: Option<TraceRect>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disabled: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub focused: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub selected: bool,
}

/// The first elements of the accessibility tree at one step.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraceHierarchy {
    pub viewport_width: f64,
    pub viewport_height: f64,
    /// Elements the screen had, of which `nodes` may be only the first ones.
    pub total_nodes: usize,
    pub truncated: bool,
    /// In depth-first order.
    pub nodes: Vec<TraceNode>,
}

/// Why a step failed, or what an optional step ignored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StepTraceError {
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<FailureCategory>,
}

/// One executed step.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StepTraceRecord {
    /// 1-based position in the document.
    pub index: u32,
    /// 1-based attempt of the run that this step belongs to.
    pub attempt: u32,
    /// Readable label, for example `Tap on "Buy"`.
    pub command: String,
    /// Name of the flow command, for example `tapOn`.
    pub action: String,
    pub status: StepTraceStatus,
    /// Milliseconds from the start of the trace.
    pub started_at_ms: u64,
    /// Without the time spent on the trace itself.
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow_line: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tap_point: Option<TraceTapPoint>,
    /// `/` path relative to the trace bundle. A step with a `tapPoint` shows the screen right before
    /// the gesture, any other step the screen after it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screenshot: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hierarchy: Option<TraceHierarchy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<StepTraceError>,
}

/// `trace.json`: everything the trace viewer shows, except for the pictures themselves.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunTraceDocument {
    pub schema_version: u32,
    pub kind: String,
    /// Goal, or the path of a flow run with `deja test`.
    pub goal: String,
    pub outcome: String,
    pub passed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    pub duration_ms: u64,
    /// `index` of the step that made the run fail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failing_step: Option<u32>,
    pub steps: Vec<StepTraceRecord>,
    /// Steps that ran but were left out because the trace was full.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub dropped_steps: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
    /// What scripts wrote with `console.log`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub logs: Vec<String>,
    /// Text of the `.ips` report, or the crash lines the device logged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crash_report: Option<String>,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // Signature required by serde.
fn is_zero(value: &u64) -> bool {
    *value == 0
}

/// Steps of a trace per status.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StepTraceCounts {
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub skipped: usize,
}

impl RunTraceDocument {
    #[must_use]
    pub fn counts(&self) -> StepTraceCounts {
        let mut counts = StepTraceCounts {
            total: self.steps.len(),
            ..StepTraceCounts::default()
        };
        for step in &self.steps {
            match step.status {
                StepTraceStatus::Passed => counts.passed += 1,
                StepTraceStatus::Failed => counts.failed += 1,
                StepTraceStatus::Skipped => counts.skipped += 1,
            }
        }
        counts
    }

    /// The step that made the run fail.
    #[must_use]
    pub fn failing_step_record(&self) -> Option<&StepTraceRecord> {
        let index = self.failing_step?;
        self.steps.iter().find(|step| step.index == index)
    }

    /// Replaces every text in the document, except for `schemaVersion` and `kind`. This is where a
    /// caller redacts and shortens, so a new text field must be added here too.
    pub fn map_text(&mut self, mut map: impl FnMut(&str) -> String) {
        let mut apply = |text: &mut String| *text = map(text);
        apply(&mut self.goal);
        apply(&mut self.outcome);
        for text in [
            &mut self.platform,
            &mut self.runtime,
            &mut self.app_id,
            &mut self.build_fingerprint,
            &mut self.started_at,
            &mut self.crash_report,
        ]
        .into_iter()
        .flatten()
        {
            apply(text);
        }
        self.errors.iter_mut().for_each(&mut apply);
        self.logs.iter_mut().for_each(&mut apply);
        for step in &mut self.steps {
            apply(&mut step.command);
            apply(&mut step.action);
            for text in [&mut step.flow_file, &mut step.screenshot]
                .into_iter()
                .flatten()
            {
                apply(text);
            }
            if let Some(ref mut error) = step.error {
                apply(&mut error.message);
            }
            for node in step.hierarchy.iter_mut().flat_map(|tree| &mut tree.nodes) {
                apply(&mut node.element_type);
                for text in [&mut node.id, &mut node.label, &mut node.value]
                    .into_iter()
                    .flatten()
                {
                    apply(text);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;

    fn document() -> Value {
        serde_json::from_str(
            r#"{
            "schemaVersion": 1, "kind": "deja-trace", "goal": "SECRET", "outcome": "SECRET",
            "passed": false, "platform": "SECRET", "runtime": "SECRET", "appId": "SECRET",
            "buildFingerprint": "SECRET", "startedAt": "SECRET", "durationMs": 9, "failingStep": 2,
            "steps": [
                {"index": 1, "attempt": 1, "command": "SECRET", "action": "SECRET",
                 "status": "passed", "startedAtMs": 0, "durationMs": 4},
                {"index": 2, "attempt": 1, "command": "SECRET", "action": "SECRET",
                 "status": "failed", "startedAtMs": 4, "durationMs": 5,
                 "flowFile": "SECRET", "flowLine": 3,
                 "tapPoint": {"x": 1.0, "y": 2.0, "viewportWidth": 3.0, "viewportHeight": 4.0},
                 "screenshot": "SECRET",
                 "hierarchy": {"viewportWidth": 3.0, "viewportHeight": 4.0, "totalNodes": 1,
                    "truncated": false, "nodes": [{"depth": 0, "type": "SECRET", "id": "SECRET",
                        "label": "SECRET", "value": "SECRET", "focused": true,
                        "frame": {"x": 0.0, "y": 0.0, "width": 1.0, "height": 1.0}}]},
                 "error": {"message": "SECRET", "category": "selector"}}
            ],
            "droppedSteps": 1, "errors": ["SECRET"], "logs": ["SECRET"], "crashReport": "SECRET"
        }"#,
        )
        .unwrap()
    }

    #[test]
    fn document_round_trips_and_counts_steps() {
        let doc: RunTraceDocument = serde_json::from_value(document()).unwrap();
        assert_eq!(serde_json::to_value(&doc).unwrap(), document());
        let counts = doc.counts();
        assert_eq!((counts.total, counts.passed, counts.failed), (2, 1, 1));
        assert_eq!(doc.failing_step_record().unwrap().index, 2);
    }

    #[test]
    fn map_text_reaches_every_text_field() {
        let mut doc: RunTraceDocument = serde_json::from_value(document()).unwrap();
        doc.map_text(|text| text.replace("SECRET", "x"));
        let text = serde_json::to_string(&doc).unwrap();
        assert!(!text.contains("SECRET"), "{text}");
    }
}
