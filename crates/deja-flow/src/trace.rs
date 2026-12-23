//! Opt-in capture of what every step saw and did ([`FlowExecutionConfig::trace`]).
//!
//! Capturing is best effort and never changes the result of a step. Text is handed over as it is:
//! the sink must redact it before it saves anything.
//!
//! [`FlowExecutionConfig::trace`]: crate::FlowExecutionConfig::trace

use std::fmt;
use std::time::{Duration, Instant};

use deja_core::{StepTraceRecord, TraceHierarchy, TraceNode, TraceRect, TraceTapPoint};
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::driver::{DriverError, UiHierarchy, UiNode, UiRect};

/// Limit for each device call made only to collect evidence.
pub const CAPTURE_TIMEOUT: Duration = Duration::from_secs(3);
/// Elements kept per step.
pub const MAX_TRACE_NODES_PER_STEP: usize = 500;
/// After this many timeouts in a row, a run takes no more screenshots for its trace.
const MAX_CAPTURE_TIMEOUTS: u32 = 3;

/// One finished step, not redacted yet.
#[derive(Debug, Clone)]
pub struct StepTrace {
    /// 0-based, like [`crate::FailedStepContext::step_index`].
    pub step_index: usize,
    pub started: Instant,
    /// The sink sets `index`, `attempt`, `startedAtMs` and `screenshot`.
    pub record: StepTraceRecord,
    /// PNG.
    pub screenshot: Option<Vec<u8>>,
}

/// Receives the steps of one attempt while it runs.
pub trait StepTraceSink: fmt::Debug + Send + Sync {
    /// The flow starts, or starts over after a checkpoint could not be used. Steps recorded before
    /// this no longer count.
    fn begin(&self);

    /// Whether [`Self::record`] only counts further steps. The executor then makes no more device calls
    /// for them, but still records them.
    fn is_full(&self) -> bool {
        false
    }

    /// Whether there is still room for screenshots.
    fn wants_screenshots(&self) -> bool {
        true
    }

    fn record(&self, step: StepTrace);
}

/// What was captured for the step that is running.
#[derive(Debug, Default)]
pub(crate) struct ActiveStepTrace {
    /// Line of the step in its flow file.
    pub line: Option<u32>,
    /// Whether the step is a tap or swipe, whose point is worth showing.
    pub is_gesture: bool,
    /// Set once the screen before the gesture was captured, or must no longer be: a device call between
    /// finding a target and touching it gives the target time to move.
    pub before_gesture: Option<StepScreen>,
    /// The first gesture of the step was sent, so its point is known.
    pub gesture_sent: bool,
    /// The step is optional and found nothing to do.
    pub skipped: bool,
    /// Time spent on the trace, which does not count as the step's own.
    pub overhead: Duration,
    /// Timeouts in a row, over all steps.
    pub timeouts: u32,
}

#[derive(Debug, Default)]
pub(crate) struct StepScreen {
    pub tap_point: Option<TraceTapPoint>,
    pub screenshot: Option<Vec<u8>>,
    pub hierarchy: Option<TraceHierarchy>,
}

impl ActiveStepTrace {
    /// Resets everything that belongs to one step.
    pub fn start_step(&mut self, is_gesture: bool) {
        *self = Self {
            line: self.line,
            is_gesture,
            timeouts: self.timeouts,
            ..Self::default()
        };
    }

    pub fn may_capture(&self) -> bool {
        self.timeouts < MAX_CAPTURE_TIMEOUTS
    }

    pub fn note_capture(&mut self, succeeded: bool, took: Duration) {
        if succeeded {
            self.timeouts = 0;
        } else if took >= CAPTURE_TIMEOUT {
            self.timeouts += 1;
        }
    }
}

/// Runs one device call within [`CAPTURE_TIMEOUT`], telling the driver to stop when time is up or
/// `cancel` fires.
pub async fn capture<T, F>(
    cancel: &CancellationToken,
    call: impl FnOnce(CancellationToken) -> F,
) -> Option<T>
where
    F: Future<Output = Result<T, DriverError>>,
{
    let call_cancel = cancel.child_token();
    let _stop = call_cancel.clone().drop_guard();
    let result = tokio::select! {
        biased;
        () = cancel.cancelled() => return None,
        result = tokio::time::timeout(CAPTURE_TIMEOUT, call(call_cancel)) => result,
    };
    match result {
        Ok(Ok(value)) => Some(value),
        Ok(Err(err)) => {
            debug!(error = %err, "could not capture evidence");
            None
        }
        Err(_) => {
            debug!("timed out capturing evidence");
            None
        }
    }
}

/// The part of `hierarchy` that a trace keeps.
#[must_use]
pub fn summarize_hierarchy(hierarchy: &UiHierarchy) -> TraceHierarchy {
    let viewport = hierarchy.effective_viewport();
    TraceHierarchy {
        viewport_width: viewport.width,
        viewport_height: viewport.height,
        total_nodes: hierarchy.nodes.len(),
        truncated: hierarchy.truncated || hierarchy.nodes.len() > MAX_TRACE_NODES_PER_STEP,
        nodes: hierarchy
            .nodes
            .iter()
            .take(MAX_TRACE_NODES_PER_STEP)
            .map(summarize_node)
            .collect(),
    }
}

fn summarize_node(node: &UiNode) -> TraceNode {
    let text = |text: &str| (!text.is_empty()).then(|| text.to_string());
    let kind = node.element_type.to_ascii_lowercase();
    let is_secret = kind.contains("secure") || kind.contains("password");
    TraceNode {
        depth: node.depth,
        element_type: node.element_type.clone(),
        id: text(&node.identifier),
        label: text(&node.label)
            .or_else(|| text(&node.title))
            .or_else(|| text(node.placeholder_value.as_deref().unwrap_or_default())),
        value: node.value.as_deref().and_then(text).map(|value| {
            if is_secret {
                "<redacted>".to_string()
            } else {
                value
            }
        }),
        frame: trace_rect(node.frame),
        disabled: !node.enabled,
        focused: node.has_focus,
        selected: node.selected || node.checked,
    }
}

/// JSON has no NaN or infinity, so such a frame is left out.
fn trace_rect(rect: UiRect) -> Option<TraceRect> {
    [rect.x, rect.y, rect.width, rect.height]
        .iter()
        .all(|value| value.is_finite())
        .then_some(TraceRect {
            x: rect.x,
            y: rect.y,
            width: rect.width,
            height: rect.height,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hierarchy_summary_is_bounded_and_hides_password_values() {
        let mut nodes = vec![UiNode {
            element_type: "SecureTextField".to_string(),
            label: "Password".to_string(),
            value: Some("hunter2".to_string()),
            frame: UiRect::new(0.0, f64::NAN, 10.0, 10.0),
            ..UiNode::default()
        }];
        nodes.resize(MAX_TRACE_NODES_PER_STEP + 7, UiNode::default());
        let summary = summarize_hierarchy(&UiHierarchy {
            nodes,
            ..UiHierarchy::default()
        });
        assert_eq!(summary.nodes.len(), MAX_TRACE_NODES_PER_STEP);
        assert_eq!(summary.total_nodes, MAX_TRACE_NODES_PER_STEP + 7);
        assert!(summary.truncated);
        assert_eq!(summary.nodes[0].value.as_deref(), Some("<redacted>"));
        assert_eq!(summary.nodes[0].frame, None);
    }
}
