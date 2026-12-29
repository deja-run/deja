//! Assertion-locked flow repair (`DEJA-72`): a patch validator that no healer can talk its way
//! around, a deterministic element matcher that needs no model, and a selector patcher that edits
//! only the failing step.

mod guard;
mod matcher;
mod patch;
mod snippet;
mod steps;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::contracts::SourceDiff;
use crate::observation::ObservationSource;

pub use guard::validate_assertion_locked_patch;
pub use matcher::rank_selector_candidates;
use patch::Spelling;
pub use patch::{propose_deterministic_selector_patch, propose_deterministic_selector_patch_with};
pub use snippet::{NodeSnippet, node_snippets};
pub use steps::{selector_of_step, step_index_at_line, step_strings};

/// Default edit budget of a repair, in steps.
pub const DEFAULT_MAX_CHANGED_STEPS: usize = 6;

/// Default lowest score at which the matcher may pick a replacement element on its own.
pub const DEFAULT_MIN_CONFIDENCE: f32 = 0.55;

/// Limits that a repaired flow has to stay within.
#[derive(Debug, Clone, PartialEq)]
pub struct HealGuardConfig {
    /// Most steps that may be added, removed or edited.
    pub max_changed_steps: usize,
    /// Lowest score of a replacement element, `0.0..=1.0`.
    pub min_confidence: f32,
    /// Workspace-relative path of the flow, for the diff.
    pub flow_path: Option<String>,
    /// The files that this flow runs with `runFlow` or `retry`, as it names them, and that assert
    /// something, themselves or in a flow they run. See [`asserting_flow_references`]. With `None`, every
    /// file counts as one.
    ///
    /// [`asserting_flow_references`]: crate::flow_assertions::asserting_flow_references
    pub asserting_files: Option<BTreeSet<String>>,
}

impl Default for HealGuardConfig {
    fn default() -> Self {
        Self {
            max_changed_steps: DEFAULT_MAX_CHANGED_STEPS,
            min_confidence: DEFAULT_MIN_CONFIDENCE,
            flow_path: None,
            asserting_files: None,
        }
    }
}

/// Why a repair was refused.
#[derive(Debug, Clone, PartialEq, Error)]
pub enum HealGuardError {
    #[error("the {which} flow is invalid: {detail}")]
    InvalidFlow { which: &'static str, detail: String },

    #[error(
        "the candidate changes the flow's assertions (assertionsSha256 {original}, candidate {candidate}); a repair must keep every assertion as it is"
    )]
    AssertionMismatch { original: String, candidate: String },

    #[error(
        "the candidate moves `{step}` to the other side of an assertion, or of a flow that has one"
    )]
    MovedAcrossAssertion { step: String },

    #[error("the candidate makes a required `{command}` step optional")]
    StepMadeOptional { command: String },

    #[error("the candidate adds a script the original flow does not have (`{what}`)")]
    ScriptInjection { what: String },

    #[error("the candidate changes the flow header (`{key}`)")]
    HeaderChanged { key: String },

    #[error("the candidate changes {changed} steps, more than the limit of {max}")]
    TooManyChangedSteps { changed: usize, max: usize },

    #[error("the candidate does not change any step")]
    NoChange,

    #[error("the flow has no step {index}")]
    StepNotFound { index: usize },

    #[error("cannot repair `{command}`: {detail}")]
    UnsupportedStep { command: String, detail: String },

    #[error("the best match scores {score:.2}, below the required {min:.2}")]
    LowConfidence { score: f32, min: f32 },
}

/// What happened to one step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StepChangeKind {
    Added,
    Removed,
    Edited,
}

/// One changed step, as compact JSON of the step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangedStep {
    pub kind: StepChangeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    /// 1-based line in the original flow, or in the candidate for an added step.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
}

/// Proof that a candidate stayed within [`HealGuardConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealPatchAudit {
    /// Of this one file, not of the files it runs. The same before and after, by construction.
    pub assertions_sha256: String,
    pub changed_step_count: usize,
    pub changed_steps: Vec<ChangedStep>,
    pub diff: SourceDiff,
}

/// Bounds as fractions of the viewport.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NormalizedBounds {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

impl NormalizedBounds {
    fn contains(&self, other: &Self) -> bool {
        const SLACK: f64 = 0.005;
        self.x <= other.x + SLACK
            && self.y <= other.y + SLACK
            && self.x + self.width + SLACK >= other.x + other.width
            && self.y + self.height + SLACK >= other.y + other.height
    }

    /// `1.0` for the same center, `0.0` from half a viewport away.
    fn proximity(&self, other: &Self) -> f64 {
        let dx = (self.x + self.width / 2.0) - (other.x + other.width / 2.0);
        let dy = (self.y + self.height / 2.0) - (other.y + other.height / 2.0);
        let near = 1.0 - dx.hypot(dy) / 0.5;
        if near.is_finite() { near.max(0.0) } else { 0.0 }
    }
}

/// The element a failing step looked for.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SelectorQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// Element type, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// Where the element was when the flow last passed, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bounds: Option<NormalizedBounds>,
}

/// An element on the screen where the step failed.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CandidateElement {
    #[serde(default)]
    pub id: String,
    /// Accessibility label.
    #[serde(default)]
    pub label: String,
    /// Visible text, if it is not the label.
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bounds: Option<NormalizedBounds>,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub interactive: bool,
    #[serde(default)]
    pub source: ObservationSource,
    /// Where to tap an element that OCR read from pixels, as `x,y` or `x%,y%`. No selector finds it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub point: Option<String>,
}

impl CandidateElement {
    fn texts(&self) -> impl Iterator<Item = &str> {
        [self.label.as_str(), self.text.as_str()]
            .into_iter()
            .filter(|text| !text.trim().is_empty())
    }

    /// Whether both describe one control, such as a button and the text inside it.
    fn overlaps(&self, other: &Self) -> bool {
        match (&self.bounds, &other.bounds) {
            (Some(left), Some(right)) => left.contains(right) || right.contains(left),
            _ => false,
        }
    }
}

/// A possible replacement for a missing element.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScoredCandidate {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// `0.0..=1.0`.
    pub score: f32,
    /// Whether a step that selects this `id` can only find this element. Selectors are also patterns, so
    /// this is about [`patch::selector_for`] the `id`, and not about equal ones.
    pub unique_id: bool,
    pub unique_text: bool,
    #[serde(default)]
    pub source: ObservationSource,
    /// See [`CandidateElement::point`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub point: Option<String>,
    /// How to write each of the two, so that it is unique.
    #[serde(skip)]
    spelling_of_id: Spelling,
    #[serde(skip)]
    spelling_of_text: Spelling,
}
