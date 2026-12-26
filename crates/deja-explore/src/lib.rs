//! Exploration, self-healing, failure diagnosis and receipt checks over `PlatformDriver` and the walk
//! store.
//!
//! Exploration is bounded and graph-guided: it finds a way to a goal in a running app, writes it as a
//! `maestro/v1` flow with an assertion, and passes only when that flow also passes on its own from a
//! clean state.

pub mod apply;
pub mod chooser;
pub mod evidence;
mod explorer;
mod frontier;
pub mod heal;
mod llm_http;
pub mod ocr;
mod openai;
mod passive;
pub mod receipt_check;
pub mod screen;
pub mod target;

use std::future::Future;
use std::pin::Pin;

use deja_core::UiTransitionGraph;
use deja_flow::ObservedScreen;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use apply::{AppliedHeal, ApplyContext, ApplyError, apply_heal, is_healed_closure};
/// [`ChooserFuture`] is the one of [`Chooser`], which picks the steps of an exploration.
pub use chooser::ChooserFuture as ElementChooserFuture;
pub use chooser::{ElementChoice, ElementChooser, ModelChooser};
pub use evidence::{EvidenceError, FAILURES_DIR, FailureBundle, diagnose_failure, load_failure};
pub use explorer::{
    DEFAULT_MAX_STEPS, ExploreError, ExploreOptions, ExploreReport, ExploreStep, MAX_STEPS_LIMIT,
    StopReason, explore_goal,
};
pub use frontier::GraphFrontierChooser;
pub use heal::{
    CleanState, HEAL_REPORT_SCHEMA_VERSION, HealLimits, HealReport, HealRequest, HealSource,
    HealStatus, HealVerification, PatchedFile, VerifiedPatch, check_added_forbidden_values,
    heal_flow, keep_fixed_words,
};
pub use llm_http::{ENV_API_KEY, ENV_BASE_URL, ENV_MODEL};
pub use ocr::{OcrError, OcrFallback, OcrFrame, OcrFuture, OcrLine, OcrProvider, VisionOcr};
pub use openai::OpenAiCompatibleChooser;
pub use passive::{observe_run, record_run_graph};
pub use receipt_check::{
    ReceiptCheck, ReceiptCheckContext, ReceiptManifest, check_receipt, manifest_index,
    manifest_sha256,
};
pub use screen::{candidate_elements, landmarks};
pub use target::{FlowName, FlowOwner, ResolvedFlow, resolve_flow, stored_closure, stored_walk};

/// Canonical crate identifier used by workspace smoke checks.
pub const CRATE_NAME: &str = "deja-explore";

/// Direct upstream workspace crates linked by `deja-explore`.
pub const UPSTREAM_CRATES: &[&str] = &[
    deja_core::CRATE_NAME,
    deja_flow::CRATE_NAME,
    deja_store::CRATE_NAME,
];

/// One step of an exploration. These are the only things a [`Chooser`] can do to an app.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "camelCase")]
pub enum ExploreAction {
    /// `element` is the `elementKey` of an element on the current screen.
    TapOn {
        element: String,
    },
    /// Taps `element` first if there is one. `text` can hold `${NAME}` of a configured variable.
    InputText {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        element: Option<String>,
        text: String,
    },
    Scroll,
    Back,
    /// `text` is a text on the current screen, as shown to the chooser.
    AssertVisible {
        text: String,
    },
    /// The goal is reached. Refused unless the step before was a passed assertion.
    Done,
}

/// Something the exploration already did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryEntry {
    /// Fingerprint of the screen it was done on.
    pub screen: String,
    pub action: ExploreAction,
    /// Label and id of the element it used.
    pub target: String,
    pub ok: bool,
    /// Whether the app looked different afterwards.
    pub changed: bool,
    /// Why it failed or was refused.
    pub note: String,
}

/// Everything a [`Chooser`] gets to know. All text is redacted.
#[derive(Debug)]
pub struct ChooseContext<'a> {
    pub goal: &'a str,
    /// Without elements that cannot be used because their name holds a secret or that are disabled.
    pub screen: &'a ObservedScreen,
    /// Texts on the screen that are not part of a control.
    pub texts: &'a [String],
    pub graph: &'a UiTransitionGraph,
    pub history: &'a [HistoryEntry],
    /// Names of the variables that `inputText` can use. Values are never shown.
    pub variables: &'a [String],
    pub can_go_back: bool,
    pub steps_left: usize,
}

#[derive(Debug, Error)]
pub enum ChooserError {
    /// There is nothing left to try.
    #[error("nothing left to try from here")]
    NothingLeft,
    /// The answer made no sense. The exploration goes on.
    #[error("the model's answer is not a valid action: {0}")]
    InvalidAnswer(String),
    /// The model cannot be reached or refuses. The exploration ends.
    #[error("the model request failed: {0}")]
    Unavailable(String),
}

pub type ChooserFuture<'a> =
    Pin<Box<dyn Future<Output = Result<ExploreAction, ChooserError>> + Send + 'a>>;

/// Picks the next action of an exploration.
pub trait Chooser: Send + Sync {
    /// Short name for reports.
    fn name(&self) -> &str;

    fn choose<'a>(&'a self, context: &'a ChooseContext<'a>) -> ChooserFuture<'a>;

    /// Requests sent to a model so far.
    fn model_calls(&self) -> u64 {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::{CRATE_NAME, UPSTREAM_CRATES};

    #[test]
    fn crate_identity_matches() {
        assert_eq!(CRATE_NAME, "deja-explore");
        assert_eq!(UPSTREAM_CRATES, &["deja-core", "deja-flow", "deja-store"]);
    }
}
