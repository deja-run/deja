//! Self-healing, failure diagnosis and receipt checks over `PlatformDriver` and the walk store.

pub mod apply;
pub mod chooser;
pub mod evidence;
pub mod heal;
pub mod receipt_check;
pub mod screen;
pub mod target;

/// Canonical crate identifier used by workspace smoke checks.
pub const CRATE_NAME: &str = "deja-explore";

/// Direct upstream workspace crates linked by `deja-explore`.
pub const UPSTREAM_CRATES: &[&str] = &[
    deja_core::CRATE_NAME,
    deja_flow::CRATE_NAME,
    deja_store::CRATE_NAME,
];

pub use apply::{AppliedHeal, ApplyContext, ApplyError, apply_heal, is_healed_closure};
pub use chooser::{ChooserFuture, ElementChoice, ElementChooser, ModelChooser};
pub use evidence::{EvidenceError, FAILURES_DIR, FailureBundle, diagnose_failure, load_failure};
pub use heal::{
    CleanState, HEAL_REPORT_SCHEMA_VERSION, HealLimits, HealReport, HealRequest, HealSource,
    HealStatus, HealVerification, PatchedFile, VerifiedPatch, check_added_forbidden_values,
    heal_flow,
};
pub use receipt_check::{ReceiptCheck, ReceiptCheckContext, check_receipt, manifest_sha256};
pub use screen::{candidate_elements, landmarks};
pub use target::{FlowName, FlowOwner, ResolvedFlow, resolve_flow, stored_closure, stored_walk};

#[cfg(test)]
mod tests {
    use super::{CRATE_NAME, UPSTREAM_CRATES};

    #[test]
    fn crate_identity_matches() {
        assert_eq!(CRATE_NAME, "deja-explore");
        assert_eq!(UPSTREAM_CRATES, &["deja-core", "deja-flow", "deja-store"]);
    }
}
