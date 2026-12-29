//! Pure domain core for Déjà: contracts, YAML 1.2 closure, assertion hashing,
//! manifest handling, secret scanning, redaction, and streaming build fingerprinting.

pub mod audit;
pub mod canonical_json;
pub mod contracts;
pub mod error;
pub mod fingerprint;
pub mod fix;
pub mod flow_assertions;
pub mod flow_closure;
pub mod flow_references;
pub mod flow_scalars;
pub mod graph;
pub mod heal;
pub mod manifest;
pub mod network;
pub mod observation;
pub mod receipt;
pub mod redaction;
pub mod secret_scan;
pub mod semantic;
pub mod trace;
pub mod yaml;

/// Canonical crate identifier used by workspace smoke checks.
pub const CRATE_NAME: &str = "deja-core";

pub use audit::{
    AuditCategories, AuditCategory, AuditFinding, AuditReport, AuditSeverity, SnapshotAudit,
};
pub use canonical_json::{
    canonical_json, cmp_utf16, js_json_number_to_string, js_number_to_string,
};
pub use contracts::{
    ArtifactKind, CONTRACT_VERSION, CacheMissReason, CacheStatus, CheckpointReport,
    CheckpointStatus, CrashSignal, CrashSignalSource, DEFAULT_FLOW_SCHEMA_VERSION,
    EngineOverrideVia, EngineReport, EngineSource, ExecutionResult, ExplorationDetails,
    ExplorationResult, FailureCategory, FlowChange, GateFlakyFailure, GateGoalResult, GateIdentity,
    GateOptions, GateOutcome, Goal, LookupHit, LookupMiss, LookupResult, MAX_OBSERVED_ELEMENTS,
    NewBuildReplayReport, ROUTE_GRAPH_FALLBACK, ROUTE_GRAPH_SCHEMA_VERSION, RepairProvenance,
    RepairResult, RepairStatus, RunArtifact, RunAttempt, RunCommand, RunOutcome, RunResult,
    SCREEN_FINGERPRINT_V2, SCREEN_FINGERPRINT_VERSION, SemanticLookupReason, SemanticLookupReport,
    SemanticLookupStatus, SemanticSelectedWalk, SourceDiff, StaleBuildPolicy, StoredFlowFile,
    StoredValidation, StoredWalk, VERIFIED_SUBFLOW_SCHEMA_VERSION, WALK_RESULT_SCHEMA_VERSION,
    WalkFailure, WalkIdentity, WalkOrigin, WalkValidation, evaluate_gate_from_records,
    failure_signature, gate_passed, normalize_goal, single_line, trim_es_whitespace,
};
pub use error::CoreError;
pub use fingerprint::{
    BuildFingerprintCache, FINGERPRINT_CHUNK_BYTES, fingerprint_file, fingerprint_file_cancellable,
    fingerprint_tree, fingerprint_tree_cancellable,
};
pub use fix::{
    FIX_PACKET_SCHEMA_VERSION, FixCategory, FixInput, FixPacket, build_fix_packet,
    format_fix_markdown, is_masked,
};
pub use flow_assertions::{
    ASSERTION_HASH_VERSION, AssertionDigests, ClosureAssertion, FlowAssertion, FlowAssertionCall,
    FlowAssertionCallKind, MAX_CLOSURE_ASSERTION_BYTES, MAX_CLOSURE_ASSERTIONS,
    asserting_flow_references, assertions_sha256, closure_assertions, find_flow_assertions,
    flow_assertions_sha256,
};
pub use flow_closure::{
    ClosureFile, FlowClosure, MAX_DEPTH, MAX_FILE_BYTES, MAX_FILES, MAX_MEDIA_BYTES,
    MAX_TOTAL_MEDIA_BYTES, PathChecksum, StoredClosureCheck, StoredClosurePlan,
    check_stored_subflows, closure_sha256_of, collect_flow_closure, plan_stored_closure,
    read_stored_flow_files, spelling_key,
};
pub use flow_references::{
    FlowReference, FlowReferenceCommand, FlowReferenceKind, find_flow_references,
    screenshot_file_path,
};
pub use flow_scalars::find_flow_strings;
pub use graph::{
    BrokenEdge, BrokenEdgeReason, EdgeObservation, GraphActionKind, GraphDiff, GraphEdge,
    GraphPath, GraphPathStep, GraphRoute, LAUNCH_SCREEN, ObservedElement, ScreenNode,
    UiTransitionGraph, compute_screen_fingerprint_v2, diff_graphs, element_key, is_text_input,
    normalize_volatile_text,
};
pub use heal::{
    CandidateElement, ChangedStep, DEFAULT_MAX_CHANGED_STEPS, DEFAULT_MIN_CONFIDENCE,
    HealGuardConfig, HealGuardError, HealPatchAudit, NodeSnippet, NormalizedBounds,
    ScoredCandidate, SelectorQuery, StepChangeKind, node_snippets,
    propose_deterministic_selector_patch, propose_deterministic_selector_patch_with,
    rank_selector_candidates, selector_of_step, step_index_at_line, step_strings,
    validate_assertion_locked_patch,
};
pub use manifest::{
    LaunchArgumentValue, MANIFEST_HASH_VERSION, ManifestOwnerRules, ManifestProfile, ManifestWalk,
    TextSelectorViolation, WALK_MANIFEST_VERSION, WalkManifest, check_manifest_flow_path,
    check_owner_rules, empty_walk_manifest, find_disallowed_text_selectors, manifest_walk_key,
    parse_walk_manifest, serialize_walk_manifest,
};
pub use network::{
    CASSETTE_SCHEMA_VERSION, CassetteEntry, CassetteHeader, CassetteRedactor, CassetteRequest,
    Exchange, FaultAction, FaultRule, MAX_CASSETTE_BODY_BYTES, MAX_CASSETTE_ENTRIES,
    NETWORK_TIMELINE_KIND, NETWORK_TIMELINE_SCHEMA_VERSION, NetworkCassette, NetworkError,
    NetworkEvent, NetworkEventMode, NetworkTimeline, match_cassette_entry, match_fault_rule,
};
pub use observation::ObservationSource;
pub use receipt::{
    RECEIPT_OUTCOME_PASSED, RECEIPT_SCHEMA_VERSION, ReceiptError, ReceiptGoalEntry, ReceiptSubject,
    VerificationReceipt, compute_receipt_sha256, format_receipt_markdown, is_receipt_text,
    verify_receipt_digest,
};
pub use redaction::{
    KEY_FLOOR, PASSWORD_FLOOR, ProviderKeyRedactor, Redactor, create_redactor, is_json_secret_key,
    is_key_like_name, provider_key_redactor, redact_combined, redact_json, redact_json_combined,
    secret_floor,
};
pub use secret_scan::{
    MIN_FORBIDDEN_VALUE_LENGTH, bytes_hold_forbidden_value, count_forbidden_bytes,
    count_forbidden_value, holds_forbidden_value, json_holds_forbidden_value, spellings,
    validate_forbidden_values,
};
pub use semantic::{
    DEFAULT_MINIMUM_MARGIN, DEFAULT_MINIMUM_SIMILARITY, GoalEmbeddingProvider,
    LOCAL_LEXICAL_EMBEDDING_DIMENSIONS, LOCAL_LEXICAL_EMBEDDING_PROVIDER,
    LocalLexicalEmbeddingProvider, canonical_goal_tokens, cosine_similarity,
    goals_are_contradictory, has_adversarial_goal_marker,
};
pub use trace::{
    RUN_TRACE_KIND, RUN_TRACE_SCHEMA_VERSION, RunTraceDocument, StepTraceCounts, StepTraceError,
    StepTraceRecord, StepTraceStatus, TraceHierarchy, TraceNode, TraceRect, TraceTapPoint,
};
pub use yaml::{
    LocatedDocument, MAX_ALIAS_EXPANSIONS, MAX_MATERIALIZED_BYTES, YamlCursor, YamlValue,
    parse_yaml_documents, parse_yaml_documents_located,
};

#[cfg(test)]
mod tests {
    use super::CRATE_NAME;

    #[test]
    fn crate_identity_matches() {
        assert_eq!(CRATE_NAME, "deja-core");
    }
}
