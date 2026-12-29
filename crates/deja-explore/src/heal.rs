//! Assertion-locked self-healing (`DEJA-72`).
//!
//! [`heal_flow`] runs a failing flow, looks for a small repair, and proves it with a second run from a
//! clean state. It writes nothing; see [`crate::apply`].

use std::collections::BTreeSet;
use std::time::Instant;

use deja_core::{CandidateElement, SelectorQuery};
use deja_core::{
    ChangedStep, ClosureFile, FailureCategory, FlowClosure, FlowReferenceKind, HealGuardConfig,
    HealGuardError, ScoredCandidate, SourceDiff, asserting_flow_references, assertions_sha256,
    closure_sha256_of, count_forbidden_bytes, count_forbidden_value, find_flow_references,
    is_masked, propose_deterministic_selector_patch_with, rank_selector_candidates,
    redact_combined, selector_of_step, step_index_at_line, validate_assertion_locked_patch,
};
use deja_flow::{
    CancellationToken, ClassificationInput, DriverCapability, DriverError, FailureClassifier,
    FlowExecutionConfig, FlowExecutionOutcome, FlowExecutor, PlatformDriver,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::chooser::{ElementChoice, ElementChooser, MAX_CHOICES};
use crate::ocr::{OcrFallback, is_opaque, point_spec};
use crate::screen::candidate_elements;

/// Schema version of [`HealReport`].
pub const HEAL_REPORT_SCHEMA_VERSION: u32 = 1;

/// Elements tried for one failing step.
const MAX_CANDIDATES_PER_STEP: usize = 3;
/// Runs of the flow in one heal, with the first one that shows the failure.
const MAX_RUNS: u32 = 8;

/// How a heal ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HealStatus {
    /// The flow passes as it is.
    NotNeeded,
    /// A repaired flow passed from a clean state.
    Healed,
    /// This kind of failure must not be healed, because the app or the setup is wrong and not the flow.
    Refused,
    /// Nothing on the screen is similar enough.
    NoCandidate,
    /// Each repair broke a rule, such as changing an assertion.
    Rejected,
    /// No repair that keeps the rules made the flow pass.
    VerificationFailed,
    Cancelled,
}

impl HealStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotNeeded => "not-needed",
            Self::Healed => "healed",
            Self::Refused => "refused",
            Self::NoCandidate => "no-candidate",
            Self::Rejected => "rejected",
            Self::VerificationFailed => "verification-failed",
            Self::Cancelled => "cancelled",
        }
    }
}

/// Where a repair came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HealSource {
    /// YAML that the caller supplied.
    Candidate,
    /// The deterministic matcher.
    Heuristic,
    /// The configured model picked an element that the matcher was not sure about.
    Model,
}

/// The state in which the repaired flow started.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CleanState {
    /// The app's data was cleared.
    Cleared,
    /// The app was only stopped, because its data cannot or must not be cleared.
    Relaunched,
}

/// The run that proved a repair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealVerification {
    pub passed: bool,
    pub clean_state: CleanState,
    pub duration_ms: u64,
    pub assertions_executed: u64,
}

/// One file of a verified repair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchedFile {
    /// Workspace-relative path, with `/` separators.
    pub source: String,
    pub original: Vec<u8>,
    pub healed: Vec<u8>,
}

/// A repair that passed every check, ready for [`crate::apply::apply_heal`]. Only [`heal_flow`] makes
/// one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPatch {
    pub(crate) original_closure_sha256: String,
    pub(crate) closure: FlowClosure,
    pub(crate) files: Vec<PatchedFile>,
    pub(crate) assertions_sha256: String,
}

impl VerifiedPatch {
    /// The repaired flow with every file it runs.
    #[must_use]
    pub fn closure(&self) -> &FlowClosure {
        &self.closure
    }

    #[must_use]
    pub fn files(&self) -> &[PatchedFile] {
        &self.files
    }

    #[must_use]
    pub fn assertions_sha256(&self) -> &str {
        &self.assertions_sha256
    }
}

/// What [`heal_flow`] did. Quotes the flow and the screen, so redact it before showing it.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HealReport {
    pub schema_version: u32,
    pub status: HealStatus,
    /// Of the original flow's failure.
    pub category: Option<FailureCategory>,
    pub detail: String,
    pub source: Option<HealSource>,
    /// Lowest score of the elements that were used, if they were matched and not supplied.
    pub confidence: Option<f32>,
    pub replacements: Vec<ScoredCandidate>,
    pub changed_steps: Vec<ChangedStep>,
    pub diff: Option<SourceDiff>,
    /// The same for the original and the repaired flow, or there is no repair.
    pub assertions_sha256: Option<String>,
    pub closure_sha256: Option<String>,
    pub verification: Option<HealVerification>,
    /// Runs of the flow, with the first one that showed the failure.
    pub runs: u32,
    pub model_calls: u32,
    pub duration_ms: u64,
    /// Repairs that were tried and why they did not work.
    pub notes: Vec<String>,
    #[serde(skip)]
    pub patch: Option<VerifiedPatch>,
}

/// Limits of a heal.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HealLimits {
    pub max_changed_steps: usize,
    pub min_confidence: f32,
}

impl Default for HealLimits {
    fn default() -> Self {
        let guard = HealGuardConfig::default();
        Self {
            max_changed_steps: guard.max_changed_steps,
            min_confidence: guard.min_confidence,
        }
    }
}

/// What to heal and how to run it.
#[derive(Clone, Copy)]
pub struct HealRequest<'a> {
    pub driver: &'a dyn PlatformDriver,
    pub app_id: &'a str,
    pub closure: &'a FlowClosure,
    /// Builds the configuration that a normal run of this closure would have.
    pub config: &'a (dyn Fn(&FlowClosure) -> FlowExecutionConfig + Send + Sync),
    /// The caller's own rules for a flow, such as which apps it may open. Runs before each repair does.
    pub policy: &'a (dyn Fn(&FlowClosure) -> Result<(), String> + Send + Sync),
    pub limits: HealLimits,
    /// Contents that replace the main flow. If this is set, no other repair is tried.
    pub candidate_yaml: Option<&'a str>,
    /// Whether the app's data may be cleared before each run. Never set this for an app that Déjà did not
    /// install.
    pub may_clear_state: bool,
    pub chooser: Option<&'a dyn ElementChooser>,
    /// Reads text from a screenshot if the tree of the failing screen is empty or unreadable. `None` never
    /// does. The runs themselves only ever use the tree.
    pub ocr: Option<&'a OcrFallback>,
}

/// Repairs a flow whose element or navigation target moved, and refuses to touch anything else.
///
/// The flow runs once as it is, to see how it fails now. Each repair then has to keep every assertion
/// ([`validate_assertion_locked_patch`]), pass [`HealRequest::policy`], and pass a run from a clean state.
pub async fn heal_flow(request: &HealRequest<'_>, cancel: &CancellationToken) -> HealReport {
    let mut healer = Healer {
        request,
        cancel,
        runs: 0,
        model_calls: 0,
        notes: Vec::new(),
    };
    let started = Instant::now();
    let mut report = healer.heal().await;
    if cancel.is_cancelled() && report.status != HealStatus::Healed {
        report = HealReport {
            category: report.category,
            ..HealReport::ended(HealStatus::Cancelled, "the heal was cancelled")
        };
    }
    report.runs = healer.runs;
    report.model_calls = healer.model_calls;
    report.notes.append(&mut healer.notes);
    report.duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    report
}

/// Puts the words of the report's schema back into `shown`, which is `report` as JSON after redaction. A
/// secret can be equal to one of them, and tools read them.
pub fn keep_fixed_words(report: &HealReport, shown: &mut serde_json::Value) {
    let words = json!({
        "status": report.status,
        "category": report.category,
        "source": report.source,
    });
    for (key, word) in words.as_object().into_iter().flatten() {
        shown[key] = word.clone();
    }
    if let Some(ref verification) = report.verification {
        shown["verification"]["cleanState"] = json!(verification.clean_state);
    }
    for (index, step) in report.changed_steps.iter().enumerate() {
        if let Some(shown) = shown.pointer_mut(&format!("/changedSteps/{index}/kind")) {
            *shown = json!(step.kind);
        }
    }
}

impl HealReport {
    /// A report without a repair.
    #[must_use]
    pub fn ended(status: HealStatus, detail: impl Into<String>) -> Self {
        Self {
            schema_version: HEAL_REPORT_SCHEMA_VERSION,
            status,
            category: None,
            detail: detail.into(),
            source: None,
            confidence: None,
            replacements: Vec::new(),
            changed_steps: Vec::new(),
            diff: None,
            assertions_sha256: None,
            closure_sha256: None,
            verification: None,
            runs: 0,
            model_calls: 0,
            duration_ms: 0,
            notes: Vec::new(),
            patch: None,
        }
    }
}

struct Run {
    outcome: FlowExecutionOutcome,
    clean_state: CleanState,
    /// Hides what the scripts of this run turned into secrets, too.
    config: FlowExecutionConfig,
}

impl Run {
    fn category(&self) -> Option<FailureCategory> {
        self.outcome.failure.as_ref().map(|f| f.category)
    }

    fn redact(&self, text: &str) -> String {
        let provider = self
            .config
            .runtime_secrets
            .add_to(&self.config.provider_redactor);
        redact_combined(&self.config.redactor, &provider, text)
    }

    /// Whether `text` may be written to a flow and sent to a model.
    fn is_public(&self, text: &str) -> bool {
        !is_masked(text) && self.redact(text) == text
    }

    /// Whether a crash report was found, whatever the failure was classified as: a dead app has no tree
    /// either, and that comes first.
    fn has_crashed(&self) -> bool {
        self.category() == Some(FailureCategory::AppCrash)
            || self
                .outcome
                .failed_step
                .as_ref()
                .is_some_and(|step| step.crash_signal.is_some())
    }

    /// Whether the step failed because the accessibility tree could not be read, also if that looks like a
    /// missing element. A flow that ran out of time and an app that crashed are something else.
    fn is_tree_unreadable(&self) -> bool {
        self.outcome.tree_was_unreadable
            && !self.has_crashed()
            && matches!(
                self.category(),
                Some(
                    FailureCategory::Runner | FailureCategory::Timeout | FailureCategory::Selector
                )
            )
    }

    fn message(&self) -> String {
        let step = self.outcome.failed_step.as_ref();
        let text = step.map_or_else(
            || "the flow failed".to_string(),
            |step| format!("`{}` failed: {}", step.command, step.message),
        );
        self.redact(&text)
    }
}

/// A repair that keeps the rules but has not run yet.
struct Repair {
    closure: FlowClosure,
    changed_steps: Vec<ChangedStep>,
    diff: SourceDiff,
    files: Vec<PatchedFile>,
}

struct Pick {
    source: HealSource,
    replacement: ScoredCandidate,
}

struct Healer<'a> {
    request: &'a HealRequest<'a>,
    cancel: &'a CancellationToken,
    runs: u32,
    model_calls: u32,
    notes: Vec<String>,
}

impl Healer<'_> {
    async fn heal(&mut self) -> HealReport {
        let baseline = match self.run(self.request.closure).await {
            Ok(run) => run,
            Err(err) => {
                return HealReport::ended(
                    HealStatus::Refused,
                    format!("could not reset the app: {err}"),
                );
            }
        };
        if baseline.outcome.passed {
            return HealReport::ended(HealStatus::NotNeeded, "the flow passes without a change");
        }
        let category = baseline.category();
        let refusal = match category {
            _ if baseline.has_crashed() => Some("the app crashed; fix the crash, not the flow"),
            Some(FailureCategory::Selector | FailureCategory::Navigation) => None,
            // The step may be fine but for a screen that only pixels can tell something about.
            _ if self.request.ocr.is_some() && baseline.is_tree_unreadable() => None,
            Some(FailureCategory::ProductAssertion) => {
                Some("an assertion failed; fix the app, not the flow")
            }
            Some(FailureCategory::Timeout) => {
                Some("the flow ran out of time, which a repair of the flow would hide")
            }
            _ => Some("this is not a missing element or a failed navigation"),
        };
        let mut report = match refusal {
            Some(why) => HealReport::ended(
                HealStatus::Refused,
                format!("{why}. {}", baseline.message()),
            ),
            None => match self.request.candidate_yaml {
                Some(yaml) => self.try_candidate(yaml).await,
                None => self.search(baseline).await,
            },
        };
        report.category = category;
        report
    }

    async fn run(&mut self, closure: &FlowClosure) -> Result<Run, DriverError> {
        let driver = self.request.driver;
        let app_id = self.request.app_id;
        self.runs += 1;
        let clean_state = if self.request.may_clear_state
            && driver.capabilities().supports(DriverCapability::ClearState)
        {
            driver.clear_state(app_id, self.cancel).await?;
            CleanState::Cleared
        } else {
            driver.kill_app(app_id, self.cancel).await?;
            CleanState::Relaunched
        };

        let mut config = (self.request.config)(closure);
        // A checkpoint would skip steps that this run has to prove.
        config.checkpoints = None;
        let started_epoch_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let main =
            main_file(closure).map_or(closure.main.as_str(), |i| closure.files[i].source.as_str());
        let path = config.workspace_root.join(main);
        let mut outcome = FlowExecutor::new(config.clone())
            .execute_file(driver, &path, self.cancel)
            .await;
        // The executor can run out of time before it has looked for a crash report.
        if !outcome.passed
            && !outcome.crash_probe_completed
            && !outcome.failure_hooks_ran
            && !self.cancel.is_cancelled()
            && driver
                .capabilities()
                .supports(DriverCapability::AppCrashReports)
            && let Ok(Some(signal)) = driver
                .check_app_crash(app_id, started_epoch_ms, self.cancel)
                .await
        {
            outcome.failure = FailureClassifier::classify(&ClassificationInput {
                passed: false,
                timed_out: false,
                failed_step: outcome.failed_step.as_ref(),
                crash_signal: Some(&signal),
                raw_artifact_path: None,
            });
            if let Some(step) = &mut outcome.failed_step {
                step.crash_signal = Some(signal);
            }
        }
        Ok(Run {
            outcome,
            clean_state,
            config,
        })
    }

    async fn try_candidate(&mut self, yaml: &str) -> HealReport {
        let original = self.request.closure;
        let rejected = |detail: String| HealReport::ended(HealStatus::Rejected, detail);
        let Some(main) = main_file(original) else {
            return rejected("the flow has no main file".to_string());
        };
        let repair = match self.check(&with_file(original, main, yaml)) {
            Ok(repair) => repair,
            Err(why) => return rejected(why),
        };
        match self.run(&repair.closure).await {
            Ok(run) if run.outcome.passed => {
                healed(original, repair, &run, HealSource::Candidate, &[])
            }
            Ok(run) => HealReport::ended(
                HealStatus::VerificationFailed,
                format!("the candidate does not pass. {}", run.message()),
            ),
            Err(err) => HealReport::ended(
                HealStatus::VerificationFailed,
                format!("could not reset the app: {err}"),
            ),
        }
    }

    /// Repairs one failing step after the other until the flow passes.
    async fn search(&mut self, mut failed: Run) -> HealReport {
        let original = self.request.closure;
        let mut closure = original.clone();
        let mut used: Vec<Pick> = Vec::new();
        loop {
            let (file, index, command, query) = match locate(&closure, &failed.outcome) {
                Ok(found) => found,
                Err(why) => return HealReport::ended(HealStatus::NoCandidate, why),
            };
            let failed_at = failed
                .outcome
                .failed_step
                .as_ref()
                .map_or(0, |s| s.step_index);
            let mut on_screen: Vec<CandidateElement> = failed
                .outcome
                .last_hierarchy
                .as_ref()
                .map(candidate_elements)
                .unwrap_or_default();
            if let Some(from_pixels) = self.elements_from_pixels(&failed).await {
                on_screen = from_pixels;
            }
            let elements: Vec<CandidateElement> = on_screen
                .into_iter()
                .filter(|e| {
                    [&e.id, &e.label, &e.text]
                        .iter()
                        .all(|text| failed.is_public(text))
                })
                .collect();
            let ranked = rank_selector_candidates(&query, &elements);

            let mut picks: Vec<Pick> = ranked
                .iter()
                .filter(|candidate| candidate.score >= self.request.limits.min_confidence)
                .take(MAX_CANDIDATES_PER_STEP)
                .map(|replacement| Pick {
                    source: HealSource::Heuristic,
                    replacement: replacement.clone(),
                })
                .collect();
            let best = ranked.first().map(|c| c.score);
            let mut status = HealStatus::NoCandidate;
            let mut asked = self.request.chooser.is_none();
            let mut next: Option<(FlowClosure, Run, Pick)> = None;
            let mut tried = 0;
            loop {
                if tried == picks.len() {
                    if asked || self.cancel.is_cancelled() {
                        break;
                    }
                    asked = true;
                    let rest: Vec<&ScoredCandidate> = ranked
                        .iter()
                        .filter(|c| !picks.iter().any(|pick| pick.replacement == **c))
                        .collect();
                    picks.extend(self.ask_model(&command, &query, &rest, &failed).await);
                    if tried == picks.len() {
                        break;
                    }
                }
                let pick = Pick {
                    source: picks[tried].source,
                    replacement: picks[tried].replacement.clone(),
                };
                tried += 1;
                if self.runs >= MAX_RUNS || self.cancel.is_cancelled() {
                    self.notes.push(format!("stopped after {} runs", self.runs));
                    break;
                }
                let name = describe(&pick.replacement);
                let repair = propose(&closure, file, index, &pick)
                    .map_err(|err| err.to_string())
                    .and_then(|closure| self.check(&closure));
                let repair = match repair {
                    Ok(repair) => repair,
                    Err(why) => {
                        if status == HealStatus::NoCandidate {
                            status = HealStatus::Rejected;
                        }
                        self.notes.push(format!("{name}: {why}"));
                        continue;
                    }
                };
                status = HealStatus::VerificationFailed;
                let run = match self.run(&repair.closure).await {
                    Ok(run) => run,
                    Err(err) => {
                        self.notes
                            .push(format!("{name}: could not reset the app: {err}"));
                        continue;
                    }
                };
                if run.outcome.passed {
                    let source = pick.source;
                    used.push(pick);
                    // If a model was needed once, say so.
                    let source = used
                        .iter()
                        .map(|p| p.source)
                        .find(|s| *s == HealSource::Model)
                        .unwrap_or(source);
                    return healed(original, repair, &run, source, &used);
                }
                self.notes.push(format!("{name}: {}", run.message()));
                let reached = run.outcome.failed_step.as_ref().map_or(0, |s| s.step_index);
                let can_go_on = run.category() == Some(FailureCategory::Selector)
                    || (self.request.ocr.is_some() && run.is_tree_unreadable());
                if next.is_none() && can_go_on && reached > failed_at {
                    // This step works now, and a later one has drifted too.
                    next = Some((repair.closure, run, pick));
                    break;
                }
            }
            if let Some((repaired, run, pick)) = next {
                closure = repaired;
                failed = run;
                used.push(pick);
                continue;
            }
            let detail = match status {
                HealStatus::NoCandidate => format!(
                    "no element on the screen is similar enough to the missing one (best {:.2}, needed {:.2})",
                    best.unwrap_or(0.0),
                    self.request.limits.min_confidence
                ),
                HealStatus::Rejected => "no similar element makes an allowed repair".to_string(),
                _ => "no repair made the flow pass".to_string(),
            };
            return HealReport::ended(status, detail);
        }
    }

    /// What the failing screen says, if the caller opted in and its tree says nothing.
    async fn elements_from_pixels(&mut self, failed: &Run) -> Option<Vec<CandidateElement>> {
        let ocr = self.request.ocr?;
        let tree = failed.outcome.last_hierarchy.as_ref();
        let is_busy = failed.is_tree_unreadable();
        if !is_busy && tree.is_some_and(|tree| !is_opaque(tree)) {
            return None;
        }
        let mut viewport = tree.and_then(|tree| tree.viewport);
        if viewport.is_none_or(|size| !size.is_positive()) {
            // The first step after a launch has not seen a tree yet, but the launch has.
            let driver = self.request.driver;
            viewport = driver.last_viewport(self.cancel).await.unwrap_or(None);
        }
        let redact = |text: &str| failed.redact(text);
        let app_id = self.request.app_id;
        let pixels = ocr
            .read_screen(self.request.driver, app_id, viewport, &redact, self.cancel)
            .await;
        match pixels {
            Ok(pixels) => {
                let screen = pixels.effective_viewport();
                let points = pixels
                    .nodes
                    .iter()
                    .map(|node| point_spec(node.frame, screen, !is_busy));
                // One for each node: all of them are on screen and have text.
                let mut elements = candidate_elements(&pixels);
                for (element, point) in elements.iter_mut().zip(points) {
                    element.point = Some(point);
                }
                elements.retain(|element| element.enabled);
                self.notes.push(format!(
                    "the accessibility tree says nothing here, so {} texts were read from pixels",
                    elements.len()
                ));
                Some(elements)
            }
            Err(err) => {
                self.notes.push(failed.redact(&err.to_string()));
                None
            }
        }
    }

    async fn ask_model(
        &mut self,
        command: &str,
        query: &SelectorQuery,
        candidates: &[&ScoredCandidate],
        failed: &Run,
    ) -> Option<Pick> {
        let chooser = self.request.chooser?;
        // An element that no selector can single out would be of no use.
        let candidates: Vec<&&ScoredCandidate> = candidates
            .iter()
            .filter(|c| c.unique_id || c.unique_text)
            .take(MAX_CHOICES)
            .collect();
        if candidates.is_empty() {
            return None;
        }
        let choices: Vec<ElementChoice> = candidates
            .iter()
            .enumerate()
            .map(|(index, candidate)| ElementChoice {
                index,
                id: candidate.id.clone(),
                text: candidate.text.clone(),
                role: candidate.role.clone(),
                source: candidate.source,
            })
            .collect();
        let hidden = |text: &Option<String>| text.as_deref().map(|text| failed.redact(text));
        let missing = SelectorQuery {
            id: hidden(&query.id),
            text: hidden(&query.text),
            ..SelectorQuery::default()
        };
        self.model_calls += 1;
        let answer = tokio::select! {
            biased;
            () = self.cancel.cancelled() => return None,
            answer = chooser.choose(command, &missing, &choices) => answer,
        };
        match answer {
            Ok(Some(index)) => match candidates.get(index) {
                Some(candidate) => Some(Pick {
                    source: HealSource::Model,
                    replacement: (**candidate).clone(),
                }),
                None => {
                    self.notes
                        .push("the model picked an element that is not on the list".to_string());
                    None
                }
            },
            Ok(None) => {
                self.notes.push("the model found no match".to_string());
                None
            }
            Err(err) => {
                self.notes.push(err);
                None
            }
        }
    }

    /// Checks everything about `candidate` that does not need a run.
    fn check(&self, candidate: &FlowClosure) -> Result<Repair, String> {
        let repair = check_repair(
            self.request.closure,
            candidate,
            self.request.limits.max_changed_steps,
        )?;
        (self.request.policy)(candidate)?;
        Ok(repair)
    }
}

fn describe(candidate: &ScoredCandidate) -> String {
    let name = candidate.text.as_ref().or(candidate.id.as_ref());
    format!(
        "{:?} ({:.2})",
        name.map_or("", String::as_str),
        candidate.score
    )
}

fn main_file(closure: &FlowClosure) -> Option<usize> {
    closure.files.iter().position(|f| f.path == closure.main)
}

/// `closure` with other contents for one of its files.
fn with_file(closure: &FlowClosure, file: usize, contents: &str) -> FlowClosure {
    let mut closure = closure.clone();
    let changed = &mut closure.files[file];
    changed.bytes = contents.as_bytes().to_vec();
    changed.sha256 = hex::encode(Sha256::digest(&changed.bytes));
    closure.sha256 = closure_sha256_of(&closure.files);
    closure.legacy = None;
    closure
}

/// Refuses `candidate` if one of its files holds one of `values` more often than the same file of
/// `original`. A flow that is not in a manifest may hold such a value already, but a repair must not add
/// one, nor another copy.
pub fn check_added_forbidden_values(
    original: &FlowClosure,
    candidate: &FlowClosure,
    values: &[String],
) -> Result<(), String> {
    let count = |file: &ClosureFile, value: &str| {
        if file.kind == FlowReferenceKind::Media {
            (count_forbidden_bytes(&file.bytes, value), 0)
        } else {
            count_forbidden_value(&String::from_utf8_lossy(&file.bytes), value)
        }
    };
    for file in &candidate.files {
        let before = original.files.iter().find(|f| f.source == file.source);
        if before.is_some_and(|before| before.bytes == file.bytes) {
            continue;
        }
        let is_added = |value: &String| {
            let (written, decoded) = count(file, value);
            let (written_before, decoded_before) =
                before.map_or((0, 0), |before| count(before, value));
            written > written_before || decoded > decoded_before
        };
        if values.iter().any(is_added) {
            return Err(format!(
                "the repair adds a configured fixture credential or secret value to {}; pass credentials via env instead",
                file.source
            ));
        }
    }
    Ok(())
}

/// Every file that a flow names: flows, scripts and media.
fn referenced_files(yaml: &str) -> Result<BTreeSet<(&'static str, String)>, String> {
    let references = find_flow_references(yaml).map_err(|err| err.to_string())?;
    Ok(references
        .into_iter()
        .map(|reference| (reference.kind.as_str(), reference.path))
        .collect())
}

fn check_repair(
    original: &FlowClosure,
    candidate: &FlowClosure,
    max_changed_steps: usize,
) -> Result<Repair, String> {
    let mut repair = Repair {
        closure: candidate.clone(),
        changed_steps: Vec::new(),
        diff: SourceDiff {
            path: None,
            affected_files: Vec::new(),
            contents: String::new(),
            auto_commit: false,
        },
        files: Vec::new(),
    };
    for (before, after) in original.files.iter().zip(&candidate.files) {
        if before.bytes == after.bytes {
            continue;
        }
        let text = |bytes: &[u8]| {
            std::str::from_utf8(bytes)
                .map(str::to_string)
                .map_err(|_| format!("{} is not UTF-8", before.source))
        };
        let asserting_files =
            asserting_flow_references(original, &before.path).map_err(|err| err.to_string())?;
        let guard = HealGuardConfig {
            max_changed_steps,
            flow_path: Some(before.source.clone()),
            asserting_files: Some(asserting_files),
            ..HealGuardConfig::default()
        };
        let (old, new) = (text(&before.bytes)?, text(&after.bytes)?);
        let audit =
            validate_assertion_locked_patch(&old, &new, &guard).map_err(|err| err.to_string())?;
        // `candidate` holds the files of the original flow. With other ones, the flow that passes here
        // would not be the flow that is written.
        if referenced_files(&old)? != referenced_files(&new)? {
            return Err(format!(
                "the candidate changes which files {} uses (`runFlow`, `retry`, `runScript` or `addMedia`)",
                before.source
            ));
        }
        repair.changed_steps.extend(audit.changed_steps);
        repair.diff.affected_files.extend(audit.diff.affected_files);
        repair.diff.contents.push_str(&audit.diff.contents);
        repair.files.push(PatchedFile {
            source: before.source.clone(),
            original: before.bytes.clone(),
            healed: after.bytes.clone(),
        });
    }
    if repair.files.is_empty() {
        return Err(HealGuardError::NoChange.to_string());
    }
    let changed = repair.changed_steps.len();
    if changed > max_changed_steps {
        return Err(HealGuardError::TooManyChangedSteps {
            changed,
            max: max_changed_steps,
        }
        .to_string());
    }
    // Once more over all files together, as the manifest records it.
    let hash = |closure| assertions_sha256(closure).map_err(|err| err.to_string());
    let (before, after) = (hash(original)?, hash(candidate)?);
    if before != after {
        return Err(HealGuardError::AssertionMismatch {
            original: before,
            candidate: after,
        }
        .to_string());
    }
    Ok(repair)
}

/// The file, step index, command and selector of the step that failed.
fn locate(
    closure: &FlowClosure,
    outcome: &FlowExecutionOutcome,
) -> Result<(usize, usize, String, SelectorQuery), String> {
    let unknown = || "the failing step was not found in the flow".to_string();
    let step = outcome.failed_step.as_ref().ok_or_else(unknown)?;
    let source = step.source.as_ref().ok_or_else(unknown)?;
    let (file, line) = source
        .flow_file
        .as_deref()
        .zip(source.flow_line)
        .ok_or_else(unknown)?;
    let file = closure
        .files
        .iter()
        .position(|f| f.source == file && f.kind == FlowReferenceKind::Flow)
        .ok_or_else(|| format!("the failing step is in {file}, which is not part of this flow"))?;
    let yaml = std::str::from_utf8(&closure.files[file].bytes).map_err(|_| unknown())?;
    let index = step_index_at_line(yaml, line).ok_or_else(unknown)?;
    let (command, query) = selector_of_step(yaml, index).ok_or_else(unknown)?;
    if command != step.command {
        return Err(unknown());
    }
    let query =
        query.ok_or_else(|| format!("`{command}` does not select an element by `id` or text"))?;
    if [&query.id, &query.text]
        .into_iter()
        .flatten()
        .any(|text| text.contains("${"))
    {
        return Err(format!(
            "the selector of `{command}` is computed by a script"
        ));
    }
    Ok((file, index, command, query))
}

fn propose(
    closure: &FlowClosure,
    file: usize,
    index: usize,
    pick: &Pick,
) -> Result<FlowClosure, HealGuardError> {
    let source = &closure.files[file];
    let guard = HealGuardConfig {
        // Whoever made this pick has already decided.
        min_confidence: 0.0,
        flow_path: Some(source.source.clone()),
        ..HealGuardConfig::default()
    };
    let yaml = String::from_utf8_lossy(&source.bytes);
    let patched =
        propose_deterministic_selector_patch_with(&yaml, index, &pick.replacement, &guard)?;
    Ok(with_file(closure, file, &patched))
}

fn healed(
    original: &FlowClosure,
    repair: Repair,
    run: &Run,
    source: HealSource,
    used: &[Pick],
) -> HealReport {
    // `check_repair` has compared it with the original.
    let assertions = assertions_sha256(&repair.closure).unwrap_or_default();
    let mut report = HealReport::ended(
        HealStatus::Healed,
        "the repaired flow passes and keeps every assertion",
    );
    if run.outcome.assertions_executed == 0 {
        report.notes.push(
            "the flow ran no assertion, so passing proves little; review the diff".to_string(),
        );
    }
    report.source = Some(source);
    report.replacements = used.iter().map(|pick| pick.replacement.clone()).collect();
    report.confidence = report.replacements.iter().map(|c| c.score).reduce(f32::min);
    report.changed_steps = repair.changed_steps;
    report.diff = Some(repair.diff);
    report.assertions_sha256 = Some(assertions.clone());
    report.closure_sha256 = Some(repair.closure.sha256.clone());
    report.verification = Some(HealVerification {
        passed: true,
        clean_state: run.clean_state,
        duration_ms: run.outcome.duration_ms,
        assertions_executed: run.outcome.assertions_executed,
    });
    report.patch = Some(VerifiedPatch {
        original_closure_sha256: original.sha256.clone(),
        closure: repair.closure,
        files: repair.files,
        assertions_sha256: assertions,
    });
    report
}
