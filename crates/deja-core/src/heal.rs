//! Assertion-locked flow repair (`DEJA-72`): a patch validator that no healer can talk its way
//! around, a deterministic element matcher that needs no model, and a selector patcher that edits
//! only the failing step.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use regex::Regex;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::canonical_json::{canonical_json, js_number_to_string};
use crate::contracts::{SourceDiff, trim_es_whitespace};
use crate::flow_assertions::flow_assertions_sha256;
use crate::semantic::{canonical_goal_tokens, goals_are_contradictory};
use crate::yaml::{YamlCursor, YamlValue, parse_yaml_documents, parse_yaml_documents_located};

/// Default edit budget of a repair, in steps.
pub const DEFAULT_MAX_CHANGED_STEPS: usize = 6;

/// Default lowest score at which the matcher may pick a replacement element on its own.
pub const DEFAULT_MIN_CONFIDENCE: f32 = 0.55;

/// Largest region of differing steps or lines that is compared. More is over any edit budget.
const MAX_DIFF_ITEMS: usize = 2_000;
const MAX_SIMILARITY_CHARS: usize = 128;
/// Longest `id` or text that the executor accepts in a selector.
const MAX_SELECTOR_BYTES: usize = 4096;
/// Every attempt parses the whole file again.
const MAX_EDIT_ATTEMPTS: usize = 64;
const DIFF_CONTEXT_LINES: usize = 3;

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

// ---------------------------------------------------------------------------
// Flow steps
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum PathSegment {
    Key(String),
    Index(usize),
}

#[derive(Debug, Clone)]
struct FlatStep {
    command: String,
    /// The step without the steps inside it.
    value: YamlValue,
    canonical: String,
    /// Compared between flows: which block the step is in, and `canonical`.
    identity: String,
    line: Option<u32>,
    document: usize,
    path: Vec<PathSegment>,
    has_block: bool,
}

impl FlatStep {
    fn is_assertion(&self) -> bool {
        self.command.starts_with("assert") || self.command == "extendedWaitUntil"
    }

    /// Whether a step before this one proves something else after it: an assertion, or a call of a file
    /// that has one.
    fn is_boundary(&self, asserting_files: Option<&BTreeSet<String>>) -> bool {
        self.is_assertion()
            || self
                .called_flow()
                .is_some_and(|file| asserting_files.is_none_or(|files| files.contains(file)))
    }

    /// The flow file that this step runs, as it names it.
    fn called_flow(&self) -> Option<&str> {
        if !matches!(self.command.as_str(), "runFlow" | "retry") {
            return None;
        }
        let parameters = self.parameters()?;
        parameters
            .as_str()
            .or_else(|| parameters.get("file")?.as_str())
            .map(trim_es_whitespace)
    }

    fn parameters(&self) -> Option<&YamlValue> {
        self.value.get(&self.command)
    }

    fn is_optional(&self) -> bool {
        fn optional(value: &YamlValue) -> bool {
            value
                .get("optional")
                .is_some_and(|v| !matches!(v, YamlValue::Bool(false)))
        }
        self.parameters().is_some_and(|parameters| {
            optional(parameters)
                || ["element", "from"]
                    .iter()
                    .any(|key| parameters.get(key).is_some_and(optional))
        })
    }
}

struct FlatFlow {
    /// Header entries other than hooks.
    header: Vec<(String, YamlValue)>,
    /// `onFlowStart`, then the body, then `onFlowComplete`: the order in which they run.
    steps: Vec<FlatStep>,
}

fn flatten_flow(yaml: &str, which: &'static str) -> Result<FlatFlow, HealGuardError> {
    let invalid = |detail: String| HealGuardError::InvalidFlow { which, detail };
    let documents = parse_yaml_documents_located(yaml).map_err(|err| invalid(err.to_string()))?;
    let (header, body) = match documents.as_slice() {
        [body] => (None, body),
        [header, body] => (Some(header), body),
        [] => return Err(invalid("it is empty".to_string())),
        _ => return Err(invalid("it has more than two YAML documents".to_string())),
    };
    if !matches!(body.value, YamlValue::Seq(_)) {
        return Err(invalid("its commands are not a YAML list".to_string()));
    }

    let mut flow = FlatFlow {
        header: Vec::new(),
        steps: Vec::new(),
    };
    let hook = |key: &str, flow: &mut FlatFlow| {
        let Some(header) = header else { return };
        if let Some(steps) = header.value.get(key) {
            let cursor = header.cursor().get(key);
            let path = vec![PathSegment::Key(key.to_string())];
            flatten_steps(steps, cursor, 0, &path, key, &mut flow.steps);
        }
    };
    hook("onFlowStart", &mut flow);
    flatten_steps(
        &body.value,
        Some(body.cursor()),
        documents.len() - 1,
        &[],
        "",
        &mut flow.steps,
    );
    hook("onFlowComplete", &mut flow);

    match header.map(|header| &header.value) {
        None | Some(YamlValue::Null) => {}
        Some(YamlValue::Map(entries)) => {
            flow.header = entries
                .iter()
                .filter(|(key, _)| key != "onFlowStart" && key != "onFlowComplete")
                .cloned()
                .collect();
        }
        Some(_) => return Err(invalid("its header is not a YAML mapping".to_string())),
    }
    Ok(flow)
}

fn flatten_steps(
    steps: &YamlValue,
    cursor: Option<YamlCursor<'_>>,
    document: usize,
    path: &[PathSegment],
    scope: &str,
    out: &mut Vec<FlatStep>,
) {
    let Some(items) = steps.as_seq() else { return };
    for (i, item) in items.iter().enumerate() {
        let command = match item {
            YamlValue::String(command) => command.clone(),
            YamlValue::Map(entries) => entries.first().map_or(String::new(), |(k, _)| k.clone()),
            _ => String::new(),
        };
        let block = item
            .get(&command)
            .and_then(|parameters| parameters.get("commands"));
        let value = match item {
            YamlValue::Map(entries) if block.is_some() => YamlValue::Map(
                entries
                    .iter()
                    .map(|(key, value)| (key.clone(), without_commands(value)))
                    .collect(),
            ),
            other => other.clone(),
        };
        let canonical = canonical_json(&value);
        let mut step_path = path.to_vec();
        step_path.push(PathSegment::Index(i));
        out.push(FlatStep {
            command: command.clone(),
            identity: format!("{scope}|{canonical}"),
            value,
            line: cursor.and_then(|c| c.item_line(i)),
            document,
            path: step_path.clone(),
            has_block: block.is_some(),
            canonical: canonical.clone(),
        });
        if let Some(block) = block {
            step_path.push(PathSegment::Key(command.clone()));
            step_path.push(PathSegment::Key("commands".to_string()));
            let cursor = cursor
                .and_then(|c| c.item(i))
                .and_then(|c| c.get(&command))
                .and_then(|c| c.get("commands"));
            let scope = format!("{scope}>{canonical}");
            flatten_steps(block, cursor, document, &step_path, &scope, out);
        }
    }
}

fn without_commands(value: &YamlValue) -> YamlValue {
    match value {
        YamlValue::Map(entries) => YamlValue::Map(
            entries
                .iter()
                .filter(|(key, _)| key != "commands")
                .cloned()
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Index of the step written at 1-based `line`, as [`propose_deterministic_selector_patch`] counts
/// them: `onFlowStart`, the body, then `onFlowComplete`, including steps in inline blocks. Blocks
/// themselves do not count, so this is also the executor's step index as long as no block is skipped or
/// repeated and no other file runs.
#[must_use]
pub fn step_index_at_line(yaml: &str, line: u32) -> Option<usize> {
    let flow = flatten_flow(yaml, "original").ok()?;
    flow.steps
        .iter()
        .filter(|step| !step.has_block)
        .position(|step| step.line == Some(line))
}

/// Command name and selector of the step at `index` (see [`step_index_at_line`]).
///
/// `None` if there is no such step. The query is `None` for a step that selects no element by `id` or
/// text.
#[must_use]
pub fn selector_of_step(yaml: &str, index: usize) -> Option<(String, Option<SelectorQuery>)> {
    let flow = flatten_flow(yaml, "original").ok()?;
    let step = flow.steps.iter().filter(|s| !s.has_block).nth(index)?;
    let query = find_selector(step)
        .ok()
        .map(|target| SelectorQuery {
            id: target.id,
            text: target.text,
            ..SelectorQuery::default()
        })
        .filter(|query| query.id.is_some() || query.text.is_some());
    Some((step.command.clone(), query))
}

/// All `id` and text values that the step at `index` names, including those of nested selectors.
#[must_use]
pub fn step_strings(yaml: &str, index: usize) -> Vec<String> {
    fn collect(value: &YamlValue, out: &mut Vec<String>) {
        match value {
            YamlValue::String(text) => out.push(text.clone()),
            YamlValue::Seq(items) => items.iter().for_each(|item| collect(item, out)),
            YamlValue::Map(entries) => {
                for (key, value) in entries {
                    if !matches!(key.as_str(), "label" | "direction" | "timeout" | "point") {
                        collect(value, out);
                    }
                }
            }
            _ => {}
        }
    }
    let mut found = Vec::new();
    if let Ok(flow) = flatten_flow(yaml, "original")
        && let Some(step) = flow.steps.iter().filter(|s| !s.has_block).nth(index)
        && let Some(parameters) = step.parameters()
    {
        collect(parameters, &mut found);
    }
    found
}

// ---------------------------------------------------------------------------
// Patch validator
// ---------------------------------------------------------------------------

/// Checks that `candidate_yaml` repairs `original_yaml` without touching what the flow proves.
///
/// Refuses a candidate that
/// - does not have the exact same assertions in the same order (`assertionsSha256`), or moves a step
///   from one side of an assertion to the other, which that hash cannot see. A call of a flow with
///   assertions counts as one ([`HealGuardConfig::asserting_files`]);
/// - adds an `evalScript`, a `runScript`, or a `${...}` expression, which is also a script;
/// - changes the header, such as `appId`, or makes a required step optional;
/// - changes nothing, or more than [`HealGuardConfig::max_changed_steps`] steps.
pub fn validate_assertion_locked_patch(
    original_yaml: &str,
    candidate_yaml: &str,
    cfg: &HealGuardConfig,
) -> Result<HealPatchAudit, HealGuardError> {
    let original = flatten_flow(original_yaml, "original")?;
    let candidate = flatten_flow(candidate_yaml, "candidate")?;

    if let Some(what) = first_added_script(original_yaml, candidate_yaml)? {
        return Err(HealGuardError::ScriptInjection { what });
    }

    let path = cfg.flow_path.as_deref().unwrap_or("flow.yaml");
    let hash = |yaml: &str, which| {
        flow_assertions_sha256(path, yaml).map_err(|err| HealGuardError::InvalidFlow {
            which,
            detail: err.to_string(),
        })
    };
    let original_hash = hash(original_yaml, "original")?;
    let candidate_hash = hash(candidate_yaml, "candidate")?;
    if original_hash != candidate_hash {
        return Err(HealGuardError::AssertionMismatch {
            original: original_hash,
            candidate: candidate_hash,
        });
    }
    if let Some(key) = first_header_change(&original.header, &candidate.header) {
        return Err(HealGuardError::HeaderChanged { key });
    }
    check_steps_stay_between_assertions(
        &original.steps,
        &candidate.steps,
        cfg.asserting_files.as_ref(),
    )?;

    let before: Vec<&str> = original.steps.iter().map(|s| s.identity.as_str()).collect();
    let after: Vec<&str> = candidate
        .steps
        .iter()
        .map(|s| s.identity.as_str())
        .collect();
    let too_many = |changed| HealGuardError::TooManyChangedSteps {
        changed,
        max: cfg.max_changed_steps,
    };
    let gaps = diff_gaps(&before, &after).ok_or_else(|| too_many(before.len().max(after.len())))?;
    let changed_steps = changed_steps(&original.steps, &candidate.steps, &gaps)?;
    if changed_steps.is_empty() {
        return Err(HealGuardError::NoChange);
    }
    if changed_steps.len() > cfg.max_changed_steps {
        return Err(too_many(changed_steps.len()));
    }

    Ok(HealPatchAudit {
        assertions_sha256: original_hash,
        changed_step_count: changed_steps.len(),
        changed_steps,
        diff: SourceDiff {
            path: None,
            affected_files: vec![path.to_string()],
            contents: unified_diff(path, original_yaml, candidate_yaml),
            auto_commit: false,
        },
    })
}

/// Every script in `yaml` with how often it occurs: script commands, and `${...}` expressions.
fn script_counts(yaml: &str) -> Result<BTreeMap<String, usize>, crate::error::CoreError> {
    fn visit(value: &YamlValue, counts: &mut BTreeMap<String, usize>) {
        match value {
            YamlValue::String(text) => {
                if matches!(text.as_str(), "evalScript" | "runScript") {
                    *counts.entry(text.clone()).or_default() += 1;
                }
                let mut rest = text.as_str();
                while let Some(start) = rest.find("${") {
                    // The interpreter knows nested braces; the whole remaining text is safer than a
                    // guess at where the expression ends.
                    *counts.entry(rest[start..].to_string()).or_default() += 1;
                    rest = &rest[start + 2..];
                }
            }
            YamlValue::Seq(items) => items.iter().for_each(|item| visit(item, counts)),
            YamlValue::Map(entries) => {
                for (key, value) in entries {
                    if matches!(key.as_str(), "evalScript" | "runScript") {
                        let script = format!("{key}: {}", canonical_json(value));
                        *counts.entry(script).or_default() += 1;
                    }
                    visit(value, counts);
                }
            }
            _ => {}
        }
    }
    let mut counts = BTreeMap::new();
    for document in parse_yaml_documents(yaml)? {
        visit(&document, &mut counts);
    }
    Ok(counts)
}

fn first_added_script(original: &str, candidate: &str) -> Result<Option<String>, HealGuardError> {
    let count = |yaml, which| {
        script_counts(yaml).map_err(|err| HealGuardError::InvalidFlow {
            which,
            detail: err.to_string(),
        })
    };
    let known = count(original, "original")?;
    Ok(count(candidate, "candidate")?
        .into_iter()
        .find(|(script, n)| known.get(script).copied().unwrap_or(0) < *n)
        .map(|(script, _)| shorten(&script, 80)))
}

fn first_header_change(
    original: &[(String, YamlValue)],
    candidate: &[(String, YamlValue)],
) -> Option<String> {
    let map = |entries: &[(String, YamlValue)]| -> BTreeMap<String, String> {
        entries
            .iter()
            .map(|(key, value)| (key.clone(), canonical_json(value)))
            .collect()
    };
    let (original, candidate) = (map(original), map(candidate));
    original
        .keys()
        .chain(candidate.keys())
        .find(|key| original.get(*key) != candidate.get(*key))
        .cloned()
}

/// The assertion hash fixes the order of assertions, but not where they are among the other steps:
/// `assertVisible` before the tap that it checks proves less than after it.
///
/// Assertions, and calls of flows that have one, cut a flow into segments. The hash holds all of them in
/// order, so both flows have the same segments. Between them, no kind of step (`tapOn`, `launchApp`, ...)
/// may become fewer in one segment and more in another. This does not look at what the step says, so no
/// way to write a moved step gets around it. It also refuses to remove a step and add a different one of
/// that kind elsewhere, which no change of a selector needs. A repair can still edit steps in place in any
/// segment, and add or remove steps.
///
/// Two steps of one kind that trade places leave these counts alone, so the same rule applies to steps
/// that are written the same, and to steps that do the same thing ([`step_action`]). Each of the two sees
/// trades that the other does not. A spelling that neither knows can hide a trade, but never a step that
/// moved alone.
fn check_steps_stay_between_assertions(
    original: &[FlatStep],
    candidate: &[FlatStep],
    asserting_files: Option<&BTreeSet<String>>,
) -> Result<(), HealGuardError> {
    let keys: [fn(&FlatStep) -> String; 3] = [
        |step| step.canonical.clone(),
        step_action,
        |step| step.command.clone(),
    ];
    let moved = keys
        .into_iter()
        .find_map(|key| moved_between_segments(original, candidate, asserting_files, key));
    match moved {
        Some(step) => Err(HealGuardError::MovedAcrossAssertion {
            step: shorten(&step, 80),
        }),
        None => Ok(()),
    }
}

/// `step` as JSON in its long form: `tapOn: Save` is `{"tapOn":{"text":"Save"}}`. Without its name, and
/// without how long it waits and whether it may fail, because the action stays the same with other ones.
fn step_action(step: &FlatStep) -> String {
    let main = match step.command.as_str() {
        "launchApp" | "stopApp" | "killApp" | "clearState" => "appId",
        "openLink" => "link",
        "eraseText" => "charactersToErase",
        "pressKey" => "key",
        "takeScreenshot" => "path",
        "addMedia" => "files",
        "runFlow" | "runScript" => "file",
        "evalScript" => "script",
        "setOrientation" => "orientation",
        "openBrowser" => "url",
        "setAirplaneMode" => "value",
        // Taps, `inputText`, `copyTextFrom` and `setClipboard`.
        _ => "text",
    };
    let action = match step.parameters() {
        None | Some(YamlValue::Null) => YamlValue::Map(Vec::new()),
        // Here, how long it waits is the action.
        Some(YamlValue::Map(entries)) if step.command == "waitForAnimationToEnd" => {
            let timeout = entries.iter().filter(|(key, _)| key == "timeout");
            YamlValue::Map(
                timeout
                    .map(|(key, v)| (key.clone(), as_integer(v)))
                    .collect(),
            )
        }
        Some(value) => long_form(value, main),
    };
    canonical_json(&YamlValue::Map(vec![(step.command.clone(), action)]))
}

/// `value` as a mapping, where a plain value stands for the field `main`, and so for every selector in it.
fn long_form(value: &YamlValue, main: &str) -> YamlValue {
    const NOT_THE_ACTION: &[&str] = &["label", "optional", "timeout", "delay"];
    let YamlValue::Map(entries) = value else {
        return YamlValue::Map(vec![(main.to_string(), as_text(value))]);
    };
    let fields = entries
        .iter()
        .filter(|(key, _)| !NOT_THE_ACTION.contains(&key.as_str()))
        .map(|(key, value)| {
            let value = match (key.as_str(), value) {
                (
                    "element" | "from" | "above" | "below" | "leftOf" | "rightOf" | "childOf"
                    | "containsChild",
                    selector,
                ) => long_form(selector, "text"),
                ("containsDescendants", YamlValue::Seq(selectors)) => {
                    // All of them have to match, in any order.
                    let mut selectors: Vec<YamlValue> =
                        selectors.iter().map(|s| long_form(s, "text")).collect();
                    selectors.sort_by_cached_key(canonical_json);
                    YamlValue::Seq(selectors)
                }
                (_, value) => as_text(value),
            };
            (key.clone(), value)
        });
    YamlValue::Map(fields.collect())
}

/// The parser reads `5` and `"5"` as the same text.
fn as_text(value: &YamlValue) -> YamlValue {
    scalar_text(value).map_or_else(|| value.clone(), YamlValue::String)
}

/// The parser reads `500`, `"500"` and `"0500"` as the same time.
fn as_integer(value: &YamlValue) -> YamlValue {
    let text = as_text(value);
    match &text {
        YamlValue::String(digits) => match digits.trim().parse::<u64>() {
            Ok(number) => YamlValue::String(number.to_string()),
            Err(_) => text,
        },
        _ => text,
    }
}

/// The first `key` that fewer steps of one segment have in `candidate`, and more steps of another.
fn moved_between_segments(
    original: &[FlatStep],
    candidate: &[FlatStep],
    asserting_files: Option<&BTreeSet<String>>,
    key: impl Fn(&FlatStep) -> String,
) -> Option<String> {
    // For each key, the steps that each segment gained or lost.
    let mut changes: BTreeMap<String, BTreeMap<usize, i64>> = BTreeMap::new();
    for (steps, one) in [(original, -1), (candidate, 1)] {
        let mut segment = 0;
        for step in steps {
            if step.is_boundary(asserting_files) {
                segment += 1;
            } else {
                let segments = changes.entry(key(step)).or_default();
                *segments.entry(segment).or_default() += one;
            }
        }
    }
    changes
        .into_iter()
        .find(|(_, segments)| {
            segments.values().any(|n| *n < 0) && segments.values().any(|n| *n > 0)
        })
        .map(|(key, _)| key)
}

/// A maximal run of differences: `before[b0..b1]` was replaced by `after[a0..a1]`.
type Gap = (std::ops::Range<usize>, std::ops::Range<usize>);

/// `None` if the differing regions are too large to compare.
fn diff_gaps(before: &[&str], after: &[&str]) -> Option<Vec<Gap>> {
    let prefix = before
        .iter()
        .zip(after)
        .take_while(|(left, right)| left == right)
        .count();
    let suffix = before[prefix..]
        .iter()
        .rev()
        .zip(after[prefix..].iter().rev())
        .take_while(|(left, right)| left == right)
        .count();
    let left = &before[prefix..before.len() - suffix];
    let right = &after[prefix..after.len() - suffix];
    if left.len() > MAX_DIFF_ITEMS || right.len() > MAX_DIFF_ITEMS {
        return None;
    }

    // Longest common subsequence of the rest.
    let width = right.len() + 1;
    let mut common = vec![0u16; (left.len() + 1) * width];
    for i in (0..left.len()).rev() {
        for j in (0..right.len()).rev() {
            common[i * width + j] = if left[i] == right[j] {
                common[(i + 1) * width + j + 1] + 1
            } else {
                common[(i + 1) * width + j].max(common[i * width + j + 1])
            };
        }
    }

    let mut gaps = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < left.len() || j < right.len() {
        let (i0, j0) = (i, j);
        while i < left.len() || j < right.len() {
            if i < left.len() && j < right.len() && left[i] == right[j] {
                break;
            }
            let skip_left = j == right.len()
                || i < left.len() && common[(i + 1) * width + j] >= common[i * width + j + 1];
            if skip_left {
                i += 1;
            } else {
                j += 1;
            }
        }
        if (i, j) != (i0, j0) {
            gaps.push((prefix + i0..prefix + i, prefix + j0..prefix + j));
        }
        while i < left.len() && j < right.len() && left[i] == right[j] {
            i += 1;
            j += 1;
        }
    }
    Some(gaps)
}

fn changed_steps(
    original: &[FlatStep],
    candidate: &[FlatStep],
    gaps: &[Gap],
) -> Result<Vec<ChangedStep>, HealGuardError> {
    let mut changes = Vec::new();
    for (removed, added) in gaps {
        let removed = &original[removed.clone()];
        let added = &candidate[added.clone()];
        // A new optional step is fine; a required one that turned optional would hide its failure.
        for step in added.iter().filter(|step| step.is_optional()) {
            let was_required = |old: &FlatStep| old.command == step.command && !old.is_optional();
            if removed.iter().any(was_required) {
                return Err(HealGuardError::StepMadeOptional {
                    command: step.command.clone(),
                });
            }
        }
        for i in 0..removed.len().max(added.len()) {
            let (before, after) = (removed.get(i), added.get(i));
            changes.push(ChangedStep {
                kind: match (before, after) {
                    (Some(_), Some(_)) => StepChangeKind::Edited,
                    (Some(_), None) => StepChangeKind::Removed,
                    _ => StepChangeKind::Added,
                },
                before: before.map(|step| step.canonical.clone()),
                after: after.map(|step| step.canonical.clone()),
                line: before.or(after).and_then(|step| step.line),
            });
        }
    }
    Ok(changes)
}

/// Unified diff of one file.
fn unified_diff(path: &str, before: &str, after: &str) -> String {
    let old: Vec<&str> = before.split_inclusive('\n').collect();
    let new: Vec<&str> = after.split_inclusive('\n').collect();
    let gaps = diff_gaps(&old, &new).unwrap_or_else(|| vec![(0..old.len(), 0..new.len())]);

    let mut text = format!("--- a/{path}\n+++ b/{path}\n");
    let mut first = 0;
    while first < gaps.len() {
        // Gaps whose context would touch or overlap share one hunk.
        let mut last = first;
        while last + 1 < gaps.len()
            && gaps[last + 1].0.start - gaps[last].0.end <= 2 * DIFF_CONTEXT_LINES
        {
            last += 1;
        }
        let hunk = &gaps[first..=last];
        let lead = hunk[0].0.start.min(DIFF_CONTEXT_LINES);
        let tail = (old.len() - hunk[hunk.len() - 1].0.end).min(DIFF_CONTEXT_LINES);
        let old_range = hunk[0].0.start - lead..hunk[hunk.len() - 1].0.end + tail;
        let new_range = hunk[0].1.start - lead..hunk[hunk.len() - 1].1.end + tail;
        // An empty range names the line before it.
        let start = |range: &std::ops::Range<usize>| range.start + usize::from(!range.is_empty());
        text.push_str(&format!(
            "@@ -{},{} +{},{} @@\n",
            start(&old_range),
            old_range.len(),
            start(&new_range),
            new_range.len()
        ));
        let mut push = |sign: char, line: &str| {
            text.push(sign);
            text.push_str(line);
            if !line.ends_with('\n') {
                text.push_str("\n\\ No newline at end of file\n");
            }
        };
        let mut at = old_range.start;
        for (removed, added) in hunk {
            old[at..removed.start].iter().for_each(|l| push(' ', l));
            old[removed.clone()].iter().for_each(|l| push('-', l));
            new[added.clone()].iter().for_each(|l| push('+', l));
            at = removed.end;
        }
        old[at..old_range.end].iter().for_each(|l| push(' ', l));
        first = last + 1;
    }
    text
}

fn shorten(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    text.chars().take(max).chain(['…']).collect()
}

// ---------------------------------------------------------------------------
// Element matcher
// ---------------------------------------------------------------------------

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
    /// this is about [`selector_for`] the `id`, and not about equal ones.
    pub unique_id: bool,
    pub unique_text: bool,
    /// How to write each of the two, so that it is unique.
    #[serde(skip)]
    spelling_of_id: Spelling,
    #[serde(skip)]
    spelling_of_text: Spelling,
}

/// Ranks the elements of a screen by how likely each is the one that `missing_selector` meant, best
/// first. The same input always gives the same order.
///
/// Names count most (`id` and text, by edits and shared words), then the element type and the position
/// if they are known, then whether the element can be used. Elements with neither name are left out, and
/// so are repeats of one control. Compare [`ScoredCandidate::score`] with
/// [`HealGuardConfig::min_confidence`] before using a result.
#[must_use]
pub fn rank_selector_candidates(
    missing_selector: &SelectorQuery,
    candidates: &[CandidateElement],
) -> Vec<ScoredCandidate> {
    let role = missing_selector
        .role
        .as_deref()
        .map(|role| role_family(role).to_string())
        .or_else(|| implied_role(missing_selector));

    let mut scored: Vec<(f64, usize, &str)> = Vec::new();
    for (i, candidate) in candidates.iter().enumerate() {
        let (name, text) = name_similarity(missing_selector, candidate);
        if candidate.id.trim().is_empty() && text.is_empty() {
            continue;
        }
        let mut total = 0.80 * name;
        let mut weight = 0.80;
        if let Some(ref role) = role
            && !candidate.role.is_empty()
        {
            total += 0.08 * f64::from(u8::from(role_family(&candidate.role) == role));
            weight += 0.08;
        }
        if let (Some(before), Some(now)) = (&missing_selector.bounds, &candidate.bounds) {
            total += 0.07 * before.proximity(now);
            weight += 0.07;
        }
        total += 0.05 * (f64::from(u8::from(candidate.enabled)) * 0.5);
        total += 0.05 * (f64::from(u8::from(candidate.interactive)) * 0.5);
        weight += 0.05;
        // Rounded, so that the order does not depend on the last bits of a float.
        let score = (total / weight * 10_000.0).round() / 10_000.0;
        scored.push((score.clamp(0.0, 1.0), i, text));
    }
    scored.sort_by(
        |(left_score, left, left_text), (right_score, right, right_text)| {
            right_score
                .partial_cmp(left_score)
                .unwrap_or(Ordering::Equal)
                .then_with(|| {
                    let id = |i: &usize| (candidates[*i].id.is_empty(), &candidates[*i].id);
                    id(left).cmp(&id(right))
                })
                .then_with(|| left_text.cmp(right_text))
                .then_with(|| left.cmp(right))
        },
    );

    let mut ranked: Vec<(usize, ScoredCandidate)> = Vec::new();
    for (score, i, text) in scored {
        let candidate = &candidates[i];
        // A button and its text are often two elements. Keep the better one.
        let repeats = ranked.iter().any(|(kept, best)| {
            let other = &candidates[*kept];
            (candidate.id.is_empty() || candidate.id == other.id)
                && best.text.as_deref().unwrap_or("") == text
                && other.overlaps(candidate)
        });
        if repeats {
            continue;
        }
        let others = || {
            let not_this = move |(j, other): &(usize, &CandidateElement)| {
                *j != i && !other.overlaps(candidate)
            };
            candidates.iter().enumerate().filter(not_this)
        };
        // The first spelling that finds no other element.
        let unique = |key: &str, value: &str, finds: &dyn Fn(&SelectorPattern<'_>) -> bool| {
            Spelling::ALL.into_iter().find(|spelling| {
                let selector = selector_for(key, value, *spelling);
                !value.is_empty() && !finds(&SelectorPattern::new(&selector))
            })
        };
        let id = unique("id", &candidate.id, &|id| {
            others().any(|(_, other)| id.matches(&other.id))
        });
        let unique_text = unique("text", text, &|text| {
            others().any(|(_, other)| other.texts().any(|other| text.matches(other)))
        });
        ranked.push((
            i,
            ScoredCandidate {
                id: Some(candidate.id.clone()).filter(|id| !id.is_empty()),
                text: Some(text.to_string()).filter(|text| !text.is_empty()),
                role: Some(candidate.role.clone()).filter(|role| !role.is_empty()),
                score: score as f32,
                unique_id: id.is_some(),
                unique_text: unique_text.is_some(),
                spelling_of_id: id.unwrap_or_default(),
                spelling_of_text: unique_text.unwrap_or_default(),
            },
        ));
    }
    ranked.into_iter().map(|(_, candidate)| candidate).collect()
}

/// How similar the names are, and the text of `candidate` that matched best.
fn name_similarity<'a>(query: &SelectorQuery, candidate: &'a CandidateElement) -> (f64, &'a str) {
    /// An `id` that resembles a text, or the other way around, says a little less.
    const CROSS: f64 = 0.85;
    let id = strip_id_package(&candidate.id);
    let best_text = |wanted: &str| {
        candidate
            .texts()
            .map(|text| (similarity(wanted, text), text))
            .fold((0.0, ""), |best, next| {
                if next.0 > best.0 || best.1.is_empty() {
                    next
                } else {
                    best
                }
            })
    };
    let by_id = query.id.as_deref().map(|wanted| {
        let wanted = strip_id_package(wanted);
        let (score, text) = best_text(wanted);
        (similarity(wanted, id).max(CROSS * score), text)
    });
    let by_text = query.text.as_deref().map(|wanted| {
        let (score, text) = best_text(wanted);
        (score.max(CROSS * similarity(wanted, id)), text)
    });
    match (by_id, by_text) {
        (Some((a, _)), Some((b, text))) => (0.7 * a.max(b) + 0.3 * a.min(b), text),
        (Some(only), None) | (None, Some(only)) => only,
        (None, None) => (0.0, candidate.texts().next().unwrap_or("")),
    }
}

/// `com.example:id/save` is about `save`.
fn strip_id_package(id: &str) -> &str {
    id.rsplit_once(":id/").map_or(id, |(_, name)| name)
}

/// Words that name the kind of element rather than the element.
const ROLE_WORDS: &[&str] = &[
    "button",
    "btn",
    "link",
    "tab",
    "cell",
    "row",
    "item",
    "field",
    "input",
    "textfield",
    "text",
    "label",
    "view",
    "icon",
    "image",
    "switch",
    "toggle",
    "checkbox",
    "id",
];

fn role_family(role: &str) -> &str {
    let lower = role.to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|word| lower.contains(word));
    if has(&["edittext", "textarea", "field", "input"]) {
        "field"
    } else if has(&["switch", "toggle", "checkbox"]) {
        "switch"
    } else if has(&["button", "btn"]) {
        "button"
    } else if has(&["link"]) {
        "link"
    } else if has(&["tab"]) {
        "tab"
    } else {
        role
    }
}

/// Element type that an `id` such as `save_button` gives away.
fn implied_role(query: &SelectorQuery) -> Option<String> {
    let words = split_words(query.id.as_deref()?);
    let family = role_family(words.last()?);
    matches!(family, "field" | "switch" | "button" | "link" | "tab").then(|| family.to_string())
}

/// Lowercase words, also split at `camelCase` and between letters and digits.
fn split_words(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut previous: Option<char> = None;
    for ch in text.chars().take(MAX_SIMILARITY_CHARS) {
        let boundary = previous.is_some_and(|p| {
            p.is_lowercase() && ch.is_uppercase() || p.is_numeric() != ch.is_numeric()
        });
        if (boundary || !ch.is_alphanumeric()) && !word.is_empty() {
            words.push(std::mem::take(&mut word));
        }
        if ch.is_alphanumeric() {
            word.extend(ch.to_lowercase());
            previous = Some(ch);
        } else {
            previous = None;
        }
    }
    if !word.is_empty() {
        words.push(word);
    }
    words
}

fn name_words(text: &str) -> Vec<String> {
    let words = split_words(text);
    let named: Vec<String> = words
        .iter()
        .filter(|word| !ROLE_WORDS.contains(&word.as_str()))
        .cloned()
        .collect();
    if named.is_empty() { words } else { named }
}

/// How alike two names are, `0.0..=1.0`.
fn similarity(left: &str, right: &str) -> f64 {
    let (a, b) = (name_words(left), name_words(right));
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let (a_text, b_text) = (a.join(" "), b.join(" "));
    if a_text == b_text {
        return 1.0;
    }

    let mut unused: Vec<&String> = b.iter().collect();
    let mut shared = 0.0;
    let mut shared_chars = 0;
    for word in &a {
        let same = unused.iter().position(|other| {
            *other == word || word.chars().count() >= 4 && edit_similarity(word, other) >= 0.8
        });
        if let Some(found) = same {
            unused.swap_remove(found);
            shared += 1.0;
            shared_chars += word.chars().count();
        }
    }
    let dice = 2.0 * shared / (a.len() + b.len()) as f64;
    // "Save" in "Save changes" says much; "a" in "Add a card" does not.
    let containment = if shared_chars >= 3 {
        shared / a.len().min(b.len()) as f64
    } else {
        dice
    };
    let mut score = edit_similarity(&a_text, &b_text).max(0.95 * (dice + containment) / 2.0);

    // "Sign in" and "Log in" mean the same.
    let canonical = |text: &str| {
        let joined = canonical_goal_tokens(text).join(" ");
        joined
            .replace("signin", "login")
            .replace("signout", "logout")
    };
    if a_text.is_ascii() && b_text.is_ascii() && canonical(&a_text) == canonical(&b_text) {
        score = score.max(0.9);
    }
    if goals_are_contradictory(&a_text, &b_text)
        || goals_are_contradictory(&canonical(&a_text), &canonical(&b_text))
    {
        score *= 0.5;
    }
    // "Item 1" is not "Item 2".
    let numbers = |words: &[String]| -> Vec<String> {
        let is_number = |word: &&String| word.chars().all(char::is_numeric);
        words.iter().filter(is_number).cloned().collect()
    };
    let (a_numbers, b_numbers) = (numbers(&a), numbers(&b));
    if !a_numbers.is_empty() && !b_numbers.is_empty() && a_numbers != b_numbers {
        score *= 0.6;
    }
    score.clamp(0.0, 0.99)
}

/// `1.0` minus the share of characters that have to be edited.
fn edit_similarity(left: &str, right: &str) -> f64 {
    let left: Vec<char> = left.chars().take(MAX_SIMILARITY_CHARS).collect();
    let right: Vec<char> = right.chars().take(MAX_SIMILARITY_CHARS).collect();
    let longest = left.len().max(right.len());
    if longest == 0 {
        return 1.0;
    }
    let mut row: Vec<usize> = (0..=right.len()).collect();
    for (i, a) in left.iter().enumerate() {
        let mut diagonal = row[0];
        row[0] = i + 1;
        for (j, b) in right.iter().enumerate() {
            let substitute = diagonal + usize::from(a != b);
            diagonal = row[j + 1];
            row[j + 1] = substitute.min(diagonal + 1).min(row[j] + 1);
        }
    }
    1.0 - row[right.len()] as f64 / longest as f64
}

// ---------------------------------------------------------------------------
// Selector patterns
// ---------------------------------------------------------------------------

const REGEX_META: &[char] = &[
    '\\', '.', '+', '*', '?', '(', ')', '|', '[', ']', '{', '}', '^', '$',
];

/// Matches like the executor does: a selector finds the exact value, and as a regular expression every
/// value that it matches as a whole.
struct SelectorPattern<'a> {
    raw: &'a str,
    /// `None` if only the exact value matches.
    regex: Option<Regex>,
}

impl<'a> SelectorPattern<'a> {
    fn new(raw: &'a str) -> Self {
        let regex = if raw.len() <= MAX_SELECTOR_BYTES && raw.contains(REGEX_META) {
            Regex::new(&format!("^(?:{raw})$")).ok()
        } else {
            None
        };
        Self { raw, regex }
    }

    fn matches(&self, value: &str) -> bool {
        if value.is_empty() && !self.raw.is_empty() {
            return false;
        }
        value == self.raw || self.regex.as_ref().is_some_and(|re| re.is_match(value))
    }
}

/// How a selector writes the characters that mean something in a pattern.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Spelling {
    /// `Room \(new\)`
    #[default]
    Backslash,
    /// `Room \x28new\x29`, for a screen where another element is called `Room \(new\)` to the letter. A
    /// selector also finds the exact value.
    Hex,
}

impl Spelling {
    const ALL: [Self; 2] = [Self::Backslash, Self::Hex];
}

/// How a repair writes `value` as an `id` or text, so that it finds this value and no other. The dots of
/// an `id` such as `com.example:id/save` stay as they are, like everyone writes them.
fn selector_for(key: &str, value: &str, spelling: Spelling) -> String {
    let is_plain = |ch: char| !REGEX_META.contains(&ch) || key == "id" && ch == '.';
    if value.chars().all(is_plain) {
        return value.to_string();
    }
    let mut escaped = String::with_capacity(value.len() + 8);
    for ch in value.chars() {
        match spelling {
            _ if !REGEX_META.contains(&ch) => escaped.push(ch),
            Spelling::Backslash => escaped.extend(['\\', ch]),
            Spelling::Hex => escaped.push_str(&format!("\\x{:02x}", u32::from(ch))),
        }
    }
    escaped
}

// ---------------------------------------------------------------------------
// Selector patcher
// ---------------------------------------------------------------------------

struct SelectorTarget {
    /// From the step to its selector.
    path: Vec<PathSegment>,
    /// Written as `tapOn: Save` instead of a mapping.
    is_scalar: bool,
    id: Option<String>,
    text: Option<String>,
}

fn scalar_text(value: &YamlValue) -> Option<String> {
    match value {
        YamlValue::String(text) => Some(text.clone()),
        YamlValue::Number(number) => Some(js_number_to_string(*number)),
        YamlValue::Bool(value) => Some(value.to_string()),
        _ => None,
    }
}

/// Finds the selector of an action. Never of an assertion: those are locked.
fn find_selector(step: &FlatStep) -> Result<SelectorTarget, HealGuardError> {
    let unsupported = |detail: &str| HealGuardError::UnsupportedStep {
        command: step.command.clone(),
        detail: detail.to_string(),
    };
    let nested = match step.command.as_str() {
        "tapOn" | "longPressOn" | "doubleTapOn" | "copyTextFrom" => None,
        "scrollUntilVisible" => Some("element"),
        "swipe" => Some("from"),
        _ => return Err(unsupported("the step does not select an element")),
    };
    let mut path = vec![PathSegment::Key(step.command.clone())];
    let mut value = step
        .parameters()
        .ok_or_else(|| unsupported("the step has no parameters"))?;
    if let Some(key) = nested {
        path.push(PathSegment::Key(key.to_string()));
        value = value
            .get(key)
            .ok_or_else(|| unsupported("the step does not select an element"))?;
    }
    if let Some(text) = scalar_text(value) {
        return Ok(SelectorTarget {
            path,
            is_scalar: true,
            id: None,
            text: Some(text),
        });
    }
    let part = |key: &str| value.get(key).and_then(scalar_text);
    let target = SelectorTarget {
        path,
        is_scalar: false,
        id: part("id"),
        text: part("text"),
    };
    if target.id.is_none() && target.text.is_none() {
        return Err(unsupported("its selector has neither `id` nor text"));
    }
    Ok(target)
}

/// [`propose_deterministic_selector_patch_with`] with the default limits.
pub fn propose_deterministic_selector_patch(
    original_yaml: &str,
    failed_step_index: usize,
    replacement: &ScoredCandidate,
) -> Result<String, HealGuardError> {
    propose_deterministic_selector_patch_with(
        original_yaml,
        failed_step_index,
        replacement,
        &HealGuardConfig::default(),
    )
}

/// Points the failing step at `replacement` and leaves every other byte of the flow alone.
///
/// `failed_step_index` counts like [`step_index_at_line`]. The result has passed
/// [`validate_assertion_locked_patch`].
pub fn propose_deterministic_selector_patch_with(
    original_yaml: &str,
    failed_step_index: usize,
    replacement: &ScoredCandidate,
    cfg: &HealGuardConfig,
) -> Result<String, HealGuardError> {
    if replacement.score < cfg.min_confidence || !replacement.score.is_finite() {
        return Err(HealGuardError::LowConfidence {
            score: replacement.score,
            min: cfg.min_confidence,
        });
    }
    let flow = flatten_flow(original_yaml, "original")?;
    let step = flow
        .steps
        .iter()
        .filter(|step| !step.has_block)
        .nth(failed_step_index)
        .ok_or(HealGuardError::StepNotFound {
            index: failed_step_index,
        })?;
    let target = find_selector(step)?;
    let unsupported = |detail: &str| HealGuardError::UnsupportedStep {
        command: step.command.clone(),
        detail: detail.to_string(),
    };

    let usable = |key: &'static str, value: &Option<String>, unique: bool, spelling: Spelling| {
        value
            .as_ref()
            .filter(|value| unique && !value.contains("${") && !value.trim().is_empty())
            .map(|value| (key, selector_for(key, value, spelling)))
            .filter(|(_, selector)| selector.len() <= MAX_SELECTOR_BYTES)
    };
    let new_id = usable(
        "id",
        &replacement.id,
        replacement.unique_id,
        replacement.spelling_of_id,
    );
    let new_text = usable(
        "text",
        &replacement.text,
        replacement.unique_text,
        replacement.spelling_of_text,
    );
    let finds = |selector: &str, value: &Option<String>| {
        let pattern = SelectorPattern::new(selector);
        value.as_ref().is_some_and(|value| pattern.matches(value))
    };
    let (old_key, old_value, new) = match (&target.id, &target.text) {
        (Some(id), Some(text)) => {
            // Both have to match one element, so only one of them can have changed.
            let id_holds = finds(id, &replacement.id);
            let text_holds = finds(text, &replacement.text);
            match (id_holds, text_holds) {
                (true, false) => ("text", text, new_text),
                (false, true) => ("id", id, new_id),
                _ => {
                    return Err(unsupported(
                        "neither its `id` nor its text matches any more",
                    ));
                }
            }
        }
        (Some(id), None) => ("id", id, new_id.or(new_text)),
        (None, Some(text)) => ("text", text, new_text.or(new_id)),
        (None, None) => return Err(unsupported("its selector has neither `id` nor text")),
    };
    let (new_key, new_value) =
        new.ok_or_else(|| unsupported("no `id` or text selects only the replacement element"))?;
    let same_value = match new_key {
        "id" => &replacement.id,
        _ => &replacement.text,
    };
    // The step already names this value, escaped or not, so writing it again would repair nothing.
    if old_key == new_key && (*old_value == new_value || same_value.as_ref() == Some(old_value)) {
        return Err(HealGuardError::NoChange);
    }

    let mut path = step.path.clone();
    path.extend(target.path.iter().cloned());
    let expected = {
        let mut documents =
            parse_yaml_documents(original_yaml).map_err(|err| HealGuardError::InvalidFlow {
                which: "original",
                detail: err.to_string(),
            })?;
        let selector = value_at_mut(&mut documents[step.document], &path)
            .ok_or_else(|| unsupported("the step was not found again"))?;
        let value = YamlValue::String(new_value.clone());
        match selector {
            YamlValue::Map(entries) => {
                for entry in entries.iter_mut().filter(|(key, _)| key == old_key) {
                    *entry = (new_key.to_string(), value.clone());
                }
            }
            scalar if new_key == "text" => *scalar = value,
            scalar => *scalar = YamlValue::Map(vec![(new_key.to_string(), value)]),
        }
        documents
    };

    let last_key = match target.path.last() {
        Some(PathSegment::Key(key)) if target.is_scalar => key.as_str(),
        _ => old_key,
    };
    let edit = ScalarEdit {
        key: last_key,
        old_value,
        new_key: (!target.is_scalar).then_some(new_key),
        as_mapping: target.is_scalar && new_key == "id",
        new_value: &new_value,
    };
    let region = step_region(original_yaml, step, &flow.steps);
    let patched = edit
        .attempts(original_yaml, region)
        .take(MAX_EDIT_ATTEMPTS)
        .find(|candidate| {
            parse_yaml_documents(candidate)
                .is_ok_and(|documents| same_documents(&documents, &expected))
        })
        .ok_or_else(|| unsupported("its selector is written in a form that cannot be edited"))?;
    validate_assertion_locked_patch(original_yaml, &patched, cfg)?;
    Ok(patched)
}

fn same_documents(left: &[YamlValue], right: &[YamlValue]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .all(|(left, right)| canonical_json(left) == canonical_json(right))
}

fn value_at_mut<'a>(value: &'a mut YamlValue, path: &[PathSegment]) -> Option<&'a mut YamlValue> {
    path.iter()
        .try_fold(value, |value, segment| match (value, segment) {
            (YamlValue::Seq(items), PathSegment::Index(i)) => items.get_mut(*i),
            (YamlValue::Map(entries), PathSegment::Key(key)) => entries
                .iter_mut()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value),
            _ => None,
        })
}

/// Byte range from the line of `step` to the line of the next step.
fn step_region(yaml: &str, step: &FlatStep, steps: &[FlatStep]) -> std::ops::Range<usize> {
    let line_start = |line: u32| {
        yaml.split_inclusive('\n')
            .take(line.saturating_sub(1) as usize)
            .map(str::len)
            .sum::<usize>()
    };
    let Some(line) = step.line else {
        return 0..yaml.len();
    };
    let next = steps
        .iter()
        .filter_map(|other| other.line)
        .filter(|other| *other > line)
        .min();
    line_start(line)..next.map_or(yaml.len(), line_start)
}

struct ScalarEdit<'a> {
    /// The key whose value is replaced.
    key: &'a str,
    old_value: &'a str,
    /// What `key` becomes, or `None` to keep it.
    new_key: Option<&'a str>,
    /// Write `{ id: ... }` where a plain text was.
    as_mapping: bool,
    new_value: &'a str,
}

impl ScalarEdit<'_> {
    /// `yaml` with each place in `region` edited that could be the value. The caller parses the results
    /// to find the right one.
    fn attempts<'s>(
        &'s self,
        yaml: &'s str,
        region: std::ops::Range<usize>,
    ) -> impl Iterator<Item = String> + 's {
        let spellings = [
            (
                self.old_value.to_string(),
                quote_plain as fn(&str) -> String,
            ),
            (quote_single(self.old_value), quote_single),
            (quote_double(self.old_value), quote_double),
        ];
        let text = &yaml[region.clone()];
        text.match_indices(self.key).flat_map(move |(at, key)| {
            let rest = &text[at + key.len()..];
            let after_colon = rest.trim_start_matches(' ').strip_prefix(':');
            let value_at = after_colon.map(|after| {
                let value = after.trim_start_matches([' ', '\t']);
                region.start + at + key.len() + (rest.len() - value.len())
            });
            let key_at = region.start + at;
            let spellings = spellings.clone();
            value_at.into_iter().flat_map(move |value_at| {
                let edits: Vec<String> = spellings
                    .iter()
                    .filter(|(old, _)| yaml[value_at..].starts_with(old.as_str()))
                    .map(|(old, quote)| {
                        let new_key = self.new_key.unwrap_or(self.key);
                        let new_value = quote(self.new_value);
                        let new_value = if self.as_mapping {
                            format!("{{ id: {} }}", quote_double(self.new_value))
                        } else {
                            new_value
                        };
                        format!(
                            "{}{new_key}{}{new_value}{}",
                            &yaml[..key_at],
                            &yaml[key_at + self.key.len()..value_at],
                            &yaml[value_at + old.len()..]
                        )
                    })
                    .collect();
                edits
            })
        })
    }
}

/// Without quotes if that is safe.
fn quote_plain(value: &str) -> String {
    let is_word = |ch: char| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | ' ' | '.');
    let reserved = ["true", "false", "null", "yes", "no", "on", "off", "y", "n"];
    let safe = value.starts_with(|ch: char| ch.is_ascii_alphabetic())
        && value.ends_with(|ch: char| ch.is_ascii_alphanumeric())
        && value.chars().all(is_word)
        && !reserved.contains(&value.to_ascii_lowercase().as_str());
    if safe {
        value.to_string()
    } else {
        quote_double(value)
    }
}

fn quote_single(value: &str) -> String {
    if value.chars().any(char::is_control) {
        return quote_double(value);
    }
    format!("'{}'", value.replace('\'', "''"))
}

/// A JSON string is also a YAML string.
fn quote_double(value: &str) -> String {
    serde_json::Value::from(value).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow_assertions::{asserting_flow_references, assertions_sha256};
    use crate::flow_closure::{ClosureFile, FlowClosure};
    use crate::flow_references::FlowReferenceKind;

    const FLOW: &str = r#"# Saves a note.
appId: com.example.notes
---
- launchApp
- tapOn: "New note" # opens the editor
- inputText: hello
- tapOn:
    id: save_button
- assertVisible: "Saved"
- tapOn: Back
- extendedWaitUntil:
    visible: "Notes"
    timeout: 5000
"#;

    fn check(candidate: &str) -> Result<HealPatchAudit, HealGuardError> {
        validate_assertion_locked_patch(FLOW, candidate, &HealGuardConfig::default())
    }

    fn check_edit(from: &str, to: &str) -> Result<HealPatchAudit, HealGuardError> {
        let candidate = FLOW.replacen(from, to, 1);
        assert_ne!(candidate, FLOW, "{from:?} is in the flow");
        check(&candidate)
    }

    fn element(id: &str, label: &str, role: &str) -> CandidateElement {
        CandidateElement {
            id: id.to_string(),
            label: label.to_string(),
            role: role.to_string(),
            enabled: true,
            interactive: true,
            ..CandidateElement::default()
        }
    }

    fn by_text(text: &str) -> SelectorQuery {
        SelectorQuery {
            text: Some(text.to_string()),
            ..SelectorQuery::default()
        }
    }

    fn by_id(id: &str) -> SelectorQuery {
        SelectorQuery {
            id: Some(id.to_string()),
            ..SelectorQuery::default()
        }
    }

    fn replacement(id: Option<&str>, text: Option<&str>) -> ScoredCandidate {
        ScoredCandidate {
            id: id.map(str::to_string),
            text: text.map(str::to_string),
            role: None,
            score: 0.9,
            unique_id: true,
            unique_text: true,
            spelling_of_id: Spelling::default(),
            spelling_of_text: Spelling::default(),
        }
    }

    #[test]
    fn accepts_a_selector_only_fix() {
        let audit = check_edit("id: save_button", "id: save_note_button").unwrap();
        assert_eq!(audit.changed_step_count, 1);
        assert_eq!(audit.changed_steps[0].kind, StepChangeKind::Edited);
        assert_eq!(audit.changed_steps[0].line, Some(7));
        assert!(!audit.diff.auto_commit);
        assert_eq!(audit.diff.affected_files, ["flow.yaml"]);
        assert_eq!(
            audit.diff.contents,
            "--- a/flow.yaml\n+++ b/flow.yaml\n@@ -5,7 +5,7 @@\n - tapOn: \"New note\" # opens the editor\n - inputText: hello\n - tapOn:\n-    id: save_button\n+    id: save_note_button\n - assertVisible: \"Saved\"\n - tapOn: Back\n - extendedWaitUntil:\n"
        );
    }

    #[test]
    fn accepts_an_added_navigation_step() {
        let audit = check_edit("- inputText", "- tapOn: Continue\n- inputText").unwrap();
        assert_eq!(audit.changed_steps[0].kind, StepChangeKind::Added);
    }

    #[test]
    fn rejects_every_changed_assertion() {
        let cases = [
            ("- assertVisible: \"Saved\"\n", ""),
            ("assertVisible: \"Saved\"", "assertVisible: \".*\""),
            (
                "assertVisible: \"Saved\"",
                "assertVisible:\n    text: Saved\n    optional: true",
            ),
            ("assertVisible", "assertNotVisible"),
            ("timeout: 5000", "timeout: 60000"),
            ("- tapOn: Back", "- assertVisible: Extra\n- tapOn: Back"),
        ];
        for (from, to) in cases {
            let result = check_edit(from, to);
            assert!(
                matches!(result, Err(HealGuardError::AssertionMismatch { .. })),
                "{from:?} -> {to:?}: {result:?}"
            );
        }
    }

    #[test]
    fn rejects_reordered_assertions() {
        let original = "- tapOn: A\n- assertVisible: One\n- assertVisible: Two\n";
        let candidate = "- tapOn: A\n- assertVisible: Two\n- assertVisible: One\n";
        let result =
            validate_assertion_locked_patch(original, candidate, &HealGuardConfig::default());
        assert!(
            matches!(result, Err(HealGuardError::AssertionMismatch { .. })),
            "{result:?}"
        );
    }

    #[test]
    fn rejects_a_step_moved_across_an_assertion() {
        // The assertion hash alone does not see this.
        let candidate = FLOW.replace(
            "- assertVisible: \"Saved\"\n- tapOn: Back\n",
            "- tapOn: Back\n- assertVisible: \"Saved\"\n",
        );
        let path = "flow.yaml";
        assert_eq!(
            flow_assertions_sha256(path, FLOW).unwrap(),
            flow_assertions_sha256(path, &candidate).unwrap()
        );
        let result = check(&candidate);
        assert!(
            matches!(result, Err(HealGuardError::MovedAcrossAssertion { .. })),
            "{result:?}"
        );
    }

    #[test]
    fn rejects_new_scripts() {
        for step in [
            "- evalScript: ${output.ok = true}\n- inputText",
            "- runScript: fake.js\n- inputText",
            "- tapOn: ${maestro.copiedText}\n- inputText",
        ] {
            let result = check_edit("- inputText", step);
            assert!(
                matches!(result, Err(HealGuardError::ScriptInjection { .. })),
                "{step}: {result:?}"
            );
        }
    }

    #[test]
    fn rejects_header_changes_and_newly_optional_steps() {
        let result = check_edit("com.example.notes", "com.example.fake");
        assert!(
            matches!(result, Err(HealGuardError::HeaderChanged { ref key }) if key == "appId"),
            "{result:?}"
        );
        let result = check_edit("id: save_button", "id: save_button\n    optional: true");
        assert!(
            matches!(result, Err(HealGuardError::StepMadeOptional { .. })),
            "{result:?}"
        );
    }

    #[test]
    fn enforces_the_edit_budget() {
        let steps = |n: usize| {
            let added = "- tapOn: More\n".repeat(n);
            FLOW.replace("- inputText", &format!("{added}- inputText"))
        };
        assert_eq!(check(&steps(6)).unwrap().changed_step_count, 6);
        assert_eq!(
            check(&steps(7)),
            Err(HealGuardError::TooManyChangedSteps { changed: 7, max: 6 })
        );
        assert!(matches!(
            check(&steps(3_000)),
            Err(HealGuardError::TooManyChangedSteps { .. })
        ));
    }

    #[test]
    fn rejects_no_change_and_invalid_yaml() {
        assert_eq!(check(FLOW), Err(HealGuardError::NoChange));
        let only_comment = FLOW.replace("# opens the editor", "# opens it");
        assert_eq!(check(&only_comment), Err(HealGuardError::NoChange));
        for broken in [
            "",
            "- tapOn: [",
            "appId: x\n",
            "a: 1\n---\n- back\n---\n- back\n",
        ] {
            assert!(
                matches!(
                    check(broken),
                    Err(HealGuardError::InvalidFlow {
                        which: "candidate",
                        ..
                    })
                ),
                "{broken:?}"
            );
        }
    }

    #[test]
    fn ranks_renamed_labels_and_ids_first() {
        let screen = [
            element("cancel_button", "Cancel", "Button"),
            element("title_field", "Title", "TextField"),
            element("save_note_button", "Save note", "Button"),
            element("", "Settings", "Button"),
        ];
        for query in [by_id("save_button"), by_id("saveBtn"), by_text("Save")] {
            let ranked = rank_selector_candidates(&query, &screen);
            assert_eq!(
                ranked[0].id.as_deref(),
                Some("save_note_button"),
                "{query:?}"
            );
            assert!(ranked[0].score >= DEFAULT_MIN_CONFIDENCE, "{ranked:?}");
            assert!(ranked[1].score < DEFAULT_MIN_CONFIDENCE, "{ranked:?}");
            assert!(ranked[0].unique_id && ranked[0].unique_text);
        }
        let login = [
            element("", "Log in", "Button"),
            element("", "Sign up", "Button"),
        ];
        let ranked = rank_selector_candidates(&by_text("Sign in"), &login);
        assert_eq!(ranked[0].text.as_deref(), Some("Log in"), "{ranked:?}");
    }

    #[test]
    fn unrelated_and_opposite_elements_stay_below_the_threshold() {
        let screen = [
            element("", "Settings", "Button"),
            element("", "Help", "Button"),
            element("", "Item 2", "Button"),
        ];
        for query in [by_text("Save"), by_id("checkout_button"), by_text("Item 1")] {
            for candidate in rank_selector_candidates(&query, &screen) {
                assert!(
                    candidate.score < DEFAULT_MIN_CONFIDENCE,
                    "{query:?}: {candidate:?}"
                );
            }
        }
        let out = [element("", "Sign out", "Button")];
        let ranked = rank_selector_candidates(&by_text("Sign in"), &out);
        assert!(ranked[0].score < DEFAULT_MIN_CONFIDENCE, "{ranked:?}");
    }

    #[test]
    fn position_and_order_are_deterministic() {
        let at = |id: &str, y: f64| CandidateElement {
            bounds: Some(NormalizedBounds {
                x: 0.1,
                y,
                width: 0.8,
                height: 0.05,
            }),
            ..element(id, "Open", "Button")
        };
        let query = SelectorQuery {
            bounds: at("", 0.8).bounds,
            ..by_text("Open")
        };
        let mut screen = vec![at("b", 0.1), at("a", 0.1), at("c", 0.8)];
        screen[0].bounds.as_mut().unwrap().x = 0.95;
        let ids = |screen: &[CandidateElement], query: &SelectorQuery| -> Vec<String> {
            rank_selector_candidates(query, screen)
                .into_iter()
                .filter_map(|c| c.id)
                .collect()
        };
        assert_eq!(ids(&screen, &query)[0], "c");
        assert_eq!(ids(&screen, &by_text("Open")), ["a", "b", "c"]);
        screen.reverse();
        assert_eq!(ids(&screen, &by_text("Open")), ["a", "b", "c"]);
        let ranked = rank_selector_candidates(&by_text("Open"), &screen);
        assert!(ranked.iter().all(|c| c.unique_id && !c.unique_text));
    }

    #[test]
    fn patches_only_the_failing_selector() {
        assert_eq!(step_index_at_line(FLOW, 7), Some(3));
        let patched = propose_deterministic_selector_patch(
            FLOW,
            3,
            &replacement(Some("save_note_button"), Some("Save note")),
        )
        .unwrap();
        assert_eq!(patched, FLOW.replace("save_button", "save_note_button"));

        let patched =
            propose_deterministic_selector_patch(FLOW, 1, &replacement(None, Some("Add \"note\"")))
                .unwrap();
        assert_eq!(
            patched,
            FLOW.replace("\"New note\" #", r#""Add \"note\"" #"#)
        );

        // No text to use, so the text becomes an id, and the other way around.
        let patched =
            propose_deterministic_selector_patch(FLOW, 1, &replacement(Some("add"), None)).unwrap();
        assert!(
            patched.contains("- tapOn: { id: \"add\" } # opens"),
            "{patched}"
        );
        let patched =
            propose_deterministic_selector_patch(FLOW, 3, &replacement(None, Some("Save note")))
                .unwrap();
        assert!(
            patched.contains("- tapOn:\n    text: Save note\n"),
            "{patched}"
        );
    }

    #[test]
    fn patches_steps_in_blocks_and_flow_style() {
        let flow = "- repeat:\n    times: 2\n    commands:\n      - tapOn: {id: 'next', index: 0}\n      - scrollUntilVisible:\n          element: Finish\n- assertVisible: Done\n";
        let patched =
            propose_deterministic_selector_patch(flow, 0, &replacement(Some("go_on"), None))
                .unwrap();
        assert_eq!(patched, flow.replace("'next'", "'go_on'"));
        let patched =
            propose_deterministic_selector_patch(flow, 1, &replacement(None, Some("The end")))
                .unwrap();
        assert_eq!(patched, flow.replace("Finish", "The end"));
    }

    #[test]
    fn refuses_steps_that_it_must_not_patch() {
        let new = replacement(Some("new"), Some("New"));
        let patch =
            |index, new: &ScoredCandidate| propose_deterministic_selector_patch(FLOW, index, new);
        // The assertion, the text input, and a step that does not exist.
        for index in [2, 4] {
            assert!(
                matches!(
                    patch(index, &new),
                    Err(HealGuardError::UnsupportedStep { .. })
                ),
                "{index}"
            );
        }
        assert_eq!(
            patch(99, &new),
            Err(HealGuardError::StepNotFound { index: 99 })
        );

        let weak = ScoredCandidate {
            score: 0.54,
            ..new.clone()
        };
        assert!(matches!(
            patch(3, &weak),
            Err(HealGuardError::LowConfidence { .. })
        ));
        let ambiguous = ScoredCandidate {
            unique_id: false,
            unique_text: false,
            ..new
        };
        assert!(matches!(
            patch(3, &ambiguous),
            Err(HealGuardError::UnsupportedStep { .. })
        ));
        let script = replacement(Some("${output.x}"), None);
        assert!(matches!(
            patch(3, &script),
            Err(HealGuardError::UnsupportedStep { .. })
        ));
    }

    /// A closure whose first file is the main flow.
    fn closure(files: &[(&str, &str)]) -> FlowClosure {
        FlowClosure {
            main: files[0].0.to_string(),
            files: files
                .iter()
                .map(|(path, yaml)| ClosureFile {
                    path: (*path).to_string(),
                    sha256: String::new(),
                    bytes: yaml.as_bytes().to_vec(),
                    kind: FlowReferenceKind::Flow,
                    source: (*path).to_string(),
                })
                .collect(),
            sha256: String::new(),
        }
    }

    #[test]
    fn rejects_a_step_moved_across_a_flow_that_asserts() {
        let calls = [
            "runFlow: sub/check.yaml",
            "runFlow:\n    file: sub/check.yaml",
            "retry:\n    maxRetries: 2\n    file: sub/check.yaml",
            // Asserts only in the flow that it runs.
            "runFlow: sub/outer.yaml",
        ];
        for call in calls {
            let original = format!("- launchApp\n- tapOn: Save\n- {call}\n- tapOn: Back\n");
            let candidate = format!("- launchApp\n- {call}\n- tapOn: Save\n- tapOn: Back\n");
            let with_main = |main: &str| {
                closure(&[
                    ("main.yaml", main),
                    ("sub/check.yaml", "- assertVisible: Saved\n"),
                    ("sub/outer.yaml", "- runFlow: ../sub/check.yaml\n"),
                    ("sub/plain.yaml", "- tapOn: Menu\n"),
                ])
            };
            // Neither hash sees the move.
            assert_eq!(
                assertions_sha256(&with_main(&original)).unwrap(),
                assertions_sha256(&with_main(&candidate)).unwrap()
            );
            let known = asserting_flow_references(&with_main(&original), "main.yaml").unwrap();
            assert_eq!(known.len(), 1, "{call}");
            for asserting_files in [Some(known), None] {
                let cfg = HealGuardConfig {
                    asserting_files,
                    ..HealGuardConfig::default()
                };
                let result = validate_assertion_locked_patch(&original, &candidate, &cfg);
                assert!(
                    matches!(result, Err(HealGuardError::MovedAcrossAssertion { .. })),
                    "{call}: {result:?}"
                );
            }
        }
    }

    #[test]
    fn rejects_a_moved_step_however_it_is_written() {
        let moves = [
            ("stopApp", "stopApp: c.d"),
            ("launchApp", "launchApp: {permissions: {all: allow}}"),
            ("tapOn: {point: '5%,10%'}", "tapOn: {point: '05.0%,10.0%'}"),
            (
                "scrollUntilVisible: {element: X}",
                "scrollUntilVisible: {element: X, visibilityPercentage: 101}",
            ),
            ("tapOn: Save", "tapOn: {text: Save}"),
            ("tapOn: Save", "tapOn: {text: ^Save$, optional: true}"),
            ("inputText: Foo", "inputText: {text: Foo}"),
            // Not the same step, but no selector repair needs this either.
            ("launchApp", "launchApp: {clearState: true}"),
        ];
        for (one, other) in moves {
            for (before, after) in [(one, other), (other, one)] {
                for call in ["runFlow: check.yaml", "assertVisible: Saved"] {
                    let original = format!("appId: c.d\n---\n- {before}\n- {call}\n- back\n");
                    let candidate = format!("appId: c.d\n---\n- {call}\n- {after}\n- back\n");
                    let with_main = |main| {
                        closure(&[
                            ("main.yaml", main),
                            ("check.yaml", "- assertVisible: Saved\n"),
                        ])
                    };
                    assert_eq!(
                        assertions_sha256(&with_main(&original)).unwrap(),
                        assertions_sha256(&with_main(&candidate)).unwrap()
                    );
                    let cfg = HealGuardConfig {
                        asserting_files: Some(
                            asserting_flow_references(&with_main(&original), "main.yaml").unwrap(),
                        ),
                        ..HealGuardConfig::default()
                    };
                    // Both directions across the call.
                    for (from, to) in [(&original, &candidate), (&candidate, &original)] {
                        let result = validate_assertion_locked_patch(from, to, &cfg);
                        assert!(
                            matches!(result, Err(HealGuardError::MovedAcrossAssertion { .. })),
                            "{before} -> {after}: {result:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn rejects_steps_that_trade_places_across_an_assertion() {
        let check = |first: &str, second: &str, new_first: &str, new_second: &str| {
            let flow = |one: &str, two: &str| format!("- {one}\n- assertVisible: Ready\n- {two}\n");
            validate_assertion_locked_patch(
                &flow(first, second),
                &flow(new_first, new_second),
                &HealGuardConfig::default(),
            )
        };
        let trades = [
            ["tapOn: Save", "tapOn: Back", "tapOn: Back", "tapOn: Save"],
            // The same, but written differently too.
            [
                "tapOn: Save",
                "tapOn: Back",
                "tapOn: {text: Back}",
                "tapOn: {text: Save}",
            ],
            [
                "tapOn: {text: Save, index: 1}",
                "tapOn: Back",
                "tapOn: {text: Back, label: x, timeout: 9, delay: 1}",
                "tapOn: {optional: false, index: 1, text: Save}",
            ],
            [
                "doubleTapOn: A",
                "doubleTapOn: 5",
                "doubleTapOn: {text: '5'}",
                "doubleTapOn: {text: A}",
            ],
            [
                "longPressOn: A",
                "longPressOn: B",
                "longPressOn: {text: B}",
                "longPressOn: {text: A}",
            ],
            [
                "inputText: A",
                "inputText: B",
                "inputText: {text: B}",
                "inputText: {text: A}",
            ],
            [
                "openLink: 'a:b'",
                "openLink: 'a:c'",
                "openLink: {link: 'a:c'}",
                "openLink: {link: 'a:b'}",
            ],
            [
                "launchApp",
                "launchApp: a.b",
                "launchApp: {appId: a.b}",
                "launchApp: {}",
            ],
            [
                "stopApp: a.b",
                "stopApp: c.d",
                "stopApp: {appId: c.d}",
                "stopApp: {appId: a.b}",
            ],
            [
                "clearState: a.b",
                "clearState: c.d",
                "clearState: {appId: c.d}",
                "clearState: {appId: a.b}",
            ],
            [
                "eraseText: 3",
                "eraseText: 4",
                "eraseText: {charactersToErase: 4}",
                "eraseText: {charactersToErase: 3}",
            ],
        ];
        // Selectors inside selectors, in both directions.
        let nested = [
            ("tapOn: {id: a, KEY: First}", "tapOn: {id: a, KEY: Second}"),
            (
                "tapOn: {id: a, childOf: {id: b, KEY: First}}",
                "tapOn: {id: a, childOf: {id: b, KEY: Second}}",
            ),
            (
                "scrollUntilVisible: {element: {id: a, KEY: First}}",
                "scrollUntilVisible: {element: {id: a, KEY: Second}}",
            ),
        ];
        let long = |step: &str| {
            step.replace("First", "{text: First}")
                .replace("Second", "{text: Second}")
        };
        let mut nested: Vec<[String; 4]> = [
            "above",
            "below",
            "leftOf",
            "rightOf",
            "childOf",
            "containsChild",
        ]
        .iter()
        .flat_map(|key| nested.map(|(a, b)| (a.replace("KEY", key), b.replace("KEY", key))))
        .chain(
            [
                (
                    "tapOn: {id: a, containsDescendants: [First, Other]}",
                    "tapOn: {id: a, containsDescendants: [Second, Other]}",
                ),
                (
                    "scrollUntilVisible: {element: First}",
                    "scrollUntilVisible: {element: Second}",
                ),
                (
                    "swipe: {direction: UP, from: First}",
                    "swipe: {direction: UP, from: Second}",
                ),
            ]
            .map(|(a, b)| (a.to_string(), b.to_string())),
        )
        .flat_map(|(a, b)| {
            [
                [a.clone(), b.clone(), long(&b), long(&a)],
                [long(&a), long(&b), b, a],
            ]
        })
        .collect();
        // For this command, the timeout is all there is to trade.
        for [first, second] in [["500", "9000"], ["'500'", "'9000'"]] {
            nested.push(
                ["500", "9000", second, first]
                    .map(|ms| format!("waitForAnimationToEnd: {{timeout: {ms}}}")),
            );
        }
        let trades = trades
            .map(|trade| trade.map(str::to_string))
            .into_iter()
            .chain(nested);
        for [first, second, new_first, new_second] in trades {
            let result = check(&first, &second, &new_first, &new_second);
            assert!(
                matches!(result, Err(HealGuardError::MovedAcrossAssertion { .. })),
                "{first} / {second}: {result:?}"
            );
        }
        // The same steps, written differently.
        for [first, second, new_first, new_second] in [
            [
                "tapOn: {id: a, containsDescendants: [One, Two]}",
                "tapOn: {id: a, containsDescendants: [One, Three]}",
                "tapOn: {id: a, containsDescendants: [Three, {text: One}]}",
                "tapOn: {id: a, containsDescendants: [{text: Two}, One]}",
            ],
            [
                "waitForAnimationToEnd: {timeout: 500}",
                "waitForAnimationToEnd: {timeout: '09000'}",
                "waitForAnimationToEnd: {timeout: 9000}",
                "waitForAnimationToEnd: {timeout: ' 0500'}",
            ],
        ] {
            let result = check(first, second, new_first, new_second);
            assert!(
                matches!(result, Err(HealGuardError::MovedAcrossAssertion { .. })),
                "{first} / {second}: {result:?}"
            );
        }
        // Only the exact comparison sees this one: the action is the same without the timeouts.
        let result = check(
            "tapOn: {text: Save, timeout: 1}",
            "tapOn: {text: Save, timeout: 9}",
            "tapOn: {text: Save, timeout: 9}",
            "tapOn: {text: Save, timeout: 1}",
        );
        assert!(
            matches!(result, Err(HealGuardError::MovedAcrossAssertion { .. })),
            "{result:?}"
        );
        let edited = check(
            "tapOn: Save",
            "tapOn: Back",
            "tapOn: {text: Save note}",
            "tapOn: {text: Go back}",
        );
        assert!(edited.is_ok(), "{edited:?}");
    }

    #[test]
    fn accepts_repairs_that_stay_in_their_segments() {
        let flow = "- launchApp\n- tapOn: Old\n- tapOn: Extra\n- runFlow: check.yaml\n- tapOn: Last\n- assertVisible: Done\n";
        for edits in [
            &[("Old", "New")][..],
            &[("Old", "{id: new}"), ("Last", "{text: Final, index: 1}")],
            &[("- tapOn: Old", "- scroll\n- tapOn: Old")],
            &[("- tapOn: Extra\n", "")],
            &[
                ("Old", "New"),
                ("- tapOn: Last", "- tapOn: Menu\n- tapOn: Last"),
            ],
        ] {
            let candidate = edits.iter().fold(flow.to_string(), |yaml, (from, to)| {
                assert!(yaml.contains(from), "{from}");
                yaml.replacen(from, to, 1)
            });
            let result =
                validate_assertion_locked_patch(flow, &candidate, &HealGuardConfig::default());
            assert!(result.is_ok(), "{edits:?}: {result:?}");
        }
    }

    #[test]
    fn a_step_may_move_across_a_flow_without_assertions() {
        let original = "- tapOn: Save\n- runFlow: plain.yaml\n- assertVisible: Saved\n";
        let candidate = "- runFlow: plain.yaml\n- tapOn: Save\n- assertVisible: Saved\n";
        let files = [("main.yaml", original), ("plain.yaml", "- tapOn: Menu\n")];
        let known = asserting_flow_references(&closure(&files), "main.yaml").unwrap();
        assert!(known.is_empty());
        let cfg = HealGuardConfig {
            asserting_files: Some(known),
            ..HealGuardConfig::default()
        };
        assert!(validate_assertion_locked_patch(original, candidate, &cfg).is_ok());
        // A file that is not there could assert anything.
        let missing = asserting_flow_references(&closure(&files[..1]), "main.yaml").unwrap();
        assert!(missing.contains("plain.yaml"));
    }

    #[test]
    fn a_replacement_text_is_matched_literally() {
        let screen = [
            element("", "Room (new)", "Button"),
            element("", "Room new", "Button"),
        ];
        let ranked = rank_selector_candidates(&by_text("Room (now)"), &screen);
        let replacement = ranked
            .iter()
            .find(|c| c.text.as_deref() == Some("Room (new)"))
            .unwrap();
        assert!(replacement.unique_text, "{ranked:?}");
        let flow = "- tapOn: Room (now)\n- assertVisible: Done\n";
        let patched = propose_deterministic_selector_patch(flow, 0, replacement).unwrap();
        // As a pattern, `Room (new)` would also find `Room new`.
        let (_, query) = selector_of_step(&patched, 0).unwrap();
        let text = query.unwrap().text.unwrap();
        assert_eq!(text, r"Room \(new\)");
        let pattern = SelectorPattern::new(&text);
        assert!(pattern.matches("Room (new)") && !pattern.matches("Room new"));
        assert!(SelectorPattern::new("Room (new)").matches("Room new"));

        // The step already names this text, only unescaped.
        assert_eq!(
            propose_deterministic_selector_patch("- tapOn: Room (new)\n", 0, replacement),
            Err(HealGuardError::NoChange)
        );
    }

    #[test]
    fn an_element_named_like_the_escaped_text_is_no_obstacle() {
        let screen = [
            element("", "Room (new)", "Button"),
            element("", r"Room \(new\)", "Button"),
        ];
        let flow = "- tapOn: Room (now)\n- assertVisible: Done\n";
        let ranked = rank_selector_candidates(&by_text("Room (now)"), &screen);
        assert_eq!(ranked.len(), 2);
        for replacement in &ranked {
            assert!(replacement.unique_text, "{ranked:?}");
            let patched = propose_deterministic_selector_patch(flow, 0, replacement).unwrap();
            let (_, query) = selector_of_step(&patched, 0).unwrap();
            let text = query.unwrap().text.unwrap();
            let pattern = SelectorPattern::new(&text);
            let found: Vec<&str> = screen
                .iter()
                .map(|element| element.label.as_str())
                .filter(|label| pattern.matches(label))
                .collect();
            assert_eq!(found, [replacement.text.as_deref().unwrap()], "{text}");
        }

        // Two elements with the same text stay ambiguous.
        let twins = [screen[0].clone(), screen[0].clone()];
        let ranked = rank_selector_candidates(&by_text("Room (now)"), &twins);
        assert!(ranked.iter().all(|c| !c.unique_text), "{ranked:?}");
    }

    #[test]
    fn an_id_is_unique_only_if_its_pattern_is() {
        let id = "com.example:id/save";
        let unique = |other: &str| {
            let screen = [element(id, "Save", "Button"), element(other, "", "Button")];
            let ranked = rank_selector_candidates(&by_id("save"), &screen);
            let found = ranked.iter().find(|c| c.id.as_deref() == Some(id));
            found.unwrap().unique_id
        };
        assert!(unique("com.example:id/cancel"));
        assert!(!unique("com_example:id/save"));

        let flow = "- tapOn:\n    id: old\n";
        let patched_id = |id| {
            let new = replacement(Some(id), None);
            let patched = propose_deterministic_selector_patch(flow, 0, &new).unwrap();
            selector_of_step(&patched, 0)
                .unwrap()
                .1
                .unwrap()
                .id
                .unwrap()
        };
        assert_eq!(patched_id(id), id);
        assert_eq!(patched_id("row[1]"), r"row\[1\]");
    }

    #[test]
    fn a_pattern_that_still_matches_holds() {
        let flow = "- tapOn:\n    id: 'row_.*'\n    text: Old\n";
        let new = replacement(Some("row_7"), Some("New"));
        assert_eq!(
            propose_deterministic_selector_patch(flow, 0, &new).unwrap(),
            flow.replace("Old", "New")
        );
    }
}
