//! The assertion lock: which changes to a flow a repair may make.

use std::collections::{BTreeMap, BTreeSet};

use super::patch::{scalar_text, shorten, unified_diff};
use super::steps::{FlatStep, flatten_flow};
use super::{ChangedStep, HealGuardConfig, HealGuardError, HealPatchAudit, StepChangeKind};
use crate::canonical_json::canonical_json;
use crate::contracts::SourceDiff;
use crate::flow_assertions::flow_assertions_sha256;
use crate::yaml::{YamlValue, parse_yaml_documents};

/// Largest region of differing steps or lines that is compared. More is over any edit budget.
const MAX_DIFF_ITEMS: usize = 2_000;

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
pub(super) fn diff_gaps(before: &[&str], after: &[&str]) -> Option<Vec<Gap>> {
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

pub(super) fn changed_steps(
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
