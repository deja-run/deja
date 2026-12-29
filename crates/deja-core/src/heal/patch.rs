//! Rewrites the selector of one step in place, and shows the change as a diff.

use regex::Regex;

use super::guard::{diff_gaps, validate_assertion_locked_patch};
use super::steps::{FlatStep, PathSegment, flatten_flow};
use super::{HealGuardConfig, HealGuardError, ScoredCandidate};
use crate::canonical_json::{canonical_json, js_number_to_string};
use crate::yaml::{YamlValue, parse_yaml_documents};

/// Longest `id` or text that the executor accepts in a selector.
pub(super) const MAX_SELECTOR_BYTES: usize = 4096;

/// Every attempt parses the whole file again.
const MAX_EDIT_ATTEMPTS: usize = 64;

const DIFF_CONTEXT_LINES: usize = 3;

/// Unified diff of one file.
pub(super) fn unified_diff(path: &str, before: &str, after: &str) -> String {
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

pub(super) fn shorten(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    text.chars().take(max).chain(['…']).collect()
}

const REGEX_META: &[char] = &[
    '\\', '.', '+', '*', '?', '(', ')', '|', '[', ']', '{', '}', '^', '$',
];

/// Matches like the executor does: a selector finds the exact value, and as a regular expression every
/// value that it matches as a whole.
pub(super) struct SelectorPattern<'a> {
    pub(super) raw: &'a str,
    /// `None` if only the exact value matches.
    pub(super) regex: Option<Regex>,
}

impl<'a> SelectorPattern<'a> {
    pub(super) fn new(raw: &'a str) -> Self {
        let regex = if raw.len() <= MAX_SELECTOR_BYTES && raw.contains(REGEX_META) {
            Regex::new(&format!("^(?:{raw})$")).ok()
        } else {
            None
        };
        Self { raw, regex }
    }

    pub(super) fn matches(&self, value: &str) -> bool {
        if value.is_empty() && !self.raw.is_empty() {
            return false;
        }
        value == self.raw || self.regex.as_ref().is_some_and(|re| re.is_match(value))
    }
}

/// How a selector writes the characters that mean something in a pattern.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Spelling {
    /// `Room \(new\)`
    #[default]
    Backslash,
    /// `Room \x28new\x29`, for a screen where another element is called `Room \(new\)` to the letter. A
    /// selector also finds the exact value.
    Hex,
}

impl Spelling {
    pub(super) const ALL: [Self; 2] = [Self::Backslash, Self::Hex];
}

/// How a repair writes `value` as an `id` or text, so that it finds this value and no other. The dots of
/// an `id` such as `com.example:id/save` stay as they are, like everyone writes them.
pub(super) fn selector_for(key: &str, value: &str, spelling: Spelling) -> String {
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

pub(super) struct SelectorTarget {
    /// From the step to its selector.
    path: Vec<PathSegment>,
    /// Written as `tapOn: Save` instead of a mapping.
    is_scalar: bool,
    pub(super) id: Option<String>,
    pub(super) text: Option<String>,
}

pub(super) fn scalar_text(value: &YamlValue) -> Option<String> {
    match value {
        YamlValue::String(text) => Some(text.clone()),
        YamlValue::Number(number) => Some(js_number_to_string(*number)),
        YamlValue::Bool(value) => Some(value.to_string()),
        _ => None,
    }
}

/// Finds the selector of an action. Never of an assertion: those are locked.
pub(super) fn find_selector(step: &FlatStep) -> Result<SelectorTarget, HealGuardError> {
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
/// `failed_step_index` counts like [`super::step_index_at_line`]. The result has passed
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
    let (new_id, new_text) = if replacement.source.is_pixels() {
        // Replay never matches text from pixels, so only the place can be written.
        let point = point_repair(step, &target, replacement).map_err(unsupported)?;
        (Some(point.clone()), Some(point))
    } else {
        (new_id, new_text)
    };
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
        as_mapping: (target.is_scalar && new_key != "text").then_some(new_key),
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

/// The `point` that replaces the selector of a tap, or why it cannot.
fn point_repair(
    step: &FlatStep,
    target: &SelectorTarget,
    replacement: &ScoredCandidate,
) -> Result<(&'static str, String), &'static str> {
    /// Keys next to the selector that mean the same for a point.
    const KEEP: &[&str] = &[
        "id",
        "text",
        "label",
        "optional",
        "repeat",
        "delay",
        "retryTapIfNoChange",
        "waitToSettleTimeoutMs",
    ];
    if !matches!(
        step.command.as_str(),
        "tapOn" | "longPressOn" | "doubleTapOn"
    ) {
        return Err("text that was only read from pixels can only be tapped");
    }
    let has_other_criteria = match step.parameters() {
        Some(YamlValue::Map(entries)) => {
            entries.iter().any(|(key, _)| !KEEP.contains(&key.as_str()))
        }
        _ => false,
    };
    if has_other_criteria || (target.id.is_some() && target.text.is_some()) {
        return Err("its selector says more than one `id` or text, which a point cannot replace");
    }
    if !replacement.unique_text {
        return Err("the text is on the screen more than once");
    }
    let point = replacement.point.clone();
    point
        .map(|point| ("point", point))
        .ok_or("nobody knows where the text is")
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
    /// Write a mapping with this key, such as `{ id: ... }`, where a plain text was.
    as_mapping: Option<&'a str>,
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
                        let new_value = if let Some(key) = self.as_mapping {
                            format!("{{ {key}: {} }}", quote_double(self.new_value))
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
pub(super) fn quote_plain(value: &str) -> String {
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
pub(super) fn quote_double(value: &str) -> String {
    serde_json::Value::from(value).to_string()
}
