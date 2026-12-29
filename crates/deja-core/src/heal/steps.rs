//! A flow as a flat list of steps, whatever blocks they are in.

use std::collections::BTreeSet;

use super::patch::find_selector;
use super::{HealGuardError, SelectorQuery};
use crate::canonical_json::canonical_json;
use crate::contracts::trim_es_whitespace;
use crate::yaml::{YamlCursor, YamlValue, parse_yaml_documents_located};

#[derive(Debug, Clone, PartialEq)]
pub(super) enum PathSegment {
    Key(String),
    Index(usize),
}

#[derive(Debug, Clone)]
pub(super) struct FlatStep {
    pub(super) command: String,
    /// The step without the steps inside it.
    pub(super) value: YamlValue,
    pub(super) canonical: String,
    /// Compared between flows: which block the step is in, and `canonical`.
    pub(super) identity: String,
    pub(super) line: Option<u32>,
    pub(super) document: usize,
    pub(super) path: Vec<PathSegment>,
    pub(super) has_block: bool,
}

impl FlatStep {
    pub(super) fn is_assertion(&self) -> bool {
        self.command.starts_with("assert") || self.command == "extendedWaitUntil"
    }

    /// Whether a step before this one proves something else after it: an assertion, or a call of a file
    /// that has one.
    pub(super) fn is_boundary(&self, asserting_files: Option<&BTreeSet<String>>) -> bool {
        self.is_assertion()
            || self
                .called_flow()
                .is_some_and(|file| asserting_files.is_none_or(|files| files.contains(file)))
    }

    /// The flow file that this step runs, as it names it.
    pub(super) fn called_flow(&self) -> Option<&str> {
        if !matches!(self.command.as_str(), "runFlow" | "retry") {
            return None;
        }
        let parameters = self.parameters()?;
        parameters
            .as_str()
            .or_else(|| parameters.get("file")?.as_str())
            .map(trim_es_whitespace)
    }

    pub(super) fn parameters(&self) -> Option<&YamlValue> {
        self.value.get(&self.command)
    }

    pub(super) fn is_optional(&self) -> bool {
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

pub(super) struct FlatFlow {
    /// Header entries other than hooks.
    pub(super) header: Vec<(String, YamlValue)>,
    /// `onFlowStart`, then the body, then `onFlowComplete`: the order in which they run. The steps of
    /// `onFlowFailure` are last, because they do not run when one of the others is the first to fail.
    pub(super) steps: Vec<FlatStep>,
}

pub(super) fn flatten_flow(yaml: &str, which: &'static str) -> Result<FlatFlow, HealGuardError> {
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
    hook("onFlowFailure", &mut flow);

    match header.map(|header| &header.value) {
        None | Some(YamlValue::Null) => {}
        Some(YamlValue::Map(entries)) => {
            flow.header = entries
                .iter()
                .filter(|(key, _)| {
                    !matches!(
                        key.as_str(),
                        "onFlowStart" | "onFlowFailure" | "onFlowComplete"
                    )
                })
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

/// Index of the step written at 1-based `line`, as [`super::propose_deterministic_selector_patch`] counts
/// them: `onFlowStart`, the body, `onFlowComplete`, then `onFlowFailure`, including steps in inline blocks. Blocks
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
