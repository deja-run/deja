//! Triage packet for a failed flow (`deja fix`): what broke, whether the flow or the app has to change,
//! and what to look for in the app's source.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::contracts::{FailureCategory, SourceDiff};
use crate::heal::{
    CandidateElement, HealGuardConfig, ScoredCandidate, SelectorQuery,
    propose_deterministic_selector_patch_with, rank_selector_candidates, selector_of_step,
    step_index_at_line, step_strings, validate_assertion_locked_patch,
};

/// Schema version of [`FixPacket`].
pub const FIX_PACKET_SCHEMA_VERSION: u32 = 1;

const MAX_CANDIDATES: usize = 3;
/// Below this, an element has nothing to do with the missing one.
const MIN_LISTED_SCORE: f32 = 0.3;
const MAX_SEARCH_HINTS: usize = 8;
const MAX_LANDMARKS: usize = 3;
const MAX_HINT_CHARS: usize = 80;
const MAX_SUMMARY_CHARS: usize = 400;

/// What kind of problem a failure is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FixCategory {
    /// An action did not find its element.
    SelectorDrift,
    /// Something did not happen in time.
    TimingOrAnimation,
    /// The app or a link did not open.
    NavigationRegression,
    /// The app does not show what the flow asserts.
    ProductAssertion,
    AppCrash,
    /// The device, the runner or the flow file itself.
    InfraError,
}

impl FixCategory {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SelectorDrift => "selector-drift",
            Self::TimingOrAnimation => "timing-or-animation",
            Self::NavigationRegression => "navigation-regression",
            Self::ProductAssertion => "product-assertion",
            Self::AppCrash => "app-crash",
            Self::InfraError => "infra-error",
        }
    }

    fn classify(input: &FixInput<'_>) -> Self {
        if input.crash_summary.is_some() {
            return Self::AppCrash;
        }
        match input.failure_category {
            Some(FailureCategory::Selector) => Self::SelectorDrift,
            Some(FailureCategory::Navigation) => Self::NavigationRegression,
            Some(FailureCategory::ProductAssertion) => Self::ProductAssertion,
            Some(FailureCategory::AppCrash) => Self::AppCrash,
            Some(FailureCategory::Timeout) => Self::TimingOrAnimation,
            // The keyboard is often still on its way when text is typed too early.
            _ if input.error_code == Some("no_keyboard_focus") => Self::TimingOrAnimation,
            Some(FailureCategory::Runner | FailureCategory::Unknown) | None => Self::InfraError,
        }
    }

    const fn advice(self) -> &'static str {
        match self {
            Self::SelectorDrift => {
                "The step's element was not on the screen. If it was only renamed, repair the flow; if it is gone, fix the app."
            }
            Self::TimingOrAnimation => {
                "The screen was not ready in time. Look for slow loading or a missing wait before you change the flow."
            }
            Self::NavigationRegression => {
                "The app or link did not open. Check the launch path, deep links and the installed build."
            }
            Self::ProductAssertion => {
                "The app does not show what the flow asserts. Fix the app; do not change the assertion."
            }
            Self::AppCrash => "The app crashed. Fix the crash; the flow is not the problem.",
            Self::InfraError => {
                "The device, the runner or the flow file failed, not the app. Run `deja doctor`."
            }
        }
    }
}

/// Everything known about one failed attempt.
#[derive(Debug, Clone, Default)]
pub struct FixInput<'a> {
    pub goal: Option<&'a str>,
    /// Workspace-relative path of the flow that was run.
    pub flow_path: Option<&'a str>,
    /// Workspace-relative path of the file with the failing step, if it is not `flow_path`.
    pub failed_flow_file: Option<&'a str>,
    /// Contents of the file with the failing step.
    pub flow_yaml: Option<&'a str>,
    pub failed_step_index: usize,
    /// 1-based line of the failing step.
    pub failed_line: Option<u32>,
    pub failed_command: &'a str,
    pub failure_category: Option<FailureCategory>,
    pub error_code: Option<&'a str>,
    pub error_message: &'a str,
    /// Elements of the screen where the step failed.
    pub candidates: &'a [CandidateElement],
    /// Texts and ids visible on that screen, most telling first.
    pub landmarks: &'a [String],
    /// What a crash report says, such as the exception and the crashing function.
    pub crash_summary: Option<&'a str>,
    /// Functions and exception names from the crash report.
    pub crash_symbols: &'a [String],
}

/// What a person or a coding agent needs to fix one failure. Callers must redact it, because it quotes
/// the flow and the screen.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FixPacket {
    pub schema_version: u32,
    pub category: FixCategory,
    /// Whether changing the flow, and not the app, is a fix that Déjà can propose.
    pub repairable_flow: bool,
    /// `0.0..=1.0`.
    pub confidence: f32,
    pub goal: Option<String>,
    pub flow_path: Option<String>,
    /// Set if the failing step is in a file that the flow runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_flow_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_line: Option<u32>,
    pub failed_step_index: usize,
    pub failed_command: String,
    pub error_summary: String,
    pub candidate_replacements: Vec<ScoredCandidate>,
    /// Assertion-locked, but not yet run. `deja heal` runs it before it applies it.
    pub proposed_patch: Option<SourceDiff>,
    /// Strings to search the app's source for, most telling first.
    pub code_search_hints: Vec<String>,
    pub recommended_command: String,
}

/// Diagnoses a failure without a device or a model.
#[must_use]
pub fn build_fix_packet(input: &FixInput<'_>) -> FixPacket {
    let category = FixCategory::classify(input);
    let step_index = input
        .flow_yaml
        .zip(input.failed_line)
        .and_then(|(yaml, line)| step_index_at_line(yaml, line));
    let step = input
        .flow_yaml
        .zip(step_index)
        .and_then(|(yaml, index)| selector_of_step(yaml, index))
        // The file may have changed since the failure.
        .filter(|(command, _)| command == input.failed_command);
    let step_index = step_index.filter(|_| step.is_some());

    let query = match (&step, category) {
        (
            Some((_, Some(query))),
            FixCategory::SelectorDrift | FixCategory::NavigationRegression,
        ) => Some(query.clone()),
        _ => None,
    };
    let mut candidate_replacements = query
        .as_ref()
        .map(|query: &SelectorQuery| rank_selector_candidates(query, input.candidates))
        .unwrap_or_default();
    candidate_replacements.retain(|candidate| candidate.score >= MIN_LISTED_SCORE);
    candidate_replacements.truncate(MAX_CANDIDATES);

    let failed_file = input.failed_flow_file.or(input.flow_path);
    let guard = HealGuardConfig {
        flow_path: failed_file.map(str::to_string),
        ..HealGuardConfig::default()
    };
    let proposal = match (category, input.flow_yaml, step_index) {
        (FixCategory::SelectorDrift, Some(yaml), Some(index)) => {
            candidate_replacements.iter().find_map(|candidate| {
                let patched =
                    propose_deterministic_selector_patch_with(yaml, index, candidate, &guard)
                        .ok()?;
                let audit = validate_assertion_locked_patch(yaml, &patched, &guard).ok()?;
                Some((candidate.score, audit.diff))
            })
        }
        _ => None,
    };
    let confidence = match (&proposal, category) {
        (Some((score, _)), _) => *score,
        (None, FixCategory::ProductAssertion | FixCategory::AppCrash) => 0.95,
        (None, FixCategory::InfraError) => 0.7,
        (None, _) => 0.5,
    };

    let error_summary = match input.crash_summary {
        Some(crash) if !input.error_message.trim().is_empty() => {
            format!("{crash}; {}", input.error_message.trim())
        }
        Some(crash) => crash.to_string(),
        None => input.error_message.trim().to_string(),
    };

    FixPacket {
        schema_version: FIX_PACKET_SCHEMA_VERSION,
        category,
        repairable_flow: proposal.is_some(),
        confidence,
        goal: input.goal.map(str::to_string),
        flow_path: input.flow_path.map(str::to_string),
        failed_flow_file: input
            .failed_flow_file
            .filter(|file| Some(*file) != input.flow_path)
            .map(str::to_string),
        failed_line: input.failed_line,
        failed_step_index: input.failed_step_index,
        failed_command: input.failed_command.to_string(),
        error_summary: one_line(&error_summary, MAX_SUMMARY_CHARS),
        code_search_hints: code_search_hints(input, step_index),
        recommended_command: recommended_command(input, proposal.is_some()),
        candidate_replacements,
        proposed_patch: proposal.map(|(_, diff)| diff),
    }
}

fn recommended_command(input: &FixInput<'_>, repairable: bool) -> String {
    // A remembered copy is replayed by its goal; its file is not meant to be run directly.
    let stored = input
        .flow_path
        .is_some_and(|path| path.starts_with(".deja/"));
    let (run, target) = match (input.flow_path, input.goal) {
        (Some(path), _) if !stored => ("test", path),
        (_, Some(goal)) => ("run", goal),
        _ => return "deja verify --all".to_string(),
    };
    // `--` keeps a name with a leading dash from being read as an option.
    let dashes = if target.starts_with('-') { "-- " } else { "" };
    let target = format!("{dashes}{}", shell_quote(target));
    if repairable {
        format!("deja heal --apply {target}")
    } else {
        format!("deja {run} {target}")
    }
}

fn shell_quote(word: &str) -> String {
    let is_plain = |ch: char| ch.is_ascii_alphanumeric() || "/._-".contains(ch);
    if !word.is_empty() && word.chars().all(is_plain) {
        word.to_string()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

fn code_search_hints(input: &FixInput<'_>, step_index: Option<usize>) -> Vec<String> {
    let step = input
        .flow_yaml
        .zip(step_index)
        .map(|(yaml, index)| step_strings(yaml, index))
        .unwrap_or_default();
    // Without the flow, the error still quotes what was looked for.
    let quoted = if step.is_empty() {
        quoted_strings(input.error_message)
    } else {
        Vec::new()
    };
    let landmarks = input.landmarks.iter().take(MAX_LANDMARKS * 2);

    let mut hints: Vec<String> = Vec::new();
    let mut add = |raw: &str, limit: usize| {
        let hint = one_line(raw, MAX_HINT_CHARS);
        let hint = hint.trim_start_matches('^').trim_end_matches('$');
        let is_useful = hint.chars().filter(|ch| ch.is_alphanumeric()).count() >= 2
            && !hint.contains("${")
            && !is_masked(hint);
        if is_useful && hints.len() < limit && !hints.iter().any(|known| known == hint) {
            hints.push(hint.to_string());
        }
        hints.len()
    };
    let mut found = 0;
    for hint in input.crash_symbols.iter().chain(&step).chain(&quoted) {
        found = add(hint, MAX_SEARCH_HINTS - MAX_LANDMARKS);
    }
    for landmark in landmarks {
        add(landmark, found + MAX_LANDMARKS);
    }
    hints
}

/// Whether redaction removed part of `text`.
#[must_use]
pub fn is_masked(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("<redacted") || lower.contains("[redacted")
}

fn quoted_strings(message: &str) -> Vec<String> {
    let mut found = Vec::new();
    for quote in ['"', '`'] {
        let mut parts = message.split(quote);
        parts.next();
        while let (Some(inside), Some(_)) = (parts.next(), parts.next()) {
            found.push(inside.to_string());
        }
    }
    found
}

fn one_line(text: &str, max: usize) -> String {
    let joined = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if joined.chars().count() <= max {
        return joined;
    }
    joined.chars().take(max).chain(['…']).collect()
}

/// `text` as inline code that it cannot break out of.
pub(crate) fn code_span(text: &str) -> String {
    let text = one_line(text, MAX_SUMMARY_CHARS + 1);
    let longest = text.split(|ch| ch != '`').map(str::len).max().unwrap_or(0);
    let fence = "`".repeat(longest + 1);
    let pad = if text.starts_with('`') || text.ends_with('`') || text.is_empty() {
        " "
    } else {
        ""
    };
    format!("{fence}{pad}{text}{pad}{fence}")
}

/// Short Markdown for a person or an agent. Pass a packet that is already redacted.
#[must_use]
pub fn format_fix_markdown(packet: &FixPacket) -> String {
    let mut text = format!(
        "## Déjà fix: {} ({:.0}% confidence)\n\n{}\n\n",
        packet.category.as_str(),
        packet.confidence * 100.0,
        packet.category.advice()
    );
    // Writing to a `String` cannot fail.
    if let Some(ref goal) = packet.goal {
        let _ = writeln!(text, "- Goal: {}", code_span(goal));
    }
    if let Some(ref flow) = packet.flow_path {
        let _ = writeln!(text, "- Flow: {}", code_span(flow));
    }
    let mut place = String::new();
    if let Some(ref file) = packet.failed_flow_file {
        let _ = write!(place, " in {}", code_span(file));
    }
    if let Some(line) = packet.failed_line {
        let _ = write!(place, " at line {line}");
    }
    let _ = writeln!(
        text,
        "- Failed step: #{} {}{place}",
        packet.failed_step_index,
        code_span(&packet.failed_command)
    );
    if !packet.error_summary.is_empty() {
        let _ = writeln!(text, "- Error: {}", code_span(&packet.error_summary));
    }
    if !packet.candidate_replacements.is_empty() {
        text.push_str("- Closest elements on the screen:\n");
        for candidate in &packet.candidate_replacements {
            let _ = write!(text, "  - {:.2}", candidate.score);
            for (name, value) in [("id", &candidate.id), ("text", &candidate.text)] {
                if let Some(value) = value {
                    let _ = write!(text, " {name} {}", code_span(value));
                }
            }
            text.push('\n');
        }
    }
    if !packet.code_search_hints.is_empty() {
        let hints: Vec<String> = packet
            .code_search_hints
            .iter()
            .map(|h| code_span(h))
            .collect();
        let _ = writeln!(text, "- Search the app's code for: {}", hints.join(", "));
    }
    if let Some(ref patch) = packet.proposed_patch {
        let contents = patch.contents.trim_end();
        let longest = contents
            .split(|ch| ch != '`')
            .map(str::len)
            .max()
            .unwrap_or(0);
        let fence = "`".repeat(longest.max(2) + 1);
        let _ = write!(
            text,
            "\nProposed flow patch (keeps every assertion, not yet run):\n\n{fence}diff\n{contents}\n{fence}\n"
        );
    }
    let _ = write!(text, "\nNext: {}\n", code_span(&packet.recommended_command));
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redaction::redact_json;

    const FLOW: &str = "appId: com.example.notes\n---\n- launchApp\n- tapOn:\n    id: save_button\n- assertVisible: \"Total: $12\"\n";

    fn button(id: &str, label: &str) -> CandidateElement {
        CandidateElement {
            id: id.to_string(),
            label: label.to_string(),
            role: "Button".to_string(),
            enabled: true,
            interactive: true,
            ..CandidateElement::default()
        }
    }

    fn drift<'a>(candidates: &'a [CandidateElement], landmarks: &'a [String]) -> FixInput<'a> {
        FixInput {
            goal: Some("save a note"),
            flow_path: Some("flows/save.yaml"),
            flow_yaml: Some(FLOW),
            failed_step_index: 1,
            failed_line: Some(4),
            failed_command: "tapOn",
            failure_category: Some(FailureCategory::Selector),
            error_message: "Element not found: id \"save_button\"",
            candidates,
            landmarks,
            ..FixInput::default()
        }
    }

    #[test]
    fn selector_drift_gets_a_verified_patch() {
        let screen = [
            button("cancel", "Cancel"),
            button("save_note_button", "Save note"),
            button("x", "Y"),
        ];
        let landmarks = ["Edit note".to_string()];
        let packet = build_fix_packet(&drift(&screen, &landmarks));
        assert_eq!(packet.category, FixCategory::SelectorDrift);
        assert!(packet.repairable_flow);
        assert_eq!(
            packet.candidate_replacements[0].id.as_deref(),
            Some("save_note_button")
        );
        assert_eq!(packet.confidence, packet.candidate_replacements[0].score);
        let patch = packet.proposed_patch.as_ref().unwrap();
        assert_eq!(patch.affected_files, ["flows/save.yaml"]);
        assert!(
            patch.contents.contains("+    id: save_note_button\n"),
            "{patch:?}"
        );
        assert!(!patch.auto_commit);
        assert_eq!(packet.code_search_hints, ["save_button", "Edit note"]);
        assert_eq!(
            packet.recommended_command,
            "deja heal --apply flows/save.yaml"
        );

        let markdown = format_fix_markdown(&packet);
        assert!(
            markdown.starts_with("## Déjà fix: selector-drift ("),
            "{markdown}"
        );
        assert!(
            markdown.contains("```diff\n--- a/flows/save.yaml\n"),
            "{markdown}"
        );
        assert!(
            markdown.contains("Next: `deja heal --apply flows/save.yaml`"),
            "{markdown}"
        );
        let json = serde_json::to_value(&packet).unwrap();
        assert_eq!(json["schemaVersion"], 1);
        assert_eq!(json["category"], "selector-drift");
        assert_eq!(serde_json::from_value::<FixPacket>(json).unwrap(), packet);
    }

    #[test]
    fn a_removed_or_edited_step_gets_no_patch() {
        let packet = build_fix_packet(&drift(&[button("help", "Help")], &[]));
        assert!(!packet.repairable_flow && packet.proposed_patch.is_none());
        assert_eq!(packet.recommended_command, "deja test flows/save.yaml");

        // The step at this line is a different one now.
        let screen = [button("save_note_button", "Save note")];
        let stale = FixInput {
            failed_line: Some(3),
            ..drift(&screen, &[])
        };
        assert!(build_fix_packet(&stale).proposed_patch.is_none());
    }

    #[test]
    fn product_assertions_and_crashes_never_get_a_patch() {
        let screen = [button("save_note_button", "Total: $13")];
        let landmarks = ["Checkout".to_string()];
        let assertion = FixInput {
            failed_step_index: 2,
            failed_line: Some(6),
            failed_command: "assertVisible",
            failure_category: Some(FailureCategory::ProductAssertion),
            error_message: "\"Total: $12\" is not visible",
            ..drift(&screen, &landmarks)
        };
        let packet = build_fix_packet(&assertion);
        assert_eq!(packet.category, FixCategory::ProductAssertion);
        assert!(!packet.repairable_flow && packet.proposed_patch.is_none());
        assert!(packet.candidate_replacements.is_empty());
        assert_eq!(packet.code_search_hints, ["Total: $12", "Checkout"]);
        assert_eq!(packet.recommended_command, "deja test flows/save.yaml");

        // A crash wins over the missing element that it caused.
        let symbols = ["NoteStore.save()".to_string()];
        let crash = FixInput {
            crash_summary: Some("EXC_BREAKPOINT in NoteStore.save()"),
            crash_symbols: &symbols,
            ..drift(&screen, &landmarks)
        };
        let packet = build_fix_packet(&crash);
        assert_eq!(packet.category, FixCategory::AppCrash);
        assert!(!packet.repairable_flow && packet.proposed_patch.is_none());
        assert!(
            packet
                .error_summary
                .starts_with("EXC_BREAKPOINT in NoteStore.save(); ")
        );
        assert_eq!(packet.code_search_hints[0], "NoteStore.save()");
        assert!(format_fix_markdown(&packet).contains("The app crashed."));
    }

    #[test]
    fn maps_the_other_categories() {
        let category = |category, code| {
            build_fix_packet(&FixInput {
                failure_category: category,
                error_code: code,
                ..FixInput::default()
            })
            .category
        };
        use FailureCategory as F;
        assert_eq!(
            category(Some(F::Timeout), None),
            FixCategory::TimingOrAnimation
        );
        assert_eq!(
            category(Some(F::Navigation), None),
            FixCategory::NavigationRegression
        );
        assert_eq!(category(Some(F::Runner), None), FixCategory::InfraError);
        assert_eq!(category(None, None), FixCategory::InfraError);
        assert_eq!(
            category(Some(F::Unknown), Some("no_keyboard_focus")),
            FixCategory::TimingOrAnimation
        );
    }

    #[test]
    fn a_redacted_packet_has_no_secret() {
        let secret = "hunter2-secret";
        let screen = [button("save_note_button", secret)];
        let landmarks = [secret.to_string()];
        let packet = build_fix_packet(&FixInput {
            error_message: "typed hunter2-secret",
            ..drift(&screen, &landmarks)
        });
        let redactor = crate::redaction::create_redactor("/work/app", None, &[secret.to_string()]);
        let json = redact_json(&serde_json::to_value(&packet).unwrap(), &redactor);
        assert!(!json.to_string().contains(secret), "{json}");
        let packet: FixPacket = serde_json::from_value(json).unwrap();
        assert!(!format_fix_markdown(&packet).contains(secret));
    }

    #[test]
    fn commands_and_code_spans_cannot_be_broken_out_of() {
        assert_eq!(shell_quote("flows/a b;rm.yaml"), "'flows/a b;rm.yaml'");
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
        let input = FixInput {
            flow_path: Some("-x.yaml"),
            ..FixInput::default()
        };
        assert_eq!(recommended_command(&input, false), "deja test -- -x.yaml");
        let input = FixInput {
            flow_path: Some(".deja/flows/a.yaml"),
            goal: Some("save a note"),
            ..FixInput::default()
        };
        assert_eq!(
            recommended_command(&input, true),
            "deja heal --apply 'save a note'"
        );
        assert_eq!(code_span("a ``b`` \n c"), "```a ``b`` c```");
        assert_eq!(code_span("`x"), "`` `x ``");
    }
}
