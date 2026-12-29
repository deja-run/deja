//! Markdown summary of a `deja test` run, for `$GITHUB_STEP_SUMMARY` and pull request comments.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;

use crate::output::{
    BatchGoalResult, CliBatchRunReport, RedactionContext, failure_category_wire, healed_note,
    quarantine_hint, quarantine_summary,
};

/// Longest failure message shown, in characters.
const MAX_MESSAGE_CHARS: usize = 300;

/// Most failures listed with their message. GitHub cuts off summaries above 1 MiB.
const MAX_LISTED_FAILURES: usize = 50;

/// Renders `report`: the counts, one table row per flow, then the message of each failure.
#[must_use]
pub fn render_markdown_summary(report: &CliBatchRunReport, redaction: &RedactionContext) -> String {
    let counts = &report.counts;
    let mut out = String::new();
    let _ = writeln!(out, "## Déjà test: {}\n", report.outcome);

    let mut parts = vec![
        format!("{} passed", counts.passed),
        format!("{} flaky", counts.flaky),
        format!("{} failed", counts.failed + counts.errored + counts.drifted),
    ];
    for (count, label) in [
        (counts.healed.unwrap_or(0), "of them healed"),
        (counts.skipped, "skipped"),
        (counts.cancelled, "cancelled"),
    ] {
        if count > 0 {
            parts.push(format!("{count} {label}"));
        }
    }
    let _ = writeln!(
        out,
        "**{} {}**: {} in {}",
        counts.total,
        if counts.total == 1 { "flow" } else { "flows" },
        parts.join(", "),
        format_duration(report.duration_ms)
    );
    let mut about = vec![format!(
        "App {} on {}",
        code(&report.app_id, redaction),
        report.platform
    )];
    if let Some(ref suite) = report.suite {
        about.push(format!("suite {}", code(&suite.path, redaction)));
        if let Some(ref shard) = suite.shard {
            about.push(format!("shard {shard} of {} flows", suite.selected_flows));
        }
    }
    let _ = writeln!(out, "\n{}", about.join(", "));
    if let Some(count) = counts.quarantined {
        let _ = writeln!(out, "\n⚠️ {}", quarantine_summary(count));
    }

    if !report.goals.is_empty() {
        out.push_str(
            "\n| Flow | Status | Duration | Failed Step (file:line) | Failure Class | Evidence |\n\
             | --- | --- | ---: | --- | --- | --- |\n",
        );
        for entry in &report.goals {
            let cells = [
                code(&entry.goal, redaction),
                status(&entry.outcome)
                    + if entry.quarantined {
                        " (quarantined)"
                    } else {
                        ""
                    },
                format_duration(entry.duration_ms),
                failed_step(entry).map_or_else(String::new, |step| code(&step, redaction)),
                failure_class(entry).to_string(),
                evidence_dirs(entry)
                    .iter()
                    .map(|dir| code(dir, redaction))
                    .collect::<Vec<_>>()
                    .join("<br>"),
            ];
            let cells = cells.map(|cell| escape_pipes(&cell));
            let _ = writeln!(out, "| {} |", cells.join(" | "));
        }
    }

    let healed: Vec<String> = report
        .goals
        .iter()
        .filter_map(|entry| {
            let note = healed_note(entry)?;
            Some(format!(
                "- {}: {}",
                code(&entry.goal, redaction),
                code(&note, redaction)
            ))
        })
        .collect();
    if !healed.is_empty() {
        let _ = writeln!(out, "\n### Healed\n\n{}", healed.join("\n"));
    }

    let notes: Vec<String> = report
        .goals
        .iter()
        .flat_map(|entry| {
            let skipped = entry.retry_skipped.as_ref();
            let notes = [
                skipped.map(|why| format!("not retried: {why}")),
                quarantine_hint(entry),
            ];
            let goal = code(&entry.goal, redaction);
            let lines = notes.into_iter().flatten();
            lines.map(move |note| format!("- {goal}: {note}"))
        })
        .collect();
    if !notes.is_empty() {
        let _ = writeln!(out, "\n### Notes\n\n{}", notes.join("\n"));
    }

    let failures: Vec<(&str, &str)> = report
        .goals
        .iter()
        .filter(|entry| !entry.passed && entry.outcome != "skipped")
        .filter_map(|entry| Some((entry.goal.as_str(), entry.errors.first()?.as_str())))
        .collect();
    if !failures.is_empty() {
        out.push_str("\n### Failures\n\n");
        for (goal, message) in failures.iter().take(MAX_LISTED_FAILURES) {
            let _ = writeln!(
                out,
                "- {}: {}",
                code(goal, redaction),
                code(message, redaction)
            );
        }
        if failures.len() > MAX_LISTED_FAILURES {
            let _ = writeln!(out, "- and {} more", failures.len() - MAX_LISTED_FAILURES);
        }
    }
    for error in &report.errors {
        let _ = writeln!(out, "\nError: {}", code(error, redaction));
    }
    out
}

/// The summary of a run that stopped before it had results.
#[must_use]
pub fn render_error_markdown(message: &str, redaction: &RedactionContext) -> String {
    format!(
        "## Déjà test: error\n\nNo flow was run: {}\n",
        code(message, redaction)
    )
}

fn status(outcome: &str) -> String {
    let icon = match outcome {
        "passed" => "✅",
        "flaky" => "⚠️",
        "repaired" => "🩹",
        "skipped" | "cancelled" => "⏭️",
        _ => "❌",
    };
    format!("{icon} {outcome}")
}

fn failed_step(entry: &BatchGoalResult) -> Option<String> {
    let step = entry.report.as_ref()?.failed_step.as_ref()?;
    Some(match (step.flow_file.as_deref(), step.flow_line) {
        (Some(file), Some(line)) => format!("{file}:{line}"),
        (Some(file), None) => file.to_string(),
        (None, Some(line)) => format!("{}:{line}", entry.goal),
        (None, None) => return None,
    })
}

fn failure_class(entry: &BatchGoalResult) -> &'static str {
    entry
        .report
        .as_ref()
        .and_then(|run| run.core.failure.as_ref())
        .map_or("", |failure| failure_category_wire(failure.category))
}

/// The directories with this flow's failure evidence, one per failed attempt.
fn evidence_dirs(entry: &BatchGoalResult) -> BTreeSet<String> {
    let artifacts = entry.report.iter().flat_map(|run| &run.core.artifacts);
    artifacts
        .filter(|artifact| artifact.attempt.is_some())
        .filter_map(|artifact| Path::new(&artifact.path).parent())
        .map(|dir| dir.to_string_lossy().into_owned())
        .collect()
}

fn format_duration(ms: u64) -> String {
    let tenths = (ms + 50) / 100;
    if tenths < 600 {
        format!("{}.{} s", tenths / 10, tenths % 10)
    } else {
        let secs = (ms + 500) / 1000;
        format!("{} min {} s", secs / 60, secs % 60)
    }
}

/// `text`, redacted, as a one-line code span: nothing in it is read as Markdown or HTML.
fn code(text: &str, redaction: &RedactionContext) -> String {
    let text = redaction.redact_str(text);
    let mut line = String::with_capacity(text.len());
    for word in text.split(|c: char| c.is_whitespace() || c.is_control()) {
        if !word.is_empty() {
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(word);
        }
    }
    let mut line = line.replace('`', "'");
    if let Some((cut, _)) = line.char_indices().nth(MAX_MESSAGE_CHARS) {
        line.truncate(cut);
        line.push('…');
    }
    if line.is_empty() {
        return String::new();
    }
    format!("`{line}`")
}

/// GitHub splits table cells at `|` even inside code spans, unless it is escaped.
fn escape_pipes(cell: &str) -> String {
    // A backslash already in front would undo the escape.
    cell.replace("\\|", "\\ |").replace('|', "\\|")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn redaction() -> RedactionContext {
        RedactionContext::new(
            Path::new("/ws"),
            None,
            &["hunter2-secret".to_string()],
            &BTreeMap::new(),
        )
    }

    #[test]
    fn code_spans_stay_on_one_line_and_hide_secrets() {
        let ctx = redaction();
        assert_eq!(code("a\n b `c` <b>", &ctx), "`a b 'c' <b>`");
        assert_eq!(code(" \n", &ctx), "");
        assert!(!code("typed hunter2-secret here", &ctx).contains("hunter2"));
        let long = code(&"é".repeat(400), &ctx);
        assert_eq!(long.chars().count(), MAX_MESSAGE_CHARS + 3);
        assert_eq!(escape_pipes("`a|b\\|c`"), "`a\\|b\\ \\|c`");
    }

    #[test]
    fn durations_are_short() {
        assert_eq!(format_duration(0), "0.0 s");
        assert_eq!(format_duration(1_250), "1.3 s");
        assert_eq!(format_duration(59_940), "59.9 s");
        assert_eq!(format_duration(59_960), "1 min 0 s");
        assert_eq!(format_duration(125_400), "2 min 5 s");
    }

    #[test]
    fn an_error_summary_names_the_problem() {
        let text = render_error_markdown("no flow matches", &redaction());
        assert_eq!(
            text,
            "## Déjà test: error\n\nNo flow was run: `no flow matches`\n"
        );
    }
}
