//! `deja trace build` and `deja trace inspect` — turn a saved run into one HTML file, or summarize it.

use std::fs;
use std::path::{Path, PathBuf};

use deja_core::{RunTraceDocument, StepTraceRecord};
use serde_json::{Value, json};

use crate::CliDeps;
use crate::cli::{TraceArgs, TraceBuildArgs, TraceCommand};
use crate::commands::inspect::load_optional_static_config;
use crate::exit_codes::{EXIT_OK, EXIT_USAGE_OR_CONFIG};
use crate::fs_safe::{
    ensure_confined_parent_dir, lexical_normalize, path_inside,
    write_atomic_nofollow_excl_with_mode,
};
use crate::output::{RedactionContext, failure_category_wire, workspace_relative_display};
use crate::trace::html::{canonical_parent, load_images, render_html};
use crate::trace::load::{LoadedTrace, load, load_network};
use crate::trace::{confine_output_path, redact_document, redact_network};

const SLOWEST_STEPS: usize = 5;

/// Error code and message.
type Failure = (&'static str, String);

struct Context<'a> {
    workspace_root: PathBuf,
    redaction: RedactionContext,
    json: bool,
    deps: &'a CliDeps,
}

pub fn run(args: &TraceArgs, explicit_config: Option<&Path>, json: bool, deps: &CliDeps) -> u8 {
    let mut context = Context {
        workspace_root: fs::canonicalize(&deps.cwd).unwrap_or_else(|_| deps.cwd.clone()),
        redaction: RedactionContext::new(&deps.cwd, deps.home_dir.as_deref(), &[], &deps.env),
        json,
        deps,
    };
    let result = context
        .use_config(explicit_config)
        .and_then(|()| match args.command {
            TraceCommand::Build(ref args) => context.build(args),
            TraceCommand::Inspect(ref args) => context.inspect(&args.input),
        });
    let Err((code, message)) = result else {
        return EXIT_OK;
    };
    let message = context.redaction.redact_str(&message);
    if json {
        let error = json!({"error": {"code": code, "message": message}});
        deps.output.writeln_stdout(&pretty(&error));
    } else {
        deps.output
            .writeln_stderr(&format!("deja trace error: {message}"));
    }
    EXIT_USAGE_OR_CONFIG
}

impl Context<'_> {
    /// The config, if there is one, names the workspace and more values to redact.
    fn use_config(&mut self, explicit_config: Option<&Path>) -> Result<(), Failure> {
        let config = load_optional_static_config(explicit_config, self.deps)
            .map_err(|err| ("CONFIG_ERROR", err))?;
        if let Some(config) = config {
            self.redaction = RedactionContext::with_flow_env(
                &config.workspace_root,
                self.deps.home_dir.as_deref(),
                &config.forbidden_values,
                &self.deps.env,
                &config.env,
            );
            self.workspace_root = config.workspace_root;
        }
        Ok(())
    }

    /// Loads the input. It must be redacted before use: an old file may hold a value that was only later
    /// added to `secrets`.
    fn load(&self, input: &Path) -> Result<LoadedTrace, Failure> {
        let input = lexical_normalize(&self.deps.cwd.join(input));
        load(&input, &self.workspace_root)
            .map_err(|err| ("INVALID_TRACE", format!("{}: {err}", input.display())))
    }

    fn build(&self, args: &TraceBuildArgs) -> Result<(), Failure> {
        let mut loaded = self.load(&args.input)?;
        let input_dir = canonical_parent(&loaded.default_out)
            .map_err(|err| ("INVALID_TRACE", err.to_string()))?;
        // A bundle downloaded from CI is often outside the workspace, so its own directory is fine too.
        let roots = [self.workspace_root.as_path(), input_dir.as_path()];
        let refused = |err: String| ("OUTPUT_PATH_REFUSED", err);
        let out = args.out.as_deref().unwrap_or(&loaded.default_out);
        let out = confine_output_path(&self.deps.cwd, out, &roots).map_err(refused)?;
        if !out
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("html"))
        {
            return Err(refused(format!(
                "`--out` must be an .html file, not {}",
                out.display()
            )));
        }
        let root = roots
            .into_iter()
            .find(|root| path_inside(root, &out))
            .unwrap_or(&input_dir);

        let write_error = |err: std::io::Error| {
            let path = out.display();
            ("OUTPUT_WRITE_ERROR", format!("cannot write {path}: {err}"))
        };
        let out_dir = ensure_confined_parent_dir(root, &out).map_err(write_error)?;
        // The files are found by their real names, which redaction may change. A link would show the name,
        // and one into another directory also the names of directories.
        let mut images = load_images(&loaded.doc, &loaded.dir, |name| {
            out_dir == loaded.dir && self.redaction.redact_str(name) == name
        });
        let names = loaded.doc.steps.iter().map(|s| s.screenshot.clone());
        let names = names.collect();
        redact_document(&mut loaded.doc, &self.redaction);
        images.use_generated_keys(&mut loaded.doc, names);
        let mut network = load_network(&loaded.dir);
        if let Some(network) = &mut network {
            redact_network(network, &self.redaction);
        }
        let html = render_html(&loaded.doc, &images, network.as_ref());
        write_atomic_nofollow_excl_with_mode(&out, html.as_bytes(), Some(0o600))
            .map_err(write_error)?;

        let path = workspace_relative_display(&self.workspace_root, &out);
        let path = self.redaction.redact_str(&path);
        let output = &self.deps.output;
        if images.omitted > 0 {
            output.writeln_stderr(&format!(
                "deja warning: {} screenshots did not fit in the file and were left out; without `--out`, the file is written next to them and can link to them",
                images.omitted
            ));
        }
        if self.json {
            output.writeln_stdout(&pretty(&json!({
                "path": path,
                "steps": loaded.doc.steps.len(),
                "embeddedScreenshots": images.embedded,
                "linkedScreenshots": images.linked,
                "omittedScreenshots": images.omitted,
            })));
        } else {
            output.writeln_stdout(&format!(
                "Wrote {path} ({} steps, {} screenshots)",
                loaded.doc.steps.len(),
                images.embedded + images.linked
            ));
            if images.linked > 0 {
                output.writeln_stderr(&format!(
                    "deja note: {} screenshots did not fit in the file and are only linked; keep it next to them",
                    images.linked
                ));
            }
        }
        Ok(())
    }

    fn inspect(&self, input: &Path) -> Result<(), Failure> {
        let mut doc = self.load(input)?.doc;
        redact_document(&mut doc, &self.redaction);
        let output = &self.deps.output;
        if self.json {
            output.writeln_stdout(&pretty(&summary_json(&doc)));
        } else {
            output.writeln_stdout(&summary_text(&doc));
        }
        Ok(())
    }
}

fn pretty(value: &Value) -> String {
    serde_json::to_string_pretty(value).expect("JSON serializes")
}

fn slowest_steps(doc: &RunTraceDocument) -> Vec<&StepTraceRecord> {
    let mut steps: Vec<_> = doc.steps.iter().collect();
    steps.sort_by_key(|step| std::cmp::Reverse(step.duration_ms));
    steps.truncate(SLOWEST_STEPS);
    steps
}

/// Number of steps with a screenshot, number with a hierarchy, and whether there is a crash report.
fn artifacts(doc: &RunTraceDocument) -> (usize, usize, bool) {
    let count = |has: fn(&StepTraceRecord) -> bool| doc.steps.iter().filter(|s| has(s)).count();
    (
        count(|step| step.screenshot.is_some()),
        count(|step| step.hierarchy.is_some()),
        doc.crash_report.is_some(),
    )
}

fn summary_json(doc: &RunTraceDocument) -> Value {
    let slowest: Vec<_> = slowest_steps(doc)
        .into_iter()
        .map(|step| {
            json!({
                "index": step.index,
                "command": step.command,
                "status": step.status,
                "durationMs": step.duration_ms,
            })
        })
        .collect();
    let failing = doc.failing_step_record().map(|step| {
        json!({
            "index": step.index,
            "attempt": step.attempt,
            "command": step.command,
            "action": step.action,
            "flowFile": step.flow_file,
            "flowLine": step.flow_line,
            "error": step.error,
            "screenshot": step.screenshot,
        })
    });
    let (screenshots, hierarchies, crash_report) = artifacts(doc);
    json!({
        "schemaVersion": doc.schema_version,
        "goal": doc.goal,
        "outcome": doc.outcome,
        "passed": doc.passed,
        "platform": doc.platform,
        "runtime": doc.runtime,
        "durationMs": doc.duration_ms,
        "steps": doc.counts(),
        "droppedSteps": doc.dropped_steps,
        "slowestSteps": slowest,
        "failingStep": failing,
        "artifacts": {
            "total": screenshots + hierarchies + usize::from(crash_report),
            "screenshots": screenshots,
            "hierarchies": hierarchies,
            "crashReport": crash_report,
        },
    })
}

fn summary_text(doc: &RunTraceDocument) -> String {
    let counts = doc.counts();
    let mut lines = vec![
        format!(
            "Déjà trace: {} (outcome={}, duration={}ms)",
            doc.goal, doc.outcome, doc.duration_ms
        ),
        format!(
            "  steps: {} total, {} passed, {} failed, {} skipped",
            counts.total, counts.passed, counts.failed, counts.skipped
        ),
    ];
    if doc.dropped_steps > 0 {
        lines.push(format!("  not recorded: {} steps", doc.dropped_steps));
    }
    if let Some(step) = doc.failing_step_record() {
        lines.push(format!("  failing step: #{} {}", step.index, step.command));
        if let Some(ref file) = step.flow_file {
            let line = step.flow_line.map(|n| format!(":{n}")).unwrap_or_default();
            lines.push(format!("    at: {file}{line}"));
        }
        if let Some(ref error) = step.error {
            let class = error.category.map_or("unknown", failure_category_wire);
            lines.push(format!("    {class}: {}", error.message));
        }
    }
    let slowest = slowest_steps(doc);
    if !slowest.is_empty() {
        lines.push("  slowest steps:".to_string());
        for step in slowest {
            lines.push(format!(
                "    #{} {}ms {}",
                step.index, step.duration_ms, step.command
            ));
        }
    }
    let (screenshots, hierarchies, crash_report) = artifacts(doc);
    lines.push(format!(
        "  artifacts: {screenshots} screenshots, {hierarchies} hierarchies{}",
        if crash_report { ", crash report" } else { "" }
    ));
    // Trace files can come from anywhere, so nothing in them may control the terminal.
    let lines: Vec<_> = lines
        .iter()
        .map(|line| line.replace(char::is_control, " "))
        .collect();
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trace::test_support::document;

    #[test]
    fn text_summary_has_no_control_characters() {
        let mut doc = document(3);
        doc.map_text(|text| format!("{text}\u{1b}[2J\nforged"));
        let text = summary_text(&doc);
        assert!(!text.contains('\u{1b}'));
        assert!(text.lines().all(|line| !line.starts_with("forged")));
        assert!(text.contains("failing step: #3"), "{text}");
    }
}
