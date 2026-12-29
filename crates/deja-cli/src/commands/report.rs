//! `deja report` and `deja test --html-report`: one HTML file about a whole run, for CI artifacts.

mod render;

use std::fs;
use std::path::{Path, PathBuf};

use deja_core::WALK_RESULT_SCHEMA_VERSION;
use serde_json::{Value, json};

use self::render::render_batch;
pub use self::render::{Rendered, render, render_error, report_page};
use crate::CliDeps;
use crate::cli::ReportArgs;
use crate::commands::inspect::load_optional_static_config;
use crate::exit_codes::{EXIT_OK, EXIT_USAGE_OR_CONFIG};
use crate::fs_safe::{
    WrittenFile, confined_path, ensure_confined_parent_dir, lexical_normalize, path_inside,
    read_to_string_nofollow_bounded, write_atomic_tracked,
};
use crate::output::{
    CliBatchRunReport, CliRunReport, RedactionContext, workspace_relative_display,
};
use crate::trace::confine_output_path;
use crate::trace::html::{MAX_EMBEDDED_BYTES, canonical_parent};

const MAX_REPORT_BYTES: u64 = 256 * 1024 * 1024;
const BATCH_KIND: &str = "deja-batch-run";
/// What a reports directory is about, in the order in which they are looked up.
const LATEST: [&str; 2] = ["batch-latest.json", "latest.json"];

/// Error code and message.
type Failure = (&'static str, String);

/// A JSON report of Déjà.
#[derive(Debug)]
pub enum Source {
    Batch(Box<CliBatchRunReport>),
    Run(Box<CliRunReport>),
}

impl Source {
    fn read(path: &Path) -> Result<Self, String> {
        let text = read_to_string_nofollow_bounded(path, MAX_REPORT_BYTES)
            .map_err(|err| format!("cannot read the report: {err}"))?;
        let value: Value = serde_json::from_str(&text)
            .map_err(|err| format!("the report is not valid JSON: {err}"))?;
        drop(text);
        let version = &value["schemaVersion"];
        if *version != WALK_RESULT_SCHEMA_VERSION {
            return Err(format!(
                "unsupported report schemaVersion {version} (expected {WALK_RESULT_SCHEMA_VERSION})"
            ));
        }
        let parsed = if value["kind"] == BATCH_KIND {
            serde_json::from_value(value).map(Self::Batch)
        } else {
            serde_json::from_value(value).map(Self::Run)
        };
        parsed.map_err(|err| format!("this is no run report: {err}"))
    }
}

/// The report of one run, which another report names by its `reportPath`.
fn read_run_report(root: &Path, relative: &str) -> Result<CliRunReport, String> {
    let path = confined_path(root, Path::new(relative)).map_err(|err| err.to_string())?;
    match Source::read(&path)? {
        Source::Run(report) => Ok(*report),
        Source::Batch(_) => Err("this is the report of several runs".to_string()),
    }
}

/// The report that `input` means: itself, or the latest one in a reports directory.
fn find_report(input: &Path) -> Result<PathBuf, String> {
    let meta =
        fs::symlink_metadata(input).map_err(|err| format!("cannot read the input: {err}"))?;
    if meta.file_type().is_symlink() {
        return Err("the input is a symbolic link".to_string());
    }
    let input = fs::canonicalize(input).map_err(|err| err.to_string())?;
    if !meta.is_dir() {
        return Ok(input);
    }
    let found = LATEST
        .iter()
        .map(|name| input.join(name))
        .find(|path| fs::symlink_metadata(path).is_ok());
    found.ok_or_else(|| {
        format!(
            "the directory has neither a {} nor a {}",
            LATEST[0], LATEST[1]
        )
    })
}

/// What the paths in the report at `path` are relative to. Reports from CI are often somewhere else than
/// in the workspace, together with their evidence.
fn artifact_root<'a>(path: &'a Path, workspace_root: &'a Path) -> &'a Path {
    path.ancestors()
        .find(|dir| dir.ends_with(".deja/reports"))
        .and_then(|reports| reports.parent()?.parent())
        .unwrap_or(workspace_root)
}

/// Whether a file name is one of an HTML page.
pub(crate) fn is_html(path: &Path) -> bool {
    path.extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("html"))
}

/// Writes the page of the batch `report`, which need not be redacted, to `out`, like [`write_page`].
pub(crate) fn write_batch_page(
    out: &Path,
    workspace_root: &Path,
    report: &CliBatchRunReport,
    redaction: &RedactionContext,
) -> std::io::Result<(Rendered, WrittenFile)> {
    let page = render_batch(report, workspace_root, redaction, None, MAX_EMBEDDED_BYTES);
    let identity = write_page(out, &page.html)?;
    Ok((page, identity))
}

/// Atomic, and readable only by the current user: screenshots are not redacted.
pub(crate) fn write_page(out: &Path, html: &str) -> std::io::Result<WrittenFile> {
    write_atomic_tracked(out, html.as_bytes(), Some(0o600))
}

/// Tells about images that are not in the page.
pub(crate) fn note_omitted(page: &Rendered, deps: &CliDeps) {
    if page.omitted_images > 0 {
        deps.output.writeln_stderr(&format!(
            "deja warning: {} screenshots did not fit in the HTML report and were left out",
            page.omitted_images
        ));
    }
}

pub fn run(args: &ReportArgs, explicit_config: Option<&Path>, json: bool, deps: &CliDeps) -> u8 {
    let mut redaction = RedactionContext::new(&deps.cwd, deps.home_dir.as_deref(), &[], &deps.env);
    let Err((code, message)) = build(args, explicit_config, json, deps, &mut redaction) else {
        return EXIT_OK;
    };
    let message = redaction.redact_str(&message);
    if json {
        let error = json!({"error": {"code": code, "message": message}});
        deps.output.writeln_stdout(&format!("{error:#}"));
    } else {
        deps.output
            .writeln_stderr(&format!("deja report error: {message}"));
    }
    EXIT_USAGE_OR_CONFIG
}

fn build(
    args: &ReportArgs,
    explicit_config: Option<&Path>,
    json: bool,
    deps: &CliDeps,
    redaction: &mut RedactionContext,
) -> Result<(), Failure> {
    // The config, if there is one, names the workspace and more values to redact.
    let config =
        load_optional_static_config(explicit_config, deps).map_err(|err| ("CONFIG_ERROR", err))?;
    let workspace_root = match config {
        Some(config) => {
            *redaction = RedactionContext::with_flow_env(
                &config.workspace_root,
                deps.home_dir.as_deref(),
                &config.forbidden_values,
                &deps.env,
                &config.env,
            );
            config.workspace_root
        }
        None => fs::canonicalize(&deps.cwd).unwrap_or_else(|_| deps.cwd.clone()),
    };

    let input = lexical_normalize(&deps.cwd.join(&args.input));
    let invalid =
        |path: &Path, err: String| ("INVALID_REPORT", format!("{}: {err}", path.display()));
    let report = find_report(&input).map_err(|err| invalid(&input, err))?;
    let source = Source::read(&report).map_err(|err| invalid(&report, err))?;

    let refused = |err: String| ("OUTPUT_PATH_REFUSED", err);
    if !is_html(&args.out) {
        return Err(refused(format!(
            "`--out` must be an .html file, not {}",
            args.out.display()
        )));
    }
    let input_dir = canonical_parent(&report).map_err(|err| invalid(&report, err.to_string()))?;
    let roots = [workspace_root.as_path(), input_dir.as_path()];
    let out = confine_output_path(&deps.cwd, &args.out, &roots).map_err(refused)?;
    let out_root = roots
        .into_iter()
        .find(|root| path_inside(root, &out))
        .unwrap_or(&input_dir);
    // The input can be called `.html` too. This compares what the paths lead to, since a file system can ignore case.
    if fs::canonicalize(&out).is_ok_and(|out| out == report) {
        return Err(refused(format!(
            "`--out` is the report that the page is made from: {}",
            args.out.display()
        )));
    }

    let page = render(
        &source,
        artifact_root(&report, &workspace_root),
        redaction,
        args.title.as_deref(),
        MAX_EMBEDDED_BYTES,
    );
    ensure_confined_parent_dir(out_root, &out)
        .and_then(|_| write_page(&out, &page.html))
        .map_err(|err| {
            let path = out.display();
            ("OUTPUT_WRITE_ERROR", format!("cannot write {path}: {err}"))
        })?;

    note_omitted(&page, deps);
    let shown =
        |path: &Path| redaction.redact_str(&workspace_relative_display(&workspace_root, path));
    if json {
        let result = json!({
            "path": shown(&out),
            "input": shown(&report),
            "flows": page.flows,
            "embeddedScreenshots": page.embedded_images,
            "omittedScreenshots": page.omitted_images,
        });
        deps.output.writeln_stdout(&format!("{result:#}"));
    } else {
        deps.output.writeln_stdout(&format!(
            "Wrote {} from {} ({} flows, {} screenshots)",
            shown(&out),
            shown(&report),
            page.flows,
            page.embedded_images
        ));
    }
    Ok(())
}
