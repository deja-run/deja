//! `deja graph` — the map of screens and actions that `deja run`, `deja remember`, `deja test`, and
//! `deja explore` record. Never touches a device.

use std::fmt::Write as _;
use std::path::Path;

use deja_core::{
    BrokenEdgeReason, GraphDiff, GraphEdge, GraphPath, UiTransitionGraph, diff_graphs,
};
use deja_store::{SqliteStoreOptions, SqliteWalkStore, StoreError, validate_store_id};
use serde::Serialize;
use serde_json::{Value, json};

use crate::CliDeps;
use crate::cli::{GraphArgs, GraphCommand, GraphFormat, GraphTargetArgs};
use crate::config::{CommandCapability, LoadConfigOptions, load_config};
use crate::exit_codes::{EXIT_FAILURE, EXIT_OK, EXIT_USAGE_OR_CONFIG, exit_code_for_store_error};
use crate::output::RedactionContext;

const GRAPH_SCHEMA_VERSION: u32 = 1;

struct GraphError {
    code: &'static str,
    message: String,
    exit: u8,
}

impl GraphError {
    fn usage(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            exit: EXIT_USAGE_OR_CONFIG,
        }
    }
}

impl From<StoreError> for GraphError {
    fn from(err: StoreError) -> Self {
        Self {
            code: err.code(),
            message: err.to_string(),
            exit: exit_code_for_store_error(&err),
        }
    }
}

/// The same result for people and for programs.
struct Output {
    text: String,
    json: Value,
}

struct Target {
    options: SqliteStoreOptions,
    app_id: String,
    platform: String,
}

impl Target {
    fn read(&self) -> Result<SqliteWalkStore, StoreError> {
        SqliteWalkStore::open_readonly(self.options.clone())
    }

    /// The stored graph, without secrets that the project did not know when it was recorded. Has to
    /// happen before anything shortens a text.
    fn graph(
        &self,
        store: &SqliteWalkStore,
        build: Option<&str>,
        redaction: &RedactionContext,
    ) -> Result<UiTransitionGraph, StoreError> {
        let graph = store.load_graph(&self.app_id, &self.platform, build)?;
        Ok(graph.redacted(&|text| redaction.redact_str(text)))
    }
}

pub fn run(
    args: &GraphArgs,
    explicit_config: Option<&Path>,
    json_mode: bool,
    deps: &CliDeps,
) -> u8 {
    let mut redaction = RedactionContext::new(&deps.cwd, deps.home_dir.as_deref(), &[], &deps.env);
    let target_args = match &args.command {
        GraphCommand::Show { target, .. }
        | GraphCommand::Path { target, .. }
        | GraphCommand::Diff { target, .. }
        | GraphCommand::Clear { target } => target,
    };
    let result = resolve_target(target_args, explicit_config, deps, &mut redaction)
        .and_then(|target| execute(&args.command, &target, &redaction));
    match result {
        Ok(output) => {
            let wants_json = json_mode
                || matches!(
                    args.command,
                    GraphCommand::Show {
                        format: GraphFormat::Json,
                        ..
                    }
                );
            if wants_json {
                deps.output
                    .writeln_stdout(&pretty(&redaction.redact_json(&output.json)));
            } else {
                deps.output
                    .write_stdout(&redaction.redact_str(&output.text));
            }
            EXIT_OK
        }
        Err(err) => {
            let message = redaction.redact_str(&err.message);
            if json_mode {
                deps.output.writeln_stdout(&pretty(&json!({
                    "schemaVersion": GRAPH_SCHEMA_VERSION,
                    "code": err.code,
                    "message": message,
                })));
            } else {
                deps.output
                    .writeln_stderr(&format!("deja graph error: {message}"));
            }
            err.exit
        }
    }
}

fn pretty(value: &Value) -> String {
    serde_json::to_string_pretty(value).expect("graph JSON")
}

fn to_json(value: &impl Serialize) -> Value {
    serde_json::to_value(value).expect("graph JSON")
}

fn resolve_target(
    args: &GraphTargetArgs,
    explicit_config: Option<&Path>,
    deps: &CliDeps,
    redaction: &mut RedactionContext,
) -> Result<Target, GraphError> {
    if let Some(store) = &args.store {
        validate_store_id(store)
            .map_err(|err| GraphError::usage("INVALID_STORE_ID", err.to_string()))?;
    }
    let config = load_config(&LoadConfigOptions {
        cwd: &deps.cwd,
        explicit_config,
        capability: CommandCapability::Static,
        device_override: None,
        build_override: None,
        env: &deps.env,
    })
    .map_err(|err| GraphError::usage("CONFIG_ERROR", err.to_string()))?;
    for warning in &config.warnings {
        deps.output.writeln_stderr(warning);
    }
    *redaction = RedactionContext::with_flow_env(
        &config.workspace_root,
        deps.home_dir.as_deref(),
        &config.forbidden_values,
        &deps.env,
        &config.env,
    );
    let mut options = SqliteStoreOptions::new(&config.workspace_root);
    if let Some(store) = &args.store {
        options = options.with_store_id(store);
    }
    Ok(Target {
        options,
        app_id: args.app_id.clone().unwrap_or(config.app_id),
        platform: args.platform.clone().unwrap_or(config.platform),
    })
}

fn execute(
    command: &GraphCommand,
    target: &Target,
    redaction: &RedactionContext,
) -> Result<Output, GraphError> {
    let (app_id, platform) = (target.app_id.as_str(), target.platform.as_str());
    match command {
        GraphCommand::Show { format, .. } => {
            let graph = target.graph(&target.read()?, None, redaction)?;
            Ok(Output {
                text: match format {
                    GraphFormat::Mermaid => graph.to_mermaid(),
                    GraphFormat::Summary | GraphFormat::Json => graph.to_agent_summary(),
                },
                json: to_json(&graph),
            })
        }
        GraphCommand::Path { from, to, .. } => {
            let graph = target.graph(&target.read()?, None, redaction)?;
            let path = graph.shortest_path(from, to).ok_or_else(|| {
                let unknown = [from, to]
                    .into_iter()
                    .find(|query| graph.matching_screens(query).is_empty());
                GraphError {
                    code: "PATH_NOT_FOUND",
                    message: match unknown {
                        Some(query) => format!("no known screen matches \"{query}\""),
                        None => format!("no known way from \"{from}\" to \"{to}\""),
                    },
                    exit: EXIT_FAILURE,
                }
            })?;
            Ok(Output {
                text: path_text(&path),
                json: to_json(&path),
            })
        }
        GraphCommand::Diff {
            from_build,
            to_build,
            ..
        } => {
            let store = target.read()?;
            let builds = store.list_graph_builds(app_id, platform)?;
            let from = resolve_build(&builds, from_build)?;
            let to = resolve_build(&builds, to_build)?;
            let diff = diff_graphs(
                &target.graph(&store, Some(from), redaction)?,
                &target.graph(&store, Some(to), redaction)?,
            );
            let mut json = to_json(&diff);
            json["schemaVersion"] = json!(GRAPH_SCHEMA_VERSION);
            json["fromBuild"] = json!(from);
            json["toBuild"] = json!(to);
            Ok(Output {
                text: diff_text(&diff),
                json,
            })
        }
        GraphCommand::Clear { .. } => {
            let store = SqliteWalkStore::open_writable(target.options.clone())?;
            let deleted = store.clear_graph(Some(app_id), Some(platform));
            store.close();
            let deleted = deleted?;
            Ok(Output {
                text: format!("deleted {deleted} graph rows of {app_id} on {platform}\n"),
                json: json!({
                    "schemaVersion": GRAPH_SCHEMA_VERSION,
                    "appId": app_id,
                    "platform": platform,
                    "deletedRows": deleted,
                }),
            })
        }
    }
}

/// The one recorded build that starts with `query`.
fn resolve_build<'a>(builds: &'a [String], query: &str) -> Result<&'a str, GraphError> {
    let wanted = query.trim().to_lowercase();
    let mut found = builds
        .iter()
        .filter(|build| !wanted.is_empty() && build.starts_with(&wanted));
    match (found.next(), found.next()) {
        (Some(build), None) => Ok(build),
        (Some(_), Some(_)) => Err(GraphError::usage(
            "AMBIGUOUS_BUILD",
            format!("more than one recorded build starts with \"{query}\""),
        )),
        (None, _) => {
            let known: Vec<&str> = builds
                .iter()
                .take(5)
                .map(|build| build.get(..12).unwrap_or(build))
                .collect();
            Err(GraphError::usage(
                "UNKNOWN_BUILD",
                format!(
                    "no graph is recorded for build \"{query}\"; the latest builds are: {}",
                    if known.is_empty() {
                        "none".to_string()
                    } else {
                        known.join(", ")
                    }
                ),
            ))
        }
    }
}

fn action_text(edge: &GraphEdge) -> String {
    let mut text = edge.action_kind.as_str().to_string();
    if !edge.label.is_empty() {
        let _ = write!(text, " \"{}\"", edge.label);
    }
    if !edge.selector.is_empty() {
        let _ = write!(text, " ({})", edge.selector);
    }
    text
}

fn path_text(path: &GraphPath) -> String {
    let mut out = format!("{} -> {}", path.from_title, path.to_title);
    out.push_str(match (path.steps.is_empty(), path.reliable) {
        (true, _) => ": already there\n",
        (_, true) => "\n",
        (_, false) => " (some of these actions often fail)\n",
    });
    for (index, step) in path.steps.iter().enumerate() {
        let _ = writeln!(
            out,
            "{}. {} -> {} [{} ok, {} failed, {} ms]",
            index + 1,
            action_text(&step.edge),
            step.to_title,
            step.edge.success_count,
            step.edge.failure_count,
            step.edge.avg_duration_ms,
        );
    }
    out
}

fn diff_text(diff: &GraphDiff) -> String {
    if diff.is_empty() {
        return "no differences\n".to_string();
    }
    let short = |fingerprint: &str| fingerprint.chars().take(8).collect::<String>();
    let mut out = String::new();
    for (mark, screens) in [("+", &diff.added_screens), ("-", &diff.missing_screens)] {
        for screen in screens {
            let _ = writeln!(
                out,
                "{mark} screen {} [{}]",
                screen.title,
                short(&screen.screen_fingerprint)
            );
        }
    }
    let mut edge = |mark: &str, edge: &GraphEdge, note: &str| {
        let _ = writeln!(
            out,
            "{mark} {} [{} -> {}]{note}",
            action_text(edge),
            short(&edge.from_screen),
            short(&edge.to_screen)
        );
    };
    for broken in &diff.broken_edges {
        let note = match broken.reason {
            BrokenEdgeReason::Missing => ": not seen anymore",
            BrokenEdgeReason::Failing => ": fails now",
        };
        edge("!", &broken.edge, note);
    }
    for new in &diff.new_edges {
        edge("+", new, "");
    }
    out
}
