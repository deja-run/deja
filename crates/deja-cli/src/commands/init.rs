//! `deja init` — set up Déjà in a project: detect the platform, app and Maestro flows, and write
//! `deja.config.json` with a starter flow, a `deja.walks.json` and, with `--ci`, a workflow.
//!
//! Everything is planned and checked before the first write. A write that fails undoes the others.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

use deja_core::{
    AssertionDigests, ClosureFile, CoreError, FlowClosure, FlowReferenceKind, ManifestWalk,
    WalkManifest, collect_flow_closure, empty_walk_manifest, is_key_like_name, normalize_goal,
    parse_walk_manifest, serialize_walk_manifest,
};
use deja_driver_android::validate_package_id;
use deja_driver_ios::validate_bundle_id;
use deja_driver_web::{validate_http_url, validate_loopback_http_url};
use deja_flow::{
    FlowFrontmatter, FlowParseError, Suite, SuiteOptions, WorkspaceConfig, closure_env,
    find_unsupported_step, matching_flow_files, parse_flow, static_app_id,
    validate_closure_app_id_confinement,
};
use deja_store::check_flows_dir;
use serde::Serialize;
use serde_json::json;

use crate::CliDeps;
use crate::cli::{InitArgs, Platform};
use crate::commands::manifest::{
    escape_unsafe_chars, has_unsafe_control_or_bidi_char, is_unsafe_control_or_bidi_char,
    posix_single_quote,
};
use crate::config::{
    ALLOW_REMOTE_URL_ENV, CommandCapability, DEVICE_PROFILE_ENV, LoadConfigOptions, is_truthy_env,
    parse_config,
};
use crate::exit_codes::{EXIT_OK, EXIT_USAGE_OR_CONFIG};
use crate::fs_safe::{
    ensure_confined_parent_dir, read_to_string_nofollow_bounded,
    write_atomic_nofollow_excl_with_mode, write_new_confined,
};
use crate::output::RedactionContext;

const REPORT_SCHEMA_VERSION: u32 = 1;
const CONFIG_FILE: &str = "deja.config.json";
const MANIFEST_FILE: &str = "deja.walks.json";
const STARTER_FLOWS_DIR: &str = "flows";
const STARTER_FLOW: &str = "flows/smoke.yaml";
const WORKFLOW_FILE: &str = ".github/workflows/deja.yml";
const GITIGNORE_FILE: &str = ".gitignore";
const GITIGNORE_ENTRY: &str = ".deja/";

/// Names of the suite's own config.
const SUITE_CONFIGS: [&str; 2] = ["config.yaml", "config.yml"];
/// Where Maestro flows usually are, in the order they are tried.
const FLOW_DIRS: [&str; 3] = [".maestro", "maestro", "flows"];
/// Where project files are looked for: the root, and the native folders of cross-platform apps.
const PROJECT_DIRS: [&str; 3] = ["", "ios", "android"];

const MAX_FLOW_BYTES: u64 = 1024 * 1024;
const MAX_SEARCH_DEPTH: usize = 16;
const MAX_SEARCH_ENTRIES: usize = 50_000;

struct InitError {
    code: &'static str,
    message: String,
}

impl InitError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

type Result<T> = std::result::Result<T, InitError>;

/// Why a flow is not in the manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct FlowIssue {
    code: &'static str,
    message: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct FlowReport {
    flow: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    goal: Option<String>,
    in_manifest: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    issue: Option<FlowIssue>,
}

struct FoundFlow {
    path: PathBuf,
    /// From the workspace root, with `/` separators.
    rel: String,
    frontmatter: FlowFrontmatter,
}

struct FoundFlows {
    /// From the workspace root, with `/` separators.
    dir: String,
    flows: Vec<FoundFlow>,
    /// Whether `deja test <dir>` runs these flows. If not, they are in subfolders, or the suite has
    /// an error.
    is_suite: bool,
    /// `env` of the suite's `config.yaml`. `deja run` does not read that file.
    env: BTreeMap<String, String>,
    /// Why no flow of this suite works on its own, without its `config.yaml`.
    suite_issue: Option<FlowIssue>,
    /// Every variable that the suite, its flows and their subflows may set, for redaction only.
    flow_env: BTreeSet<(String, String)>,
    notes: Vec<String>,
}

struct PlannedFile {
    rel: &'static str,
    contents: String,
    /// The current file, to restore if a later write fails. `None` for a new file.
    previous: Option<Previous>,
}

#[derive(Debug, Clone)]
struct Previous {
    bytes: Vec<u8>,
    permissions: fs::Permissions,
}

#[derive(Debug, Serialize)]
struct FileReport {
    path: &'static str,
    action: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct InitReport {
    schema_version: u32,
    command: &'static str,
    dry_run: bool,
    platform: &'static str,
    detected_platforms: Vec<&'static str>,
    app_id: String,
    app_id_source: &'static str,
    flows_dir: String,
    files: Vec<FileReport>,
    flows: Vec<FlowReport>,
    /// Whether git ignores `.deja/`: `ignored`, `not-ignored` or `updated`.
    gitignore: &'static str,
    notes: Vec<String>,
    next_steps: [String; 3],
}

impl InitReport {
    /// Masks everything that comes from the project. The other fields and the issue codes are fixed
    /// words that scripts compare, so they stay as they are, even if a secret has the same text.
    fn redacted(mut self, redaction: &RedactionContext) -> Self {
        let mask = |text: &mut String| *text = redaction.redact_str(text);
        mask(&mut self.app_id);
        mask(&mut self.flows_dir);
        for flow in &mut self.flows {
            mask(&mut flow.flow);
            flow.goal.iter_mut().for_each(mask);
            if let Some(ref mut issue) = flow.issue {
                mask(&mut issue.message);
            }
        }
        self.notes.iter_mut().for_each(mask);
        self.next_steps.iter_mut().for_each(mask);
        self
    }
}

pub fn run(args: &InitArgs, explicit_config: Option<&Path>, json_mode: bool, deps: &CliDeps) -> u8 {
    // Everything from the project goes through this once, below. `init` adds the secrets of the flows it finds.
    let mut redaction = RedactionContext::new(&deps.cwd, deps.home_dir.as_deref(), &[], &deps.env);
    let result = init(args, explicit_config, deps, &mut redaction);
    match result {
        Ok(report) => {
            let report = report.redacted(&redaction);
            if json_mode {
                deps.output.writeln_stdout(
                    &serde_json::to_string_pretty(&report).expect("init report serializes"),
                );
            } else {
                print_report(&report, deps);
            }
            EXIT_OK
        }
        Err(err) => {
            let message = redaction.redact_str(&err.message);
            if json_mode {
                let payload = json!({ "error": { "code": err.code, "message": message } });
                deps.output.writeln_stdout(
                    &serde_json::to_string_pretty(&payload).expect("error JSON serializes"),
                );
            } else {
                deps.output.writeln_stderr(&format!(
                    "deja init error: {}",
                    escape_unsafe_chars(&message)
                ));
            }
            EXIT_USAGE_OR_CONFIG
        }
    }
}

fn init(
    args: &InitArgs,
    explicit_config: Option<&Path>,
    deps: &CliDeps,
    redaction: &mut RedactionContext,
) -> Result<InitReport> {
    if explicit_config.is_some() {
        return Err(InitError::new(
            "USAGE_ERROR",
            "`deja init` always writes ./deja.config.json; run it in the project folder, without `--config`",
        ));
    }
    let root = fs::canonicalize(&deps.cwd).map_err(|err| {
        InitError::new(
            "IO_ERROR",
            format!("cannot open the current directory: {err}"),
        )
    })?;

    let mut notes = Vec::new();
    let mut found = find_flows(args, &root, &mut notes)?;
    if let Some(ref mut found) = found {
        // Before anything else can fail: messages can quote an `appId` with the values filled in.
        *redaction = RedactionContext::with_flow_env(
            &root,
            deps.home_dir.as_deref(),
            &[],
            &deps.env,
            found.flow_env.iter().map(|(name, value)| (name, value)),
        );
        notes.append(&mut found.notes);
    }
    let flow_ids = rank_app_ids(found.as_ref());
    let detected = detect_platforms(&root);
    let platform = choose_platform(args, &detected, &flow_ids, &mut notes);
    let allow_remote_url = is_truthy_env(&deps.env, ALLOW_REMOTE_URL_ENV);
    let (app_id, app_id_source) =
        choose_app_id(args, platform, &flow_ids, allow_remote_url, &mut notes)?;

    let flows_dir = found
        .as_ref()
        .map_or_else(|| STARTER_FLOWS_DIR.to_string(), |found| found.dir.clone());
    let config = render_config(
        platform,
        &app_id,
        allow_remote_url,
        deps.env.get(DEVICE_PROFILE_ENV).map(String::as_str),
        &flows_dir,
        found.as_ref().map(|found| &found.env),
    );
    parse_config(
        &config,
        root.join(CONFIG_FILE),
        &LoadConfigOptions {
            cwd: &root,
            explicit_config: None,
            capability: CommandCapability::Static,
            device_override: None,
            build_override: None,
            // Only the file itself is checked, not this shell's `DEJA_*` variables.
            env: &BTreeMap::new(),
        },
    )
    .map_err(|err| InitError::new("CONFIG_ERROR", err.to_string()))?;

    let mut contents = vec![(CONFIG_FILE, config)];
    let mut flows = Vec::new();
    match found {
        Some(ref found) => {
            let (manifest, reports) = build_manifest(&root, found, platform, &app_id)?;
            contents.push((MANIFEST_FILE, manifest));
            flows = reports;
        }
        None => contents.push((STARTER_FLOW, render_starter_flow(platform, &app_id))),
    }
    if args.ci {
        contents.push((WORKFLOW_FILE, render_workflow(platform)));
    }
    let mut files = plan_files(&root, contents, args.force)?;
    let (gitignore, gitignore_file) = plan_gitignore(&root, args.update_gitignore)?;
    files.extend(gitignore_file);

    if !args.dry_run {
        write_files(&root, &files)?;
    }

    let next_steps = next_steps(platform, app_id_source, found.as_ref(), &flows);
    Ok(InitReport {
        schema_version: REPORT_SCHEMA_VERSION,
        command: "init",
        dry_run: args.dry_run,
        platform: platform.as_str(),
        detected_platforms: detected.iter().map(|p| p.as_str()).collect(),
        app_id,
        app_id_source,
        flows_dir,
        files: files
            .iter()
            .map(|file| FileReport {
                path: file.rel,
                action: match (args.dry_run, file.previous.is_some()) {
                    (false, false) => "created",
                    (false, true) => "updated",
                    (true, false) => "would-create",
                    (true, true) => "would-update",
                },
            })
            .collect(),
        flows,
        gitignore,
        notes,
        next_steps,
    })
}

// ---------------------------------------------------------------------------------------------
// Detection

fn find_flows(args: &InitArgs, root: &Path, notes: &mut Vec<String>) -> Result<Option<FoundFlows>> {
    if let Some(Some(ref dir)) = args.from_maestro {
        let shown = dir.display();
        let path = fs::canonicalize(root.join(dir)).map_err(|err| {
            InitError::new("INVALID_FLOWS_DIR", format!("cannot open {shown}: {err}"))
        })?;
        if !path.is_dir() {
            return Err(InitError::new(
                "INVALID_FLOWS_DIR",
                format!("{shown} is not a folder"),
            ));
        }
        let rel = relative(root, &path).ok_or_else(|| {
            InitError::new(
                "INVALID_FLOWS_DIR",
                format!("{shown} must be a folder inside the project"),
            )
        })?;
        check_flows_dir(&rel)
            .map_err(|err| InitError::new("INVALID_FLOWS_DIR", err.to_string()))?;
        return match read_flows_dir(root, &path, rel) {
            Found::Flows(found) => Ok(Some(*found)),
            Found::NoneSelected(reason) => Err(InitError::new("NO_FLOWS_FOUND", reason)),
            Found::Nothing => Err(InitError::new(
                "NO_FLOWS_FOUND",
                format!("no Maestro flows in {shown}"),
            )),
        };
    }

    for dir in FLOW_DIRS {
        let Ok(path) = fs::canonicalize(root.join(dir)) else {
            continue;
        };
        if !path.is_dir() {
            continue;
        }
        let Some(rel) = relative(root, &path).filter(|rel| check_flows_dir(rel).is_ok()) else {
            notes.push(format!("{dir} is a link that leaves the project; skipped"));
            continue;
        };
        match read_flows_dir(root, &path, rel) {
            // Other tools use these names too, so something in there must be a Maestro flow.
            Found::Flows(found) if dir == ".maestro" || found.flows.iter().any(is_maestro_flow) => {
                return Ok(Some(*found));
            }
            Found::NoneSelected(reason) => notes.push(format!("{reason}; skipped")),
            Found::Flows(_) | Found::Nothing => {}
        }
    }
    if args.from_maestro.is_some() {
        return Err(InitError::new(
            "NO_FLOWS_FOUND",
            "no Maestro flows in .maestro/, maestro/ or flows/; pass the folder: `--from-maestro <DIR>`",
        ));
    }
    Ok(None)
}

/// Whether the file names an app or, as the header is optional, holds only Maestro commands.
fn is_maestro_flow(flow: &FoundFlow) -> bool {
    flow.frontmatter.app_id.is_some()
        || read_to_string_nofollow_bounded(&flow.path, MAX_FLOW_BYTES)
            .is_ok_and(|text| parse_flow(&text).is_ok_and(|flow| !flow.steps.is_empty()))
}

/// What a folder that may hold flows has in it.
enum Found {
    Flows(Box<FoundFlows>),
    /// The `flows` patterns of its config leave out everything. The project decided that, so the files
    /// they leave out are not imported instead.
    NoneSelected(String),
    Nothing,
}

/// The flows in `dir` (canonical).
fn read_flows_dir(root: &Path, dir: &Path, rel_dir: String) -> Found {
    let mut notes = Vec::new();
    let all = walk_flow_files(dir);
    let (workspace, suite_issue) = read_suite_config(dir, &rel_dir);
    let WorkspaceConfig {
        env,
        app_id,
        flows: patterns,
        ..
    } = workspace;
    if !env.is_empty() {
        notes.push(format!(
            "copied `env` from the config.yaml in {rel_dir} to {CONFIG_FILE}"
        ));
    }
    let secrets: Vec<&str> = env
        .keys()
        .map(String::as_str)
        .filter(|name| is_key_like_name(name))
        .collect();
    if !secrets.is_empty() {
        notes.push(format!(
            "check that {} in `env` may be committed; `deja run -e NAME=VALUE` sets it without a file",
            secrets.join(", ")
        ));
    }
    if let Some(ref issue) = suite_issue {
        notes.push(issue.message.clone());
    }
    let (used, mut flow_env) = inspect_closures(root, dir, &all, &env);
    match Suite::discover(&SuiteOptions {
        workspace_root: root,
        path: dir,
        config_file: None,
    }) {
        Ok(suite) if !suite.flows.is_empty() => {
            notes.extend(suite.warnings);
            let flows: Vec<FoundFlow> = suite
                .flows
                .into_iter()
                .filter_map(|flow| {
                    Some(FoundFlow {
                        rel: relative(root, &flow.path)?,
                        path: flow.path,
                        frontmatter: flow.frontmatter,
                    })
                })
                .collect();
            // `flows` patterns can also select links and `node_modules`, which are not in `all`.
            let others: Vec<PathBuf> = flows
                .iter()
                .map(|flow| flow.path.clone())
                .filter(|path| !all.contains(path))
                .collect();
            flow_env.extend(inspect_closures(root, dir, &others, &env).1);
            let selected: BTreeSet<&Path> = flows.iter().map(|flow| flow.path.as_path()).collect();
            let skipped = all
                .iter()
                .filter(|path| !selected.contains(path.as_path()) && !used.contains(*path))
                .count();
            if skipped > 0 {
                notes.push(format!(
                    "{skipped} more flow file(s) in {rel_dir} are not part of the suite; to add them, set `flows` in {rel_dir}/config.yaml"
                ));
            }
            return Found::Flows(Box::new(FoundFlows {
                dir: rel_dir,
                flows,
                is_suite: true,
                env,
                suite_issue,
                flow_env,
                notes,
            }));
        }
        Ok(_) => {}
        Err(err) => {
            // The hooks in the config can run subflows too, and `err` can then quote those.
            let hooks_problem = SUITE_CONFIGS
                .iter()
                .map(|name| dir.join(name))
                .filter(|path| path.exists())
                .find_map(|path| collect_flow_closure(root, &path).err())
                .map(|err| format!("config.yaml: {}", closure_problem(&err)));
            notes.push(format!(
                "`deja test {}` cannot run yet: {}",
                posix_single_quote(&rel_dir),
                hooks_problem.unwrap_or_else(|| err.to_string())
            ));
        }
    }

    // The flows are in subfolders, or one of them breaks the suite: look at each file by itself.
    let files: Vec<PathBuf> = match patterns {
        Some(ref patterns) => {
            let selected: Vec<PathBuf> = matching_flow_files(dir, patterns)
                .unwrap_or_default()
                .into_iter()
                .map(|rel| dir.join(rel))
                .collect();
            if selected.is_empty() {
                return Found::NoneSelected(format!(
                    "`flows` in the config.yaml in {rel_dir} selects no flow file"
                ));
            }
            let others: Vec<PathBuf> = selected
                .iter()
                .filter(|path| !all.contains(path))
                .cloned()
                .collect();
            flow_env.extend(inspect_closures(root, dir, &others, &env).1);
            selected
        }
        None => all
            .into_iter()
            .filter(|path| !used.contains(path))
            .collect(),
    };
    let flows: Vec<FoundFlow> = files
        .into_iter()
        .filter_map(|path| {
            let mut frontmatter = FlowFrontmatter::read(root, &path).unwrap_or_default();
            if frontmatter.app_id.is_none() {
                frontmatter.app_id.clone_from(&app_id);
            }
            Some(FoundFlow {
                rel: relative(root, &path)?,
                frontmatter,
                path,
            })
        })
        .collect();
    if flows.is_empty() {
        return Found::Nothing;
    }
    Found::Flows(Box::new(FoundFlows {
        dir: rel_dir,
        flows,
        is_suite: false,
        env,
        suite_issue,
        flow_env,
        notes,
    }))
}

/// The suite's `config.yaml`, read apart from its flows, so that a broken flow does not hide it. The
/// issue is set if the flows need steps from it that `deja run` would leave out.
fn read_suite_config(dir: &Path, rel_dir: &str) -> (WorkspaceConfig, Option<FlowIssue>) {
    let Some(path) = SUITE_CONFIGS
        .iter()
        .map(|name| dir.join(name))
        .find(|path| fs::symlink_metadata(path).is_ok())
    else {
        return (WorkspaceConfig::default(), None);
    };
    // A link inside the suite is fine, as in `deja test`.
    let parsed = fs::canonicalize(&path)
        .and_then(|path| {
            if path.starts_with(dir) {
                read_to_string_nofollow_bounded(&path, MAX_FLOW_BYTES)
            } else {
                Err(io::Error::other("it is a link that leaves the suite"))
            }
        })
        .map_err(|err| err.to_string())
        .and_then(|text| WorkspaceConfig::parse(&text));
    match parsed {
        Ok(config) => {
            let header = &config.hooks.header;
            let hooks: Vec<&str> = [
                ("`onFlowStart`", &header.on_flow_start),
                ("`onFlowFailure`", &header.on_flow_failure),
                ("`onFlowComplete`", &header.on_flow_complete),
            ]
            .into_iter()
            .filter(|(_, steps)| !steps.is_empty())
            .map(|(name, _)| name)
            .collect();
            let problem = (!hooks.is_empty()).then(|| {
                issue(
                    "workspace-hooks",
                    format!(
                        "the config.yaml in {rel_dir} has {}, which `deja test` runs but `deja run` does not; move the steps into the header of each flow, then run `deja init --force`",
                        hooks.join(" and ")
                    ),
                )
            });
            (config, problem)
        }
        Err(err) => (
            WorkspaceConfig::default(),
            Some(issue(
                "invalid-suite-config",
                format!("cannot use the config.yaml in {rel_dir}: {err}"),
            )),
        ),
    }
}

/// Every flow file below `dir`, sorted. Never follows links.
fn walk_flow_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut pending = vec![(dir.to_path_buf(), 0)];
    let mut seen = 0;
    while let Some((dir, depth)) = pending.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            seen += 1;
            if seen > MAX_SEARCH_ENTRIES {
                break;
            }
            let (Ok(kind), Some(name)) = (
                entry.file_type(),
                entry.file_name().to_str().map(str::to_owned),
            ) else {
                continue;
            };
            let path = entry.path();
            if kind.is_dir() {
                if depth < MAX_SEARCH_DEPTH && !name.starts_with('.') && name != "node_modules" {
                    pending.push((path, depth + 1));
                }
            } else if kind.is_file()
                && matches!(
                    path.extension().and_then(|ext| ext.to_str()),
                    Some("yaml" | "yml")
                )
                && !matches!(name.as_str(), "config.yaml" | "config.yml")
            {
                files.push(path);
            }
        }
    }
    files.sort();
    files
}

/// Looks at everything that `files` run. Returns the files that another one runs, so subflows and not
/// flows of their own, and every variable that the files or the config of the suite may set.
fn inspect_closures(
    root: &Path,
    dir: &Path,
    files: &[PathBuf],
    suite_env: &BTreeMap<String, String>,
) -> (BTreeSet<PathBuf>, BTreeSet<(String, String)>) {
    let mut used = BTreeSet::new();
    let mut env: BTreeSet<(String, String)> = suite_env.clone().into_iter().collect();
    let configs = SUITE_CONFIGS.map(|name| dir.join(name));
    for file in files.iter().chain(&configs) {
        let closure = match collect_flow_closure(root, file) {
            Ok(closure) => {
                if !configs.contains(file) {
                    let sources = closure.files.iter().map(|file| root.join(&file.source));
                    used.extend(sources.filter(|source| source != file));
                }
                closure
            }
            // A missing subflow or a broken step must not hide the values in the file itself.
            Err(_) => {
                let Ok(text) = read_to_string_nofollow_bounded(file, MAX_FLOW_BYTES) else {
                    continue;
                };
                env.extend(FlowFrontmatter::parse(&text).unwrap_or_default().env);
                FlowClosure {
                    main: String::new(),
                    files: vec![ClosureFile {
                        path: String::new(),
                        sha256: String::new(),
                        bytes: text.into_bytes(),
                        kind: FlowReferenceKind::Flow,
                        source: String::new(),
                    }],
                    sha256: String::new(),
                    legacy: None,
                }
            }
        };
        env.extend(closure_env(&closure, suite_env, &BTreeMap::new()));
    }
    (used, env)
}

/// `path` from `root`, with `/` separators. `None` if it is `root` itself or not inside it.
fn relative(root: &Path, path: &Path) -> Option<String> {
    let segments: Option<Vec<&str>> = path
        .strip_prefix(root)
        .ok()?
        .components()
        .map(|part| part.as_os_str().to_str())
        .collect();
    segments
        .filter(|segments| !segments.is_empty())
        .map(|segments| segments.join("/"))
}

/// The app ids that flows name, most common first, then in the order they appear. Variables are filled
/// in from the `env` of the flow and of the suite. Ids with any other variable, or with one that is named
/// like a secret, are left out: the id goes into the config as plain text.
fn rank_app_ids(found: Option<&FoundFlows>) -> Vec<String> {
    let public = |env: &BTreeMap<String, String>| -> BTreeMap<String, String> {
        env.iter()
            .filter(|(name, _)| !is_key_like_name(name))
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect()
    };
    let suite_env = found.map(|found| public(&found.env)).unwrap_or_default();
    let mut counts: Vec<(String, usize)> = Vec::new();
    let ids = found
        .into_iter()
        .flat_map(|found| &found.flows)
        .filter_map(|flow| {
            let FlowFrontmatter { app_id, env, .. } = &flow.frontmatter;
            static_app_id(app_id.as_deref()?, &suite_env, &public(env))
        });
    for id in ids {
        match counts.iter_mut().find(|(known, _)| *known == id) {
            Some((_, count)) => *count += 1,
            None => counts.push((id, 1)),
        }
    }
    counts.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
    counts.into_iter().map(|(id, _)| id).collect()
}

/// Platforms with project files, in Déjà's platform order.
fn detect_platforms(root: &Path) -> Vec<Platform> {
    let names: BTreeSet<String> = PROJECT_DIRS
        .iter()
        .filter_map(|dir| fs::read_dir(root.join(dir)).ok())
        .flatten()
        .flatten()
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect();
    let has = |name: &str| names.contains(name);
    let mut found = Vec::new();
    if has("Package.swift")
        || names
            .iter()
            .any(|name| name.ends_with(".xcodeproj") || name.ends_with(".xcworkspace"))
    {
        found.push(Platform::Ios);
    }
    if has("build.gradle") || has("build.gradle.kts") || has("gradlew") {
        found.push(Platform::Android);
    }
    if has("package.json") {
        found.push(Platform::Web);
    }
    found
}

fn is_url(id: &str) -> bool {
    id.contains("://")
}

fn choose_platform(
    args: &InitArgs,
    detected: &[Platform],
    flow_ids: &[String],
    notes: &mut Vec<String>,
) -> Platform {
    if let Some(platform) = args.platform {
        return platform;
    }
    // The kind of app id decides between web and mobile, project files between iOS and Android.
    let id = args.app_id.as_ref().or(flow_ids.first());
    let fits = |platform: &Platform| id.is_none_or(|id| is_url(id) == (*platform == Platform::Web));
    if let Some(platform) = detected.iter().copied().find(fits) {
        if detected.len() > 1 {
            let all: Vec<&str> = detected.iter().map(|p| p.as_str()).collect();
            notes.push(format!(
                "found project files for {}; chose {}. Use `--platform` for another one",
                all.join(", "),
                platform.as_str()
            ));
        }
        return platform;
    }
    if id.is_some_and(|id| is_url(id)) {
        return Platform::Web;
    }
    notes.push(
        "found no iOS or Android project files; chose ios. Use `--platform` for another one"
            .to_string(),
    );
    Platform::Ios
}

fn check_app_id(
    platform: Platform,
    id: &str,
    allow_remote_url: bool,
) -> std::result::Result<(), String> {
    match platform {
        Platform::Ios => validate_bundle_id(id).map(drop).map_err(|e| e.to_string()),
        Platform::Android => validate_package_id(id).map(drop).map_err(|e| e.to_string()),
        Platform::Web => validate_http_url(id, allow_remote_url)
            .map(drop)
            .map_err(|e| e.to_string()),
    }
}

/// The app id and where it comes from: `flag`, `flows` or `placeholder`.
fn choose_app_id(
    args: &InitArgs,
    platform: Platform,
    flow_ids: &[String],
    allow_remote_url: bool,
    notes: &mut Vec<String>,
) -> Result<(String, &'static str)> {
    if let Some(ref id) = args.app_id {
        check_app_id(platform, id, allow_remote_url).map_err(|err| {
            InitError::new(
                "INVALID_APP_ID",
                format!(
                    "`--app-id` does not fit platform {}: {err}",
                    platform.as_str()
                ),
            )
        })?;
        return Ok((id.clone(), "flag"));
    }
    if let Some(id) = flow_ids
        .iter()
        .find(|id| check_app_id(platform, id, allow_remote_url).is_ok())
    {
        if flow_ids.len() > 1 {
            notes.push(format!(
                "the flows name {} different apps; chose {id}. Use `--app-id` for another one",
                flow_ids.len()
            ));
        }
        return Ok((id.clone(), "flows"));
    }
    if !flow_ids.is_empty() {
        notes.push(format!(
            "no `appId` in the flows works on {}{}",
            platform.as_str(),
            if platform == Platform::Web {
                ": only loopback URLs, such as http://127.0.0.1:3000, are allowed without `--allow-remote-url`"
            } else {
                ""
            }
        ));
    }
    let placeholder = match platform {
        Platform::Web => "http://127.0.0.1:3000",
        Platform::Ios | Platform::Android => "com.example.app",
    };
    Ok((placeholder.to_string(), "placeholder"))
}

// ---------------------------------------------------------------------------------------------
// File contents

fn adapter(platform: Platform) -> String {
    format!("maestro-{}/v1", platform.as_str())
}

fn quoted(text: &str) -> String {
    serde_json::to_string(text).expect("a string serializes")
}

fn render_config(
    platform: Platform,
    app_id: &str,
    allow_remote_url: bool,
    device_profile: Option<&str>,
    flows_dir: &str,
    env: Option<&BTreeMap<String, String>>,
) -> String {
    let mut fields = vec![
        ("workspaceRoot", "."),
        ("platform", platform.as_str()),
        ("appId", app_id),
    ];
    let adapter = adapter(platform);
    fields.push(("adapter", &adapter));
    if platform == Platform::Web {
        // The only device on the web, so it is the same for everybody. A simulator is not.
        fields.extend([("browser", "chromium"), ("device", "chromium")]);
        fields.extend(device_profile.map(|profile| ("deviceProfile", profile)));
    }
    fields.extend([("manifest", MANIFEST_FILE), ("flowsDir", flows_dir)]);
    let mut lines: Vec<String> = fields
        .into_iter()
        .map(|(key, value)| format!("  {}: {}", quoted(key), quoted(value)))
        .collect();
    // Also for an app on this computer, whose flows may open other sites.
    if platform == Platform::Web
        && (allow_remote_url || validate_loopback_http_url(app_id).is_err())
    {
        lines.push("  \"allowRemoteUrl\": true".to_string());
    }
    if let Some(env) = env.filter(|env| !env.is_empty()) {
        let env = serde_json::to_string_pretty(env).expect("strings serialize");
        lines.push(format!("  \"env\": {}", env.replace('\n', "\n  ")));
    }
    format!("{{\n{}\n}}\n", lines.join(",\n"))
}

fn render_starter_flow(platform: Platform, app_id: &str) -> String {
    let key = if platform == Platform::Web {
        "url"
    } else {
        "appId"
    };
    format!(
        "\
# A starter flow in Maestro's YAML format (maestro/v1).
# Run it:      deja test {STARTER_FLOW}
# Remember it: deja remember \"smoke\" --flow {STARTER_FLOW}
{key}: {}
name: smoke
tags: [smoke]
---
- launchApp
# Change this to a text on your first screen.
- assertVisible: \"Welcome\"
# More steps:
# - tapOn: \"Sign in\"
# - tapOn:
#     id: \"email\"
# - inputText: \"qa@example.com\"
# - assertNotVisible: \"Error\"
",
        quoted(app_id)
    )
}

const WORKFLOW_HEAD: &str = "\
# Runs the Déjà flows on every pull request. Written by `deja init --ci`.
name: Deja

on:
  pull_request:

permissions:
  contents: read

jobs:
  flows:
";

const WORKFLOW_SETUP: &str = "      - uses: actions/checkout@v4
        with:
          # Only `--changed-from` needs this and BASE_REF. See the last step.
          fetch-depth: 0
          persist-credentials: false
      # Pin this action to a commit SHA, and `version` to a release, for repeatable runs.
      - uses: deja-run/deja/.github/actions/setup-deja@main
        with:
          version: latest
      - name: Check the flows against deja.walks.json
        run: deja manifest check
      - name: Build the app
        run: |
          echo \"::error::Build your app here, to the path in buildPath of deja.config.json\"
          exit 1
";

/// `--verify` is needed because a fresh checkout has no record of earlier passes. It would also
/// accept a changed flow, so `deja manifest check` runs first.
const RUN_ALL: &str = "deja run --all --verify";

/// Without `affectedSources`, `--changed-from` skips every flow when only app code changed.
const RUN_COMMENT: &str = "      # Runs every flow, so a change to app code is always tested. To run only the affected flows,
      # first map your sources to goals with `affectedSources` in deja.config.json. Without it, a pull
      # request that changes only app code runs no flows. Then add this to the command below:
      #   --changed-from \"origin/$BASE_REF\"
";

fn render_workflow(platform: Platform) -> String {
    let runner = match platform {
        Platform::Ios => "macos-latest",
        Platform::Android | Platform::Web => "ubuntu-latest",
    };
    let job = format!(
        "    runs-on: {runner}\n    timeout-minutes: 45\n    env:\n      BASE_REF: ${{{{ github.base_ref }}}}\n    steps:\n"
    );
    let run = match platform {
        Platform::Ios => format!(
            "      - name: Choose a simulator
        run: |
          udid=\"$(xcrun simctl list devices available --json |
            jq -r '[.devices[][] | select(.name | startswith(\"iPhone\"))][0].udid // empty')\"
          [ -n \"$udid\" ] || {{ echo \"::error::No iPhone simulator found\"; exit 1; }}
          echo \"DEJA_DEVICE=$udid\" >> \"$GITHUB_ENV\"
      - name: Build the Deja runner
        run: deja runner warmup
{RUN_COMMENT}      - name: Run the flows
        run: {RUN_ALL}
"
        ),
        Platform::Android => format!(
            "      - name: Turn on KVM for the emulator
        run: |
          echo 'KERNEL==\"kvm\", GROUP=\"kvm\", MODE=\"0666\", OPTIONS+=\"static_node=kvm\"' |
            sudo tee /etc/udev/rules.d/99-kvm4all.rules
          sudo udevadm control --reload-rules
          sudo udevadm trigger --name-match=kvm
{RUN_COMMENT}      - name: Run the flows
        uses: reactivecircus/android-emulator-runner@v2
        env:
          DEJA_DEVICE: emulator-5554
        with:
          api-level: 35
          arch: x86_64
          script: {RUN_ALL}
"
        ),
        Platform::Web => format!(
            "      # If the app needs a server, start it here in the background.
{RUN_COMMENT}      - name: Run the flows
        run: {RUN_ALL}
"
        ),
    };
    format!("{WORKFLOW_HEAD}{job}{WORKFLOW_SETUP}{run}")
}

/// A manifest with every flow that Déjà can run. The entries hold real hashes, but no pass is
/// recorded: `deja gate` stays closed until each flow has passed.
fn build_manifest(
    root: &Path,
    found: &FoundFlows,
    platform: Platform,
    app_id: &str,
) -> Result<(String, Vec<FlowReport>)> {
    let mut walks: Vec<ManifestWalk> = Vec::new();
    let mut reports = Vec::new();
    let mut goal_keys = BTreeSet::new();
    for flow in &found.flows {
        let entry = check_flow(root, flow, platform, app_id, &found.env).and_then(|closure| {
            if let Some(ref problem) = found.suite_issue {
                return Err(problem.clone());
            }
            let goal = unique_goal(flow, &found.dir, &goal_keys);
            let walk = ManifestWalk {
                goal,
                app_id: app_id.to_string(),
                platform: platform.as_str().to_string(),
                adapter: adapter(platform),
                browser: (platform == Platform::Web).then(|| "chromium".to_string()),
                flow: flow.rel.clone(),
                closure_sha256: closure.manifest_sha256(None),
                assertions_sha256: AssertionDigests::of(&closure)
                    .map_err(|err| issue("invalid-flow", err.to_string()))?
                    .for_manifest(None),
                owner_rules: None,
                profile: None,
            };
            render_manifest(vec![walk.clone()])
                .map_err(|err| issue("not-allowed-in-manifest", err))?;
            Ok(walk)
        });
        let (goal, problem) = match entry {
            Ok(walk) => {
                let goal = walk.goal.clone();
                goal_keys.extend(normalize_goal(&goal).map(|goal| goal.key));
                walks.push(walk);
                (Some(goal), None)
            }
            Err(problem) => (None, Some(problem)),
        };
        reports.push(FlowReport {
            flow: flow.rel.clone(),
            in_manifest: goal.is_some(),
            goal,
            issue: problem,
        });
    }
    let text = render_manifest(walks).map_err(|err| InitError::new("INVALID_MANIFEST", err))?;
    Ok((text, reports))
}

/// Serializes the entries, and reads the result back with the loader's own checks.
fn render_manifest(walks: Vec<ManifestWalk>) -> std::result::Result<String, String> {
    let manifest = WalkManifest {
        walks,
        ..empty_walk_manifest()
    };
    let text = serialize_walk_manifest(&manifest).map_err(|err| err.to_string())?;
    parse_walk_manifest(&text).map_err(|err| err.to_string())?;
    Ok(text)
}

fn issue(code: &'static str, message: impl Into<String>) -> FlowIssue {
    FlowIssue {
        code,
        message: message.into(),
    }
}

fn parse_issue(err: &FlowParseError, subflow: Option<&str>) -> FlowIssue {
    let code = match err {
        FlowParseError::UnsupportedCommand { .. } => "unsupported-command",
        _ => "invalid-flow",
    };
    issue(
        code,
        match subflow {
            Some(file) => format!("in {file}: {err}"),
            None => err.to_string(),
        },
    )
}

/// Why the files of a flow could not be collected, without the text of the error. That can quote a
/// file that was not loaded, so its secrets are not known and could not be masked.
fn closure_problem(err: &CoreError) -> &'static str {
    match err {
        CoreError::MissingFlowFile { .. } => "a referenced subflow or asset does not exist",
        CoreError::Io(_) => "a referenced subflow or asset could not be resolved",
        CoreError::YamlParse(_) | CoreError::FlowReference(_) | CoreError::FlowFileCommand(_) => {
            "the flow or a referenced subflow is invalid"
        }
        _ => {
            "a referenced subflow or asset cannot be used; each one must be a file in the project, named by a relative path without variables, and flows must not run each other in a cycle"
        }
    }
}

/// Whether Déjà can run the flow and every subflow on `platform`, against `app_id`.
fn check_flow(
    root: &Path,
    flow: &FoundFlow,
    platform: Platform,
    app_id: &str,
    env: &BTreeMap<String, String>,
) -> std::result::Result<FlowClosure, FlowIssue> {
    let text = read_to_string_nofollow_bounded(&flow.path, MAX_FLOW_BYTES)
        .map_err(|err| issue("unreadable", err.to_string()))?;
    parse_flow(&text).map_err(|err| parse_issue(&err, None))?;
    let closure = collect_flow_closure(root, &flow.path)
        .map_err(|err| issue("invalid-flow", closure_problem(&err)))?;
    for file in &closure.files {
        if file.kind == FlowReferenceKind::Flow && file.source != flow.rel {
            parse_flow(&String::from_utf8_lossy(&file.bytes))
                .map_err(|err| parse_issue(&err, Some(&file.source)))?;
        }
    }
    validate_closure_app_id_confinement(&closure, app_id, env)
        .map_err(|err| issue("other-app", err))?;
    if let Some(step) = find_unsupported_step(&closure, platform.as_str()) {
        let place = if step.source == flow.rel {
            String::new()
        } else {
            format!("in {}: ", step.source)
        };
        return Err(issue(
            "unsupported-on-platform",
            format!(
                "{place}`{}` does not work on {}",
                step.command,
                platform.as_str()
            ),
        ));
    }
    Ok(closure)
}

/// Whether `deja run --all` and the manifest loader accept the goal.
fn is_allowed_goal(goal: &str) -> bool {
    let hash = "0".repeat(64);
    !has_unsafe_control_or_bidi_char(goal)
        && normalize_goal(goal).is_ok()
        && render_manifest(vec![ManifestWalk {
            goal: goal.to_string(),
            app_id: "com.example.app".to_string(),
            platform: "ios".to_string(),
            adapter: adapter(Platform::Ios),
            browser: None,
            flow: STARTER_FLOW.to_string(),
            closure_sha256: hash.clone(),
            assertions_sha256: hash,
            owner_rules: None,
            profile: None,
        }])
        .is_ok()
}

/// The flow's `name`, or else its path in the flows folder without characters that a goal cannot
/// have. Gets a number if that goal is taken.
fn unique_goal(flow: &FoundFlow, dir: &str, taken: &BTreeSet<String>) -> String {
    let in_dir = flow
        .rel
        .strip_prefix(dir)
        .map_or(flow.rel.as_str(), |rel| rel.trim_start_matches('/'));
    let stem: String = in_dir
        .rsplit_once('.')
        .map_or(in_dir, |(stem, _)| stem)
        .chars()
        .filter(|ch| !is_unsafe_control_or_bidi_char(*ch))
        .collect();
    let stem = if is_allowed_goal(&stem) {
        stem
    } else {
        "flow".to_string()
    };
    let is_free = |goal: &String| normalize_goal(goal).is_ok_and(|goal| !taken.contains(&goal.key));
    flow.frontmatter
        .name
        .iter()
        .filter(|name| is_allowed_goal(name))
        .cloned()
        .chain([stem.clone()])
        .chain((2..).map(|n| format!("{stem} {n}")))
        .find(is_free)
        .expect("the candidates never end")
}

// ---------------------------------------------------------------------------------------------
// Writing

/// The regular file at `rel`, or `None` if nothing is there. Refuses a path with a link in it.
fn read_existing(root: &Path, rel: &str) -> Result<Option<Previous>> {
    let path = root.join(rel);
    for parent in path.ancestors().skip(1).take_while(|dir| *dir != root) {
        if fs::symlink_metadata(parent).is_ok_and(|meta| !meta.is_dir()) {
            return Err(InitError::new(
                "OUTPUT_PATH_REFUSED",
                format!(
                    "{} is a link or a file, not a folder; nothing was written",
                    relative(root, parent).unwrap_or_default()
                ),
            ));
        }
    }
    match fs::symlink_metadata(&path) {
        Ok(meta) if !meta.is_file() => Err(InitError::new(
            "OUTPUT_PATH_REFUSED",
            format!("{rel} is not a regular file; nothing was written"),
        )),
        Ok(meta) => fs::read(&path)
            .map(|bytes| {
                Some(Previous {
                    bytes,
                    permissions: meta.permissions(),
                })
            })
            .map_err(|err| InitError::new("IO_ERROR", format!("cannot read {rel}: {err}"))),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(InitError::new(
            "IO_ERROR",
            format!("cannot open {rel}: {err}"),
        )),
    }
}

fn plan_files(
    root: &Path,
    contents: Vec<(&'static str, String)>,
    force: bool,
) -> Result<Vec<PlannedFile>> {
    let mut files = Vec::new();
    for (rel, contents) in contents {
        files.push(PlannedFile {
            rel,
            contents,
            previous: read_existing(root, rel)?,
        });
    }
    let existing: Vec<&str> = files
        .iter()
        .filter(|file| file.previous.is_some())
        .map(|file| file.rel)
        .collect();
    if !force && !existing.is_empty() {
        return Err(InitError::new(
            "ALREADY_EXISTS",
            format!(
                "already exists: {}; nothing was written. Use `--force` to overwrite",
                existing.join(", ")
            ),
        ));
    }
    Ok(files)
}

/// Whether git ignores the `.deja` folder in the root. As in git, the last matching line wins, and
/// `!` takes an entry back.
fn ignores_deja(gitignore: &str) -> bool {
    let mut ignored = false;
    for line in gitignore.trim_start_matches('\u{feff}').lines() {
        if line.starts_with('#') {
            continue;
        }
        let line = trim_unescaped_spaces(line);
        let (pattern, ignores) = match line.strip_prefix('!') {
            Some(pattern) => (pattern, false),
            None => (line, true),
        };
        let name = pattern.strip_suffix('/').unwrap_or(pattern);
        let name = name
            .strip_prefix("**/")
            .or_else(|| name.strip_prefix('/'))
            .unwrap_or(name);
        // Deeper patterns are about files in the folder.
        if !name.contains('/') && matches_gitignore_name(name.as_bytes(), b".deja") {
            ignored = ignores;
        }
    }
    ignored
}

/// `line` without the spaces at its end. As in git, a backslash keeps the space after it.
fn trim_unescaped_spaces(line: &str) -> &str {
    let mut end = 0;
    let mut escaped = false;
    for (at, ch) in line.char_indices() {
        if ch != ' ' || escaped {
            end = at + ch.len_utf8();
        }
        escaped = ch == '\\' && !escaped;
    }
    &line[..end]
}

/// Matches one path segment like git does: `*`, `?`, `[a-z]`, `[!a-z]`, and `\` before a character that
/// stands for itself. Braces have no meaning here.
fn matches_gitignore_name(pattern: &[u8], name: &[u8]) -> bool {
    let Some((&first, rest)) = pattern.split_first() else {
        return name.is_empty();
    };
    if first == b'*' {
        return (0..=name.len()).any(|skipped| matches_gitignore_name(rest, &name[skipped..]));
    }
    let Some((&ch, name)) = name.split_first() else {
        return false;
    };
    let rest = match first {
        b'?' => rest,
        b'\\' => match rest.split_first() {
            Some((&literal, rest)) if literal == ch => rest,
            _ => return false,
        },
        b'[' => match match_gitignore_class(rest, ch) {
            Some((true, rest)) => rest,
            _ => return false,
        },
        literal if literal == ch => rest,
        _ => return false,
    };
    matches_gitignore_name(rest, name)
}

/// Whether the class that starts after `[` holds `ch`, and what follows the class. `None` if it does not
/// end or uses a name such as `[:alpha:]` that git does not know.
fn match_gitignore_class(class: &[u8], ch: u8) -> Option<(bool, &[u8])> {
    let (negated, mut rest) = match class.split_first()? {
        (b'!' | b'^', rest) => (true, rest),
        _ => (false, class),
    };
    let literal = |rest: &mut &[u8]| -> Option<u8> {
        let (&first, tail) = rest.split_first()?;
        *rest = tail;
        if first != b'\\' {
            return Some(first);
        }
        let (&escaped, tail) = rest.split_first()?;
        *rest = tail;
        Some(escaped)
    };
    let mut matched = false;
    let mut is_first = true;
    loop {
        if rest.first() == Some(&b']') && !is_first {
            return Some((matched != negated, &rest[1..]));
        }
        is_first = false;
        if let Some(named) = rest.strip_prefix(b"[:") {
            let end = named.windows(2).position(|pair| pair == b":]")?;
            matched |= match &named[..end] {
                b"alnum" => ch.is_ascii_alphanumeric(),
                b"alpha" => ch.is_ascii_alphabetic(),
                b"blank" => matches!(ch, b' ' | b'\t'),
                b"cntrl" => ch.is_ascii_control(),
                b"digit" => ch.is_ascii_digit(),
                b"graph" => ch.is_ascii_graphic(),
                b"lower" => ch.is_ascii_lowercase(),
                b"print" => ch.is_ascii_graphic() || ch == b' ',
                b"punct" => ch.is_ascii_punctuation(),
                b"space" => ch.is_ascii_whitespace(),
                b"upper" => ch.is_ascii_uppercase(),
                b"xdigit" => ch.is_ascii_hexdigit(),
                _ => return None,
            };
            rest = &named[end + 2..];
            continue;
        }
        let low = literal(&mut rest)?;
        let is_range = rest.first() == Some(&b'-') && rest.get(1).is_some_and(|b| *b != b']');
        if is_range {
            rest = &rest[1..];
            let high = literal(&mut rest)?;
            matched |= (low..=high).contains(&ch);
        } else {
            matched |= low == ch;
        }
    }
}

/// The `.gitignore` status for the report, and the file to write if it changes.
fn plan_gitignore(root: &Path, update: bool) -> Result<(&'static str, Option<PlannedFile>)> {
    if !update {
        // Only a recommendation, so an odd `.gitignore` must not stop anything.
        let ignored = fs::read(root.join(GITIGNORE_FILE))
            .is_ok_and(|bytes| ignores_deja(&String::from_utf8_lossy(&bytes)));
        return Ok((if ignored { "ignored" } else { "not-ignored" }, None));
    }
    let previous = read_existing(root, GITIGNORE_FILE)?;
    let mut contents = String::from_utf8(
        previous
            .as_ref()
            .map(|file| file.bytes.clone())
            .unwrap_or_default(),
    )
    .map_err(|_| {
        InitError::new(
            "IO_ERROR",
            ".gitignore is not UTF-8; nothing was written. Add `.deja/` to it by hand",
        )
    })?;
    if ignores_deja(&contents) {
        return Ok(("ignored", None));
    }
    if !contents.is_empty() && !contents.ends_with('\n') {
        contents.push('\n');
    }
    contents.push_str(GITIGNORE_ENTRY);
    contents.push('\n');
    Ok((
        "updated",
        Some(PlannedFile {
            rel: GITIGNORE_FILE,
            contents,
            previous,
        }),
    ))
}

/// Writes a planned file. One that did not exist when the files were planned is only ever created, so a
/// file that another program wrote there since then stays.
fn write_file(root: &Path, target: &Path, file: &PlannedFile) -> io::Result<()> {
    let bytes = file.contents.as_bytes();
    match file.previous {
        Some(ref previous) => {
            ensure_confined_parent_dir(root, target)?;
            replace_file(target, bytes, Some(previous))
        }
        None => write_new_confined(root, target, bytes),
    }
}

/// Writes a file atomically, with the permissions of the one it replaces.
fn replace_file(target: &Path, bytes: &[u8], previous: Option<&Previous>) -> io::Result<()> {
    #[cfg(unix)]
    let mode = previous.map(|file| {
        use std::os::unix::fs::PermissionsExt;
        file.permissions.mode() & 0o7777
    });
    #[cfg(not(unix))]
    let mode = None;
    write_atomic_nofollow_excl_with_mode(target, bytes, mode)?;
    #[cfg(not(unix))]
    if let Some(file) = previous {
        fs::set_permissions(target, file.permissions.clone())?;
    }
    Ok(())
}

/// Writes all files or none: after an error, the files and folders of this call are put back.
fn write_files(root: &Path, files: &[PlannedFile]) -> Result<()> {
    let mut new_dirs = Vec::new();
    for (index, file) in files.iter().enumerate() {
        let target = root.join(file.rel);
        new_dirs.extend(
            target
                .ancestors()
                .skip(1)
                .take_while(|dir| *dir != root && !dir.exists())
                .map(Path::to_path_buf),
        );
        if let Err(err) = write_file(root, &target, file) {
            let err = if err.kind() == ErrorKind::AlreadyExists {
                "another program created it just now".to_string()
            } else {
                err.to_string()
            };
            let left = undo(root, &files[..index], &mut new_dirs);
            let outcome = if left.is_empty() {
                "nothing was changed".to_string()
            } else {
                format!("could not restore {}", left.join(", "))
            };
            return Err(InitError::new(
                "IO_ERROR",
                format!("cannot write {}: {err}; {outcome}", file.rel),
            ));
        }
    }
    Ok(())
}

/// Returns the files that could not be put back.
fn undo<'a>(root: &Path, written: &'a [PlannedFile], new_dirs: &mut [PathBuf]) -> Vec<&'a str> {
    let restore = |file: &PlannedFile| -> io::Result<()> {
        let target = root.join(file.rel);
        match file.previous {
            Some(ref previous) => replace_file(&target, &previous.bytes, Some(previous)),
            None => fs::remove_file(&target),
        }
    };
    let left = written
        .iter()
        .filter(|file| restore(file).is_err())
        .map(|file| file.rel)
        .collect();
    // Deepest first. `remove_dir` only removes empty folders.
    new_dirs.sort_by_key(|dir| std::cmp::Reverse(dir.components().count()));
    for dir in new_dirs {
        let _ = fs::remove_dir(dir);
    }
    left
}

// ---------------------------------------------------------------------------------------------
// Report

fn next_steps(
    platform: Platform,
    app_id_source: &str,
    found: Option<&FoundFlows>,
    flows: &[FlowReport],
) -> [String; 3] {
    let fields = if app_id_source == "placeholder" {
        "`appId` and `buildPath`"
    } else {
        "`buildPath`"
    };
    let build = match platform {
        Platform::Ios => "your simulator .app; without it, `deja test` uses the installed app",
        Platform::Android => "your .apk",
        Platform::Web => "your folder of built files",
    };
    let edit = if found.is_none() {
        format!(", and edit {STARTER_FLOW}")
    } else {
        String::new()
    };
    let device = match platform {
        Platform::Ios => " --device <simulator-udid>",
        Platform::Android => " --device <adb-serial>",
        Platform::Web => "",
    };
    let runnable = flows.iter().find(|flow| flow.in_manifest);
    let target = match (found, runnable) {
        (None, _) => STARTER_FLOW,
        (Some(found), _) if found.is_suite => &found.dir,
        (Some(_), Some(flow)) => &flow.flow,
        (Some(found), None) => &found.dir,
    };
    let last = if found.is_none() {
        format!("deja remember \"smoke\" --flow {STARTER_FLOW}{device}")
    } else if runnable.is_some() {
        format!("deja run --all --verify{device}")
    } else {
        "Fix the flows listed above, then run `deja init --force`".to_string()
    };
    [
        format!("Set {fields} in {CONFIG_FILE} ({build}){edit}"),
        format!(
            "deja doctor && deja test {}{device}",
            posix_single_quote(target)
        ),
        last,
    ]
}

/// Prints a report that is already [`InitReport::redacted`].
fn print_report(report: &InitReport, deps: &CliDeps) {
    let print = |line: &str| deps.output.writeln_stdout(&escape_unsafe_chars(line));
    print(&format!(
        "Déjà init{}: {} app {}{}",
        if report.dry_run {
            " (dry run, nothing written)"
        } else {
            ""
        },
        report.platform,
        report.app_id,
        if report.app_id_source == "placeholder" {
            " (placeholder)"
        } else {
            ""
        }
    ));
    for file in &report.files {
        print(&format!("  {} {}", file.action, file.path));
    }
    if !report.flows.is_empty() {
        let listed = report.flows.iter().filter(|flow| flow.in_manifest).count();
        print(&format!(
            "  {} flow(s) found in {}, {listed} listed in {MANIFEST_FILE} (none has passed yet)",
            report.flows.len(),
            report.flows_dir
        ));
    }
    for flow in &report.flows {
        if let Some(ref issue) = flow.issue {
            print(&format!(
                "  not listed: {} [{}] {}",
                flow.flow, issue.code, issue.message
            ));
        }
    }
    for note in &report.notes {
        print(&format!("  note: {note}"));
    }
    if report.gitignore == "not-ignored" {
        print(
            "  note: `.deja/` holds local state; add it to .gitignore, or use `--update-gitignore`",
        );
    }
    print("Next steps:");
    for (index, step) in report.next_steps.iter().enumerate() {
        print(&format!("  {}. {step}", index + 1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gitignore_entries_for_the_state_folder_are_recognized() {
        for yes in [
            ".deja/",
            "a\n/.deja\n",
            "**/.deja/  \nb",
            "!.deja/\n.deja/",
            ".*",
            "!.deja\n*",
            r"\.deja/",
            r"\.d[a-f]j\a",
            "[[:punct:]]deja",
            "[!a]deja",
            ".deja\n!.deja\\ ",
        ] {
            assert!(ignores_deja(yes), "{yes:?}");
        }
        for no in [
            "",
            "#.deja/",
            "!.deja/",
            ".deja/reports",
            ".dejavu/",
            ".deja/\n!/.deja/",
            ".deja\n!.*",
            "{.deja}",
            ".deja/\n!\\.deja/",
            "\\#.deja",
            ".deja\\",
            "[^.]deja",
            "[.deja",
            ".deja\\ ",
        ] {
            assert!(!ignores_deja(no), "{no:?}");
        }
    }

    #[test]
    fn gitignore_rules_mean_what_git_says() {
        use std::process::Command;
        let root = std::env::temp_dir().join(format!("deja-init-git-{}", std::process::id()));
        fs::create_dir_all(root.join(".deja")).unwrap();
        let git = |args: &[&str]| Command::new("git").args(args).current_dir(&root).output();
        if !git(&["init", "-q"]).is_ok_and(|out| out.status.success()) {
            let _ = fs::remove_dir_all(&root);
            return;
        }
        for rules in [
            ".deja/",
            ".deja/\n!\\.deja/",
            "\\.deja/\n",
            ".deja\\/",
            ".deja\\",
            ".deja\\ ",
            ".deja/ \r\n",
            ".deja\n!.de\\ja",
            "\\!.deja",
            "[.]deja",
            "[!.]deja",
            "[^a-c]deja",
            "[]-a.]deja",
            "[[:punct:]]deja",
            "[[:nope:]]deja",
            "[.deja",
            ".dej[a-",
            ".*\n!.d??a",
            "{.deja}",
            " .deja",
            "/.deja\n#!.deja",
        ] {
            fs::write(root.join(GITIGNORE_FILE), rules).unwrap();
            let out = git(&["check-ignore", "-q", "--no-index", ".deja/"]).unwrap();
            assert_eq!(ignores_deja(rules), out.status.success(), "{rules:?}");
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_file_that_appeared_after_planning_is_kept() {
        let dir = std::env::temp_dir().join(format!("deja-init-raced-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let root = fs::canonicalize(&dir).unwrap();
        let contents = vec![
            (CONFIG_FILE, "ours".to_string()),
            (MANIFEST_FILE, "ours".to_string()),
        ];
        let files = plan_files(&root, contents, true).ok().unwrap();
        fs::write(root.join(MANIFEST_FILE), "theirs").unwrap();
        let err = write_files(&root, &files).expect_err("the manifest is there now");
        assert!(err.message.contains("just now"), "{}", err.message);
        assert_eq!(fs::read(root.join(MANIFEST_FILE)).unwrap(), b"theirs");
        assert!(!root.join(CONFIG_FILE).exists());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_failed_write_puts_everything_back() {
        let dir = std::env::temp_dir().join(format!("deja-init-undo-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let root = fs::canonicalize(&dir).unwrap();
        fs::write(root.join(CONFIG_FILE), "old").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(root.join(CONFIG_FILE), fs::Permissions::from_mode(0o600)).unwrap();
        }
        let old = read_existing(&root, CONFIG_FILE).ok().unwrap();
        let permissions = old.clone().unwrap().permissions;
        let file = |rel, previous| PlannedFile {
            rel,
            contents: "new".to_string(),
            previous,
        };
        // The last target's parent is a file, so it cannot be created.
        let err = write_files(
            &root,
            &[
                file(CONFIG_FILE, old),
                file(WORKFLOW_FILE, None),
                file("deja.config.json/x.yaml", None),
            ],
        )
        .expect_err("the last write fails");
        assert!(
            err.message.contains("nothing was changed"),
            "{}",
            err.message
        );
        assert_eq!(fs::read(root.join(CONFIG_FILE)).unwrap(), b"old");
        let restored = fs::metadata(root.join(CONFIG_FILE)).unwrap().permissions();
        assert_eq!(restored, permissions);
        assert!(!root.join(".github").exists());
        fs::remove_dir_all(&root).unwrap();
    }
}
