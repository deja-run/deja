//! `deja init` — set up Déjà in a project: detect the platform, app and Maestro flows, and write
//! `deja.config.json` with a starter flow, a `deja.walks.json` and, with `--ci`, a workflow.
//!
//! Everything is planned and checked before the first write. A write that fails undoes the others.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

use deja_core::{
    FlowClosure, FlowReferenceKind, ManifestWalk, WalkManifest, assertions_sha256,
    collect_flow_closure, empty_walk_manifest, normalize_goal, parse_walk_manifest,
    serialize_walk_manifest,
};
use deja_driver_android::validate_package_id;
use deja_driver_ios::validate_bundle_id;
use deja_driver_web::validate_loopback_http_url;
use deja_flow::{
    FlowFrontmatter, FlowParseError, Suite, SuiteOptions, parse_flow,
    validate_closure_app_id_confinement,
};
use deja_store::check_flows_dir;
use serde::Serialize;
use serde_json::json;

use crate::CliDeps;
use crate::cli::{InitArgs, Platform};
use crate::commands::manifest::{escape_unsafe_chars, posix_single_quote};
use crate::config::{CommandCapability, LoadConfigOptions, parse_config};
use crate::exit_codes::{EXIT_OK, EXIT_USAGE_OR_CONFIG};
use crate::fs_safe::{
    ensure_confined_parent_dir, read_to_string_nofollow_bounded, write_atomic_nofollow_excl,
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
    notes: Vec<String>,
}

struct PlannedFile {
    rel: &'static str,
    contents: String,
    /// The current bytes, to restore if a later write fails. `None` for a new file.
    previous: Option<Vec<u8>>,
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

pub fn run(args: &InitArgs, explicit_config: Option<&Path>, json_mode: bool, deps: &CliDeps) -> u8 {
    let redaction = RedactionContext::new(&deps.cwd, deps.home_dir.as_deref(), &[], &deps.env);
    match init(args, explicit_config, deps, &redaction) {
        Ok(report) => {
            if json_mode {
                let value = serde_json::to_value(&report).expect("init report serializes");
                deps.output.writeln_stdout(
                    &serde_json::to_string_pretty(&redaction.redact_json(&value))
                        .expect("init report serializes"),
                );
            } else {
                print_report(&report, deps, &redaction);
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
    redaction: &RedactionContext,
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
    let mut found = find_flows(args, &root, redaction, &mut notes)?;
    if let Some(ref mut found) = found {
        notes.append(&mut found.notes);
    }
    let flow_ids = rank_app_ids(found.as_ref());
    let detected = detect_platforms(&root);
    let platform = choose_platform(args, &detected, &flow_ids, &mut notes);
    let (app_id, app_id_source) = choose_app_id(args, platform, &flow_ids, &mut notes)?;

    let flows_dir = found
        .as_ref()
        .map_or_else(|| STARTER_FLOWS_DIR.to_string(), |found| found.dir.clone());
    let config = render_config(platform, &app_id, &flows_dir);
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
            let (manifest, reports) = build_manifest(&root, found, platform, &app_id, redaction)?;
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

fn find_flows(
    args: &InitArgs,
    root: &Path,
    redaction: &RedactionContext,
    notes: &mut Vec<String>,
) -> Result<Option<FoundFlows>> {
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
        return match read_flows_dir(root, &path, rel, redaction) {
            Some(found) => Ok(Some(found)),
            None => Err(InitError::new(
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
        if let Some(found) = read_flows_dir(root, &path, rel, redaction)
            // Other tools use these names too, so something in there must name an app.
            && (dir == ".maestro"
                || found.flows.iter().any(|flow| flow.frontmatter.app_id.is_some()))
        {
            return Ok(Some(found));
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

/// The flows in `dir` (canonical), or `None` if there are none.
fn read_flows_dir(
    root: &Path,
    dir: &Path,
    rel_dir: String,
    redaction: &RedactionContext,
) -> Option<FoundFlows> {
    let mut notes = Vec::new();
    let all = walk_flow_files(dir);
    match Suite::discover(&SuiteOptions {
        workspace_root: root,
        path: dir,
        config_file: None,
    }) {
        Ok(suite) if !suite.flows.is_empty() => {
            notes.extend(suite.warnings.iter().map(|text| redaction.redact_str(text)));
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
            let selected: BTreeSet<&Path> = flows.iter().map(|flow| flow.path.as_path()).collect();
            let used = referenced_flows(root, &all);
            let skipped = all
                .iter()
                .filter(|path| !selected.contains(path.as_path()) && !used.contains(*path))
                .count();
            if skipped > 0 {
                notes.push(format!(
                    "{skipped} more flow file(s) in {rel_dir} are not part of the suite; to add them, set `flows` in {rel_dir}/config.yaml"
                ));
            }
            return Some(FoundFlows {
                dir: rel_dir,
                flows,
                is_suite: true,
                notes,
            });
        }
        Ok(_) => {}
        Err(err) => notes.push(redaction.redact_str(&format!(
            "`deja test {}` cannot run yet: {err}",
            posix_single_quote(&rel_dir)
        ))),
    }

    // The flows are in subfolders, or one of them breaks the suite: look at each file by itself.
    let used = referenced_flows(root, &all);
    let flows: Vec<FoundFlow> = all
        .into_iter()
        .filter(|path| !used.contains(path))
        .filter_map(|path| {
            Some(FoundFlow {
                rel: relative(root, &path)?,
                frontmatter: FlowFrontmatter::read(root, &path).unwrap_or_default(),
                path,
            })
        })
        .collect();
    if flows.is_empty() {
        return None;
    }
    Some(FoundFlows {
        dir: rel_dir,
        flows,
        is_suite: false,
        notes,
    })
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

/// The files that another flow in `files` runs, so subflows and not flows of their own.
fn referenced_flows(root: &Path, files: &[PathBuf]) -> BTreeSet<PathBuf> {
    files
        .iter()
        .filter_map(|file| Some((file, collect_flow_closure(root, file).ok()?)))
        .flat_map(|(main, closure)| {
            closure
                .files
                .into_iter()
                .map(|file| root.join(file.source))
                .filter(|path| path != main)
                .collect::<Vec<_>>()
        })
        .collect()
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

/// The app ids that flows name, most common first, then in the order they appear. Ids with
/// variables are left out.
fn rank_app_ids(found: Option<&FoundFlows>) -> Vec<String> {
    let mut counts: Vec<(String, usize)> = Vec::new();
    let ids = found
        .into_iter()
        .flat_map(|found| &found.flows)
        .filter_map(|flow| flow.frontmatter.app_id.as_deref());
    for id in ids.filter(|id| !id.contains("${")) {
        match counts.iter_mut().find(|(known, _)| known == id) {
            Some((_, count)) => *count += 1,
            None => counts.push((id.to_string(), 1)),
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

fn check_app_id(platform: Platform, id: &str) -> std::result::Result<(), String> {
    match platform {
        Platform::Ios => validate_bundle_id(id).map(drop).map_err(|e| e.to_string()),
        Platform::Android => validate_package_id(id).map(drop).map_err(|e| e.to_string()),
        Platform::Web => validate_loopback_http_url(id)
            .map(drop)
            .map_err(|e| e.to_string()),
    }
}

/// The app id and where it comes from: `flag`, `flows` or `placeholder`.
fn choose_app_id(
    args: &InitArgs,
    platform: Platform,
    flow_ids: &[String],
    notes: &mut Vec<String>,
) -> Result<(String, &'static str)> {
    if let Some(ref id) = args.app_id {
        check_app_id(platform, id).map_err(|err| {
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
        .find(|id| check_app_id(platform, id).is_ok())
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
                ": only loopback URLs, such as http://127.0.0.1:3000, are allowed"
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

fn render_config(platform: Platform, app_id: &str, flows_dir: &str) -> String {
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
    }
    fields.extend([("manifest", MANIFEST_FILE), ("flowsDir", flows_dir)]);
    let lines: Vec<String> = fields
        .into_iter()
        .map(|(key, value)| format!("  {}: {}", quoted(key), quoted(value)))
        .collect();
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
# Runs the Déjà flows that a pull request affects. Written by `deja init --ci`.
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
          # --changed-from needs the history up to the merge base.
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
const RUN_AFFECTED: &str = "deja run --all --verify --changed-from \"origin/$BASE_REF\"";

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
      - name: Run affected flows
        run: {RUN_AFFECTED}
"
        ),
        Platform::Android => format!(
            "      - name: Turn on KVM for the emulator
        run: |
          echo 'KERNEL==\"kvm\", GROUP=\"kvm\", MODE=\"0666\", OPTIONS+=\"static_node=kvm\"' |
            sudo tee /etc/udev/rules.d/99-kvm4all.rules
          sudo udevadm control --reload-rules
          sudo udevadm trigger --name-match=kvm
      - name: Run affected flows
        uses: reactivecircus/android-emulator-runner@v2
        env:
          DEJA_DEVICE: emulator-5554
        with:
          api-level: 35
          arch: x86_64
          script: {RUN_AFFECTED}
"
        ),
        Platform::Web => format!(
            "      # If the app needs a server, start it here in the background.
      - name: Run affected flows
        run: {RUN_AFFECTED}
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
    redaction: &RedactionContext,
) -> Result<(String, Vec<FlowReport>)> {
    let mut walks: Vec<ManifestWalk> = Vec::new();
    let mut reports = Vec::new();
    let mut goal_keys = BTreeSet::new();
    for flow in &found.flows {
        let entry = check_flow(root, flow, app_id).and_then(|closure| {
            let goal = unique_goal(flow, &found.dir, &goal_keys)?;
            let walk = ManifestWalk {
                goal,
                app_id: app_id.to_string(),
                platform: platform.as_str().to_string(),
                adapter: adapter(platform),
                browser: (platform == Platform::Web).then(|| "chromium".to_string()),
                flow: flow.rel.clone(),
                closure_sha256: closure.sha256.clone(),
                assertions_sha256: assertions_sha256(&closure)
                    .map_err(|err| issue("invalid-flow", err.to_string()))?,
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
            Err(mut problem) => {
                problem.message = redaction.redact_str(&problem.message);
                (None, Some(problem))
            }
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

/// Whether Déjà can run the flow and every subflow, against `app_id`.
fn check_flow(
    root: &Path,
    flow: &FoundFlow,
    app_id: &str,
) -> std::result::Result<FlowClosure, FlowIssue> {
    let text = read_to_string_nofollow_bounded(&flow.path, MAX_FLOW_BYTES)
        .map_err(|err| issue("unreadable", err.to_string()))?;
    parse_flow(&text).map_err(|err| parse_issue(&err, None))?;
    let closure = collect_flow_closure(root, &flow.path)
        .map_err(|err| issue("invalid-flow", err.to_string()))?;
    for file in &closure.files {
        if file.kind == FlowReferenceKind::Flow && file.source != flow.rel {
            parse_flow(&String::from_utf8_lossy(&file.bytes))
                .map_err(|err| parse_issue(&err, Some(&file.source)))?;
        }
    }
    validate_closure_app_id_confinement(&closure, app_id, &BTreeMap::new())
        .map_err(|err| issue("other-app", err))?;
    Ok(closure)
}

/// The flow's `name`, or else its path in the flows folder, with a number if that goal is taken.
fn unique_goal(
    flow: &FoundFlow,
    dir: &str,
    taken: &BTreeSet<String>,
) -> std::result::Result<String, FlowIssue> {
    let in_dir = flow
        .rel
        .strip_prefix(dir)
        .map_or(flow.rel.as_str(), |rel| rel.trim_start_matches('/'));
    let stem = in_dir.rsplit_once('.').map_or(in_dir, |(stem, _)| stem);
    let candidates = flow
        .frontmatter
        .name
        .iter()
        .cloned()
        .chain([stem.to_string()])
        .chain((2..).map(|n| format!("{stem} {n}")));
    for goal in candidates {
        let key = normalize_goal(&goal)
            .map_err(|err| issue("not-allowed-in-manifest", err.to_string()))?
            .key;
        if !taken.contains(&key) {
            return Ok(goal);
        }
    }
    unreachable!("the candidates never end")
}

// ---------------------------------------------------------------------------------------------
// Writing

/// The bytes of a regular file, or `None` if nothing is there.
fn read_existing(root: &Path, rel: &str) -> Result<Option<Vec<u8>>> {
    let path = root.join(rel);
    match fs::symlink_metadata(&path) {
        Ok(meta) if !meta.is_file() => Err(InitError::new(
            "OUTPUT_PATH_REFUSED",
            format!("{rel} is not a regular file; nothing was written"),
        )),
        Ok(_) => fs::read(&path)
            .map(Some)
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

fn ignores_deja(gitignore: &str) -> bool {
    gitignore.lines().any(|line| {
        matches!(
            line.trim_end(),
            ".deja" | ".deja/" | "/.deja" | "/.deja/" | "**/.deja" | "**/.deja/"
        )
    })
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
    let mut contents = String::from_utf8(previous.clone().unwrap_or_default()).map_err(|_| {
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
        let written = ensure_confined_parent_dir(root, &target)
            .and_then(|_| write_atomic_nofollow_excl(&target, file.contents.as_bytes()));
        if let Err(err) = written {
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
            Some(ref bytes) => write_atomic_nofollow_excl(&target, bytes),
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

fn print_report(report: &InitReport, deps: &CliDeps, redaction: &RedactionContext) {
    let print = |line: &str| {
        deps.output
            .writeln_stdout(&escape_unsafe_chars(&redaction.redact_str(line)));
    };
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
        for yes in [".deja/", "a\n/.deja\n", "**/.deja/  \nb"] {
            assert!(ignores_deja(yes), "{yes:?}");
        }
        for no in ["", "#.deja/", "!.deja/", ".deja/reports", ".dejavu/"] {
            assert!(!ignores_deja(no), "{no:?}");
        }
    }

    #[test]
    fn a_failed_write_puts_everything_back() {
        let dir = std::env::temp_dir().join(format!("deja-init-undo-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let root = fs::canonicalize(&dir).unwrap();
        fs::write(root.join(CONFIG_FILE), "old").unwrap();
        let file = |rel, previous: Option<&[u8]>| PlannedFile {
            rel,
            contents: "new".to_string(),
            previous: previous.map(<[u8]>::to_vec),
        };
        // The last target's parent is a file, so it cannot be created.
        let err = write_files(
            &root,
            &[
                file(CONFIG_FILE, Some(b"old")),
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
        assert!(!root.join(".github").exists());
        fs::remove_dir_all(&root).unwrap();
    }
}
