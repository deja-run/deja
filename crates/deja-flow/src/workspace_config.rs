//! Maestro workspace `config.yaml` parsing, and discovery, tag filtering and ordering of the flows in
//! a suite directory.
//!
//! Everything read here stays inside the suite: symbolic links that leave it are never followed, and
//! `flows` patterns cannot contain `..` or absolute paths.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use deja_core::{
    FlowClosure, MAX_FILE_BYTES, YamlValue, collect_flow_closure, parse_yaml_documents,
};
use regex::Regex;
use thiserror::Error;

use crate::data::FlowData;
use crate::executor::read_bounded_file;
use crate::parser::{
    FlowHeader, ParsedFlow, optional_non_empty_string, parse_env_map, parse_string_list,
    parse_workspace_hooks, yaml_to_bool,
};

/// Names Maestro reserves for the workspace config; never treated as flows.
const CONFIG_FILE_NAMES: [&str; 2] = ["config.yaml", "config.yml"];

/// Deepest directory level searched below the suite root.
const MAX_SEARCH_DEPTH: usize = 16;

/// Most directory entries looked at in one suite.
const MAX_SEARCH_ENTRIES: usize = 50_000;

/// Why a suite could not be planned.
#[derive(Debug, Error)]
pub enum WorkspaceConfigError {
    /// A path, `config.yaml` or flow header that cannot be used.
    #[error("{0}")]
    Invalid(String),
    /// The suite is readable, but nothing in it is selected.
    #[error("{0}")]
    NoMatchingFlows(String),
}

type Result<T> = std::result::Result<T, WorkspaceConfigError>;

fn invalid(message: impl Into<String>) -> WorkspaceConfigError {
    WorkspaceConfigError::Invalid(message.into())
}

/// `executionOrder` of a workspace config.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecutionOrder {
    /// Flows to run first, in this order: relative paths, file names or names, with or without the
    /// extension.
    pub flows_order: Vec<String>,
    /// Whether later flows still run after one fails. `None` means yes.
    pub continue_on_failure: Option<bool>,
}

/// A parsed Maestro workspace `config.yaml`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct WorkspaceConfig {
    /// Glob patterns relative to the suite directory. `None` selects the flows directly in it.
    pub flows: Option<Vec<String>>,
    pub include_tags: Vec<String>,
    pub exclude_tags: Vec<String>,
    pub execution_order: ExecutionOrder,
    /// Default variables for every flow.
    pub env: BTreeMap<String, String>,
    /// App for flows that do not name one.
    pub app_id: Option<String>,
    /// Holds only the workspace `onFlowStart`, `onFlowFailure` and `onFlowComplete` steps.
    pub hooks: ParsedFlow,
    /// Top-level keys Déjà does not use.
    pub ignored_keys: Vec<String>,
}

impl WorkspaceConfig {
    /// Parses `config.yaml`. Keys Déjà does not know are kept in `ignored_keys`; a known key with a
    /// wrong type, or a hook with an unsupported command, is an error.
    pub fn parse(yaml: &str) -> std::result::Result<Self, String> {
        let docs = parse_yaml_documents(yaml).map_err(|err| err.to_string())?;
        let entries = match docs.as_slice() {
            [] | [YamlValue::Null] => return Ok(Self::default()),
            [YamlValue::Map(entries)] => entries,
            _ => return Err("expected one YAML mapping".to_string()),
        };
        let mut config = Self::default();
        let mut has_hooks = false;
        for (key, value) in entries {
            if matches!(value, YamlValue::Null) {
                continue;
            }
            match key.as_str() {
                "flows" => config.flows = Some(string_list(value, key)?),
                "includeTags" => config.include_tags = string_list(value, key)?,
                "excludeTags" => config.exclude_tags = string_list(value, key)?,
                "executionOrder" => config.execution_order = parse_execution_order(value)?,
                "env" => {
                    config.env = parse_env_map(value, key).map_err(|err| err.to_string())?;
                }
                "appId" => {
                    config.app_id =
                        optional_non_empty_string(value, key).map_err(|err| err.to_string())?;
                }
                "onFlowStart" | "onFlowFailure" | "onFlowComplete" => has_hooks = true,
                // Déjà always runs flows in a fixed order.
                "local" => {}
                _ => config.ignored_keys.push(key.clone()),
            }
        }
        if has_hooks {
            let flow = parse_workspace_hooks(yaml).map_err(|err| err.to_string())?;
            config.hooks = ParsedFlow {
                header: FlowHeader {
                    on_flow_start: flow.header.on_flow_start,
                    on_flow_failure: flow.header.on_flow_failure,
                    on_flow_complete: flow.header.on_flow_complete,
                    ..FlowHeader::default()
                },
                lines: flow.lines,
                ..ParsedFlow::default()
            };
        }
        Ok(config)
    }

    fn has_hooks(&self) -> bool {
        let header = &self.hooks.header;
        !header.on_flow_start.is_empty()
            || !header.on_flow_failure.is_empty()
            || !header.on_flow_complete.is_empty()
    }
}

fn string_list(value: &YamlValue, key: &str) -> std::result::Result<Vec<String>, String> {
    parse_string_list(value, key).map_err(|err| err.to_string())
}

fn parse_execution_order(value: &YamlValue) -> std::result::Result<ExecutionOrder, String> {
    let entries = value
        .as_map()
        .ok_or("`executionOrder` must be a YAML mapping")?;
    let mut order = ExecutionOrder::default();
    for (key, value) in entries {
        match (key.as_str(), value) {
            (_, YamlValue::Null) => {}
            ("flowsOrder", _) => {
                order.flows_order = string_list(value, "executionOrder.flowsOrder")?;
            }
            ("continueOnFailure", _) => {
                let parsed = yaml_to_bool(value, "executionOrder", key);
                order.continue_on_failure = Some(parsed.map_err(|err| err.to_string())?);
            }
            _ => return Err(format!("unknown key `executionOrder.{key}`")),
        }
    }
    Ok(order)
}

/// Workspace hooks and every file they read, ready to run around each flow of the suite.
#[derive(Debug, Clone, PartialEq)]
pub struct WorkspaceHooks {
    /// The `config.yaml` that defines them; their file references are relative to its directory.
    pub source: PathBuf,
    pub flow: ParsedFlow,
    pub closure: FlowClosure,
}

/// Selects flows by tag, like Maestro: any included tag, and no excluded one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TagFilter {
    pub include: Vec<String>,
    pub exclude: Vec<String>,
}

impl TagFilter {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.include.is_empty() && self.exclude.is_empty()
    }

    #[must_use]
    pub fn matches(&self, tags: &[String]) -> bool {
        (self.include.is_empty() || tags.iter().any(|tag| self.include.contains(tag)))
            && !tags.iter().any(|tag| self.exclude.contains(tag))
    }
}

/// The parts of a flow header that select and configure the flow. The commands are not looked at, so
/// a flow that Déjà cannot run can still be filtered out.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FlowFrontmatter {
    pub name: Option<String>,
    pub tags: Vec<String>,
    /// `appId`, or the `url` of a web flow.
    pub app_id: Option<String>,
    pub env: BTreeMap<String, String>,
    /// `data` or `matrix`.
    pub data: Option<FlowData>,
}

impl FlowFrontmatter {
    /// Parses only the header document, so the commands need not even be valid YAML.
    pub fn parse(yaml: &str) -> std::result::Result<Self, String> {
        let Some(header) = header_document(yaml) else {
            return Ok(Self::default());
        };
        let docs = parse_yaml_documents(header).map_err(|err| err.to_string())?;
        let [YamlValue::Map(entries), ..] = docs.as_slice() else {
            return Ok(Self::default());
        };
        let mut out = Self {
            data: FlowData::from_header(entries).map_err(|err| err.to_string())?,
            ..Self::default()
        };
        let mut url = None;
        for (key, value) in entries {
            if matches!(value, YamlValue::Null) {
                continue;
            }
            let text = || optional_non_empty_string(value, key).map_err(|err| err.to_string());
            match key.as_str() {
                "name" => out.name = text()?,
                "appId" => out.app_id = text()?,
                "url" => url = text()?,
                "tags" => out.tags = string_list(value, key)?,
                "env" => out.env = parse_env_map(value, key).map_err(|err| err.to_string())?,
                _ => {}
            }
        }
        out.app_id = out.app_id.or(url);
        Ok(out)
    }

    /// Reads the header of the flow at `path`, which must stay inside `root` (canonical).
    pub fn read(root: &Path, path: &Path) -> Result<Self> {
        let text = read_confined(root, path)?;
        Self::parse(&text).map_err(|err| invalid(format!("{}: {err}", path.display())))
    }
}

/// The part of a flow before the `---` (or `...`) that ends its header, or `None` without one. Such a
/// line at the left margin always ends a YAML document, even inside a quoted or block string.
fn header_document(yaml: &str) -> Option<&str> {
    let mut started = false;
    let mut offset = 0;
    for line in yaml.split_inclusive('\n') {
        let text = line.trim_start_matches('\u{feff}').trim_end();
        let is_marker = ["---", "..."].iter().any(|marker| {
            text.strip_prefix(marker)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', '\t']))
        });
        if is_marker && started {
            return Some(&yaml[..offset]);
        }
        let ignored = text.trim_start();
        if is_marker || !(ignored.is_empty() || ignored.starts_with('#') || text.starts_with('%')) {
            started = true;
        }
        offset += line.len();
    }
    None
}

/// One selected flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuiteFlow {
    /// Absolute path below the suite root.
    pub path: PathBuf,
    /// Path from the suite root, with `/` separators.
    pub rel_path: String,
    /// The flow's own header, with the workspace `appId` filled in if it names no app.
    pub frontmatter: FlowFrontmatter,
}

/// What to run, and where to look for it.
#[derive(Debug, Clone)]
pub struct SuiteOptions<'a> {
    /// Canonical directory the suite must be in.
    pub workspace_root: &'a Path,
    /// Absolute path of a flow file or a suite directory.
    pub path: &'a Path,
    /// Absolute path of a workspace config to use instead of the suite's own `config.yaml`.
    pub config_file: Option<&'a Path>,
}

/// The flows of a suite in the order they run.
#[derive(Debug, Clone)]
pub struct Suite {
    /// Canonical suite directory (for a single flow, the directory it is in).
    pub root: PathBuf,
    pub config_path: Option<PathBuf>,
    pub config: WorkspaceConfig,
    pub hooks: Option<WorkspaceHooks>,
    pub flows: Vec<SuiteFlow>,
    pub warnings: Vec<String>,
}

impl Suite {
    /// [`Suite::discover`] and [`Suite::select`] in one step.
    pub fn plan(options: &SuiteOptions<'_>, tags: &TagFilter) -> Result<Self> {
        let mut suite = Self::discover(options)?;
        suite.select(tags)?;
        Ok(suite)
    }

    /// Finds and orders all flows of a suite, whatever their tags. It may find none.
    ///
    /// - A flow file selects itself, and uses a workspace config only if one is given explicitly.
    /// - A directory uses its `config.yaml` or `config.yml`, if any. Its `flows` patterns select the
    ///   flows; without them, the flow files directly in the directory do.
    /// - `executionOrder.flowsOrder` runs first, then the rest sorted by path.
    pub fn discover(options: &SuiteOptions<'_>) -> Result<Self> {
        let shown = options.path.display();
        let canonical = fs::canonicalize(options.path)
            .map_err(|err| invalid(format!("cannot open {shown}: {err}")))?;
        if !canonical.starts_with(options.workspace_root) {
            return Err(invalid(format!("{shown} is outside the workspace")));
        }
        let is_dir = canonical.is_dir();
        let root = if is_dir {
            canonical
        } else {
            let parent = options.path.parent().unwrap_or(options.path);
            let parent = fs::canonicalize(parent)
                .map_err(|err| invalid(format!("cannot open {shown}: {err}")))?;
            if !parent.starts_with(options.workspace_root) {
                return Err(invalid(format!("{shown} is outside the workspace")));
            }
            parent
        };

        let mut warnings = Vec::new();
        let config_path = match options.config_file {
            Some(path) => {
                let shown = path.display();
                let path = fs::canonicalize(path)
                    .map_err(|err| invalid(format!("cannot open {shown}: {err}")))?;
                if !path.starts_with(options.workspace_root) {
                    return Err(invalid(format!("{shown} is outside the workspace")));
                }
                Some(path)
            }
            None if is_dir => find_config(&root)?,
            None => None,
        };
        let mut config_text = None;
        let config = match &config_path {
            Some(path) => {
                let text = config_text.insert(read_confined(options.workspace_root, path)?);
                WorkspaceConfig::parse(text)
                    .map_err(|err| invalid(format!("{}: {err}", path.display())))?
            }
            None => WorkspaceConfig::default(),
        };
        if !config.ignored_keys.is_empty() {
            warnings.push(format!(
                "workspace config keys Déjà does not use: {}",
                config.ignored_keys.join(", ")
            ));
        }

        let candidates = if is_dir {
            discover(&root, config.flows.as_deref(), &mut warnings)?
        } else {
            let name = options.path.file_name().and_then(|name| name.to_str());
            let name = name.ok_or_else(|| invalid(format!("{shown} is not a flow file")))?;
            if !has_flow_extension(name) || CONFIG_FILE_NAMES.contains(&name) {
                return Err(invalid(format!(
                    "{shown} is not a flow file; pass a `.yaml` flow or a suite directory"
                )));
            }
            vec![name.to_string()]
        };
        let mut flows = Vec::with_capacity(candidates.len());
        for rel_path in candidates {
            let path = root.join(&rel_path);
            if Some(&path) == config_path.as_ref() {
                continue;
            }
            let confine_to = if is_dir {
                &root
            } else {
                options.workspace_root
            };
            let mut frontmatter = FlowFrontmatter::read(confine_to, &path)?;
            if frontmatter.app_id.is_none() {
                frontmatter.app_id.clone_from(&config.app_id);
            }
            flows.push(SuiteFlow {
                path,
                rel_path,
                frontmatter,
            });
        }

        for entry in order_flows(&mut flows, &config.execution_order.flows_order) {
            warnings.push(format!("`flowsOrder` entry `{entry}` matches no flow"));
        }

        let hooks = match &config_path {
            Some(source) if config.has_hooks() => {
                let closure = collect_flow_closure(options.workspace_root, source)
                    .map_err(|err| invalid(format!("{}: {err}", source.display())))?;
                // The digest of the closure must also stand for `flow`, which was read before it.
                let main = closure.files.iter().find(|file| file.path == closure.main);
                if main.map(|file| file.bytes.as_slice())
                    != config_text.as_ref().map(|text| text.as_bytes())
                {
                    return Err(invalid(format!(
                        "{} changed while it was read",
                        source.display()
                    )));
                }
                Some(WorkspaceHooks {
                    source: source.clone(),
                    flow: config.hooks.clone(),
                    closure,
                })
            }
            _ => None,
        };
        Ok(Self {
            root,
            config_path,
            config,
            hooks,
            flows,
            warnings,
        })
    }

    /// Keeps the flows that match the tags. `tags` replaces the config's `includeTags` and
    /// `excludeTags`, each only if not empty. Having no flow left is an error.
    pub fn select(&mut self, tags: &TagFilter) -> Result<()> {
        let or_config = |cli: &Vec<String>, config: &Vec<String>| {
            if cli.is_empty() { config } else { cli }.clone()
        };
        let tags = TagFilter {
            include: or_config(&tags.include, &self.config.include_tags),
            exclude: or_config(&tags.exclude, &self.config.exclude_tags),
        };
        let found = self.flows.len();
        self.flows
            .retain(|flow| tags.matches(&flow.frontmatter.tags));
        if !self.flows.is_empty() {
            return Ok(());
        }
        let shown = self.root.display();
        Err(WorkspaceConfigError::NoMatchingFlows(if found == 0 {
            format!("no flow files found in {shown}")
        } else {
            format!(
                "none of the {found} flows in {shown} match the tags (include: [{}], exclude: [{}])",
                tags.include.join(", "),
                tags.exclude.join(", ")
            )
        }))
    }
}

fn has_flow_extension(name: &str) -> bool {
    Path::new(name)
        .extension()
        .is_some_and(|ext| ext == "yaml" || ext == "yml")
}

fn find_config(root: &Path) -> Result<Option<PathBuf>> {
    for name in CONFIG_FILE_NAMES {
        let path = root.join(name);
        match fs::canonicalize(&path) {
            Ok(canonical) if canonical.starts_with(root) => return Ok(Some(path)),
            Ok(_) => {
                return Err(invalid(format!(
                    "{} is a symbolic link that leaves the suite",
                    path.display()
                )));
            }
            // A dangling link is an error too, rather than a suite without a config.
            Err(err)
                if err.kind() == io::ErrorKind::NotFound
                    && fs::symlink_metadata(&path).is_err() => {}
            Err(err) => return Err(invalid(format!("cannot open {}: {err}", path.display()))),
        }
    }
    Ok(None)
}

/// Reads a regular file whose real location is inside `root` (canonical).
fn read_confined(root: &Path, path: &Path) -> Result<String> {
    let shown = path.display();
    let canonical =
        fs::canonicalize(path).map_err(|err| invalid(format!("cannot open {shown}: {err}")))?;
    if !canonical.starts_with(root) {
        return Err(invalid(format!(
            "{shown} is a symbolic link that leaves the suite"
        )));
    }
    if !canonical.is_file() {
        return Err(invalid(format!("{shown} is not a regular file")));
    }
    let bytes = read_bounded_file(&canonical, MAX_FILE_BYTES)
        .map_err(|err| invalid(format!("cannot read {shown}: {err}")))?;
    String::from_utf8(bytes).map_err(|_| invalid(format!("{shown} is not UTF-8 text")))
}

/// The flow files below `root` (canonical) that the `flows` patterns of a workspace config select, as
/// sorted `/` paths. Unlike [`Suite::discover`], this does not read them.
pub fn matching_flow_files(root: &Path, patterns: &[String]) -> Result<Vec<String>> {
    discover(root, Some(patterns), &mut Vec::new())
}

/// Flow files below `root` as sorted `/` paths. Hidden files and directories are left out.
fn discover(
    root: &Path,
    patterns: Option<&[String]>,
    warnings: &mut Vec<String>,
) -> Result<Vec<String>> {
    let globs = match patterns {
        Some(patterns) => patterns
            .iter()
            .map(|pattern| {
                let glob = compile_glob(pattern)
                    .map_err(|err| invalid(format!("`flows` pattern `{pattern}`: {err}")))?;
                Ok((pattern, glob))
            })
            .collect::<Result<Vec<_>>>()?,
        None => Vec::new(),
    };
    let dir_filters: Vec<DirFilter> = patterns
        .unwrap_or_default()
        .iter()
        .map(|pattern| DirFilter::new(pattern))
        .collect();
    let max_depth = if patterns.is_some() {
        MAX_SEARCH_DEPTH
    } else {
        0
    };

    let mut found = BTreeSet::new();
    let mut matched = vec![false; globs.len()];
    let mut entries_seen = 0usize;
    let mut pending = vec![(String::new(), 0usize)];
    while let Some((dir, depth)) = pending.pop() {
        let unreadable =
            |err: io::Error| invalid(format!("cannot list {}: {err}", root.join(&dir).display()));
        for entry in fs::read_dir(root.join(&dir)).map_err(unreadable)? {
            let entry = entry.map_err(unreadable)?;
            entries_seen += 1;
            if entries_seen > MAX_SEARCH_ENTRIES {
                return Err(invalid(format!(
                    "the suite directory has more than {MAX_SEARCH_ENTRIES} files"
                )));
            }
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if name.starts_with('.') {
                continue;
            }
            let rel = if dir.is_empty() {
                name.to_string()
            } else {
                format!("{dir}/{name}")
            };
            let file_type = entry.file_type().map_err(unreadable)?;
            let is_searched =
                || depth < max_depth && dir_filters.iter().any(|filter| filter.may_match_in(&rel));
            if file_type.is_dir() {
                if is_searched() {
                    pending.push((rel, depth + 1));
                }
                continue;
            }
            // A linked directory is not searched, so links cannot loop or leave the suite.
            if file_type.is_symlink() && entry.path().is_dir() {
                if is_searched() {
                    warnings.push(format!("skipped the linked directory `{rel}`"));
                }
                continue;
            }
            if !has_flow_extension(name) || CONFIG_FILE_NAMES.contains(&name) {
                continue;
            }
            let mut selected = patterns.is_none();
            for ((_, glob), matched) in globs.iter().zip(&mut matched) {
                if glob.is_match(&rel) {
                    selected = true;
                    *matched = true;
                }
            }
            if !selected {
                continue;
            }
            let inside = fs::canonicalize(entry.path()).is_ok_and(|path| path.starts_with(root));
            if inside {
                found.insert(rel);
            } else {
                warnings.push(format!(
                    "skipped `{rel}`: a symbolic link that is broken or leaves the suite"
                ));
            }
        }
    }
    for ((pattern, _), matched) in globs.iter().zip(matched) {
        if !matched {
            warnings.push(format!("`flows` pattern `{pattern}` matches no flow file"));
        }
    }
    Ok(found.into_iter().collect())
}

/// Tells which directories a `flows` glob could match a file in, so that no others are opened.
struct DirFilter {
    /// The directory part of each `{a,b}` alternative, or `None` if there are too many to list.
    alternatives: Option<Vec<Vec<DirSegment>>>,
}

enum DirSegment {
    /// One directory level.
    Level(Regex),
    /// A level with `**` in it, which also covers everything below.
    Below(Regex),
    /// Not understood on its own, so nothing is ruled out from here on.
    Anything,
}

impl DirFilter {
    /// `pattern` must be one that [`compile_glob`] accepts.
    fn new(pattern: &str) -> Self {
        let segments = |glob: &String| {
            let mut segments = Vec::new();
            let mut levels = glob.split('/').peekable();
            while let Some(level) = levels.next() {
                let (glob, below) = match level.split_once("**") {
                    Some((start, _)) => (format!("{start}*"), true),
                    // The last level names files.
                    None if levels.peek().is_none() => break,
                    None => (level.to_string(), false),
                };
                let segment = match compile_glob(&glob) {
                    Ok(regex) if below => DirSegment::Below(regex),
                    Ok(regex) => DirSegment::Level(regex),
                    Err(_) => DirSegment::Anything,
                };
                let is_last = !matches!(segment, DirSegment::Level(_));
                segments.push(segment);
                if is_last {
                    break;
                }
            }
            segments
        };
        let alternatives = expand_braces(pattern.trim_start_matches("./"));
        Self {
            alternatives: alternatives.map(|globs| globs.iter().map(segments).collect()),
        }
    }

    /// Whether a file somewhere below `dir` (a relative `/` path) could match.
    fn may_match_in(&self, dir: &str) -> bool {
        let Some(alternatives) = &self.alternatives else {
            return true;
        };
        alternatives.iter().any(|segments| {
            let mut segments = segments.iter();
            for level in dir.split('/') {
                match segments.next() {
                    Some(DirSegment::Level(regex)) if regex.is_match(level) => {}
                    Some(DirSegment::Below(regex)) => return regex.is_match(level),
                    Some(DirSegment::Anything) => return true,
                    Some(DirSegment::Level(_)) | None => return false,
                }
            }
            true
        })
    }
}

/// Most `{a,b}` alternatives a glob is split into.
const MAX_BRACE_ALTERNATIVES: usize = 256;

/// Splits a valid glob into one glob for each combination of its `{a,b}` alternatives.
fn expand_braces(glob: &str) -> Option<Vec<String>> {
    let mut done = Vec::new();
    let mut pending = vec![glob.to_string()];
    while let Some(glob) = pending.pop() {
        // Byte offsets of the first `{`, the `,` directly in it, and its `}`.
        let mut cuts = Vec::new();
        let (mut depth, mut in_class) = (0usize, false);
        for (i, ch) in glob.char_indices() {
            match ch {
                ']' => in_class = false,
                _ if in_class => {}
                '[' => in_class = true,
                '{' => {
                    depth += 1;
                    if depth == 1 {
                        cuts.push(i);
                    }
                }
                ',' if depth == 1 => cuts.push(i),
                '}' if depth > 0 => {
                    depth -= 1;
                    if depth == 0 {
                        cuts.push(i);
                        break;
                    }
                }
                _ => {}
            }
        }
        if let (Some(&open), Some(&close)) = (cuts.first(), cuts.last()) {
            for pair in cuts.windows(2) {
                let choice = &glob[pair[0] + 1..pair[1]];
                pending.push(format!("{}{choice}{}", &glob[..open], &glob[close + 1..]));
            }
        } else {
            done.push(glob);
        }
        if done.len() + pending.len() > MAX_BRACE_ALTERNATIVES {
            return None;
        }
    }
    Some(done)
}

/// Translates a `flows` glob: `*` and `?` stay within one directory, `**/` spans any number of them
/// (also none), and `[abc]`, `[!abc]` and `{a,b}` work as in Maestro.
fn compile_glob(pattern: &str) -> std::result::Result<Regex, String> {
    let glob = pattern.trim_start_matches("./");
    if glob.is_empty() {
        return Err("is empty".to_string());
    }
    if glob.contains('\\') {
        return Err("must use `/`, not `\\`".to_string());
    }
    if Path::new(glob)
        .components()
        .any(|part| !matches!(part, Component::Normal(_) | Component::CurDir))
    {
        return Err("must stay inside the suite (no `..` or absolute path)".to_string());
    }

    let mut regex = String::from(r"\A(?:");
    let mut braces = 0usize;
    let mut rest = glob;
    while let Some(ch) = rest.chars().next() {
        let at_segment_start = rest.len() == glob.len() || {
            let consumed = glob.len() - rest.len();
            glob[..consumed].ends_with('/')
        };
        if at_segment_start && let Some(tail) = rest.strip_prefix("**/") {
            regex.push_str("(?:[^/]+/)*");
            rest = tail;
            continue;
        }
        if let Some(tail) = rest.strip_prefix("**") {
            regex.push_str(".*");
            rest = tail;
            continue;
        }
        rest = &rest[ch.len_utf8()..];
        match ch {
            '*' => regex.push_str("[^/]*"),
            '?' => regex.push_str("[^/]"),
            '{' => {
                braces += 1;
                regex.push_str("(?:");
            }
            ',' if braces > 0 => regex.push('|'),
            '}' => {
                braces = braces.checked_sub(1).ok_or("has an unmatched `}`")?;
                regex.push(')');
            }
            '[' => {
                let end = rest.find(']').ok_or("has an unmatched `[`")?;
                let (class, tail) = (&rest[..end], &rest[end + 1..]);
                let (negate, class) = match class.strip_prefix('!') {
                    Some(class) => ("^/", class),
                    None => ("", class),
                };
                if class.is_empty() || class.contains('/') {
                    return Err("has an invalid `[...]`".to_string());
                }
                regex.push('[');
                regex.push_str(negate);
                for ch in class.chars() {
                    if !ch.is_alphanumeric() && ch != '-' {
                        regex.push('\\');
                    }
                    regex.push(ch);
                }
                regex.push(']');
                rest = tail;
            }
            other => regex.push_str(&regex::escape(other.encode_utf8(&mut [0; 4]))),
        }
    }
    if braces > 0 {
        return Err("has an unmatched `{`".to_string());
    }
    regex.push_str(r")\z");
    Regex::new(&regex).map_err(|_| "is not a valid pattern".to_string())
}

/// Moves the flows named by `order` to the front, in that order, and returns the entries that name
/// none. An entry can be a relative path, a file name, or a flow's `name`; the first kind that matches
/// any flow counts.
fn order_flows(flows: &mut Vec<SuiteFlow>, order: &[String]) -> Vec<String> {
    let mut rest: Vec<Option<SuiteFlow>> = std::mem::take(flows).into_iter().map(Some).collect();
    let names: Vec<[String; 3]> = rest
        .iter()
        .flatten()
        .map(|flow| {
            let file_name = flow.rel_path.rsplit('/').next().unwrap_or_default();
            [
                without_extension(&flow.rel_path).to_string(),
                without_extension(file_name).to_string(),
                flow.frontmatter.name.clone().unwrap_or_default(),
            ]
        })
        .collect();
    let mut unmatched = Vec::new();
    for entry in order {
        let wanted = entry.trim().trim_start_matches("./");
        let path = without_extension(wanted);
        let kinds = [path, path, wanted];
        let hit = (0..kinds.len()).find_map(|kind| {
            let hits: Vec<usize> = (0..names.len())
                .filter(|&i| !kinds[kind].is_empty() && names[i][kind] == kinds[kind])
                .collect();
            (!hits.is_empty()).then_some(hits)
        });
        match hit {
            Some(hits) => flows.extend(hits.into_iter().filter_map(|i| rest[i].take())),
            None => unmatched.push(entry.clone()),
        }
    }
    flows.extend(rest.into_iter().flatten());
    unmatched
}

fn without_extension(path: &str) -> &str {
    path.strip_suffix(".yaml")
        .or_else(|| path.strip_suffix(".yml"))
        .unwrap_or(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NONCE: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(files: &[(&str, &str)]) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "deja-suite-{}-{}",
                std::process::id(),
                NONCE.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&dir).unwrap();
            let dir = Self(fs::canonicalize(&dir).unwrap());
            for (path, text) in files {
                dir.write(path, text);
            }
            dir
        }

        fn write(&self, path: &str, text: &str) {
            let path = self.0.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }

        fn plan(&self, path: &str, include: &[&str], exclude: &[&str]) -> Result<Suite> {
            let owned = |tags: &[&str]| tags.iter().map(ToString::to_string).collect();
            Suite::plan(
                &SuiteOptions {
                    workspace_root: &self.0,
                    path: &self.0.join(path),
                    config_file: None,
                },
                &TagFilter {
                    include: owned(include),
                    exclude: owned(exclude),
                },
            )
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn flow(tags: &str) -> String {
        format!("appId: com.example.app\ntags: [{tags}]\n---\n- launchApp\n")
    }

    fn paths(suite: &Suite) -> Vec<&str> {
        suite.flows.iter().map(|f| f.rel_path.as_str()).collect()
    }

    #[test]
    fn parses_every_supported_key_and_lists_the_others() {
        let config = WorkspaceConfig::parse(
            "flows:\n  - flows/*\nincludeTags: [core]\nexcludeTags: [wip]\n\
             executionOrder:\n  continueOnFailure: false\n  flowsOrder: [login, checkout.yaml]\n\
             env:\n  USER: anna\n  PORT: 80\nappId: com.example.app\ntestOutputDir: out\n\
             platform:\n  ios:\n    disableAnimations: true\nlocal:\n  deterministicOrder: true\n\
             onFlowStart:\n  - clearState\nonFlowComplete:\n  - runFlow: common/reset.yaml\n",
        )
        .unwrap();
        assert_eq!(config.flows, Some(vec!["flows/*".to_string()]));
        assert_eq!(config.include_tags, ["core"]);
        assert_eq!(config.exclude_tags, ["wip"]);
        assert_eq!(config.execution_order.continue_on_failure, Some(false));
        assert_eq!(
            config.execution_order.flows_order,
            ["login", "checkout.yaml"]
        );
        assert_eq!(config.env["USER"], "anna");
        assert_eq!(config.env["PORT"], "80");
        assert_eq!(config.app_id.as_deref(), Some("com.example.app"));
        assert_eq!(config.ignored_keys, ["testOutputDir", "platform"]);
        assert_eq!(config.hooks.header.on_flow_start.len(), 1);
        assert_eq!(config.hooks.header.on_flow_complete.len(), 1);
        assert_eq!(config.hooks.lines.on_flow_start[0].line, Some(19));
        assert!(config.hooks.header.env.is_empty());

        for empty in ["", "# only a comment\n", "flows:\n"] {
            assert_eq!(
                WorkspaceConfig::parse(empty).unwrap(),
                WorkspaceConfig::default()
            );
        }
    }

    #[test]
    fn rejects_wrong_types_and_unsupported_hook_commands() {
        for (yaml, expected) in [
            ("- a\n", "one YAML mapping"),
            ("flows: a.yaml\n", "`flows` must be a sequence"),
            ("env: [A]\n", "`env` must be a YAML mapping"),
            ("executionOrder: [a]\n", "`executionOrder` must be"),
            (
                "executionOrder:\n  continueOnFailure: maybe\n",
                "must be a boolean",
            ),
            ("executionOrder:\n  order: [a]\n", "executionOrder.order"),
            (
                "onFlowStart:\n  - assertWithAI: looks right\n",
                "unsupported Maestro command",
            ),
        ] {
            let err = WorkspaceConfig::parse(yaml).unwrap_err();
            assert!(err.contains(expected), "{yaml:?}: {err}");
        }
    }

    #[test]
    fn globs_match_like_maestro_and_cannot_leave_the_suite() {
        let cases = [
            ("flows/*", "flows/a.yaml", true),
            ("./flows/*", "flows/a.yaml", true),
            ("flows/*", "flows/sub/a.yaml", false),
            ("flows/*", "a.yaml", false),
            ("*.yaml", "a.yaml", true),
            ("*.yaml", "a.yml", false),
            ("**/*.yaml", "a.yaml", true),
            ("**/*.yaml", "x/y/a.yaml", true),
            ("x/**", "x/y/a.yaml", true),
            ("x/**/a.yaml", "x/a.yaml", true),
            ("x/**/a.yaml", "xy/a.yaml", false),
            ("a?.yaml", "ab.yaml", true),
            ("a?.yaml", "a/.yaml", false),
            ("{smoke,core}/*.{yaml,yml}", "core/a.yml", true),
            ("{smoke,core}/*.yaml", "other/a.yaml", false),
            ("[ab].yaml", "b.yaml", true),
            ("[!ab].yaml", "b.yaml", false),
            ("a.yaml", "aXyaml", false),
        ];
        for (pattern, path, expected) in cases {
            let glob = compile_glob(pattern).unwrap();
            assert_eq!(glob.is_match(path), expected, "{pattern} vs {path}");
            // Pruning must never lose a match.
            if expected && let Some((dir, _)) = path.rsplit_once('/') {
                let filter = DirFilter::new(pattern);
                for (end, _) in dir.match_indices('/').chain([(dir.len(), "")]) {
                    assert!(filter.may_match_in(&dir[..end]), "{pattern} in {dir}");
                }
            }
        }
        for bad in [
            "",
            "../x/*",
            "a/../../b",
            "/etc/*",
            "a\\b",
            "{a",
            "a}",
            "[a",
            "[]",
        ] {
            assert!(compile_glob(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn only_directories_a_glob_can_match_in_are_searched() {
        for (pattern, dir, expected) in [
            ("smoke/*.yaml", "smoke", true),
            ("smoke/*.yaml", "smoke/sub", false),
            ("./smoke/*.yaml", "smoke", true),
            ("smoke/*.yaml", "other", false),
            ("*.yaml", "smoke", false),
            ("a/b*/c.yaml", "a", true),
            ("a/b*/c.yaml", "a/bx", true),
            ("a/b*/c.yaml", "a/x", false),
            ("smoke/**", "smoke/x/y", true),
            ("smoke/**", "other", false),
            ("smoke/**/a.yaml", "smoke/x/y", true),
            ("**/a.yaml", "x/y", true),
            ("sm**/a.yaml", "smoke/x", true),
            ("sm**/a.yaml", "other", false),
            ("{smoke/{a,b},core}/*.yaml", "smoke/b", true),
            ("{smoke/{a,b},core}/*.yaml", "smoke/c", false),
            ("{smoke/{a,b},core}/*.yaml", "core", true),
            ("{smoke/{a,b},core}/*.yaml", "other", false),
            ("[!{]x/*.yaml", "ax", true),
            ("[!{]x/*.yaml", "ay", false),
        ] {
            assert!(compile_glob(pattern).is_ok(), "{pattern}");
            assert_eq!(
                DirFilter::new(pattern).may_match_in(dir),
                expected,
                "{pattern} in {dir}"
            );
        }
        // Too many combinations to list: everything is searched.
        assert!(DirFilter::new(&format!("{}/x.yaml", "{a,b}".repeat(12))).may_match_in("other"));
    }

    #[cfg(unix)]
    #[test]
    fn an_unreadable_directory_no_glob_matches_is_never_opened() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new(&[
            ("s/config.yaml", "flows: ['smoke/*.yaml']\n"),
            ("s/smoke/a.yaml", &flow("")),
            ("s/private/b.yaml", &flow("")),
        ]);
        let private = dir.0.join("s/private");
        fs::set_permissions(&private, fs::Permissions::from_mode(0o000)).unwrap();
        let suite = dir.plan("s", &[], &[]);
        // Before any assertion, so that the directory can always be cleaned up.
        fs::set_permissions(&private, fs::Permissions::from_mode(0o755)).unwrap();
        let suite = suite.unwrap();
        assert_eq!(paths(&suite), ["smoke/a.yaml"]);
        assert!(suite.warnings.is_empty(), "{:?}", suite.warnings);
    }

    #[test]
    fn the_header_is_read_without_parsing_the_commands() {
        for yaml in [
            "tags: [wip]\n---\n- tapOn: [unclosed\n",
            "tags: [wip]\n--- # commands\n- \"unclosed\n",
            "# note\n\n---\ntags: [wip]\r\n---\r\n\t{bad\n",
            "\u{feff}tags: [wip]\n---\n{bad\n",
            "tags: [wip]\n...\n---\n{bad\n",
        ] {
            assert_eq!(
                FlowFrontmatter::parse(yaml).map(|header| header.tags),
                Ok(vec!["wip".to_string()]),
                "{yaml:?}"
            );
        }
        for yaml in [
            "- launchApp\n",
            "---\n- launchApp\n",
            "---\n---\n- [x\n",
            "",
        ] {
            assert_eq!(
                FlowFrontmatter::parse(yaml),
                Ok(FlowFrontmatter::default()),
                "{yaml:?}"
            );
        }
    }

    #[test]
    fn a_directory_without_config_runs_only_its_own_flow_files() {
        let dir = TempDir::new(&[
            ("s/b.yml", &flow("")),
            ("s/a.yaml", &flow("")),
            ("s/sub/c.yaml", &flow("")),
            ("s/.hidden.yaml", &flow("")),
            ("s/notes.txt", "x"),
        ]);
        let suite = dir.plan("s", &[], &[]).unwrap();
        assert_eq!(paths(&suite), ["a.yaml", "b.yml"]);
        assert!(suite.config_path.is_none());

        assert!(matches!(
            TempDir::new(&[("s/notes.txt", "x")]).plan("s", &[], &[]),
            Err(WorkspaceConfigError::NoMatchingFlows(_))
        ));
        assert!(matches!(
            dir.plan("missing", &[], &[]),
            Err(WorkspaceConfigError::Invalid(_))
        ));
    }

    #[test]
    fn config_selects_orders_and_filters_flows() {
        let dir = TempDir::new(&[
            (
                "s/config.yaml",
                "flows: ['flows/**', 'none/*']\nexcludeTags: [wip]\nappId: com.fallback\n\
                 executionOrder:\n  flowsOrder: [flows/z.yaml, pay, Named flow, gone]\n",
            ),
            ("s/top.yaml", &flow("core")),
            ("s/flows/config.yaml", "flows: ['*']\n"),
            ("s/flows/a.yaml", &flow("core")),
            ("s/flows/b.yaml", "tags: [wip, core]\n---\n- launchApp\n"),
            ("s/flows/n.yaml", "name: Named flow\n---\n- launchApp\n"),
            ("s/flows/deep/pay.yaml", &flow("core, smoke")),
            ("s/flows/z.yaml", "- launchApp\n"),
            ("s/flows/.git/x.yaml", &flow("core")),
        ]);
        let suite = dir.plan("s", &[], &[]).unwrap();
        assert_eq!(
            paths(&suite),
            [
                "flows/z.yaml",
                "flows/deep/pay.yaml",
                "flows/n.yaml",
                "flows/a.yaml"
            ]
        );
        assert_eq!(
            suite.warnings,
            [
                "`flows` pattern `none/*` matches no flow file",
                "`flowsOrder` entry `gone` matches no flow"
            ]
        );
        // The workspace appId fills in only where the flow has none.
        let app = |i: usize| suite.flows[i].frontmatter.app_id.as_deref();
        assert_eq!(
            (app(0), app(3)),
            (Some("com.fallback"), Some("com.example.app"))
        );

        // CLI tags replace the config's, each side on its own.
        assert_eq!(
            paths(&dir.plan("s", &["core"], &[]).unwrap()),
            ["flows/deep/pay.yaml", "flows/a.yaml"]
        );
        assert_eq!(
            paths(&dir.plan("s", &["core"], &["smoke"]).unwrap()),
            ["flows/a.yaml", "flows/b.yaml"]
        );
        let err = dir.plan("s", &["nope"], &[]).unwrap_err();
        assert!(matches!(err, WorkspaceConfigError::NoMatchingFlows(_)));
        assert!(err.to_string().contains("none of the 5 flows"), "{err}");
    }

    #[test]
    fn a_single_flow_ignores_the_config_next_to_it_unless_told_otherwise() {
        let dir = TempDir::new(&[
            ("s/config.yaml", "excludeTags: [core]\nenv: {A: b}\n"),
            ("s/a.yaml", &flow("core")),
        ]);
        let suite = dir.plan("s/a.yaml", &[], &[]).unwrap();
        assert_eq!(paths(&suite), ["a.yaml"]);
        assert!(suite.config.env.is_empty());
        assert!(dir.plan("s/a.yaml", &["smoke"], &[]).is_err());
        assert!(dir.plan("s/config.yaml", &[], &[]).is_err());

        let explicit = Suite::plan(
            &SuiteOptions {
                workspace_root: &dir.0,
                path: &dir.0.join("s/a.yaml"),
                config_file: Some(&dir.0.join("s/config.yaml")),
            },
            &TagFilter::default(),
        );
        assert!(matches!(
            explicit,
            Err(WorkspaceConfigError::NoMatchingFlows(_))
        ));
    }

    #[test]
    fn an_explicit_config_is_not_a_flow_and_its_globs_start_at_the_suite() {
        let dir = TempDir::new(&[
            ("s/ci/smoke.yaml", "flows: ['**/*.yaml']\n"),
            ("s/a.yaml", &flow("")),
        ]);
        let suite = Suite::plan(
            &SuiteOptions {
                workspace_root: &dir.0,
                path: &dir.0.join("s"),
                config_file: Some(&dir.0.join("s/ci/smoke.yaml")),
            },
            &TagFilter::default(),
        )
        .unwrap();
        assert_eq!(paths(&suite), ["a.yaml"]);
    }

    #[test]
    fn a_broken_flow_can_be_filtered_out_but_a_broken_header_cannot_be_ignored() {
        let dir = TempDir::new(&[
            ("s/a.yaml", &flow("core")),
            ("s/b.yaml", "tags: [wip]\n---\n- tapOn: [unclosed\n"),
        ]);
        assert_eq!(paths(&dir.plan("s", &["core"], &[]).unwrap()), ["a.yaml"]);
        dir.write("s/c.yaml", "tags: [core\n---\n- launchApp\n");
        let err = dir.plan("s", &["core"], &[]).unwrap_err();
        assert!(err.to_string().contains("c.yaml"), "{err}");
    }

    #[test]
    fn data_and_matrix_mean_nothing_in_a_workspace_config() {
        for unrelated in ["data: foo", "matrix: 3", "data: [{A: 1}]\nmatrix: {A: [1]}"] {
            let yaml = format!("onFlowStart:\n  - back\n{unrelated}\n");
            let config = WorkspaceConfig::parse(&yaml).unwrap();
            assert_eq!(config.hooks.header.on_flow_start.len(), 1, "{yaml}");
            assert_eq!(config.hooks.header.data, None, "{yaml}");
            // `Suite::discover` warns about these.
            assert_eq!(config.ignored_keys[0], unrelated.split(':').next().unwrap());
        }
    }

    #[test]
    fn hooks_bring_the_files_they_run() {
        let dir = TempDir::new(&[
            (
                "s/config.yaml",
                "onFlowStart:\n  - runFlow: common/in.yaml\n",
            ),
            ("s/common/in.yaml", "- launchApp\n"),
            ("s/a.yaml", &flow("")),
        ]);
        let hooks = dir.plan("s", &[], &[]).unwrap().hooks.unwrap();
        assert_eq!(hooks.source, dir.0.join("s/config.yaml"));
        let files: Vec<&str> = hooks
            .closure
            .files
            .iter()
            .map(|f| f.source.as_str())
            .collect();
        assert_eq!(files, ["s/common/in.yaml", "s/config.yaml"]);

        dir.write("s/config.yaml", "onFlowStart:\n  - runFlow: ../../x.yaml\n");
        assert!(dir.plan("s", &[], &[]).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn symbolic_links_never_lead_out_of_the_suite() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new(&[
            ("outside.yaml", &flow("")),
            ("outside/x.yaml", &flow("")),
            ("s/config.yaml", "flows: ['**']\n"),
            ("s/a.yaml", &flow("")),
        ]);
        let suite = dir.0.join("s");
        symlink(dir.0.join("outside.yaml"), suite.join("escape.yaml")).unwrap();
        symlink(dir.0.join("outside"), suite.join("linked")).unwrap();
        symlink(suite.join("a.yaml"), suite.join("same.yaml")).unwrap();
        let plan = dir.plan("s", &[], &[]).unwrap();
        assert_eq!(paths(&plan), ["a.yaml", "same.yaml"]);
        let mut warnings = plan.warnings.clone();
        warnings.sort();
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(warnings[0].contains("`escape.yaml`"));
        assert!(warnings[1].contains("`linked`"));

        // The workspace is the limit for the suite path itself, and the suite for its config.
        fs::remove_file(suite.join("config.yaml")).unwrap();
        symlink(dir.0.join("outside.yaml"), suite.join("config.yaml")).unwrap();
        assert!(dir.plan("s", &[], &[]).is_err());
        let err = Suite::plan(
            &SuiteOptions {
                workspace_root: &suite,
                path: &suite.join("escape.yaml"),
                config_file: None,
            },
            &TagFilter::default(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("outside the workspace"), "{err}");
    }
}
