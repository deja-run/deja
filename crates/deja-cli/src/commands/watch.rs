//! `deja test --watch`: runs the suite, waits until a file it uses changes, and runs the affected flows
//! again. Changes are found by comparing modification times and sizes, so no platform API is needed.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime};

use crate::CliDeps;
use crate::cli::TestArgs;
use crate::commands::exec_common::emit_early_exec_error;
use crate::commands::manifest::escape_unsafe_chars;
use crate::commands::test_suite::{Selection, WatchedSuite, run_once, watched_suite};
use crate::exit_codes::{
    CANCEL_SIGNAL_NONE, CANCEL_SIGNAL_SIGTERM, EXIT_SIGTERM, EXIT_USAGE_OR_CONFIG,
    exit_code_for_cancel_signal,
};
use crate::fs_safe::lexical_normalize;
use crate::output::{OutputSink, RedactionContext, workspace_relative_display};

/// Directories that are never searched for changes.
const IGNORED_DIRS: [&str; 4] = [".git", ".deja", "target", "node_modules"];

/// Files of a suite directory that can become part of a flow.
const SUITE_EXTENSIONS: [&str; 3] = ["yaml", "yml", "js"];

/// How many changed files the header names.
const MAX_LISTED_CHANGES: usize = 5;

/// What tells one version of a file from the next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stamp {
    modified: Option<SystemTime>,
    len: u64,
}

/// The watched files that exist.
type Snapshot = BTreeMap<PathBuf, Stamp>;

/// Where to look for changes.
#[derive(Debug, Clone, Default)]
struct WatchSet {
    files: BTreeSet<PathBuf>,
    /// Searched for files with one of [`SUITE_EXTENSIONS`].
    suite_dir: Option<PathBuf>,
    /// `--watch-path`: every file counts.
    extra: Vec<PathBuf>,
    /// Files that a run writes, which must not start the next one.
    outputs: BTreeSet<PathBuf>,
}

impl WatchSet {
    fn new(suite: &WatchedSuite, extra: &[PathBuf]) -> Self {
        let used = suite.flows.values().flatten().flatten();
        Self {
            files: used
                .chain(suite.flows.keys())
                .chain(&suite.shared)
                .cloned()
                .collect(),
            suite_dir: suite.dir.clone(),
            extra: extra.to_vec(),
            outputs: suite.outputs.iter().cloned().collect(),
        }
    }

    fn scan(&self) -> Snapshot {
        let mut found = Snapshot::new();
        for file in &self.files {
            add_file(file, &mut found);
        }
        if let Some(dir) = &self.suite_dir {
            scan_dir(dir, &mut found, &|path| {
                path.extension()
                    .and_then(|extension| extension.to_str())
                    .is_some_and(|extension| SUITE_EXTENSIONS.contains(&extension))
            });
        }
        for path in &self.extra {
            if path.is_dir() {
                scan_dir(path, &mut found, &|_| true);
            } else {
                add_file(path, &mut found);
            }
        }
        found.retain(|path, _| !self.outputs.contains(path));
        found
    }
}

fn add_file(path: &Path, found: &mut Snapshot) {
    if let Ok(metadata) = fs::metadata(path)
        && metadata.is_file()
    {
        let stamp = Stamp {
            modified: metadata.modified().ok(),
            len: metadata.len(),
        };
        found.insert(path.to_path_buf(), stamp);
    }
}

/// Adds the files below `dir`. Links to directories are not followed, so this always ends.
fn scan_dir(dir: &Path, found: &mut Snapshot, wanted: &dyn Fn(&Path) -> bool) {
    let mut pending = vec![dir.to_path_buf()];
    while let Some(dir) = pending.pop() {
        // A directory that disappears or cannot be read has no files to compare.
        for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
            let path = entry.path();
            match entry.file_type() {
                Ok(kind) if kind.is_dir() => {
                    if !IGNORED_DIRS.iter().any(|name| entry.file_name() == *name) {
                        pending.push(path);
                    }
                }
                Ok(_) if wanted(&path) => add_file(&path, found),
                _ => {}
            }
        }
    }
}

/// Turns snapshots into change sets, each only once the files have been quiet for `debounce`.
#[derive(Debug)]
struct ChangeDetector {
    base: Snapshot,
    seen: Snapshot,
    debounce: Duration,
    /// When the pending change began, and when the files last changed.
    pending: Option<(Instant, Instant)>,
}

impl ChangeDetector {
    fn new(base: Snapshot, debounce: Duration) -> Self {
        Self {
            seen: base.clone(),
            base,
            debounce,
            pending: None,
        }
    }

    /// Files that never stay quiet, such as a log in a `--watch-path`, start a run after this long.
    fn longest_wait(&self) -> Duration {
        (self.debounce * 10).max(Duration::from_secs(2))
    }

    /// The files that changed since the last change set.
    fn poll(&mut self, snapshot: Snapshot, now: Instant) -> Option<BTreeSet<PathBuf>> {
        if snapshot != self.seen {
            self.seen = snapshot;
            let began = self.pending.map_or(now, |(began, _)| began);
            self.pending = Some((began, now));
        }
        if self.seen == self.base {
            self.pending = None;
        }
        let (began, last) = self.pending?;
        if now.duration_since(last) < self.debounce
            && now.duration_since(began) < self.longest_wait()
        {
            return None;
        }
        let changed = self
            .base
            .keys()
            .chain(self.seen.keys())
            .filter(|path| self.base.get(*path) != self.seen.get(*path))
            .cloned()
            .collect();
        self.base = self.seen.clone();
        self.pending = None;
        Some(changed)
    }

    /// Continues with a new set of files. A file that was watched before keeps its old stamp, so a
    /// change since the last snapshot is still found.
    fn rebase(&mut self, mut snapshot: Snapshot) {
        for (path, stamp) in &mut snapshot {
            if let Some(known) = self.base.get(path) {
                *stamp = *known;
            }
        }
        self.seen = snapshot.clone();
        self.base = snapshot;
        self.pending = None;
    }
}

/// What a change set makes run.
#[derive(Debug, PartialEq, Eq)]
enum Affected {
    Nothing,
    Flows(BTreeSet<PathBuf>),
    All,
}

/// Compares with the suite before and after the change, because an edit can add or remove a `runFlow`.
fn affected(
    changed: &BTreeSet<PathBuf>,
    before: &WatchedSuite,
    after: &WatchedSuite,
    extra: &[PathBuf],
) -> Affected {
    let mut flows = BTreeSet::new();
    for file in changed {
        if before.shared.contains(file)
            || after.shared.contains(file)
            || extra.iter().any(|path| file.starts_with(path))
        {
            return Affected::All;
        }
        let mut users = 0;
        for (flow, files) in &after.flows {
            let known = [
                before.flows.get(flow).and_then(Option::as_ref),
                files.as_ref(),
            ];
            if known
                .into_iter()
                .flatten()
                .any(|files| files.contains(file))
            {
                users += 1;
                flows.insert(flow.clone());
            } else if files.is_none() {
                // Its files cannot be listed, so any of them may be the changed one.
                flows.insert(flow.clone());
            }
        }
        if users > 1 {
            return Affected::All;
        }
    }
    if flows.is_empty() {
        Affected::Nothing
    } else if flows.len() == after.flows.len() {
        Affected::All
    } else {
        Affected::Flows(flows)
    }
}

/// Refuses flags that make no sense together with `--watch`.
fn check_flags(args: &TestArgs) -> Result<(), &'static str> {
    let devices: BTreeSet<&str> = args.devices.iter().map(|device| device.trim()).collect();
    if args.shard.is_some() {
        Err("--watch cannot be used with --shard. Run the whole suite, or select flows with tags.")
    } else if args.shards.is_some_and(|shards| shards > 1) {
        Err("--watch runs on one device and cannot be used with --shards above 1.")
    } else if devices.len() > 1 {
        Err("--watch runs on one device. Give only one --device.")
    } else if args.net.record_net.is_some() {
        Err(
            "--watch cannot be used with --record-net, because each run would replace the cassette. Record it once, and then watch with --replay-net.",
        )
    } else {
        Ok(())
    }
}

fn watch_paths(args: &TestArgs, deps: &CliDeps) -> Result<Vec<PathBuf>, String> {
    let absolute = |path: &PathBuf| {
        let shown = path.display();
        let path = lexical_normalize(&deps.cwd.join(path));
        if path.components().any(|part| part.as_os_str() == ".deja") {
            return Err(format!(
                "--watch-path {shown} is in .deja, where Déjà writes during every run"
            ));
        }
        match fs::metadata(&path) {
            Ok(_) => Ok(path),
            Err(err) => Err(format!("--watch-path {shown} cannot be read: {err}")),
        }
    };
    args.watch.watch_path.iter().map(absolute).collect()
}

/// Reading a large tree must not hold up the signal handler.
async fn scan(set: &WatchSet) -> Snapshot {
    let set = set.clone();
    tokio::task::spawn_blocking(move || set.scan())
        .await
        .unwrap_or_default()
}

/// Waits for the next change set, or `None` when cancelled.
async fn next_change(
    detector: &mut ChangeDetector,
    set: &WatchSet,
    deps: &CliDeps,
) -> Option<BTreeSet<PathBuf>> {
    let interval =
        (detector.debounce / 3).clamp(Duration::from_millis(25), Duration::from_millis(250));
    loop {
        let started = Instant::now();
        let snapshot = tokio::select! {
            biased;
            () = deps.cancel.cancelled() => return None,
            snapshot = scan(set) => snapshot,
        };
        if let Some(changed) = detector.poll(snapshot, Instant::now()) {
            return Some(changed);
        }
        // A slow scan gets a longer pause, so that watching a large tree stays cheap.
        let pause = interval.max(started.elapsed() * 5);
        tokio::select! {
            biased;
            () = deps.cancel.cancelled() => return None,
            () = tokio::time::sleep(pause) => {}
        }
    }
}

struct Screen<'a> {
    output: &'a OutputSink,
    /// Whether each run starts on an empty screen.
    clear: bool,
}

impl Screen<'_> {
    fn note(&self, text: &str) {
        self.output.writeln_stderr(&format!("[watch] {text}"));
    }

    /// Separates a run from the one before it.
    fn header(
        &self,
        run: u32,
        changed: &BTreeSet<PathBuf>,
        flows: &str,
        root: &Path,
        redaction: &RedactionContext,
    ) {
        if self.clear {
            self.output.write_stderr("\x1b[2J\x1b[3J\x1b[H");
        }
        self.output
            .writeln_stderr(&format!("── deja test --watch · run {run} · {flows} ──"));
        let names: BTreeSet<String> = changed
            .iter()
            .map(|path| display(root, path, redaction))
            .collect();
        for name in names.iter().take(MAX_LISTED_CHANGES) {
            self.output.writeln_stderr(&format!("  changed: {name}"));
        }
        if names.len() > MAX_LISTED_CHANGES {
            let more = names.len() - MAX_LISTED_CHANGES;
            self.output.writeln_stderr(&format!("  and {more} more"));
        }
    }
}

fn display(root: &Path, path: &Path, redaction: &RedactionContext) -> String {
    escape_unsafe_chars(&redaction.redact_str(&workspace_relative_display(root, path)))
}

fn count(number: usize, noun: &str) -> String {
    format!("{number} {noun}{}", if number == 1 { "" } else { "s" })
}

pub async fn run(
    args: &TestArgs,
    explicit_config: Option<&Path>,
    json_mode: bool,
    deps: &CliDeps,
) -> u8 {
    let refuse = |code: &str, message: &str, redaction: &RedactionContext| {
        emit_early_exec_error(
            deps,
            "test",
            "",
            None,
            json_mode,
            false,
            redaction,
            code,
            message,
            EXIT_USAGE_OR_CONFIG,
        )
    };
    let checked = check_flags(args)
        .map_err(str::to_string)
        .and_then(|()| watch_paths(args, deps));
    let extra = match checked {
        Ok(extra) => extra,
        Err(message) => {
            let redaction =
                RedactionContext::new(&deps.cwd, deps.home_dir.as_deref(), &[], &deps.env);
            return refuse("USAGE_ERROR", &message, &redaction);
        }
    };
    let mut suite = match watched_suite(args, explicit_config, deps) {
        Ok(suite) => suite,
        Err(((code, message), redaction)) => return refuse(code, &message, &redaction),
    };

    let screen = Screen {
        output: &deps.output,
        clear: !json_mode
            && matches!(deps.output, OutputSink::Stdio)
            && std::io::stdout().is_terminal()
            && std::io::stderr().is_terminal(),
    };
    let mut set = WatchSet::new(&suite, &extra);
    let mut detector = ChangeDetector::new(
        scan(&set).await,
        Duration::from_millis(args.watch.watch_debounce_ms),
    );
    let mut selection = Selection::default();
    let mut runs = 0;
    let mut last_code = None;
    // Changes after which the suite could not be read, so no run has covered them yet.
    let mut uncovered = BTreeSet::new();
    loop {
        runs += 1;
        let code = run_once(args, explicit_config, json_mode, deps, &selection).await;
        if deps.cancel.is_cancelled() {
            return finish(code, last_code, deps);
        }
        last_code = Some(code);
        if args.watch.watch_max_runs.is_some_and(|limit| runs >= limit) {
            return code;
        }
        let watched = detector.base.len();
        screen.note(&format!(
            "Watching {} for changes. Press Ctrl-C to stop.",
            count(watched, "file")
        ));

        let mut changed = std::mem::take(&mut uncovered);
        loop {
            let Some(new) = next_change(&mut detector, &set, deps).await else {
                return finish(code, last_code, deps);
            };
            changed.extend(new);
            let root = suite.workspace_root.clone();
            let flows = match watched_suite(args, explicit_config, deps) {
                Ok(after) => {
                    let affected = affected(&changed, &suite, &after, &extra);
                    suite = after;
                    set = WatchSet::new(&suite, &extra);
                    detector.rebase(scan(&set).await);
                    match affected {
                        Affected::Nothing => {
                            let names: Vec<String> = changed
                                .iter()
                                .take(MAX_LISTED_CHANGES)
                                .map(|path| display(&root, path, &suite.redaction))
                                .collect();
                            screen.note(&format!(
                                "No selected flow uses what changed: {}",
                                names.join(", ")
                            ));
                            changed.clear();
                            continue;
                        }
                        Affected::Flows(flows) => {
                            let text =
                                format!("{} of {}", flows.len(), count(suite.flows.len(), "flow"));
                            selection.only = Some(flows);
                            text
                        }
                        Affected::All => {
                            selection.only = None;
                            format!("all {}", count(suite.flows.len(), "flow"))
                        }
                    }
                }
                // The run reports what is wrong, in the same way as without `--watch`.
                Err(_) => {
                    uncovered.clone_from(&changed);
                    selection.only = None;
                    "the suite cannot be read".to_string()
                }
            };
            screen.header(runs + 1, &changed, &flows, &root, &suite.redaction);
            break;
        }
    }
}

/// The exit code after a cancellation: Ctrl-C is the normal way to end `--watch`, so it is that of the
/// last finished run. `code` is what the run at that moment returned.
fn finish(code: u8, last_code: Option<u8>, deps: &CliDeps) -> u8 {
    let signal = deps.cancel_signal.load(Ordering::SeqCst);
    if signal == CANCEL_SIGNAL_SIGTERM {
        return EXIT_SIGTERM;
    }
    let interrupted = code == exit_code_for_cancel_signal(signal);
    let code = if interrupted {
        last_code.unwrap_or(code)
    } else {
        code
    };
    // Otherwise `main` turns a 0 into the code for the signal.
    deps.cancel_signal
        .store(CANCEL_SIGNAL_NONE, Ordering::SeqCst);
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stamp(len: u64) -> Stamp {
        Stamp {
            modified: None,
            len,
        }
    }

    fn snapshot(files: &[(&str, u64)]) -> Snapshot {
        let files = files.iter();
        files
            .map(|(path, len)| (PathBuf::from(path), stamp(*len)))
            .collect()
    }

    fn paths(names: &[&str]) -> BTreeSet<PathBuf> {
        names.iter().map(PathBuf::from).collect()
    }

    fn suite(flows: &[(&str, Option<&[&str]>)], shared: &[&str]) -> WatchedSuite {
        let root = Path::new("/ws");
        let flows = flows.iter();
        WatchedSuite {
            workspace_root: root.to_path_buf(),
            dir: None,
            flows: flows
                .map(|(flow, files)| (PathBuf::from(flow), files.map(paths)))
                .collect(),
            shared: paths(shared),
            outputs: Vec::new(),
            redaction: RedactionContext::new(root, None, &[], &BTreeMap::new()),
        }
    }

    #[test]
    fn several_saves_in_a_row_are_one_change() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut detector = ChangeDetector::new(
            snapshot(&[("a", 1), ("b", 1), ("c", 1)]),
            Duration::from_millis(300),
        );
        assert_eq!(
            detector.poll(snapshot(&[("a", 1), ("b", 1), ("c", 1)]), at(0)),
            None
        );
        assert_eq!(
            detector.poll(snapshot(&[("a", 2), ("b", 1), ("c", 1)]), at(100)),
            None
        );
        // The second save, 200 ms later, starts the wait again.
        let saved = snapshot(&[("a", 2), ("b", 2), ("d", 1)]);
        assert_eq!(detector.poll(saved.clone(), at(300)), None);
        assert_eq!(detector.poll(saved.clone(), at(599)), None);
        // Changed, deleted and new files all count.
        assert_eq!(
            detector.poll(saved.clone(), at(600)),
            Some(paths(&["a", "b", "c", "d"]))
        );
        assert_eq!(detector.poll(saved, at(5_000)), None);
    }

    #[test]
    fn an_undone_change_starts_nothing_and_endless_changes_do() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut detector = ChangeDetector::new(snapshot(&[("a", 1)]), Duration::from_millis(300));
        assert_eq!(detector.poll(snapshot(&[("a", 2)]), at(0)), None);
        assert_eq!(detector.poll(snapshot(&[("a", 1)]), at(100)), None);
        assert_eq!(detector.poll(snapshot(&[("a", 1)]), at(1_000)), None);

        let mut found = None;
        for step in 0..100 {
            let now = 1_000 + step * 100;
            if let Some(changed) = detector.poll(snapshot(&[("a", 10 + step)]), at(now)) {
                found = Some((now, changed));
                break;
            }
        }
        assert_eq!(found, Some((4_000, paths(&["a"]))));
    }

    #[test]
    fn a_change_during_a_run_is_found_after_new_files_join() {
        let start = Instant::now();
        let mut detector = ChangeDetector::new(snapshot(&[("a", 1), ("old", 1)]), Duration::ZERO);
        // `a` was saved again before the new set of files was read.
        detector.rebase(snapshot(&[("a", 2), ("new", 7)]));
        assert_eq!(
            detector.poll(snapshot(&[("a", 2), ("new", 7)]), start),
            Some(paths(&["a"]))
        );
    }

    #[test]
    fn only_flows_that_use_a_changed_file_are_affected() {
        let login: &[&str] = &["login", "login.js", "shared"];
        let cart: &[&str] = &["cart", "shared"];
        let before = suite(
            &[
                ("login", Some(login)),
                ("cart", Some(cart)),
                ("about", Some(&["about"])),
            ],
            &["deja.config.json", "config.yaml"],
        );
        let of = |changed: &[&str]| affected(&paths(changed), &before, &before, &[]);
        assert_eq!(of(&["login"]), Affected::Flows(paths(&["login"])));
        assert_eq!(of(&["login.js"]), Affected::Flows(paths(&["login"])));
        assert_eq!(
            of(&["login", "about"]),
            Affected::Flows(paths(&["login", "about"]))
        );
        assert_eq!(of(&["shared"]), Affected::All);
        assert_eq!(of(&["config.yaml", "login"]), Affected::All);
        assert_eq!(of(&["unused"]), Affected::Nothing);
        assert_eq!(
            affected(
                &paths(&["src/app.ts"]),
                &before,
                &before,
                &[PathBuf::from("src")]
            ),
            Affected::All
        );
    }

    #[test]
    fn flows_that_changed_shape_are_affected() {
        let before = suite(
            &[
                ("a", Some(&["a", "step"])),
                ("b", Some(&["b"])),
                ("gone", Some(&["gone"])),
            ],
            &[],
        );
        // `a` lost its subflow, `b` cannot be read any more, and `new` appeared.
        let after = suite(
            &[
                ("a", Some(&["a"])),
                ("b", None),
                ("c", Some(&["c"])),
                ("new", Some(&["new"])),
            ],
            &[],
        );
        let of = |changed: &[&str]| affected(&paths(changed), &before, &after, &[]);
        assert_eq!(of(&["step"]), Affected::Flows(paths(&["a", "b"])));
        assert_eq!(of(&["new"]), Affected::Flows(paths(&["b", "new"])));
        assert_eq!(of(&["gone"]), Affected::Flows(paths(&["b"])));
    }

    #[test]
    fn scans_skip_tool_directories_and_outputs() {
        let root = std::env::temp_dir().join(format!("deja-watch-scan-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for file in [
            "suite/a.yaml",
            "suite/sub/b.yml",
            "suite/sub/step.js",
            "suite/photo.png",
            "suite/node_modules/x.js",
            "suite/.deja/x.yaml",
            "src/app.ts",
            "src/.git/HEAD",
            "src/target/out",
            "src/report.xml",
        ] {
            let path = root.join(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, "x").unwrap();
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(&root, root.join("src/loop")).unwrap();
        let set = WatchSet {
            files: BTreeSet::from([root.join("suite/a.yaml"), root.join("missing.yaml")]),
            suite_dir: Some(root.join("suite")),
            extra: vec![root.join("src")],
            outputs: BTreeSet::from([root.join("src/report.xml")]),
        };
        let found = set.scan();
        let names: Vec<_> = found
            .keys()
            .map(|path| path.strip_prefix(&root).unwrap().to_str().unwrap())
            .collect();
        assert_eq!(
            names,
            [
                "src/app.ts",
                "suite/a.yaml",
                "suite/sub/b.yml",
                "suite/sub/step.js"
            ]
        );
        fs::remove_dir_all(&root).unwrap();
    }
}
