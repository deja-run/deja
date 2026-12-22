//! `deja stats` — pass and flake rates, durations, and the steps that fail most, from the runs
//! recorded by `deja run` and `deja remember`. Read-only.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use deja_core::normalize_goal;
use deja_store::{
    RunEventFilter, RunEventStatus, SQLITE_MEMORY_PATH, SqliteStoreOptions, SqliteWalkStore,
    StoreError, StoredRunEvent, canonical_metadata_target, store_metadata_path, validate_store_id,
};
use serde::Serialize;
use serde_json::json;

use crate::CliDeps;
use crate::cli::StatsArgs;
use crate::config::{CommandCapability, LoadConfigOptions, LoadedConfig, load_config};
use crate::exit_codes::{EXIT_OK, EXIT_USAGE_OR_CONFIG, exit_code_for_store_error};
use crate::fs_safe::FileIdentity;
use crate::output::RedactionContext;

const STATS_SCHEMA_VERSION: u32 = 1;
const SECS_PER_DAY: i64 = 86_400;

/// How often runs of one goal pass, and how long they take.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct GoalStats {
    goal: String,
    goal_key: String,
    runs: usize,
    passed: usize,
    flaky: usize,
    failed: usize,
    /// `passed / runs`; a flaky run is not a pass.
    pass_rate: f64,
    flake_rate: f64,
    median_duration_ms: u64,
    p95_duration_ms: u64,
}

/// How many runs one step failed in.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct StepStats {
    goal: String,
    goal_key: String,
    flow_file: Option<String>,
    flow_line: Option<u32>,
    step_index: u32,
    command: String,
    /// Runs in which this step ended at least one attempt: `flakyRuns + failedRuns`.
    failures: usize,
    flaky_runs: usize,
    failed_runs: usize,
    /// Most common category of those failures.
    failure_category: Option<String>,
}

pub fn run(
    args: &StatsArgs,
    explicit_config: Option<&Path>,
    json_mode: bool,
    deps: &CliDeps,
) -> u8 {
    let usage_error = |code: &str, message: &str| {
        emit_stats_error(deps, json_mode, code, message);
        EXIT_USAGE_OR_CONFIG
    };
    for id in &args.stores {
        if let Err(err) = validate_store_id(id) {
            return usage_error("INVALID_STORE_ID", &err.to_string());
        }
    }
    if let Some(ref goal) = args.goal
        && let Err(err) = normalize_goal(goal)
    {
        return usage_error("INVALID_GOAL", &err.to_string());
    }

    let config = match load_config(&LoadConfigOptions {
        cwd: &deps.cwd,
        explicit_config,
        capability: CommandCapability::Static,
        device_override: None,
        build_override: None,
        env: &deps.env,
    }) {
        Ok(config) => config,
        Err(err) => {
            let redaction =
                RedactionContext::new(&deps.cwd, deps.home_dir.as_deref(), &[], &deps.env);
            return usage_error("CONFIG_ERROR", &redaction.redact_str(&err.to_string()));
        }
    };
    for warning in &config.warnings {
        deps.output.writeln_stderr(warning);
    }
    let redaction = RedactionContext::new(
        &config.workspace_root,
        deps.home_dir.as_deref(),
        &config.forbidden_values,
        &deps.env,
    );

    let (stores, events) = match read_events(args, &config) {
        Ok(read) => read,
        Err(err) => {
            emit_stats_error(
                deps,
                json_mode,
                err.code(),
                &redaction.redact_str(&err.to_string()),
            );
            return exit_code_for_store_error(&err);
        }
    };
    let mut goals = goal_stats(&events);
    let mut steps = step_stats(&events);
    steps.truncate(args.limit as usize);
    // Exported keys come from the redacted goal, so a lowercased secret cannot leak through them.
    for goal in &mut goals {
        goal.goal_key = redaction.redact_goal_key(&goal.goal);
    }
    for step in &mut steps {
        step.goal_key = redaction.redact_goal_key(&step.goal);
    }

    if json_mode {
        let payload = json!({
            "schemaVersion": STATS_SCHEMA_VERSION,
            "stores": stores,
            "appId": config.app_id,
            "platform": config.platform,
            "days": args.days,
            "goals": goals,
            "topFailingSteps": steps,
        });
        deps.output.writeln_stdout(
            &serde_json::to_string_pretty(&redaction.redact_json(&payload)).expect("stats JSON"),
        );
    } else {
        for line in human_lines(&goals, &steps, args.days) {
            deps.output.writeln_stdout(&redaction.redact_str(&line));
        }
    }
    EXIT_OK
}

/// A store to read, and what tells whether another store id names the same database.
struct StoreFile {
    id: String,
    options: SqliteStoreOptions,
    path: PathBuf,
    /// Equal for hard links. `None` where the platform cannot tell.
    file: Option<FileIdentity>,
    /// The write-ahead log, if it holds anything. SQLite finds it by the database's path, so each
    /// hard link has its own.
    wal: Option<FileIdentity>,
}

impl StoreFile {
    fn new(base: &SqliteStoreOptions, id: String) -> Result<Self, StoreError> {
        let relative = store_metadata_path(SQLITE_MEMORY_PATH, Some(&id))?;
        let path = canonical_metadata_target(&base.workspace_root, Path::new(&relative))?.path;
        let path = fs::canonicalize(&path).unwrap_or(path);
        let mut wal = path.clone().into_os_string();
        wal.push("-wal");
        let identity = |path: &Path| {
            let meta = fs::symlink_metadata(path).ok()?;
            (meta.is_file() && meta.len() > 0).then(|| FileIdentity::from_metadata(&meta))
        };
        Ok(Self {
            options: base.clone().with_store_id(&id),
            id,
            file: identity(&path).filter(|_| cfg!(unix)),
            wal: identity(Path::new(&wal)),
            path,
        })
    }

    fn is_same_database(&self, other: &Self) -> bool {
        self.path == other.path || (self.file.is_some() && self.file == other.file)
    }
}

/// The stores named by `ids`, each database once: ids can differ only by case or lead to hard links.
/// Of two hard links, keeps the one whose write-ahead log can hold runs the database does not.
fn distinct_stores(
    base: &SqliteStoreOptions,
    ids: Vec<String>,
) -> Result<Vec<SqliteStoreOptions>, StoreError> {
    let mut stores: Vec<StoreFile> = Vec::new();
    for id in ids {
        let store = StoreFile::new(base, id)?;
        let Some(kept) = stores.iter_mut().find(|kept| kept.is_same_database(&store)) else {
            stores.push(store);
            continue;
        };
        if store.wal.is_none() || store.wal == kept.wal {
            continue;
        }
        if kept.wal.is_some() {
            return Err(StoreError::InvalidWalkMemory(format!(
                "stores `{}` and `{}` are links to one database, but each has its own `-wal` file \
                 with changes; read them one at a time",
                kept.id, store.id
            )));
        }
        *kept = store;
    }
    Ok(stores.into_iter().map(|store| store.options).collect())
}

fn read_events(
    args: &StatsArgs,
    config: &LoadedConfig,
) -> Result<(Vec<String>, Vec<StoredRunEvent>), StoreError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64);
    let filter = RunEventFilter {
        app_id: &config.app_id,
        platform: &config.platform,
        adapter: config.adapter.as_deref(),
        browser: config.browser.as_deref(),
        goal: args.goal.as_deref(),
        since_unix_secs: Some(now - i64::from(args.days) * SECS_PER_DAY),
    };

    let base = SqliteStoreOptions::new(&config.workspace_root);
    let mut ids = args.stores.clone();
    ids.sort();
    ids.dedup();
    let options = if ids.is_empty() {
        vec![base]
    } else {
        distinct_stores(&base, ids)?
    };
    let mut labels = Vec::new();
    let mut events = Vec::new();
    for option in options {
        let store = SqliteWalkStore::open_readonly(option)?;
        labels.push(store.store_label());
        events.extend(store.list_run_events(&filter)?);
    }
    Ok((labels, events))
}

/// Goals with the lowest pass rate first.
fn goal_stats(events: &[StoredRunEvent]) -> Vec<GoalStats> {
    let mut by_goal: BTreeMap<&str, Vec<&StoredRunEvent>> = BTreeMap::new();
    for event in events {
        by_goal.entry(&event.goal_key).or_default().push(event);
    }
    let mut stats: Vec<GoalStats> = by_goal
        .into_iter()
        .map(|(goal_key, runs)| {
            let count = |status| runs.iter().filter(|run| run.event.status == status).count();
            let mut durations: Vec<u64> = runs.iter().map(|run| run.event.duration_ms).collect();
            durations.sort_unstable();
            let passed = count(RunEventStatus::Passed);
            let flaky = count(RunEventStatus::Flaky);
            GoalStats {
                goal: runs[runs.len() - 1].goal.clone(),
                goal_key: goal_key.to_string(),
                runs: runs.len(),
                passed,
                flaky,
                failed: count(RunEventStatus::Failed),
                pass_rate: rate(passed, runs.len()),
                flake_rate: rate(flaky, runs.len()),
                median_duration_ms: median(&durations),
                p95_duration_ms: p95(&durations),
            }
        })
        .collect();
    stats.sort_by(|a, b| a.pass_rate.total_cmp(&b.pass_rate));
    stats
}

/// Steps that failed in the most runs first.
fn step_stats(events: &[StoredRunEvent]) -> Vec<StepStats> {
    #[derive(Default)]
    struct Tally<'a> {
        goal: &'a str,
        flaky_runs: usize,
        failed_runs: usize,
        categories: BTreeMap<&'a str, usize>,
    }
    type StepKey<'a> = (&'a str, Option<&'a str>, Option<u32>, u32, &'a str);

    let mut by_step: BTreeMap<StepKey<'_>, Tally<'_>> = BTreeMap::new();
    for run in events {
        // A step that failed in several attempts of one run counts once.
        let mut steps: BTreeMap<StepKey<'_>, Option<&str>> = BTreeMap::new();
        for step in &run.event.failed_steps {
            let key = (
                run.goal_key.as_str(),
                step.flow_file.as_deref(),
                step.flow_line,
                step.step_index,
                step.command.as_str(),
            );
            steps.entry(key).or_insert(step.failure_category.as_deref());
        }
        for (key, category) in steps {
            let tally = by_step.entry(key).or_default();
            tally.goal = &run.goal;
            if run.event.status == RunEventStatus::Flaky {
                tally.flaky_runs += 1;
            } else {
                tally.failed_runs += 1;
            }
            if let Some(category) = category {
                *tally.categories.entry(category).or_default() += 1;
            }
        }
    }

    let mut stats: Vec<StepStats> = by_step
        .into_iter()
        .map(
            |((goal_key, flow_file, flow_line, step_index, command), tally)| StepStats {
                goal: tally.goal.to_string(),
                goal_key: goal_key.to_string(),
                flow_file: flow_file.map(str::to_string),
                flow_line,
                step_index,
                command: command.to_string(),
                failures: tally.flaky_runs + tally.failed_runs,
                flaky_runs: tally.flaky_runs,
                failed_runs: tally.failed_runs,
                failure_category: tally
                    .categories
                    .into_iter()
                    .rev()
                    .max_by_key(|(_, count)| *count)
                    .map(|(category, _)| category.to_string()),
            },
        )
        .collect();
    stats.sort_by_key(|step| std::cmp::Reverse((step.failures, step.flaky_runs)));
    stats
}

/// Rounded to four decimals, enough for a percentage with two.
fn rate(part: usize, total: usize) -> f64 {
    (part as f64 / total as f64 * 10_000.0).round() / 10_000.0
}

/// Median of non-empty sorted `values`.
fn median(values: &[u64]) -> u64 {
    let mid = values.len() / 2;
    if values.len() % 2 == 1 {
        values[mid]
    } else {
        values[mid - 1].midpoint(values[mid])
    }
}

/// Nearest-rank 95th percentile of non-empty sorted `values`.
fn p95(values: &[u64]) -> u64 {
    values[(values.len() * 95).div_ceil(100) - 1]
}

fn human_lines(goals: &[GoalStats], steps: &[StepStats], days: u32) -> Vec<String> {
    if goals.is_empty() {
        return vec![format!("No runs recorded in the last {days} days.")];
    }
    let mut lines = vec![format!("Runs in the last {days} days:")];
    for goal in goals {
        lines.push(format!(
            "  {} | {} runs | {} passed, {} flaky, {} failed | pass {:.1}% | flake {:.1}% | median {} ms | p95 {} ms",
            goal.goal,
            goal.runs,
            goal.passed,
            goal.flaky,
            goal.failed,
            goal.pass_rate * 100.0,
            goal.flake_rate * 100.0,
            goal.median_duration_ms,
            goal.p95_duration_ms,
        ));
    }
    if !steps.is_empty() {
        lines.push("Steps that failed most:".to_string());
    }
    for step in steps {
        let location = match (&step.flow_file, step.flow_line) {
            (Some(file), Some(line)) => format!("{file}:{line}"),
            (Some(file), None) => file.clone(),
            (None, _) => "unknown location".to_string(),
        };
        lines.push(format!(
            "  {} | {location} | step {} | {} | {} runs ({} flaky, {} failed) | {}",
            step.goal,
            step.step_index,
            step.command,
            step.failures,
            step.flaky_runs,
            step.failed_runs,
            step.failure_category.as_deref().unwrap_or("unclassified"),
        ));
    }
    lines
}

fn emit_stats_error(deps: &CliDeps, json_mode: bool, code: &str, message: &str) {
    if json_mode {
        let payload = json!({ "error": { "code": code, "message": message } });
        deps.output
            .writeln_stdout(&serde_json::to_string_pretty(&payload).expect("error JSON"));
    } else {
        deps.output
            .writeln_stderr(&format!("deja stats error: {message}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn median_and_p95() {
        assert_eq!((median(&[7]), p95(&[7])), (7, 7));
        assert_eq!((median(&[1, 4]), p95(&[1, 4])), (2, 4));
        let hundred: Vec<u64> = (1..=100).collect();
        assert_eq!((median(&hundred), p95(&hundred)), (50, 95));
        let twenty: Vec<u64> = (1..=20).collect();
        assert_eq!(p95(&twenty), 19);
    }
}
