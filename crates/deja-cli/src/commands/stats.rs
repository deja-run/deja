//! `deja stats` — pass and flake rates, durations, and the steps that fail most, from the runs
//! recorded by `deja run` and `deja remember`. Read-only.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use deja_core::audit::{DEFAULT_BUDGET_PCT, MIN_BASELINE_RUNS, p95};
use deja_core::normalize_goal;
use deja_store::{
    RunEventFilter, RunEventStatus, SQLITE_MEMORY_PATH, SqliteStoreOptions, SqliteWalkStore,
    StoreError, StoredRunEvent, canonical_metadata_target, parse_rfc3339_utc, store_metadata_path,
    validate_store_id,
};
use serde::Serialize;
use serde_json::json;

use crate::CliDeps;
use crate::cli::StatsArgs;
use crate::commands::budgets::{BudgetPolicy, BudgetResult, BudgetStatus, Budgets, passed_ms};
use crate::config::{CommandCapability, LoadConfigOptions, LoadedConfig, load_config};
use crate::exit_codes::{
    EXIT_BUDGET_EXCEEDED, EXIT_OK, EXIT_USAGE_OR_CONFIG, exit_code_for_store_error,
};
use crate::fs_safe::FileIdentity;
use crate::output::RedactionContext;

const STATS_SCHEMA_VERSION: u32 = 1;
const SECS_PER_DAY: i64 = 86_400;

/// How often runs of one goal pass, and how long they take.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GoalStats {
    pub(crate) goal: String,
    pub(crate) goal_key: String,
    runs: usize,
    passed: usize,
    pub(crate) flaky: usize,
    pub(crate) failed: usize,
    /// `passed / runs`; a flaky run is not a pass.
    pass_rate: f64,
    pub(crate) flake_rate: f64,
    median_duration_ms: u64,
    p95_duration_ms: u64,
}

/// The latest passed run of one goal against the budgets.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct BudgetCheck {
    goal: String,
    goal_key: String,
    #[serde(flatten)]
    result: BudgetResult,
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
    let mut policy = BudgetPolicy {
        general: Budgets {
            max_duration_ms: args.budget_ms,
            regression_pct: args.budget_regression_pct,
        },
        per_goal: BTreeMap::new(),
    };
    if args.regressions {
        let default = config.budgets.general.regression_pct;
        let general = &mut policy.general.regression_pct;
        *general = general.or(default).or(Some(DEFAULT_BUDGET_PCT));
        policy.per_goal.clone_from(&config.budgets.per_goal);
    }
    let budgets = policy.general;
    let mut checks = budget_checks(&events, &policy);
    for check in &mut checks {
        check.goal_key = redaction.redact_goal_key(&check.goal);
    }
    let exceeded = checks
        .iter()
        .any(|check| check.result.status == BudgetStatus::Exceeded);
    let has_budget = !policy.is_empty();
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
        let mut payload = json!({
            "schemaVersion": STATS_SCHEMA_VERSION,
            "stores": stores,
            "appId": config.app_id,
            "platform": config.platform,
            "days": args.days,
            "goals": goals,
            "topFailingSteps": steps,
        });
        if has_budget {
            payload["budget"] = json!({
                "maxDurationMs": budgets.max_duration_ms,
                "regressionPct": budgets.regression_pct,
                "exceeded": exceeded,
                "checks": checks,
            });
        }
        deps.output.writeln_stdout(
            &serde_json::to_string_pretty(&redaction.redact_json(&payload)).expect("stats JSON"),
        );
    } else {
        for goal in &mut goals {
            goal.goal = redaction.redact_line(&goal.goal);
        }
        for step in &mut steps {
            step.goal = redaction.redact_line(&step.goal);
        }
        for line in human_lines(&goals, &steps, args.days) {
            deps.output.writeln_stdout(&redaction.redact_str(&line));
        }
        if has_budget {
            for check in &mut checks {
                check.goal = redaction.redact_line(&check.goal);
            }
            for line in budget_lines(&checks, budgets) {
                deps.output.writeln_stdout(&line);
            }
        }
    }
    let unchecked = checks
        .iter()
        .filter(|check| check.result.status == BudgetStatus::NoBaseline)
        .count();
    if args.regressions && unchecked > 0 {
        deps.output.writeln_stderr(&format!(
            "deja warning: {unchecked} goal(s) have fewer than {MIN_BASELINE_RUNS} earlier passed runs, so they were not checked for regressions"
        ));
    } else if has_budget
        && !checks.iter().any(|check| {
            matches!(
                check.result.status,
                BudgetStatus::Ok | BudgetStatus::Exceeded
            )
        })
    {
        deps.output
            .writeln_stderr("deja warning: there are too few passed runs to check every budget");
    }
    if exceeded {
        EXIT_BUDGET_EXCEEDED
    } else {
        EXIT_OK
    }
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

/// Checks the latest passed run of every goal, exceeded budgets first.
fn budget_checks(events: &[StoredRunEvent], policy: &BudgetPolicy) -> Vec<BudgetCheck> {
    let mut by_goal: BTreeMap<&str, Vec<&StoredRunEvent>> = BTreeMap::new();
    for event in events {
        by_goal.entry(&event.goal_key).or_default().push(event);
    }
    let mut checks: Vec<BudgetCheck> = by_goal
        .into_iter()
        .map(|(goal_key, mut runs)| {
            let goal = runs[runs.len() - 1].goal.clone();
            // Several stores are read one after the other. As text, `00:00:00Z` is after `00:00:00.5Z`.
            runs.sort_by_key(|run| parse_rfc3339_utc(&run.event.created_at));
            let durations = passed_ms(runs);
            let (latest, earlier) = match durations.split_last() {
                Some((latest, earlier)) => (Some(*latest), earlier),
                None => (None, &[][..]),
            };
            BudgetCheck {
                goal,
                goal_key: goal_key.to_string(),
                result: BudgetResult::new(latest, earlier, policy.for_goal(goal_key)),
            }
        })
        .collect();
    checks.sort_by_key(|check| check.result.status != BudgetStatus::Exceeded);
    checks
}

fn budget_lines(checks: &[BudgetCheck], budgets: Budgets) -> Vec<String> {
    let mut limits = Vec::new();
    if let Some(max) = budgets.max_duration_ms {
        limits.push(format!("at most {max} ms"));
    }
    if let Some(pct) = budgets.regression_pct {
        limits.push(format!("at most {pct}% over the p95 of earlier runs"));
    }
    let mut lines = vec![format!("Budget: {}", limits.join(", "))];
    if checks.is_empty() {
        return lines;
    }
    let ms = |value: Option<u64>| value.map_or("-".to_string(), |ms| format!("{ms} ms"));
    let mut rows = vec![
        [
            "STATUS", "LATEST", "P95", "MEDIAN", "RUNS", "CHANGE", "LIMIT", "GOAL",
        ]
        .map(str::to_string),
    ];
    rows.extend(checks.iter().map(|check| {
        let result = &check.result;
        let limits = [
            result.max_duration_ms.map(|max| format!("{max} ms")),
            result.max_regression_pct.map(|pct| format!("+{pct}%")),
        ];
        [
            result.status.as_str().to_string(),
            ms(result.latest_duration_ms),
            ms(result.baseline_p95_ms),
            ms(result.baseline_median_ms),
            result.baseline_runs.to_string(),
            result
                .change_pct
                .map_or("-".to_string(), |pct| format!("{pct:+.1}%")),
            limits.into_iter().flatten().collect::<Vec<_>>().join(", "),
            check.goal.clone(),
        ]
    }));
    let width = |column: usize| {
        rows.iter()
            .map(|row| row[column].chars().count())
            .max()
            .unwrap_or(0)
    };
    let widths: [usize; 7] = std::array::from_fn(width);
    lines.extend(rows.iter().map(|row| {
        let mut line = format!("  {:<1$}", row[0], widths[0]);
        for (cell, width) in row.iter().zip(widths).skip(1) {
            let _ = write!(line, "  {cell:>width$}");
        }
        format!("{line}  {}", row[7])
    }));
    lines
}

/// Goals with the lowest pass rate first.
pub(crate) fn goal_stats(events: &[StoredRunEvent]) -> Vec<GoalStats> {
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
                p95_duration_ms: p95(&durations).unwrap_or_default(),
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
pub(crate) fn rate(part: usize, total: usize) -> f64 {
    (part as f64 / total as f64 * 10_000.0).round() / 10_000.0
}

/// Median of non-empty sorted `values`.
pub(crate) fn median(values: &[u64]) -> u64 {
    deja_store::median(values).unwrap_or_default()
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
        assert_eq!((median(&[7]), p95(&[7])), (7, Some(7)));
        assert_eq!((median(&[1, 4]), p95(&[1, 4])), (2, Some(4)));
        let hundred: Vec<u64> = (1..=100).collect();
        assert_eq!((median(&hundred), p95(&hundred)), (50, Some(95)));
        let twenty: Vec<u64> = (1..=20).collect();
        assert_eq!(p95(&twenty), Some(19));
    }

    fn runs(goal: &str, durations: &[u64]) -> Vec<StoredRunEvent> {
        let run = |(i, duration_ms): (usize, &u64)| StoredRunEvent {
            id: i as i64 + 1,
            build_fingerprint: "a".repeat(64),
            goal: goal.to_string(),
            goal_key: goal.to_string(),
            event: deja_store::RunEvent {
                status: RunEventStatus::Passed,
                failure_category: None,
                runtime: None,
                duration_ms: *duration_ms,
                created_at: format!("2026-01-01T00:00:{i:02}.000Z"),
                failed_steps: Vec::new(),
            },
        };
        durations.iter().enumerate().map(run).collect()
    }

    fn budgets(max_duration_ms: Option<u64>, regression_pct: Option<f64>) -> BudgetPolicy {
        let general = Budgets {
            max_duration_ms,
            regression_pct,
        };
        BudgetPolicy {
            general,
            per_goal: BTreeMap::new(),
        }
    }

    #[test]
    fn budgets_judge_the_latest_passed_run() {
        let mut events = runs("login", &[100, 110, 100, 200]);
        let status = |events: &[StoredRunEvent], policy: &BudgetPolicy| {
            budget_checks(events, policy)[0].result.status
        };
        let regression = &budgets(None, Some(25.0));
        let check = &budget_checks(&events, regression)[0].result;
        assert_eq!(check.status, BudgetStatus::Exceeded);
        assert_eq!(check.baseline_p95_ms, Some(110));
        assert_eq!(check.baseline_median_ms, Some(100));
        assert_eq!(check.change_pct, Some(81.8));
        assert_eq!(
            status(&events, &budgets(None, Some(82.0))),
            BudgetStatus::Ok
        );
        assert_eq!(status(&events, &budgets(Some(200), None)), BudgetStatus::Ok);
        assert_eq!(
            status(&events, &budgets(Some(199), None)),
            BudgetStatus::Exceeded
        );

        // The latest by time, whatever order the stores were read in.
        events.rotate_right(1);
        assert_eq!(status(&events, regression), BudgetStatus::Exceeded);

        // By the instant, not by how it is written.
        let mut written = runs("login", &[100, 900]);
        written[0].event.created_at = "2026-01-01T00:00:00Z".to_string();
        written[1].event.created_at = "2026-01-01T00:00:00.500Z".to_string();
        let check = &budget_checks(&written, &budgets(Some(500), None))[0].result;
        assert_eq!(check.latest_duration_ms, Some(900));

        for event in &mut events {
            event.event.status = RunEventStatus::Failed;
        }
        assert_eq!(status(&events, regression), BudgetStatus::NoPassedRun);
        let few = runs("login", &[100, 100, 900]);
        assert_eq!(status(&few, regression), BudgetStatus::NoBaseline);
        assert_eq!(
            status(&few, &budgets(Some(500), Some(25.0))),
            BudgetStatus::Exceeded
        );

        // A goal's own limit wins over the general one.
        let mut own = budgets(None, Some(25.0));
        let limit = Budgets {
            max_duration_ms: None,
            regression_pct: Some(1_000.0),
        };
        own.per_goal.insert("login".to_string(), limit);
        let slow = runs("login", &[100, 100, 100, 200]);
        assert_eq!(status(&slow, regression), BudgetStatus::Exceeded);
        assert_eq!(status(&slow, &own), BudgetStatus::Ok);
    }
}
