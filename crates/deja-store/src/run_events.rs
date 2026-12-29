//! Append-only record of what each run did, including the failed attempts of flaky runs. `deja stats`
//! reads it.
//!
//! `validation_runs` keeps only the latest result per build and runtime, and `validation_history` has
//! no durations or steps, so neither can answer how often a goal or a step fails.
//!
//! The two tables are an addition to the v5 schema and do not change `user_version`: read-only
//! commands accept a store that lacks them, and older `deja` versions ignore them.

use std::collections::BTreeMap;

use deja_core::audit::p95;
use deja_core::{WalkIdentity, normalize_goal};
use rusqlite::{Connection, Transaction, TransactionBehavior, params};
use serde_json::json;

use crate::error::StoreError;
use crate::lock::parse_rfc3339_utc;
use crate::schema::domain_sha256;
use crate::store::{SqliteWalkStore, normalize_walk_identity, validate_runtime};

const DOMAIN_RUN_EVENT: &str = "deja-sqlite-v5:run_event\n";
const DOMAIN_FAILED_STEP_EVENT: &str = "deja-sqlite-v5:failed_step_event\n";

/// Newest runs kept per goal and target.
const MAX_RUN_EVENTS_PER_GOAL: i64 = 1_000;

const RUN_EVENTS_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS run_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    goal TEXT NOT NULL,
    goal_key TEXT NOT NULL,
    app_id TEXT NOT NULL,
    platform TEXT NOT NULL,
    adapter TEXT,
    browser TEXT,
    build_fingerprint TEXT NOT NULL,
    runtime TEXT,
    status TEXT NOT NULL CHECK (status IN ('passed', 'flaky', 'failed')),
    failure_category TEXT,
    duration_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    integrity_sha256 TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_run_events_goal
    ON run_events(goal_key, app_id, platform);

CREATE TABLE IF NOT EXISTS failed_step_events (
    run_event_id INTEGER NOT NULL REFERENCES run_events(id) ON DELETE CASCADE,
    attempt INTEGER NOT NULL,
    failure_category TEXT,
    flow_file TEXT,
    flow_line INTEGER,
    step_index INTEGER NOT NULL,
    command TEXT NOT NULL,
    duration_ms INTEGER NOT NULL,
    integrity_sha256 TEXT NOT NULL,
    PRIMARY KEY (run_event_id, attempt)
);
"#;

/// How a run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RunEventStatus {
    Passed,
    /// An attempt failed and a later one passed or failed differently.
    Flaky,
    Failed,
}

impl RunEventStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Flaky => "flaky",
            Self::Failed => "failed",
        }
    }

    fn parse(raw: &str) -> Result<Self, StoreError> {
        match raw {
            "passed" => Ok(Self::Passed),
            "flaky" => Ok(Self::Flaky),
            "failed" => Ok(Self::Failed),
            other => Err(StoreError::InvalidWalkMemory(format!(
                "run_events row has unknown status {other:?}"
            ))),
        }
    }
}

/// The step that ended a failed attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailedStepEvent {
    /// 1-based.
    pub attempt: u32,
    pub failure_category: Option<String>,
    /// Workspace-relative.
    pub flow_file: Option<String>,
    /// 1-based.
    pub flow_line: Option<u32>,
    pub step_index: u32,
    pub command: String,
    /// Duration of the whole attempt.
    pub duration_ms: u64,
}

/// One finished run of a goal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunEvent {
    pub status: RunEventStatus,
    pub failure_category: Option<String>,
    pub runtime: Option<String>,
    /// Duration of the whole run, with every attempt.
    pub duration_ms: u64,
    /// ISO 8601.
    pub created_at: String,
    /// One entry per failed attempt, also when the run ended up flaky.
    pub failed_steps: Vec<FailedStepEvent>,
}

/// A [`RunEvent`] read back with the goal it belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredRunEvent {
    /// Row id. Ids grow with every run, but only within one store.
    pub id: i64,
    /// All zeros for an installed app, which has no build.
    pub build_fingerprint: String,
    pub goal: String,
    pub goal_key: String,
    pub event: RunEvent,
}

/// Newest runs of a goal that count as recent in a [`GoalHistory`].
pub const RECENT_RUNS: usize = 20;

/// What the recorded runs say about one goal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoalHistory {
    /// All recorded runs, by outcome.
    pub passed: usize,
    pub flaky: usize,
    pub failed: usize,
    /// The same for the newest [`RECENT_RUNS`] only.
    pub recent_passed: usize,
    pub recent_flaky: usize,
    pub recent_failed: usize,
    /// Passed runs since the last one that failed or was flaky.
    pub consecutive_passes: usize,
    pub last_status: RunEventStatus,
    /// Of the passed runs. A failed or retried run says nothing about how long the goal takes.
    pub median_passed_ms: Option<u64>,
    pub p95_passed_ms: Option<u64>,
}

impl GoalHistory {
    /// `runs` are the runs of one goal, oldest first. `None` without any.
    fn new(runs: &[&StoredRunEvent]) -> Option<Self> {
        let count = |runs: &[&StoredRunEvent], status| {
            let matching = runs.iter().filter(|run| run.event.status == status);
            matching.count()
        };
        let recent = &runs[runs.len().saturating_sub(RECENT_RUNS)..];
        let mut durations: Vec<u64> = runs
            .iter()
            .filter(|run| run.event.status == RunEventStatus::Passed)
            .map(|run| run.event.duration_ms)
            .collect();
        durations.sort_unstable();
        Some(Self {
            passed: count(runs, RunEventStatus::Passed),
            flaky: count(runs, RunEventStatus::Flaky),
            failed: count(runs, RunEventStatus::Failed),
            recent_passed: count(recent, RunEventStatus::Passed),
            recent_flaky: count(recent, RunEventStatus::Flaky),
            recent_failed: count(recent, RunEventStatus::Failed),
            consecutive_passes: runs
                .iter()
                .rev()
                .take_while(|run| run.event.status == RunEventStatus::Passed)
                .count(),
            last_status: runs.last()?.event.status,
            median_passed_ms: median(&durations),
            p95_passed_ms: p95(&durations),
        })
    }
}

/// Median of sorted `values`, rounded down.
#[must_use]
pub fn median(values: &[u64]) -> Option<u64> {
    let mid = values.len() / 2;
    let upper = *values.get(mid)?;
    Some(if values.len() % 2 == 1 {
        upper
    } else {
        values[mid - 1].midpoint(upper)
    })
}

/// Puts runs read from several stores in the order they happened. Read each database only once: runs of
/// two databases can be equal, so nothing here can tell a run that was read twice.
pub fn sort_run_events(events: &mut [StoredRunEvent]) {
    // As text, `00:00:00Z` is after `00:00:00.5Z`.
    events.sort_by_cached_key(|run| {
        let at = parse_rfc3339_utc(&run.event.created_at);
        (at, run.id, run.goal_key.clone())
    });
}

/// The history of every goal in `events`, by goal key. `events` may come from several databases.
#[must_use]
pub fn goal_histories(events: Vec<StoredRunEvent>) -> BTreeMap<String, GoalHistory> {
    histories_by(events, |event| &event.goal_key)
}

/// Like [`goal_histories`], but by the exact text of the goal. The flows `a b.yaml` and `a  b.yaml` of a suite are
/// two files with the same goal key.
#[must_use]
pub fn exact_goal_histories(events: Vec<StoredRunEvent>) -> BTreeMap<String, GoalHistory> {
    histories_by(events, |event| &event.goal)
}

fn histories_by(
    mut events: Vec<StoredRunEvent>,
    name: impl Fn(&StoredRunEvent) -> &str,
) -> BTreeMap<String, GoalHistory> {
    sort_run_events(&mut events);
    let mut by_goal: BTreeMap<&str, Vec<&StoredRunEvent>> = BTreeMap::new();
    for event in &events {
        by_goal.entry(name(event)).or_default().push(event);
    }
    by_goal
        .into_iter()
        .filter_map(|(goal, runs)| Some((goal.to_string(), GoalHistory::new(&runs)?)))
        .collect()
}

/// Selects run events of one target.
#[derive(Debug, Clone, Default)]
pub struct RunEventFilter<'a> {
    pub app_id: &'a str,
    pub platform: &'a str,
    pub adapter: Option<&'a str>,
    pub browser: Option<&'a str>,
    pub goal: Option<&'a str>,
    /// Keeps runs at or after this Unix time in seconds.
    pub since_unix_secs: Option<i64>,
}

struct RunEventRow {
    id: i64,
    goal: String,
    goal_key: String,
    app_id: String,
    platform: String,
    adapter: Option<String>,
    browser: Option<String>,
    build_fingerprint: String,
    runtime: Option<String>,
    status: String,
    failure_category: Option<String>,
    duration_ms: i64,
    created_at: String,
}

impl RunEventRow {
    fn integrity(&self) -> String {
        domain_sha256(
            DOMAIN_RUN_EVENT,
            &json!({
                "adapter": self.adapter,
                "app_id": self.app_id,
                "browser": self.browser,
                "build_fingerprint": self.build_fingerprint,
                "created_at": self.created_at,
                "duration_ms": self.duration_ms,
                "failure_category": self.failure_category,
                "goal": self.goal,
                "goal_key": self.goal_key,
                "platform": self.platform,
                "runtime": self.runtime,
                "status": self.status,
            }),
        )
    }
}

fn failed_step_integrity(run_event_id: i64, step: &FailedStepEvent) -> String {
    domain_sha256(
        DOMAIN_FAILED_STEP_EVENT,
        &json!({
            "attempt": step.attempt,
            "command": step.command,
            "duration_ms": step.duration_ms,
            "failure_category": step.failure_category,
            "flow_file": step.flow_file,
            "flow_line": step.flow_line,
            "run_event_id": run_event_id,
            "step_index": step.step_index,
        }),
    )
}

pub(crate) fn to_i64(field: &str, value: u64) -> Result<i64, StoreError> {
    i64::try_from(value)
        .map_err(|_| StoreError::InvalidIdentity(format!("{field} exceeds i64::MAX")))
}

fn has_run_events(conn: &Connection) -> Result<bool, StoreError> {
    let tables: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master
         WHERE type = 'table' AND name IN ('run_events', 'failed_step_events')",
        [],
        |row| row.get(0),
    )?;
    Ok(tables == 2)
}

/// Adds the event tables to a writable v5 store that lacks them.
pub(crate) fn ensure_run_event_tables(conn: &mut Connection) -> Result<(), StoreError> {
    if has_run_events(conn)? {
        return Ok(());
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(RUN_EVENTS_DDL)?;
    tx.commit()?;
    Ok(())
}

fn insert_run_event(
    tx: &Transaction<'_>,
    row: &RunEventRow,
    failed_steps: &[FailedStepEvent],
) -> Result<(), StoreError> {
    tx.execute(
        "INSERT INTO run_events (
            goal, goal_key, app_id, platform, adapter, browser, build_fingerprint, runtime,
            status, failure_category, duration_ms, created_at, integrity_sha256
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        params![
            row.goal,
            row.goal_key,
            row.app_id,
            row.platform,
            row.adapter,
            row.browser,
            row.build_fingerprint,
            row.runtime,
            row.status,
            row.failure_category,
            row.duration_ms,
            row.created_at,
            row.integrity(),
        ],
    )?;
    let run_event_id = tx.last_insert_rowid();
    for step in failed_steps {
        tx.execute(
            "INSERT INTO failed_step_events (
                run_event_id, attempt, failure_category, flow_file, flow_line, step_index,
                command, duration_ms, integrity_sha256
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                run_event_id,
                step.attempt,
                step.failure_category,
                step.flow_file,
                step.flow_line,
                step.step_index,
                step.command,
                to_i64("duration_ms", step.duration_ms)?,
                failed_step_integrity(run_event_id, step),
            ],
        )?;
    }
    tx.execute(
        "DELETE FROM run_events WHERE id IN (
            SELECT id FROM run_events
            WHERE goal_key = ?1 AND app_id = ?2 AND platform = ?3
              AND adapter IS ?4 AND browser IS ?5
            ORDER BY id DESC LIMIT -1 OFFSET ?6
        )",
        params![
            row.goal_key,
            row.app_id,
            row.platform,
            row.adapter,
            row.browser,
            MAX_RUN_EVENTS_PER_GOAL,
        ],
    )?;
    Ok(())
}

fn query_failed_steps(
    conn: &Connection,
    run_event_id: i64,
) -> Result<Vec<FailedStepEvent>, StoreError> {
    let mut stmt = conn.prepare_cached(
        "SELECT attempt, failure_category, flow_file, flow_line, step_index, command,
                duration_ms, integrity_sha256
         FROM failed_step_events WHERE run_event_id = ?1 ORDER BY attempt",
    )?;
    let rows = stmt.query_map([run_event_id], |row| {
        Ok((
            FailedStepEvent {
                attempt: row.get(0)?,
                failure_category: row.get(1)?,
                flow_file: row.get(2)?,
                flow_line: row.get(3)?,
                step_index: row.get(4)?,
                command: row.get(5)?,
                // A tampered negative value turns huge and fails the checksum below.
                duration_ms: row.get::<_, i64>(6)?.cast_unsigned(),
            },
            row.get::<_, String>(7)?,
        ))
    })?;
    let mut steps = Vec::new();
    for row in rows {
        let (step, stored) = row?;
        if failed_step_integrity(run_event_id, &step) != stored {
            return Err(StoreError::InvalidWalkMemory(format!(
                "failed_step_events integrity checksum mismatch for run_event_id={run_event_id} attempt={}",
                step.attempt
            )));
        }
        steps.push(step);
    }
    Ok(steps)
}

impl SqliteWalkStore {
    /// Records a finished run. Independent of walks: a failed `remember` stores no walk but is still a
    /// run of its goal.
    pub fn record_run_event(
        &self,
        identity: &WalkIdentity,
        event: &RunEvent,
    ) -> Result<(), StoreError> {
        let norm = normalize_walk_identity(identity)?;
        let _ = validate_runtime(event.runtime.as_deref())?;
        if parse_rfc3339_utc(&event.created_at).is_none() {
            return Err(StoreError::InvalidTimestamp(event.created_at.clone()));
        }
        let row = RunEventRow {
            id: 0,
            goal: norm.goal,
            goal_key: norm.goal_key,
            app_id: norm.app_id,
            platform: norm.platform,
            adapter: norm.adapter,
            browser: norm.browser,
            build_fingerprint: norm.build_fingerprint,
            runtime: event.runtime.clone(),
            status: event.status.as_str().to_string(),
            failure_category: event.failure_category.clone(),
            duration_ms: to_i64("duration_ms", event.duration_ms)?,
            created_at: event.created_at.clone(),
        };
        self.with_write_tx(|tx| insert_run_event(tx, &row, &event.failed_steps))
    }

    /// The history of every goal with runs matching `filter`, by goal key.
    pub fn goal_histories(
        &self,
        filter: &RunEventFilter<'_>,
    ) -> Result<BTreeMap<String, GoalHistory>, StoreError> {
        self.list_run_events(filter).map(goal_histories)
    }

    /// Runs matching `filter`, oldest first. Empty for a store that predates run events.
    pub fn list_run_events(
        &self,
        filter: &RunEventFilter<'_>,
    ) -> Result<Vec<StoredRunEvent>, StoreError> {
        let goal_key = filter
            .goal
            .map(|goal| normalize_goal(goal).map(|norm| norm.key))
            .transpose()?;
        self.with_read_conn(|conn| {
            if !has_run_events(conn)? {
                return Ok(Vec::new());
            }
            let mut stmt = conn.prepare_cached(
                "SELECT id, goal, goal_key, app_id, platform, adapter, browser, build_fingerprint,
                        runtime, status, failure_category, duration_ms, created_at,
                        integrity_sha256
                 FROM run_events
                 WHERE app_id = ?1 AND platform = ?2 AND adapter IS ?3 AND browser IS ?4
                   AND (?5 IS NULL OR goal_key = ?5)
                 ORDER BY id",
            )?;
            let rows = stmt.query_map(
                params![
                    filter.app_id,
                    filter.platform,
                    filter.adapter,
                    filter.browser,
                    goal_key,
                ],
                |row| {
                    Ok((
                        RunEventRow {
                            id: row.get(0)?,
                            goal: row.get(1)?,
                            goal_key: row.get(2)?,
                            app_id: row.get(3)?,
                            platform: row.get(4)?,
                            adapter: row.get(5)?,
                            browser: row.get(6)?,
                            build_fingerprint: row.get(7)?,
                            runtime: row.get(8)?,
                            status: row.get(9)?,
                            failure_category: row.get(10)?,
                            duration_ms: row.get(11)?,
                            created_at: row.get(12)?,
                        },
                        row.get::<_, String>(13)?,
                    ))
                },
            )?;

            let mut events = Vec::new();
            for row in rows {
                let (row, stored) = row?;
                let invalid = |what: &str| {
                    StoreError::InvalidWalkMemory(format!("run_events {what} for id={}", row.id))
                };
                if row.integrity() != stored {
                    return Err(invalid("integrity checksum mismatch"));
                }
                let (created_secs, _) =
                    parse_rfc3339_utc(&row.created_at).ok_or_else(|| invalid("bad timestamp"))?;
                if filter
                    .since_unix_secs
                    .is_some_and(|since| created_secs < since)
                {
                    continue;
                }
                events.push(StoredRunEvent {
                    id: row.id,
                    build_fingerprint: row.build_fingerprint,
                    event: RunEvent {
                        status: RunEventStatus::parse(&row.status)?,
                        failed_steps: query_failed_steps(conn, row.id)?,
                        duration_ms: u64::try_from(row.duration_ms)
                            .map_err(|_| invalid("negative duration"))?,
                        failure_category: row.failure_category,
                        runtime: row.runtime,
                        created_at: row.created_at,
                    },
                    goal: row.goal,
                    goal_key: row.goal_key,
                });
            }
            Ok(events)
        })
        .map(Option::unwrap_or_default)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::SqliteStoreOptions;

    #[test]
    fn keeps_only_the_newest_runs_per_goal() {
        let root = std::env::temp_dir().join(format!("deja-run-events-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let store = SqliteWalkStore::open_writable(SqliteStoreOptions::new(&root)).unwrap();
        let row = |goal: &str, duration_ms| RunEventRow {
            id: 0,
            goal: goal.to_string(),
            goal_key: goal.to_string(),
            app_id: "dev.deja.app".to_string(),
            platform: "ios".to_string(),
            adapter: None,
            browser: None,
            build_fingerprint: "a".repeat(64),
            runtime: None,
            status: "failed".to_string(),
            failure_category: None,
            duration_ms,
            created_at: "2026-12-01T00:00:00.000Z".to_string(),
        };
        let step = FailedStepEvent {
            attempt: 1,
            failure_category: None,
            flow_file: None,
            flow_line: None,
            step_index: 0,
            command: "tapOn".to_string(),
            duration_ms: 1,
        };
        store
            .with_write_tx(|tx| {
                insert_run_event(tx, &row("other", 7), &[])?;
                for i in 0..MAX_RUN_EVENTS_PER_GOAL + 2 {
                    insert_run_event(tx, &row("goal", i), std::slice::from_ref(&step))?;
                }
                let steps: i64 =
                    tx.query_row("SELECT COUNT(*) FROM failed_step_events", [], |r| r.get(0))?;
                assert_eq!(steps, MAX_RUN_EVENTS_PER_GOAL, "steps go with their run");
                Ok(())
            })
            .unwrap();
        let mut filter = RunEventFilter {
            app_id: "dev.deja.app",
            platform: "ios",
            goal: Some("goal"),
            ..RunEventFilter::default()
        };
        let kept = store.list_run_events(&filter).unwrap();
        assert_eq!(kept.len() as i64, MAX_RUN_EVENTS_PER_GOAL);
        assert_eq!(kept[0].event.duration_ms, 2);
        filter.goal = Some("other");
        assert_eq!(store.list_run_events(&filter).unwrap().len(), 1);
        store.close();
        std::fs::remove_dir_all(&root).unwrap();
    }
}
