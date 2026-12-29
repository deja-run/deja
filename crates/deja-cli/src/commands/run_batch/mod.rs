//! Multi-goal batch execution (`deja run --goals <FILE>` / `deja run --all`), dynamic
//! `--devices` LPT sharding, single build-fingerprint broadcast (`DEJA-53`), shared staged `.app`
//! reuse, persistent per-shard driver reuse, merged redacted JUnit output, and graceful signal
//! cancellation (`DEJA-66`).

mod orchestrator;
mod records;
#[cfg(test)]
mod tests;
mod worker;

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use deja_core::{
    CacheMissReason, CacheStatus, Goal, RunOutcome, WalkIdentity, WalkOrigin, collect_flow_closure,
    normalize_goal,
};
use deja_explore::{ModelChooser, stored_closure, stored_walk};
use deja_flow::{DataRow, FlowData, FlowFrontmatter, run_overrides};
use deja_store::{ConsumerFlows, GoalHistory, RunEventStatus, SqliteWalkStore, StoreError};
use tokio::sync::Mutex as AsyncMutex;

use crate::CliDeps;
use crate::cli::{RunArgs, TestOrder};
use crate::commands::run::{ExecMode, ExecutionPlan, RunPlan, plan_execution};
use crate::config::LoadedConfig;
use crate::output::{CliBatchRunReport, RedactionContext, SelectionReason, SuiteReport};

pub use orchestrator::device_to_store_id;
use orchestrator::run_batch_inner;
pub use records::compute_batch_exit_code;

#[derive(Debug, Clone)]
struct BatchGoal {
    index: usize,
    goal: Goal,
    historical_median_ms: Option<u64>,
    /// Selection reason when `--changed-from` is active (`None` for full unselected batches).
    selection_reason: Option<SelectionReason>,
    /// Strict non-empty subset of shard indices eligible to execute this goal (`None` means all
    /// shards are eligible, or no shard is eligible so any shard may emit the refusal/error).
    eligible_shards: Option<BTreeSet<usize>>,
    /// From `deja test --order`: lower starts first.
    order_rank: u64,
    /// How often to retry after a failure.
    max_extra_retries: usize,
    /// `--smart-retry` allows no retry, because the goal never passed.
    never_passed: bool,
    /// Its failures do not fail the suite.
    quarantined: bool,
    /// Passed runs in a row before this one. Only read for a quarantined goal.
    earlier_passes: usize,
}

impl BatchGoal {
    /// Goals start in this order: as `--order` ranks them, the longest first, then as in the input.
    fn schedule_key(&self) -> impl Ord + use<> {
        (
            self.order_rank,
            Reverse(self.historical_median_ms),
            self.index,
        )
    }

    fn is_eligible_for(&self, shard_idx: usize) -> bool {
        self.eligible_shards
            .as_ref()
            .is_none_or(|allowed| allowed.contains(&shard_idx))
    }
}

/// The flows of a `deja test` suite: a source of work for the batch engine that needs no manifest
/// and no remembered walks.
pub(crate) struct SuiteBatch {
    /// Already resolved, including the suite's own environment and hooks.
    pub(crate) config: Arc<LoadedConfig>,
    pub(crate) redaction: Arc<RedactionContext>,
    /// In running order.
    pub(crate) flows: Vec<SuiteBatchFlow>,
    /// See [`quarantine_runs`].
    pub(crate) quarantine_runs: BTreeMap<String, usize>,
    /// Suite files that no output may overwrite.
    pub(crate) protected: Vec<PathBuf>,
    /// `--data`.
    pub(crate) data_file: Option<PathBuf>,
    /// Whether flows still start after one failed.
    pub(crate) continue_on_failure: bool,
    pub(crate) markdown: Option<PathBuf>,
    /// Set once the batch engine has taken care of `markdown`.
    pub(crate) markdown_handled: AtomicBool,
    /// For `--html-report`.
    pub(crate) html: Option<PathBuf>,
    /// Like `markdown_handled`.
    pub(crate) html_handled: AtomicBool,
    pub(crate) report: SuiteReport,
    pub(crate) heal: Option<SuiteHeal>,
    pub(crate) order: TestOrder,
    /// Retry only flows that have passed before.
    pub(crate) smart_retry: bool,
    /// `--quarantine`, which no output may overwrite.
    pub(crate) quarantine_file: Option<PathBuf>,
}

impl SuiteBatch {
    /// Whether anything depends on earlier runs.
    fn needs_history(&self) -> bool {
        self.order != TestOrder::Default
            || self.smart_retry
            || self.flows.iter().any(|flow| flow.quarantined)
    }
}

/// See [`BatchGoal::order_rank`]. `history` is `None` for a goal without recorded runs.
fn order_rank(order: TestOrder, history: Option<&GoalHistory>) -> u64 {
    match order {
        TestOrder::Default => 0,
        TestOrder::FastestFirst => history
            .and_then(|runs| runs.median_passed_ms)
            .unwrap_or(u64::MAX),
        TestOrder::FlakyFirst => u64::MAX - history.map_or(0, |runs| runs.recent_flaky as u64),
        TestOrder::FailedFirst => match history.map(|runs| runs.last_status) {
            Some(RunEventStatus::Failed) => 0,
            Some(RunEventStatus::Flaky) => 1,
            Some(RunEventStatus::Passed) | None => 2,
        },
    }
}

/// `deja test --heal`.
pub(crate) struct SuiteHeal {
    /// Whether to write verified repairs to the flow files.
    pub(crate) apply: bool,
    pub(crate) chooser: Option<ModelChooser>,
}

/// Makes a batch a `deja verify`: every goal runs its remembered flow on the current build, a flow that
/// is not the remembered one is refused, and the results are kept for a receipt.
#[derive(Default)]
pub(crate) struct Verification {
    pub(crate) report: Mutex<Option<CliBatchRunReport>>,
    /// `closureSha256` and `assertionsSha256` of the flows that ran, by goal index.
    pub(crate) hashes: Mutex<BTreeMap<usize, (String, String)>>,
}

impl Verification {
    fn plan(
        config: &LoadedConfig,
        consumer: Option<&ConsumerFlows>,
        store: &SqliteWalkStore,
        identity: &WalkIdentity,
        runtime: Option<&str>,
    ) -> Result<RunPlan, StoreError> {
        let refuse = |miss_reason, outcome, detail: String, yaml_path| RunPlan::Refuse {
            cache_status: CacheStatus::Miss,
            miss_reason,
            outcome,
            detail,
            yaml_path,
        };
        if consumer.is_some() {
            let plan = plan_execution(config, consumer, store, identity, runtime, true)?;
            return Ok(match plan {
                // A pass would write the new hash to the manifest, and a receipt must not bless a flow
                // that nobody has reviewed.
                RunPlan::Execute(plan) if !plan.closure_matches_manifest => refuse(
                    CacheMissReason::FlowChanged,
                    RunOutcome::FlowChanged,
                    format!(
                        "{} no longer matches the manifest; run `deja run --verify` for this goal first",
                        plan.display_flow_path
                    ),
                    Some(plan.display_flow_path),
                ),
                plan => plan,
            });
        }
        let Some(walk) = stored_walk(store, identity)? else {
            return Ok(refuse(
                CacheMissReason::NotFound,
                RunOutcome::NotValidated,
                format!("no remembered walk found for {:?}", identity.goal),
                None,
            ));
        };
        let closure = match stored_closure(&config.workspace_root, &walk) {
            Ok(closure) => closure,
            Err(err) => {
                return Ok(refuse(
                    CacheMissReason::FlowChanged,
                    RunOutcome::FlowChanged,
                    err.to_string(),
                    Some(walk.flow_path),
                ));
            }
        };
        Ok(RunPlan::Execute(Box::new(ExecutionPlan {
            flow_abs_path: config.workspace_root.join(&walk.flow_path),
            display_flow_path: walk.flow_path.clone(),
            closure,
            cache_status: CacheStatus::NotChecked,
            miss_reason: None,
            validation_origin: Some(WalkOrigin::Verify),
            closure_matches_manifest: false,
            new_build_replay: None,
            mode: ExecMode::ClassicVerify {
                walk: Box::new(walk),
            },
        })))
    }
}

/// One run of a flow.
pub(crate) struct SuiteBatchFlow {
    /// Names the run in reports and stats: `flow_name`, and for a row of data `flow_name[row]`.
    pub(crate) name: String,
    /// Workspace-relative path with `/` separators.
    pub(crate) flow_name: String,
    pub(crate) path: PathBuf,
    /// Runs as usual, but its failures do not fail the suite.
    pub(crate) quarantined: bool,
    /// The variables of the row. Empty for a flow without data.
    pub(crate) row_env: DataRow,
    /// How many rows the flow has, also those that `--row` or `--shard` leave out. 1 without data.
    pub(crate) flow_rows: usize,
    /// The `data` or `matrix` of the flow when the suite was planned.
    pub(crate) inline_data: Option<FlowData>,
}

/// How many stable runs each quarantine entry, by its key, needs before it can be removed. `covered` are the quarantined
/// flows of the suite, and `flows` the runs that are left of them before `--shard`. A flow that has none can never be
/// known to be stable.
pub(crate) fn quarantine_runs(
    covered: BTreeMap<PathBuf, String>,
    flows: &[SuiteBatchFlow],
) -> BTreeMap<String, usize> {
    let rows: BTreeMap<&Path, usize> = flows
        .iter()
        .map(|flow| (flow.path.as_path(), flow.flow_rows))
        .collect();
    let mut runs = BTreeMap::new();
    for (path, key) in covered {
        let needed = runs.entry(key).or_insert(0_usize);
        *needed = needed.saturating_add(rows.get(path.as_path()).copied().unwrap_or(usize::MAX));
    }
    runs
}

impl SuiteBatchFlow {
    /// Two flows may share a key, since names that differ only in case are different files on some
    /// systems. Results are kept by index, so only `deja stats` counts them together.
    fn goal(&self) -> Goal {
        normalize_goal(&self.name).unwrap_or_else(|_| Goal {
            text: self.name.clone(),
            key: self.name.clone(),
        })
    }

    /// `config` with the variables of the row. They are not the project's own values, so like `-e` values
    /// they make the run ad hoc, which never counts as a validation.
    fn config(&self, config: &Arc<LoadedConfig>) -> Arc<LoadedConfig> {
        if self.row_env.is_empty() {
            return Arc::clone(config);
        }
        let mut with_row = (**config).clone();
        with_row.env_overrides = run_overrides(&self.row_env, &config.env_overrides);
        Arc::new(with_row)
    }

    fn plan(&self, workspace_root: &Path) -> Result<RunPlan, StoreError> {
        let closure = collect_flow_closure(workspace_root, &self.path)?;
        let main = closure.files.iter().find(|file| file.path == closure.main);
        // A flow that cannot be parsed fails when it runs.
        if let Some(Ok(header)) =
            main.map(|main| FlowFrontmatter::parse(&String::from_utf8_lossy(&main.bytes)))
            && header.data != self.inline_data
        {
            return Ok(RunPlan::Refuse {
                cache_status: CacheStatus::NotChecked,
                miss_reason: CacheMissReason::FlowChanged,
                outcome: RunOutcome::FlowChanged,
                detail: format!(
                    "the `data` or `matrix` of {} changed after the suite was planned; run it again",
                    self.flow_name
                ),
                yaml_path: Some(self.flow_name.clone()),
            });
        }
        Ok(RunPlan::Execute(Box::new(ExecutionPlan {
            flow_abs_path: self.path.clone(),
            display_flow_path: self.flow_name.clone(),
            closure,
            cache_status: CacheStatus::NotChecked,
            miss_reason: None,
            validation_origin: None,
            closure_matches_manifest: false,
            new_build_replay: None,
            mode: ExecMode::Suite,
        })))
    }
}

/// Entrypoint for `deja run --goals <FILE>` and `deja run --all`.
pub async fn run_batch(
    args: &RunArgs,
    explicit_config: Option<&Path>,
    json_mode: bool,
    deps: &CliDeps,
    goals_abs: Option<PathBuf>,
    cli_junit: Option<PathBuf>,
    explicit_report: Option<PathBuf>,
) -> u8 {
    run_batch_inner(
        args,
        explicit_config,
        json_mode,
        deps,
        goals_abs,
        cli_junit,
        explicit_report,
        Arc::new(AsyncMutex::new(())),
        None,
        None,
    )
    .await
}

/// Runs the goals of `deja verify` and leaves the report in `verification`.
pub(crate) async fn run_verification(
    args: &RunArgs,
    explicit_config: Option<&Path>,
    json_mode: bool,
    deps: &CliDeps,
    goals_abs: Option<PathBuf>,
    verification: Arc<Verification>,
) -> u8 {
    run_batch_inner(
        args,
        explicit_config,
        json_mode,
        deps,
        goals_abs,
        None,
        None,
        Arc::new(AsyncMutex::new(())),
        None,
        Some(verification),
    )
    .await
}

/// Runs the flows of a `deja test` suite. `args` carries only the device and retry options.
pub(crate) async fn run_suite(
    args: &RunArgs,
    json_mode: bool,
    deps: &CliDeps,
    cli_junit: Option<PathBuf>,
    explicit_report: Option<PathBuf>,
    suite: Arc<SuiteBatch>,
) -> u8 {
    run_batch_inner(
        args,
        None,
        json_mode,
        deps,
        None,
        cli_junit,
        explicit_report,
        Arc::new(AsyncMutex::new(())),
        Some(suite),
        None,
    )
    .await
}
