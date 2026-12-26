//! `deja bench --live`: times real `deja run` calls of remembered goals on the configured platform.

use std::path::Path;
use std::time::Instant;

use clap::Parser as _;
use deja_core::normalize_goal;
use deja_store::{SqliteStoreOptions, SqliteWalkStore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use super::{BenchError, BenchResult, cell, read_json};
use crate::CliDeps;
use crate::cli::{BenchArgs, Cli, Commands};
use crate::commands;
use crate::commands::exec_common::{GoalTargetFilter, build_consumer_flows};
use crate::config::{
    CommandCapability, DEFAULT_CONFIG_PATH, LoadConfigOptions, LoadedConfig, load_config,
};
use crate::exit_codes::EXIT_OK;
use crate::output::{OutputSink, RedactionContext};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum LiveStatus {
    Measured,
    Skipped,
}

/// A goal that did not pass every run, so it has no timing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct LiveFailure {
    goal: String,
    outcome: String,
    exit_code: u8,
}

/// A measured goal next to the recorded flow of the same name.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReferenceRow {
    goal: String,
    measured_seconds: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recorded_deja_seconds: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recorded_maestro_seconds: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReferenceReport {
    recorded_deja_version: String,
    recorded_environment: String,
    flows: Vec<ReferenceRow>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct LiveReport {
    status: LiveStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    platform: Option<String>,
    #[serde(default)]
    pub(super) failures: Vec<LiveFailure>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reference: Option<ReferenceReport>,
}

impl LiveReport {
    fn skipped(reason: &str, platform: Option<&str>) -> Self {
        Self {
            status: LiveStatus::Skipped,
            reason: Some(reason.to_string()),
            platform: platform.map(str::to_string),
            failures: Vec::new(),
            reference: None,
        }
    }

    #[cfg(test)]
    pub(super) fn failed_for_test() -> Self {
        let mut report = Self::skipped("test", None);
        report.failures.push(LiveFailure {
            goal: "a".to_string(),
            outcome: "failed".to_string(),
            exit_code: 1,
        });
        report
    }
}

/// Recorded timings in the format of `docs/benchmarks/ios-maestro-vs-deja.json`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Reference {
    environment: String,
    deja_version: String,
    flows: Vec<ReferenceFlow>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReferenceFlow {
    name: String,
    maestro_seconds: Option<f64>,
    deja_seconds: Option<f64>,
}

pub(super) fn load_reference(shown: &Path, path: &Path) -> Result<Reference, BenchError> {
    read_json("the reference", shown, path)
}

pub(super) async fn run(
    args: &BenchArgs,
    explicit_config: Option<&Path>,
    reference: Option<&Reference>,
    deps: &CliDeps,
) -> Result<(LiveReport, Vec<BenchResult>), BenchError> {
    if explicit_config.is_none() && !deps.cwd.join(DEFAULT_CONFIG_PATH).exists() {
        let report = LiveReport::skipped("no deja.config.json in this directory", None);
        return Ok((report, Vec::new()));
    }
    let config = load_config(&LoadConfigOptions {
        cwd: &deps.cwd,
        explicit_config,
        capability: CommandCapability::Static,
        device_override: None,
        build_override: None,
        env: &deps.env,
    })
    .map_err(|err| BenchError::Usage(err.to_string()))?;
    let redaction = RedactionContext::new(
        &config.workspace_root,
        deps.home_dir.as_deref(),
        &config.forbidden_values,
        &deps.env,
    );
    let remembered = remembered_goals(&config)
        .map_err(|message| BenchError::Usage(redaction.redact_str(&message)))?;
    let goals: Vec<String> = if args.goals.is_empty() {
        remembered.iter().map(|known| known.goal.clone()).collect()
    } else {
        args.goals.clone()
    };
    if goals.is_empty() {
        let reason = "no remembered goals for this app and platform";
        let report = LiveReport::skipped(reason, Some(&config.platform));
        return Ok((report, Vec::new()));
    }

    let mut results = Vec::new();
    let mut failures = Vec::new();
    let mut flows = Vec::new();
    for goal in &goals {
        let shown = redaction.redact_str(goal);
        let run = match time_goal(goal, args.live_iterations, explicit_config, deps).await? {
            Ok(run) => run,
            Err((exit_code, outcome)) => {
                failures.push(LiveFailure {
                    goal: shown,
                    outcome,
                    exit_code,
                });
                continue;
            }
        };
        let key = normalize_goal(goal).ok().map(|goal| goal.key);
        let revision = remembered
            .iter()
            .find(|known| normalize_goal(&known.goal).ok().map(|goal| goal.key) == key)
            .map(|known| known.revision.as_str());
        let result = BenchResult::new(
            format!("live:{}:{shown}", config.platform),
            live_workload(&config, revision, &run),
            &run.samples_ms,
        )?;
        if let Some(flow) = reference.and_then(|r| r.flows.iter().find(|f| f.name == *goal)) {
            flows.push(ReferenceRow {
                goal: shown,
                measured_seconds: result.p50_ms / 1000.0,
                recorded_deja_seconds: flow.deja_seconds,
                recorded_maestro_seconds: flow.maestro_seconds,
            });
        }
        results.push(result);
    }
    let report = LiveReport {
        status: LiveStatus::Measured,
        reason: None,
        platform: Some(config.platform.clone()),
        failures,
        reference: reference.map(|r| ReferenceReport {
            recorded_deja_version: r.deja_version.clone(),
            recorded_environment: r.environment.clone(),
            flows,
        }),
    };
    Ok((report, results))
}

/// A remembered goal of the configured app.
struct RememberedGoal {
    goal: String,
    /// Changes with every file of its flow.
    revision: String,
}

/// Goals of the manifest, or else of the default store, that belong to the configured app. A manifest
/// that does not exist yet has none.
fn remembered_goals(config: &LoadedConfig) -> Result<Vec<RememberedGoal>, String> {
    let filter = GoalTargetFilter::from_config(config);
    if let Some(flows) = build_consumer_flows(config)? {
        let manifest = flows.load().map_err(|err| err.to_string())?;
        return Ok(manifest
            .walks
            .into_iter()
            .filter(|walk| filter.matches_manifest_walk(walk))
            .map(|walk| RememberedGoal {
                goal: walk.goal,
                revision: walk.closure_sha256,
            })
            .collect());
    }
    let store = SqliteWalkStore::open_readonly(SqliteStoreOptions::new(&config.workspace_root))
        .map_err(|err| err.to_string())?;
    let walks = store.list_walks().map_err(|err| err.to_string())?;
    Ok(walks
        .into_iter()
        .filter(|walk| {
            walk.last_validation.passed
                && walk.app_id == filter.app_id
                && walk.platform == filter.platform
                && walk.adapter.as_deref() == filter.adapter
                && walk.browser.as_deref() == filter.browser
        })
        .map(|walk| {
            let subflows = walk.subflow_files.iter().flatten();
            let hashes: Vec<&str> = std::iter::once(walk.flow_sha256.as_str())
                .chain(subflows.map(|file| file.sha256.as_str()))
                .collect();
            RememberedGoal {
                revision: hashes.join(","),
                goal: walk.goal,
            }
        })
        .collect())
}

/// Names what a live benchmark ran, so that equal goal names of two projects, a changed flow, or another
/// OS version are not compared. It is a hash, since the app and flows may be private.
fn live_workload(config: &LoadedConfig, revision: Option<&str>, run: &TimedGoal) -> String {
    let parts = json!([
        config.app_id,
        config.platform,
        config.adapter,
        config.browser,
        config.screen_size,
        run.runtime,
        revision,
        run.flow_sha256,
    ]);
    let digest = hex::encode(Sha256::digest(parts.to_string()));
    format!("warm `deja run`, wall clock, workload {}", &digest[..16])
}

/// The samples of a goal, and what its last run reported.
struct TimedGoal {
    samples_ms: Vec<f64>,
    /// For example `ios-27.2`.
    runtime: Option<String>,
    flow_sha256: Option<String>,
}

/// Runs `goal` once to warm up the driver, then `iterations` times with a clock. `Err` has the exit
/// code and outcome of the first run that did not pass.
async fn time_goal(
    goal: &str,
    iterations: u32,
    explicit_config: Option<&Path>,
    deps: &CliDeps,
) -> Result<Result<TimedGoal, (u8, String)>, BenchError> {
    let cli = Cli::try_parse_from(["deja", "run", "--", goal])
        .map_err(|err| BenchError::Usage(err.to_string()))?;
    let Some(Commands::Run(run_args)) = cli.command else {
        unreachable!("`deja run` parses as `run`");
    };

    let mut timed = TimedGoal {
        samples_ms: Vec::with_capacity(iterations as usize),
        runtime: None,
        flow_sha256: None,
    };
    for i in 0..=iterations {
        if deps.cancel.is_cancelled() {
            return Err(BenchError::Cancelled);
        }
        let (output, captured) = OutputSink::captured();
        let run_deps = CliDeps {
            output,
            ..deps.clone()
        };
        let started = Instant::now();
        let code = commands::run::run(&run_args, explicit_config, true, &run_deps).await;
        let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
        if deps.cancel.is_cancelled() {
            return Err(BenchError::Cancelled);
        }
        let captured = captured.lock().map(|c| c.clone()).unwrap_or_default();
        let report: Value = serde_json::from_str(&captured.stdout).unwrap_or_default();
        let field = |name: &str| report[name].as_str().map(str::to_string);
        if code != EXIT_OK {
            let outcome = field("outcome").unwrap_or_else(|| "error".to_string());
            return Ok(Err((code, outcome)));
        }
        timed.runtime = field("runtime");
        timed.flow_sha256 = field("yamlSha256");
        if i > 0 {
            timed.samples_ms.push(elapsed_ms);
        }
    }
    Ok(Ok(timed))
}

pub(super) fn markdown_lines(live: &LiveReport) -> Vec<String> {
    let mut lines = vec![String::new()];
    let platform = live.platform.as_deref().unwrap_or("unknown platform");
    match (live.status, &live.reason) {
        (LiveStatus::Skipped, reason) => lines.push(format!(
            "Live runs: skipped, {}.",
            reason.as_deref().unwrap_or("no reason given")
        )),
        (LiveStatus::Measured, _) => lines.push(format!(
            "Live runs: {platform}, wall clock of `deja run` after one warm-up run."
        )),
    }
    for failure in &live.failures {
        lines.push(format!(
            "- `{}` was not timed: {} (exit {})",
            cell(&failure.goal),
            failure.outcome,
            failure.exit_code
        ));
    }
    let Some(reference) = &live.reference else {
        return lines;
    };
    lines.extend([
        String::new(),
        format!(
            "### Next to the recorded runs of deja {} ({})",
            cell(&reference.recorded_deja_version),
            cell(&reference.recorded_environment)
        ),
        String::new(),
    ]);
    if reference.flows.is_empty() {
        lines.push("No measured goal has the name of a recorded flow.".to_string());
        return lines;
    }
    lines.extend([
        "| Goal | Measured now | Recorded Déjà | Recorded Maestro |".to_string(),
        "| --- | ---: | ---: | ---: |".to_string(),
    ]);
    let seconds = |s: Option<f64>| s.map_or_else(|| "-".to_string(), |s| format!("{s:.1} s"));
    for row in &reference.flows {
        lines.push(format!(
            "| `{}` | {} | {} | {} |",
            cell(&row.goal),
            seconds(Some(row.measured_seconds)),
            seconds(row.recorded_deja_seconds),
            seconds(row.recorded_maestro_seconds)
        ));
    }
    lines.extend([
        String::new(),
        "The recorded numbers were not measured by this run. They only compare on the same app, build and device."
            .to_string(),
    ]);
    lines
}
