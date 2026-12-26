//! `deja bench` — microbenchmarks of Déjà's own hot paths, opt-in timing of warm runs (`--live`),
//! and a comparison with an earlier report that can fail CI (`DEJA-82`).

mod live;
mod micro;

use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use deja_flow::LatencyStats;
use deja_store::now_iso8601;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio_util::sync::CancellationToken;

use crate::CliDeps;
use crate::cli::BenchArgs;
use crate::exit_codes::{
    EXIT_BUDGET_EXCEEDED, EXIT_FAILURE, EXIT_OK, EXIT_USAGE_OR_CONFIG, exit_code_for_cancel_signal,
};
use crate::fs_safe::{
    create_new_nofollow, read_to_string_nofollow_bounded, temp_nonce, write_atomic_nofollow_excl,
};
use crate::output::RedactionContext;

const BENCH_SCHEMA_VERSION: u32 = 1;
const BENCH_KIND: &str = "deja-bench";
const MAX_INPUT_BYTES: u64 = 4 * 1024 * 1024;

/// Timings of one benchmark. One sample is one iteration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BenchResult {
    name: String,
    /// What one iteration does. Results are only compared when this is the same.
    workload: String,
    iterations: usize,
    min_ms: f64,
    p50_ms: f64,
    p95_ms: f64,
    max_ms: f64,
}

impl BenchResult {
    fn new(name: String, workload: String, samples_ms: &[f64]) -> Result<Self, BenchError> {
        let stats = LatencyStats::from_samples(samples_ms)
            .ok_or_else(|| BenchError::Failed(format!("{name}: no samples")))?;
        Ok(Self {
            name,
            workload,
            iterations: stats.count,
            min_ms: stats.min_ms,
            p50_ms: stats.p50_ms,
            p95_ms: stats.p95_ms,
            max_ms: stats.max_ms,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MemoryReport {
    peak_rss_bytes: u64,
    /// `vmhwm`: the kernel's own peak (Linux). `ps-sampled`: the highest value seen after a benchmark,
    /// so a short peak in between can be missing.
    source: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BenchReport {
    schema_version: u32,
    kind: String,
    deja_version: String,
    /// `release` or `debug`.
    profile: String,
    os: String,
    arch: String,
    generated_at: String,
    duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    memory: Option<MemoryReport>,
    benchmarks: Vec<BenchResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    live: Option<live::LiveReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    comparison: Option<Comparison>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum CompareStatus {
    Ok,
    Regressed,
    /// The baseline does not have this benchmark.
    NoBaseline,
    /// The baseline measured something else under this name.
    WorkloadChanged,
    /// Only the baseline has this benchmark, for example a `--live` goal.
    NotRun,
}

impl CompareStatus {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Regressed => "REGRESSED",
            Self::NoBaseline => "no baseline",
            Self::WorkloadChanged => "workload changed",
            Self::NotRun => "not run",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ComparedBench {
    name: String,
    status: CompareStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    baseline_p50_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    p50_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    change_pct: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Comparison {
    baseline_version: String,
    max_regression_pct: f64,
    min_delta_ms: f64,
    regressed: bool,
    benchmarks: Vec<ComparedBench>,
}

#[derive(Debug)]
enum BenchError {
    Cancelled,
    /// Wrong flags, or a file that cannot be used.
    Usage(String),
    Failed(String),
}

impl BenchError {
    fn failed(what: &str) -> impl Fn(&dyn std::fmt::Display) -> Self + '_ {
        move |err| Self::Failed(format!("{what}: {err}"))
    }
}

/// How often to repeat a benchmark.
#[derive(Debug, Clone, Copy)]
struct Sampling {
    /// `--iterations`. Without it each benchmark has its own count, cut short after `time_cap`.
    iterations: Option<u32>,
    time_cap: Duration,
}

/// Fewest samples, however slow the computer is.
const MIN_SAMPLES: u32 = 5;

impl Sampling {
    /// Runs `body` once untimed, then times it. It gets the number of the iteration, from 0.
    fn measure(
        self,
        default_iterations: u32,
        cancel: &CancellationToken,
        mut body: impl FnMut(u32) -> Result<(), BenchError>,
    ) -> Result<Vec<f64>, BenchError> {
        let wanted = self.iterations.unwrap_or(default_iterations);
        body(0)?;
        let started = Instant::now();
        let mut samples = Vec::with_capacity(wanted as usize);
        for i in 0..wanted {
            if cancel.is_cancelled() {
                return Err(BenchError::Cancelled);
            }
            if self.iterations.is_none() && i >= MIN_SAMPLES && started.elapsed() > self.time_cap {
                break;
            }
            let sample = Instant::now();
            body(i)?;
            samples.push(sample.elapsed().as_secs_f64() * 1000.0);
        }
        Ok(samples)
    }
}

/// The highest resident set size seen so far.
#[derive(Default)]
struct MemoryProbe(Option<MemoryReport>);

impl MemoryProbe {
    fn sample(&mut self) {
        if let Some((bytes, source)) = read_rss()
            && self.0.as_ref().is_none_or(|m| m.peak_rss_bytes < bytes)
        {
            self.0 = Some(MemoryReport {
                peak_rss_bytes: bytes,
                source: source.to_string(),
            });
        }
    }
}

#[cfg(target_os = "linux")]
fn read_rss() -> Option<(u64, &'static str)> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find_map(|l| l.strip_prefix("VmHWM:"))?;
    Some((parse_kib(line.trim().strip_suffix("kB")?)?, "vmhwm"))
}

/// `getrusage` needs `unsafe`, which this workspace denies, so ask `ps`.
#[cfg(all(unix, not(target_os = "linux")))]
fn read_rss() -> Option<(u64, &'static str)> {
    let out = std::process::Command::new("/bin/ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .ok()?;
    Some((
        parse_kib(std::str::from_utf8(&out.stdout).ok()?)?,
        "ps-sampled",
    ))
}

#[cfg(not(unix))]
fn read_rss() -> Option<(u64, &'static str)> {
    None
}

#[cfg(unix)]
fn parse_kib(text: &str) -> Option<u64> {
    text.trim().parse::<u64>().ok()?.checked_mul(1024)
}

pub async fn run(
    args: &BenchArgs,
    explicit_config: Option<&Path>,
    json_mode: bool,
    deps: &CliDeps,
) -> u8 {
    match bench(args, explicit_config, json_mode, deps).await {
        Ok(code) => code,
        Err(err) => {
            let (exit, code, message) = match err {
                BenchError::Cancelled => (
                    exit_code_for_cancel_signal(deps.cancel_signal.load(Ordering::SeqCst)),
                    "CANCELLED",
                    "cancelled".to_string(),
                ),
                BenchError::Usage(message) => (EXIT_USAGE_OR_CONFIG, "USAGE_ERROR", message),
                BenchError::Failed(message) => (EXIT_FAILURE, "BENCH_FAILED", message),
            };
            let redaction =
                RedactionContext::new(&deps.cwd, deps.home_dir.as_deref(), &[], &deps.env);
            let message = redaction.redact_str(&message);
            if json_mode && args.json_file.is_none() {
                let payload = json!({ "error": { "code": code, "message": message } });
                deps.output
                    .writeln_stdout(&serde_json::to_string_pretty(&payload).expect("error JSON"));
            } else {
                deps.output
                    .writeln_stderr(&format!("deja bench error: {message}"));
            }
            exit
        }
    }
}

async fn bench(
    args: &BenchArgs,
    explicit_config: Option<&Path>,
    json_mode: bool,
    deps: &CliDeps,
) -> Result<u8, BenchError> {
    if args.json_file.is_some() && !json_mode {
        return Err(BenchError::Usage(
            "a file name needs `--json`: `deja bench --json <FILE>`".to_string(),
        ));
    }
    let json_out = args.out.as_ref().or(args.json_file.as_ref());
    let resolve = |path: &PathBuf| deps.cwd.join(path);
    if let (Some(json), Some(markdown)) = (json_out, &args.markdown)
        && same_output(&resolve(json), &resolve(markdown))?
    {
        return Err(BenchError::Usage(
            "the JSON and the Markdown report need different files".to_string(),
        ));
    }
    // Read before anything runs: a bad file fails at once, and `--out` may name the same file.
    let baseline = match &args.baseline {
        Some(path) => Some(load_baseline(path, &resolve(path), args.live)?),
        None => None,
    };
    let reference = match &args.live_reference {
        Some(path) => Some(live::load_reference(path, &resolve(path))?),
        None => None,
    };

    let started = Instant::now();
    let mut memory = MemoryProbe::default();
    let sampling = Sampling {
        iterations: args.iterations,
        time_cap: Duration::from_millis(500),
    };
    let mut benchmarks = micro::run_all(sampling, &deps.cancel, &mut memory)?;
    let live = if args.live {
        let (report, results) = live::run(args, explicit_config, reference.as_ref(), deps).await?;
        memory.sample();
        benchmarks.extend(results);
        Some(report)
    } else {
        None
    };

    let mut report = BenchReport {
        schema_version: BENCH_SCHEMA_VERSION,
        kind: BENCH_KIND.to_string(),
        deja_version: env!("CARGO_PKG_VERSION").to_string(),
        profile: build_profile().to_string(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        generated_at: now_iso8601(),
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        memory: memory.0,
        benchmarks,
        live,
        comparison: None,
    };
    if let Some(baseline) = &baseline {
        report.comparison = Some(compare(
            &report.benchmarks,
            baseline,
            args.max_regression_pct,
            args.min_delta_ms,
        )?);
    }

    let mut json = serde_json::to_string_pretty(&report).expect("bench JSON");
    let markdown = markdown_report(&report);
    let write = |path: &PathBuf, text: &str| {
        write_atomic_nofollow_excl(&resolve(path), text.as_bytes())
            .map_err(|err| BenchError::Usage(format!("cannot write {}: {err}", path.display())))
    };
    if let Some(path) = &args.markdown {
        write(path, &markdown)?;
    }
    if let Some(path) = json_out {
        json.push('\n');
        write(path, &json)?;
    }
    if json_mode && args.json_file.is_none() {
        deps.output.writeln_stdout(json.trim_end());
    } else {
        deps.output.write_stdout(&markdown);
    }

    Ok(exit_code(&report))
}

/// Whether two output files are the same one, also through `..`, symbolic links, or another case where the
/// directory does not tell them apart. Neither file has to exist yet.
fn same_output(left: &Path, right: &Path) -> Result<bool, BenchError> {
    let resolve = |path: &Path| {
        resolve_output(path)
            .map_err(|err| BenchError::Usage(format!("cannot use {}: {err}", path.display())))
    };
    Ok(is_same_path(
        &resolve(left)?,
        &resolve(right)?,
        &ignores_case,
    ))
}

/// Compares two resolved paths. Every disk, and on some systems every directory, has its own rule for the
/// case of names, so `ignores_case` is asked for each directory where only the case differs.
fn is_same_path(left: &Path, right: &Path, ignores_case: &dyn Fn(&Path) -> bool) -> bool {
    let (mut lefts, mut rights) = (left.components(), right.components());
    let mut dir = PathBuf::new();
    loop {
        let (left, right) = match (lefts.next(), rights.next()) {
            (None, None) => return true,
            (Some(left), Some(right)) => (left.as_os_str(), right.as_os_str()),
            _ => return false,
        };
        if left != right {
            let fold = |name: &std::ffi::OsStr| name.to_string_lossy().to_lowercase();
            if fold(left) != fold(right) || !ignores_case(&dir) {
                return false;
            }
        }
        dir.push(left);
    }
}

/// Whether `a` and `A` are the same file in `dir`. A missing directory will be created with the rule of the
/// one above it. Only a file can tell for sure, so one is created for a moment.
fn ignores_case(dir: &Path) -> bool {
    let probe = || {
        let dir = dir.ancestors().find(|dir| dir.is_dir())?;
        let name = format!(".deja-case-{}.tmp", temp_nonce());
        let (path, other) = (dir.join(&name), dir.join(name.to_uppercase()));
        create_new_nofollow(&path).ok()?;
        let is_same = other.symlink_metadata().is_ok();
        let _ = std::fs::remove_file(&path);
        Some(is_same)
    };
    // Nothing can be written there, so this only decides which error is shown.
    probe().unwrap_or(cfg!(any(target_os = "macos", windows)))
}

/// Follows an absolute path the way the operating system does: `..` after a symbolic link leaves the
/// directory that the link points to. Missing directories count as plain ones, as they will be created.
fn resolve_output(path: &Path) -> std::io::Result<PathBuf> {
    let mut resolved = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                resolved.pop();
            }
            other => {
                resolved.push(other);
                match std::fs::canonicalize(&resolved) {
                    Ok(canonical) => resolved = canonical,
                    Err(err) if err.kind() == ErrorKind::NotFound => {}
                    Err(err) => return Err(err),
                }
            }
        }
    }
    Ok(resolved)
}

/// A failed live goal has no timing, so it comes before a regression.
fn exit_code(report: &BenchReport) -> u8 {
    if report.live.as_ref().is_some_and(|l| !l.failures.is_empty()) {
        EXIT_FAILURE
    } else if report.comparison.as_ref().is_some_and(|c| c.regressed) {
        EXIT_BUDGET_EXCEEDED
    } else {
        EXIT_OK
    }
}

const fn build_profile() -> &'static str {
    if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    }
}

fn read_json<T: serde::de::DeserializeOwned>(
    what: &str,
    shown: &Path,
    path: &Path,
) -> Result<T, BenchError> {
    let error = |err: &dyn std::fmt::Display| {
        BenchError::Usage(format!("cannot use {what} {}: {err}", shown.display()))
    };
    let text = read_to_string_nofollow_bounded(path, MAX_INPUT_BYTES).map_err(|e| error(&e))?;
    serde_json::from_str(&text).map_err(|e| error(&e))
}

/// Refuses a baseline whose numbers say nothing about this binary on this kind of computer. With `live`, also
/// one whose live benchmarks cannot be matched, since then no goal would be compared.
fn load_baseline(shown: &Path, path: &Path, live: bool) -> Result<BenchReport, BenchError> {
    let baseline: BenchReport = read_json("the baseline", shown, path)?;
    if baseline.kind != BENCH_KIND || baseline.schema_version != BENCH_SCHEMA_VERSION {
        return Err(BenchError::Usage(format!(
            "{} is not a `deja bench` report of schema {BENCH_SCHEMA_VERSION}",
            shown.display()
        )));
    }
    let here = [
        build_profile(),
        std::env::consts::OS,
        std::env::consts::ARCH,
    ];
    let there = [&baseline.profile, &baseline.os, &baseline.arch];
    if there != here {
        return Err(BenchError::Usage(format!(
            "the baseline is from a {} build on {}/{}, but this is a {} build on {}/{}; record a new one",
            there[0], there[1], there[2], here[0], here[1], here[2]
        )));
    }
    if live && baseline.benchmarks.iter().any(live::has_other_fingerprint) {
        return Err(BenchError::Usage(format!(
            "the live benchmarks of {} are from another version of Déjà and cannot be compared; record a new \
             baseline with `deja bench --live --json <file>`",
            shown.display()
        )));
    }
    Ok(baseline)
}

/// A benchmark has regressed if both its median and its fastest sample are slower by more than `max_pct`
/// percent and by more than `min_delta_ms`. Slower code moves both, while other work on the computer
/// mostly moves the median.
fn compare(
    current: &[BenchResult],
    baseline: &BenchReport,
    max_pct: f64,
    min_delta_ms: f64,
) -> Result<Comparison, BenchError> {
    let mut rows: Vec<ComparedBench> = current
        .iter()
        .map(|bench| {
            // Two goals can have the same name after redaction, so look for the workload as well.
            let mut named = baseline.benchmarks.iter().filter(|b| b.name == bench.name);
            let base = named.clone().next();
            let same = named.find(|b| b.workload == bench.workload);
            let status = match (base, same) {
                (None, _) => CompareStatus::NoBaseline,
                (Some(_), None) => CompareStatus::WorkloadChanged,
                (_, Some(b)) => {
                    let too_slow = |now: f64, before: f64| {
                        now - before > min_delta_ms && now - before > before * max_pct / 100.0
                    };
                    if too_slow(bench.p50_ms, b.p50_ms) && too_slow(bench.min_ms, b.min_ms) {
                        CompareStatus::Regressed
                    } else {
                        CompareStatus::Ok
                    }
                }
            };
            ComparedBench {
                name: bench.name.clone(),
                status,
                baseline_p50_ms: same.map(|b| b.p50_ms),
                p50_ms: Some(bench.p50_ms),
                change_pct: same
                    .filter(|b| b.p50_ms > 0.0)
                    .map(|b| (bench.p50_ms / b.p50_ms - 1.0) * 100.0),
            }
        })
        .collect();
    if rows.iter().all(|row| row.baseline_p50_ms.is_none()) {
        return Err(BenchError::Usage(
            "the baseline has no benchmark in common with this run; record a new one".to_string(),
        ));
    }
    rows.extend(
        baseline
            .benchmarks
            .iter()
            .filter(|b| current.iter().all(|c| c.name != b.name))
            .map(|b| ComparedBench {
                name: b.name.clone(),
                status: CompareStatus::NotRun,
                baseline_p50_ms: Some(b.p50_ms),
                p50_ms: None,
                change_pct: None,
            }),
    );
    Ok(Comparison {
        baseline_version: baseline.deja_version.clone(),
        max_regression_pct: max_pct,
        min_delta_ms,
        regressed: rows.iter().any(|r| r.status == CompareStatus::Regressed),
        benchmarks: rows,
    })
}

fn format_ms(ms: f64) -> String {
    if ms < 1.0 {
        format!("{:.1} µs", ms * 1000.0)
    } else if ms < 1000.0 {
        format!("{ms:.2} ms")
    } else {
        format!("{:.2} s", ms / 1000.0)
    }
}

/// A goal may contain characters that would end a table cell.
fn cell(text: &str) -> String {
    text.replace('|', "\\|").replace(['\n', '\r', '`'], " ")
}

fn markdown_report(report: &BenchReport) -> String {
    let mut lines = vec![
        "## deja bench".to_string(),
        String::new(),
        format!(
            "deja {} ({} build) on {}/{}, {}",
            report.deja_version, report.profile, report.os, report.arch, report.generated_at
        ),
        String::new(),
        "| Benchmark | Iterations | min | p50 | p95 | max |".to_string(),
        "| --- | ---: | ---: | ---: | ---: | ---: |".to_string(),
    ];
    for b in &report.benchmarks {
        lines.push(format!(
            "| `{}` | {} | {} | {} | {} | {} |",
            cell(&b.name),
            b.iterations,
            format_ms(b.min_ms),
            format_ms(b.p50_ms),
            format_ms(b.p95_ms),
            format_ms(b.max_ms)
        ));
    }
    lines.push(String::new());
    let memory = match &report.memory {
        Some(m) => format!(
            "{:.1} MiB ({})",
            m.peak_rss_bytes as f64 / 1_048_576.0,
            m.source
        ),
        None => "not available".to_string(),
    };
    lines.push(format!(
        "Peak RSS: {memory}. Total time: {}.",
        format_ms(report.duration_ms as f64)
    ));
    if let Some(live) = &report.live {
        lines.extend(live::markdown_lines(live));
    }
    if let Some(comparison) = &report.comparison {
        lines.extend(comparison_lines(comparison));
    }
    let mut text = lines.join("\n");
    text.push('\n');
    text
}

fn comparison_lines(comparison: &Comparison) -> Vec<String> {
    let mut lines = vec![
        String::new(),
        format!(
            "### Compared with the baseline of deja {}",
            cell(&comparison.baseline_version)
        ),
        String::new(),
        "| Benchmark | Baseline p50 | p50 | Change | Status |".to_string(),
        "| --- | ---: | ---: | ---: | --- |".to_string(),
    ];
    let ms = |value: Option<f64>| value.map_or_else(|| "-".to_string(), format_ms);
    for row in &comparison.benchmarks {
        lines.push(format!(
            "| `{}` | {} | {} | {} | {} |",
            cell(&row.name),
            ms(row.baseline_p50_ms),
            ms(row.p50_ms),
            row.change_pct
                .map_or_else(|| "-".to_string(), |pct| format!("{pct:+.1}%")),
            row.status.as_str()
        ));
    }
    lines.push(String::new());
    lines.push(format!(
        "Limit: median and fastest sample both over {}% and over {} slower.",
        comparison.max_regression_pct,
        format_ms(comparison.min_delta_ms)
    ));
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    fn result(name: &str, p50_ms: f64) -> BenchResult {
        BenchResult::new(name.to_string(), "w1".to_string(), &[p50_ms]).unwrap()
    }

    fn report(benchmarks: Vec<BenchResult>) -> BenchReport {
        BenchReport {
            schema_version: BENCH_SCHEMA_VERSION,
            kind: BENCH_KIND.to_string(),
            deja_version: "0.0.1".to_string(),
            profile: build_profile().to_string(),
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            generated_at: now_iso8601(),
            duration_ms: 1,
            memory: None,
            benchmarks,
            live: None,
            comparison: None,
        }
    }

    #[test]
    fn a_regression_needs_both_the_percentage_and_the_minimum_delta() {
        let baseline = report(vec![result("a", 10.0)]);
        for (p50, max_pct, min_delta, regressed) in [
            (12.5, 25.0, 1.0, false), // exactly on the limit
            (12.6, 25.0, 1.0, true),
            (12.6, 25.0, 3.0, false), // below the noise floor
            (10.5, 0.0, 1.0, false),
            (5.0, 0.0, 0.0, false),
        ] {
            let got = compare(&[result("a", p50)], &baseline, max_pct, min_delta).unwrap();
            assert_eq!(got.regressed, regressed, "{p50} {max_pct} {min_delta}");
        }
        // Another process slowed down most samples, but not the fastest one.
        let noisy = BenchResult::new("a".to_string(), "w1".to_string(), &[10.0, 90.0, 90.0]);
        let got = compare(&[noisy.unwrap()], &baseline, 25.0, 1.0).unwrap();
        assert!(!got.regressed);
        // Ten times slower, but only by microseconds.
        let tiny = report(vec![result("a", 0.01)]);
        assert!(
            !compare(&[result("a", 0.1)], &tiny, 25.0, 1.0)
                .unwrap()
                .regressed
        );
    }

    #[test]
    fn only_the_same_workload_is_compared() {
        let mut changed = result("changed", 1.0);
        changed.workload = "w2".to_string();
        let baseline = report(vec![result("a", 1.0), changed, result("live", 1.0)]);
        let current = [
            result("a", 1.0),
            result("changed", 99.0),
            result("new", 99.0),
        ];
        let got = compare(&current, &baseline, 25.0, 1.0).unwrap();
        let statuses: Vec<_> = got.benchmarks.iter().map(|b| b.status).collect();
        assert_eq!(
            statuses,
            [
                CompareStatus::Ok,
                CompareStatus::WorkloadChanged,
                CompareStatus::NoBaseline,
                CompareStatus::NotRun
            ]
        );
        assert!(!got.regressed);
        assert!(matches!(
            compare(&current[1..], &baseline, 25.0, 1.0),
            Err(BenchError::Usage(_))
        ));
    }

    #[test]
    fn equal_names_are_told_apart_by_their_workload() {
        let mut other = result("live:ios:<redacted>", 1.0);
        other.workload = "w2".to_string();
        let name = "live:ios:<redacted>";
        let baseline = report(vec![other, result(name, 50.0)]);
        let got = compare(&[result(name, 50.0)], &baseline, 25.0, 1.0).unwrap();
        assert_eq!(got.benchmarks[0].status, CompareStatus::Ok);
        assert_eq!(got.benchmarks[0].baseline_p50_ms, Some(50.0));
    }

    #[test]
    fn output_aliases_are_the_same_file() {
        let root = std::env::temp_dir().join(format!("deja-bench-out-{}", std::process::id()));
        std::fs::create_dir_all(root.join("real/deep")).unwrap();
        let same = |a: &str, b: &str| same_output(&root.join(a), &root.join(b)).unwrap();
        assert!(same("bench.json", "missing/../bench.json"));
        assert!(same("bench.json", "real/./../bench.json"));
        assert!(!same("bench.json", "bench.md"));
        assert!(!same("bench.json", "real/bench.json"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink(root.join("real/deep"), root.join("link")).unwrap();
            assert!(same("link/bench.json", "real/deep/bench.json"));
            // `link/..` is `real`, not the directory that holds `link`.
            assert!(same("link/../bench.json", "real/bench.json"));
            assert!(!same("link/../bench.json", "bench.json"));
            std::fs::write(root.join("bench.md"), "").unwrap();
            symlink(root.join("bench.md"), root.join("alias.json")).unwrap();
            assert!(same("alias.json", "bench.md"));
        }
        // What this disk really does.
        std::fs::write(root.join("case-probe"), "").unwrap();
        let is_insensitive = root.join("CASE-PROBE").exists();
        assert_eq!(same("New.json", "new.json"), is_insensitive);
        assert_eq!(same("missing/New.json", "missing/new.json"), is_insensitive);
        assert_eq!(same("Missing/a.json", "missing/a.json"), is_insensitive);
        let names = std::fs::read_dir(&root).unwrap().flatten();
        assert!(
            names
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .all(|name| !name.starts_with(".deja-case")),
            "a file was left"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn each_directory_decides_about_the_case_of_its_names() {
        // Such as a case-sensitive volume on a Mac.
        let ignores_case = |dir: &Path| !dir.starts_with("/Volumes/Strict");
        let same = |a: &str, b: &str| is_same_path(Path::new(a), Path::new(b), &ignores_case);
        assert!(same("/work/Out.json", "/work/out.json"));
        assert!(same("/Work/Out.json", "/work/out.json"));
        assert!(!same(
            "/Volumes/Strict/Out.json",
            "/Volumes/Strict/out.json"
        ));
        assert!(!same(
            "/Volumes/Strict/A/x.json",
            "/Volumes/Strict/a/x.json"
        ));
        assert!(same("/Volumes/Strict/x.json", "/Volumes/Strict/x.json"));
        assert!(!same("/work/a.json", "/work/b.json"));
        assert!(!same("/work/a", "/work/a/b"));
    }

    #[test]
    fn exit_codes_put_a_failed_goal_before_a_regression() {
        let mut slow = report(vec![result("a", 99.0)]);
        assert_eq!(exit_code(&slow), EXIT_OK);
        let baseline = report(vec![result("a", 1.0)]);
        slow.comparison = Some(compare(&slow.benchmarks, &baseline, 25.0, 1.0).unwrap());
        assert_eq!(exit_code(&slow), 10);
        slow.live = Some(live::LiveReport::failed_for_test());
        assert_eq!(exit_code(&slow), EXIT_FAILURE);
    }

    #[test]
    fn sampling_caps_time_but_honors_explicit_iterations() {
        let cancel = CancellationToken::new();
        let mut calls = 0;
        let capped = Sampling {
            iterations: None,
            time_cap: Duration::ZERO,
        };
        let samples = capped
            .measure(100, &cancel, |_| {
                calls += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!((samples.len(), calls), (5, 6));
        let explicit = Sampling {
            iterations: Some(7),
            ..capped
        };
        assert_eq!(explicit.measure(1, &cancel, |_| Ok(())).unwrap().len(), 7);
        cancel.cancel();
        assert!(matches!(
            explicit.measure(1, &cancel, |_| Ok(())),
            Err(BenchError::Cancelled)
        ));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn memory_is_measured() {
        let mut probe = MemoryProbe::default();
        probe.sample();
        assert!(probe.0.unwrap().peak_rss_bytes > 1024 * 1024);
    }

    #[test]
    fn durations_and_cells_are_readable() {
        assert_eq!(format_ms(0.0123), "12.3 µs");
        assert_eq!(format_ms(12.345), "12.35 ms");
        assert_eq!(format_ms(2500.0), "2.50 s");
        assert_eq!(cell("a|b\n`c`"), "a\\|b  c ");
    }
}
