//! Clap command-line definition for `deja`.

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};
use deja_core::audit::{AuditCategories, DEFAULT_BUDGET_PCT, DEFAULT_SLOW_STEP_MS};
use deja_flow::DEFAULT_PIXEL_TOLERANCE;

/// What `deja --help` prints. A test makes sure that the command map has every visible command.
const HELP_TEMPLATE: &str = "\
{about-with-newline}
Usage: {usage}

Core loop (every day, for people and coding agents):
  init         Detect the app and its flows, and write `deja.config.json`
  test         Run a Maestro flow or suite directory as it is
  fix          Explain the last failure: is it the flow or the app?
  heal         Repair a renamed or moved element; assertions never change
  verify       Run the required goals on this build and write a receipt
  graph        Show the known screens and the actions between them
  trace        Look at a recorded run step by step
  report       Write a saved run as one offline HTML file

Walk memory and CI gates:
  remember     Run a reviewed flow and save it only on a full pass
  run          Replay remembered goals with zero model calls
  list         List the remembered walks
  gate         Did every required goal pass on this exact build?
  manifest     Check that the flows still match `deja.walks.json`

Explore, capture and local control plane:
  explore      Find a way to a goal and write it as a verified flow
  shots        Collect screenshots in an HTML contact sheet
  serve        Show runs, graph, traces and shots in a local web dashboard
  net          Record, replay or break the app's HTTP traffic
  checkpoints  List or remove saved app states
  inspect      Show a saved report or the history of a goal
  stats        Show pass and flake rates, durations and the worst steps

Setup and runtime:
  doctor       Check the environment; changes nothing
  mcp          Start the MCP server for coding agents on stdio
  daemon       Start, stop or look at the warm driver daemon
  runner       Build the native device runner ahead of time
  guide        Print the agent guide
  completions  Print a shell completion script
  migrate      Import a legacy `walks.json`
  bench        Time Déjà itself and compare with an earlier result

Options:
{options}

`deja <command> --help` lists the options of a command. New here? Start with `deja init`.
";

/// Top-level `deja` CLI arguments.
#[derive(Debug, Parser)]
#[command(
    name = "deja",
    version,
    about = "Native Rust test runner and verified flow memory for maestro/v1 YAML",
    help_template = HELP_TEMPLATE
)]
pub struct Cli {
    /// Path to `deja.config.json` (default: `./deja.config.json`).
    #[arg(long, global = true, value_name = "FILE")]
    pub config: Option<PathBuf>,

    /// Emit machine-readable JSON on stdout.
    #[arg(long, global = true)]
    pub json: bool,

    /// Bypass the persistent warm driver daemon and run drivers directly in-process.
    #[arg(long, global = true)]
    pub no_daemon: bool,

    /// Web: emulate a device (`iphone-15`, `pixel-8` or `ipad`) instead of the config's `deviceProfile`.
    #[arg(long, global = true, value_name = "NAME")]
    pub device_profile: Option<String>,

    /// Web: let flows open sites that are not on this computer, such as a staging server.
    #[arg(long, global = true)]
    pub allow_remote_url: bool,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

/// Top-level `deja` subcommands.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Set up Déjà in this project: detect the app and flows, and write `deja.config.json`.
    Init(InitArgs),

    /// Replay a remembered walk on the current build with zero model calls.
    Run(RunArgs),

    /// Run a Maestro flow or suite directory as is, without remembering it first.
    Test(TestArgs),

    /// Repair a flow whose element was renamed or moved, without touching its assertions.
    Heal(HealArgs),

    /// Explain the last failure: its cause, a flow patch if one is safe, and what to search the code for.
    Fix(FixArgs),

    /// Run required goals on this build and write a receipt, or check a receipt offline.
    Verify(VerifyArgs),

    /// Run flows and collect their screenshots, with an HTML contact sheet.
    Shots(ShotsArgs),

    /// Execute a reviewed YAML flow and persist it only on a complete pass.
    Remember(RememberArgs),

    /// List valid local walks without invoking a driver or model.
    List(ListArgs),

    /// Inspect a saved JSON report file or a goal's validation history from the store.
    Inspect(InspectArgs),

    /// Build an HTML viewer from a saved run, or summarize its steps.
    Trace(TraceArgs),

    /// Write one offline HTML report about a saved run of one or many flows.
    Report(ReportArgs),

    /// Show pass and flake rates, durations, and the steps that fail most, from recorded runs.
    Stats(StatsArgs),

    /// Show, search, compare, or clear the map of screens and actions that runs recorded.
    Graph(GraphArgs),

    /// Show runs, the UI graph, traces and screenshots in a local web dashboard. Read-only.
    Serve(ServeArgs),

    /// Find a way to a goal in the running app, write it as a flow, and verify that flow.
    Explore(ExploreArgs),

    /// Static checks on consumer-owned flow manifests (`deja.walks.json`).
    Manifest(ManifestArgs),

    /// Read-only release gate verifying every required goal passed on this exact build.
    Gate(GateArgs),

    /// Read-only environment and native toolchain diagnostics (no Java or Maestro required).
    Doctor(DoctorArgs),

    /// Import legacy `walks.json` into SQLite v5 (read-only on `walks.json`).
    Migrate(MigrateArgs),

    /// Time Déjà's own hot paths, and with `--live` warm runs, and compare with a baseline.
    Bench(BenchArgs),

    /// Print the embedded Déjà agent workflow guide (`docs/AGENT_GUIDE.md`).
    Guide,

    /// Print a shell completion script to stdout.
    Completions(CompletionsArgs),

    /// Legacy engine command (Déjà now executes flows natively without Maestro).
    #[command(hide = true)]
    Engine(EngineArgs),

    /// Start the stdio JSON-RPC 2.0 MCP server confined to this workspace and app.
    Mcp(McpArgs),

    /// Manage the persistent warm driver daemon (`start`, `status`, `stop`).
    Daemon(DaemonArgs),

    /// Build the native device runner ahead of time, or print its cache key for CI.
    Runner(RunnerArgs),

    /// Record, replay, or break an app's HTTP traffic with a local proxy.
    Net(NetArgs),

    /// List or remove saved app-state checkpoints (`$DEJA_HOME/checkpoints`).
    Checkpoints(CheckpointsArgs),
}

/// Network flags of `deja run` and `deja test`.
#[derive(Debug, Clone, Default, Args)]
#[command(group = clap::ArgGroup::new("net_work").multiple(true)
    .args(["record_net", "replay_net", "net_fault", "offline"]))]
pub struct NetFlags {
    /// Record the app's HTTP traffic to this cassette (`.json`, inside the workspace).
    #[arg(long, value_name = "CASSETTE", conflicts_with = "replay_net")]
    pub record_net: Option<PathBuf>,

    /// Answer the app's HTTP requests from this cassette, without any server.
    #[arg(long, value_name = "CASSETTE")]
    pub replay_net: Option<PathBuf>,

    /// Break matching requests (repeatable; the first match wins): `POST:/api/checkout=503`,
    /// `GET:/api/*=delay:400`, `*:/api/feed=offline`, or `*:https://api.example.com/*=503`.
    #[arg(long, value_name = "RULE")]
    pub net_fault: Vec<String>,

    /// Fail every request that goes through the proxy, like `--net-fault '*=offline'`.
    #[arg(long)]
    pub offline: bool,

    /// Also read HTTPS, with certificates of a local CA that the app has to trust (see `deja net ca`).
    /// Chromium does so by itself. Needs one of the network flags above.
    #[arg(long, requires = "net_work")]
    pub https: bool,

    /// Directory of the CA (default: `.deja/ca` in the workspace). Created if it has none.
    #[arg(long, value_name = "DIR", requires = "https")]
    pub ca_dir: Option<PathBuf>,

    /// Install the CA on the iOS simulators of this run. It stays there.
    #[arg(long, requires = "https")]
    pub trust_ca: bool,

    /// Android: use the proxy for the whole device until the run ends, and then restore its setting.
    #[arg(long, requires = "net_work")]
    pub auto_proxy: bool,
}

impl NetFlags {
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.record_net.is_some()
            || self.replay_net.is_some()
            || !self.net_fault.is_empty()
            || self.offline
    }
}

/// Arguments for `deja net <subcommand>`.
#[derive(Debug, Args)]
pub struct NetArgs {
    #[command(subcommand)]
    pub command: NetCommand,
}

/// Subcommands under `deja net`.
#[derive(Debug, Subcommand)]
pub enum NetCommand {
    /// Run the proxy on `127.0.0.1` until it is stopped with Ctrl-C or SIGTERM.
    Proxy(NetProxyArgs),

    /// Show the requests in a cassette, without the bodies.
    Inspect(NetInspectArgs),

    /// Manage the local CA that `--https` needs.
    Ca(NetCaArgs),
}

/// Arguments for `deja net ca <subcommand>`.
#[derive(Debug, Args)]
pub struct NetCaArgs {
    #[command(subcommand)]
    pub command: NetCaCommand,

    /// Directory of the CA (default: `.deja/ca` in the current directory).
    #[arg(long, value_name = "DIR", global = true)]
    pub ca_dir: Option<PathBuf>,
}

/// Subcommands under `deja net ca`.
#[derive(Debug, Subcommand)]
pub enum NetCaCommand {
    /// Create the CA, or keep the one that is there.
    Init,

    /// Print the path of the CA certificate.
    Path,

    /// Print the path and the hashes of the CA certificate.
    Info,

    /// Make a device trust the CA.
    Trust(NetCaTrustArgs),
}

/// Arguments for `deja net ca trust`.
#[derive(Debug, Args)]
#[command(group = clap::ArgGroup::new("device").required(true).args(["ios_udid", "android_serial"]))]
pub struct NetCaTrustArgs {
    /// Install the CA on this booted iOS simulator.
    #[arg(long, value_name = "UDID")]
    pub ios_udid: Option<String>,

    /// Print how an app on this Android device can trust the CA. Changes nothing.
    #[arg(long, value_name = "SERIAL")]
    pub android_serial: Option<String>,
}

/// Arguments for `deja net proxy`.
#[derive(Debug, Args)]
#[command(group = clap::ArgGroup::new("work").required(true).multiple(true)
    .args(["record", "replay", "fault", "offline"]))]
pub struct NetProxyArgs {
    /// Record to this cassette (`.json`, inside the current directory). Written when the proxy stops.
    #[arg(long, value_name = "FILE", conflicts_with = "replay")]
    pub record: Option<PathBuf>,

    /// Answer from this cassette, without any server.
    #[arg(long, value_name = "FILE")]
    pub replay: Option<PathBuf>,

    /// Break matching requests, like `--net-fault` (repeatable).
    #[arg(long, value_name = "RULE")]
    pub fault: Vec<String>,

    /// Fail every request.
    #[arg(long)]
    pub offline: bool,

    /// Also read HTTPS, for clients that trust the local CA (see `deja net ca`).
    #[arg(long)]
    pub https: bool,

    /// Directory of the CA (default: `.deja/ca` in the current directory). Created if it has none.
    #[arg(long, value_name = "DIR", requires = "https")]
    pub ca_dir: Option<PathBuf>,

    /// Port to listen on (default: any free one).
    #[arg(
        long,
        value_name = "PORT",
        default_value_t = 0,
        hide_default_value = true
    )]
    pub port: u16,
}

/// Arguments for `deja net inspect`.
#[derive(Debug, Args)]
pub struct NetInspectArgs {
    #[arg(value_name = "CASSETTE")]
    pub cassette: PathBuf,
}

/// Arguments for `deja checkpoints <subcommand>`.
#[derive(Debug, Args)]
pub struct CheckpointsArgs {
    #[command(subcommand)]
    pub command: CheckpointsCommand,
}

/// Subcommands under `deja checkpoints`.
#[derive(Debug, Subcommand)]
pub enum CheckpointsCommand {
    /// List saved checkpoints, most recently used first.
    List,

    /// Remove checkpoints that are too old or over the size limit, and leftovers of broken runs.
    Prune(CheckpointsPruneArgs),
}

/// Arguments for `deja checkpoints prune`.
#[derive(Debug, Args)]
pub struct CheckpointsPruneArgs {
    /// Remove every checkpoint.
    #[arg(long, conflicts_with = "max_age_days")]
    pub all: bool,

    /// Remove checkpoints that were not used for N days (default: `DEJA_CHECKPOINTS_TTL_DAYS` or 7).
    #[arg(long, value_name = "N")]
    pub max_age_days: Option<u64>,
}

/// Arguments for `deja init`.
#[derive(Debug, Args)]
pub struct InitArgs {
    /// Use existing Maestro flows. Without DIR, looks in `.maestro/`, `maestro/` and `flows/`, and
    /// fails if there are none.
    #[arg(long, value_name = "DIR", num_args = 0..=1)]
    pub from_maestro: Option<Option<PathBuf>>,

    /// Platform to configure (default: detected from the project files and flows).
    #[arg(long, value_enum, value_name = "PLATFORM")]
    pub platform: Option<Platform>,

    /// Bundle ID, package ID or loopback URL (default: the most common `appId` of the flows).
    #[arg(long, value_name = "ID")]
    pub app_id: Option<String>,

    /// Also write a GitHub Actions workflow, `.github/workflows/deja.yml`.
    #[arg(long)]
    pub ci: bool,

    /// Add `.deja/` to `.gitignore` if it is not ignored yet.
    #[arg(long)]
    pub update_gitignore: bool,

    /// Overwrite files that already exist, including `deja.walks.json`.
    #[arg(long)]
    pub force: bool,

    /// Show what would be written, and write nothing.
    #[arg(long)]
    pub dry_run: bool,
}

/// Arguments for `deja completions <shell>`.
#[derive(Debug, Args)]
pub struct CompletionsArgs {
    /// Shell to print completions for.
    #[arg(value_enum, value_name = "SHELL")]
    pub shell: clap_complete::Shell,
}

/// Arguments for `deja shots <FLOW>...`.
#[derive(Debug, Args)]
pub struct ShotsArgs {
    /// Flow files, suite directories, or names of remembered goals.
    #[arg(value_name = "FLOW", required = true)]
    pub flows: Vec<String>,

    /// Directory for the screenshots, inside the workspace. An existing one must be empty or from an
    /// earlier `deja shots`.
    #[arg(long, value_name = "DIR", default_value = ".deja/shots")]
    pub out: PathBuf,

    /// Run every flow once per theme.
    #[arg(long, value_enum, value_delimiter = ',', value_name = "THEMES")]
    pub themes: Vec<Theme>,

    /// iOS and Android: show 9:41, a full battery and full signal while capturing.
    #[arg(long, visible_alias = "clean-status-bar")]
    pub status_bar_clean: bool,

    /// Write `contact-sheet.html` with all screenshots (`--contact-sheet=false` to skip it).
    #[arg(long, value_name = "BOOL", num_args = 0..=1, require_equals = true, default_value_t = true, default_missing_value = "true", action = clap::ArgAction::Set)]
    pub contact_sheet: bool,

    /// Compare with the screenshots of an earlier `--out` directory.
    #[arg(long, value_name = "DIR")]
    pub baseline: Option<PathBuf>,

    /// Percent of the pixels of a screenshot that may differ from the baseline (default 0).
    #[arg(long, value_name = "PCT", requires = "baseline", value_parser = parse_share)]
    pub threshold: Option<f64>,

    /// Exit 1 if a screenshot differs by more than `--threshold`, has another size, or is not in the baseline.
    #[arg(long, requires = "baseline")]
    pub fail_on_diff: bool,

    /// How much a color channel of a pixel may differ (0-255) before the pixel counts as changed.
    #[arg(long, value_name = "N", requires = "baseline", default_value_t = DEFAULT_PIXEL_TOLERANCE)]
    pub pixel_tolerance: u8,

    /// Override target device / simulator UDID (`--device` > `DEJA_DEVICE` > `config.device`).
    #[arg(long, value_name = "ID")]
    pub device: Option<String>,

    /// Set a flow variable (repeatable). Wins over every `env` in the config and the flows.
    #[arg(short = 'e', long = "env", value_name = "KEY=VAL")]
    pub env: Vec<String>,
}

/// Appearance of a device or browser.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Theme {
    Light,
    Dark,
}

/// Audit options shared by `deja run` and `deja test`.
#[derive(Debug, Clone, Args)]
pub struct AuditArgs {
    /// Check the captured screens and timings: `a11y`, `layout`, `perf` (comma-separated) or `all`.
    #[arg(long, value_name = "LIST")]
    pub audit: Option<AuditCategories>,

    /// Exit 1 when the audit has errors. Warnings never fail a run.
    #[arg(long, requires = "audit")]
    pub audit_strict: bool,

    /// Report steps that take longer than this.
    #[arg(long, value_name = "MS", requires = "audit", default_value_t = DEFAULT_SLOW_STEP_MS)]
    pub audit_slow_step_ms: u64,

    /// How much slower than the p95 of earlier passed runs a run may be, in percent.
    #[arg(long, value_name = "PCT", requires = "audit", default_value_t = DEFAULT_BUDGET_PCT, value_parser = parse_percent)]
    pub budget_pct: f64,
}

impl Default for AuditArgs {
    fn default() -> Self {
        Self {
            audit: None,
            audit_strict: false,
            audit_slow_step_ms: DEFAULT_SLOW_STEP_MS,
            budget_pct: DEFAULT_BUDGET_PCT,
        }
    }
}

fn parse_share(raw: &str) -> Result<f64, String> {
    parse_percent(raw)
        .ok()
        .filter(|pct| *pct <= 100.0)
        .ok_or_else(|| "must be a number of percent, from 0 to 100".to_string())
}

fn parse_percent(raw: &str) -> Result<f64, String> {
    raw.parse::<f64>()
        .ok()
        .filter(|pct| pct.is_finite() && *pct >= 0.0)
        .ok_or_else(|| "must be a number of percent, 0 or more".to_string())
}

fn parse_milliseconds(raw: &str) -> Result<f64, String> {
    raw.parse::<f64>()
        .ok()
        .filter(|ms| ms.is_finite() && *ms >= 0.0)
        .ok_or_else(|| "must be a number of milliseconds, 0 or more".to_string())
}

/// Arguments for `deja run [<goal>... | --goals <FILE> | --all]`.
#[derive(Debug, Args)]
pub struct RunArgs {
    /// Goal to replay (use `--` before goals starting with `-`).
    #[arg(num_args = 0.., value_name = "GOAL")]
    pub goal: Vec<String>,

    /// Run a batch of goals from a file (plain `#`-comment lines, JSON array, or `deja.walks.json`).
    #[arg(long, value_name = "FILE")]
    pub goals: Option<PathBuf>,

    /// Run all matching goals from the configured `deja.walks.json` manifest.
    #[arg(long)]
    pub all: bool,

    /// Comma-separated target device / simulator IDs for dynamic multi-device sharding.
    #[arg(long, value_delimiter = ',', value_name = "IDS")]
    pub devices: Vec<String>,

    /// Select only goals affected by changes since this git ref (requires `--goals` or `--all`).
    #[arg(long, value_name = "GIT_REF")]
    pub changed_from: Option<String>,

    /// Always include matching goal names or flow path globs when `--changed-from` is active (repeatable).
    #[arg(long, value_name = "GLOB_OR_GOAL")]
    pub always_include: Vec<String>,

    /// Fall back to running the full suite if any changed file matches this glob (repeatable, requires `--changed-from`).
    #[arg(long, value_name = "GLOB")]
    pub fallback_all_on: Vec<String>,

    /// Re-verify a changed or unvalidated consumer flow in manifest mode.
    #[arg(long)]
    pub verify: bool,

    /// Rerun a failed replay once on the exact same bytes to detect flakiness (exit 7).
    #[arg(long)]
    pub rerun_failed: bool,

    /// Number of additional retry attempts after an initial failure (`--retries 1` matches `--rerun-failed`).
    #[arg(long, value_name = "N")]
    pub retries: Option<u8>,

    /// Override target device / simulator UDID (`--device` > `DEJA_DEVICE` > `config.device`).
    #[arg(long, value_name = "ID")]
    pub device: Option<String>,

    /// Isolated store identifier under `.deja/memory/stores/<id>/`.
    #[arg(long, value_name = "ID")]
    pub store: Option<String>,

    /// Write an additional copy of the redacted run report JSON to this path.
    #[arg(long, value_name = "PATH")]
    pub report: Option<PathBuf>,

    /// Write a redacted JUnit XML report to this path.
    #[arg(long, value_name = "PATH")]
    pub junit: Option<PathBuf>,

    /// Emit a single-line `deja-summary v=1` trailer.
    #[arg(long)]
    pub summary: bool,

    /// Opt in to verified app-state checkpoints (iOS, Android, Web): restore a saved
    /// post-login state instead of replaying a shared clean-launch prefix (also `DEJA_CHECKPOINTS=1`).
    #[arg(long)]
    pub checkpoints: bool,

    /// With `--all`, only goals whose flow has one of these tags (repeatable or comma-separated).
    #[arg(long, value_delimiter = ',', value_name = "TAG")]
    pub include_tags: Vec<String>,

    /// With `--all`, skip goals whose flow has one of these tags (repeatable or comma-separated).
    #[arg(long, value_delimiter = ',', value_name = "TAG")]
    pub exclude_tags: Vec<String>,

    /// Set a flow variable for this run (repeatable). Wins over the config's and the flow's `env`.
    #[arg(short = 'e', long = "env", value_name = "KEY=VAL")]
    pub env: Vec<String>,

    #[command(flatten)]
    pub audit: AuditArgs,

    #[command(flatten)]
    pub net: NetFlags,

    /// Record every step and save an HTML trace viewer, by default in `.deja/reports/traces/`.
    /// Each flow gets its own directory. Needs `=` before DIR, which must be in the workspace.
    #[arg(long, value_name = "DIR", num_args = 0..=1, require_equals = true)]
    pub trace: Option<Option<PathBuf>>,

    /// Hidden trap so `deja run --flow ...` emits a clear exit-2 usage message.
    #[arg(long, hide = true, value_name = "FILE")]
    pub flow: Option<PathBuf>,
}

/// Arguments for `deja test <PATH>`.
#[derive(Debug, Args)]
pub struct TestArgs {
    /// A Maestro flow file, or a suite directory (with an optional `config.yaml`).
    #[arg(value_name = "PATH")]
    pub path: PathBuf,

    /// Workspace config to use instead of the suite's own `config.yaml`.
    #[arg(long, value_name = "FILE")]
    pub config_yaml: Option<PathBuf>,

    /// Only flows with one of these tags (repeatable or comma-separated). Replaces `includeTags`.
    #[arg(long, value_delimiter = ',', value_name = "TAG")]
    pub include_tags: Vec<String>,

    /// Skip flows with one of these tags (repeatable or comma-separated). Replaces `excludeTags`.
    #[arg(long, value_delimiter = ',', value_name = "TAG")]
    pub exclude_tags: Vec<String>,

    /// Set a flow variable (repeatable). Wins over every `env` in config.yaml and the flows.
    #[arg(short = 'e', long = "env", value_name = "KEY=VAL")]
    pub env: Vec<String>,

    /// Run every selected flow once for each row of a CSV or JSON file. The columns are flow variables,
    /// which win over `env` in config.yaml and the flows, but not over `-e`.
    #[arg(long, value_name = "FILE")]
    pub data: Option<PathBuf>,

    /// Run only these rows of `--data`, or of `data` and `matrix` in a flow: a number from 1, or the
    /// row's `name` or `case` (repeatable or comma-separated). Flows without rows are skipped.
    #[arg(long, value_delimiter = ',', value_name = "ROW")]
    pub row: Vec<String>,

    /// Refuse a flow with more rows than this (at most 1000).
    #[arg(long, value_name = "N", default_value_t = deja_flow::DEFAULT_MAX_ROWS as u32, value_parser = clap::value_parser!(u32).range(1..=deja_flow::MAX_ROWS as i64))]
    pub max_rows: u32,

    /// Platform the config must be for. Defaults to the config's `platform`.
    #[arg(long, value_enum, value_name = "PLATFORM")]
    pub platform: Option<Platform>,

    /// App under test. Defaults to the config's `appId`.
    #[arg(long, value_name = "ID")]
    pub app_id: Option<String>,

    /// iOS: drive the app already on the simulator, such as `com.apple.MobileSMS`, and ignore
    /// `buildPath`. Nothing is installed or fingerprinted. This is the default without `buildPath`.
    #[arg(long)]
    pub installed_app: bool,

    /// Target device(s) (repeatable or comma-separated). Flows are spread over all of them.
    #[arg(
        long = "device",
        visible_alias = "devices",
        value_delimiter = ',',
        value_name = "IDS"
    )]
    pub devices: Vec<String>,

    /// Number of the given devices to run on in parallel (default: all of them).
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(1..))]
    pub shards: Option<u32>,

    /// Run only part K of N of the suite, for splitting it over CI jobs (for example `1/2`).
    #[arg(long, value_name = "K/N")]
    pub shard: Option<String>,

    /// Keep going after a flow fails, whatever config.yaml says.
    #[arg(long, conflicts_with = "fail_fast")]
    pub continue_on_failure: bool,

    /// Start no more flows after one fails, whatever config.yaml says.
    #[arg(long)]
    pub fail_fast: bool,

    /// Rerun a failed flow once to detect flakiness (exit 7).
    #[arg(long)]
    pub rerun_failed: bool,

    /// Number of retries after a failure (`--retries 1` matches `--rerun-failed`).
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u8).range(0..=10))]
    pub retries: Option<u8>,

    /// Retry a failed flow only if it has passed before on this target, by default once. A flow that
    /// never passed fails at once. `--retries` sets the most retries.
    #[arg(long)]
    pub smart_retry: bool,

    /// Which flows start first, by their recorded runs. `--shard` picks its flows before this.
    #[arg(long, value_enum, value_name = "ORDER", default_value_t = TestOrder::Default)]
    pub order: TestOrder,

    /// Flows whose failures do not fail the suite: a file with one flow path per line (`#` starts a
    /// comment) or a JSON array. Adds to `quarantine` in deja.config.json.
    #[arg(long, value_name = "PATH")]
    pub quarantine: Option<PathBuf>,

    /// Restore verified app-state checkpoints instead of replaying a shared clean-launch prefix.
    #[arg(long, conflicts_with = "no_checkpoints")]
    pub checkpoints: bool,

    /// Replay every flow in full, even with `DEJA_CHECKPOINTS=1`.
    #[arg(long)]
    pub no_checkpoints: bool,

    /// Limit for one attempt at a flow.
    #[arg(long, value_name = "SECONDS", value_parser = clap::value_parser!(u64).range(1..=86_400))]
    pub timeout: Option<u64>,

    /// How long a step waits for its element when the flow sets no timeout.
    #[arg(long, value_name = "SECONDS", value_parser = clap::value_parser!(u64).range(1..=86_400))]
    pub step_timeout: Option<u64>,

    /// Write a redacted JUnit XML report to this path.
    #[arg(long, value_name = "PATH")]
    pub junit: Option<PathBuf>,

    /// Write a copy of the redacted JSON report to this path.
    #[arg(long, value_name = "PATH")]
    pub report: Option<PathBuf>,

    /// Write a redacted Markdown summary to this path (for example `$GITHUB_STEP_SUMMARY`).
    #[arg(long, value_name = "PATH")]
    pub markdown_summary: Option<PathBuf>,

    /// Write a self-contained HTML report to this path: all flows with steps, errors and the
    /// screenshots of failures. It works offline, for example as a CI artifact.
    #[arg(long, value_name = "PATH")]
    pub html_report: Option<PathBuf>,

    #[command(flatten)]
    pub audit: AuditArgs,

    #[command(flatten)]
    pub net: NetFlags,

    /// Record every step and save an HTML trace viewer, by default in `.deja/reports/traces/`.
    /// Each flow gets its own directory. Needs `=` before DIR, which must be in the workspace.
    #[arg(long, value_name = "DIR", num_args = 0..=1, require_equals = true)]
    pub trace: Option<Option<PathBuf>>,

    /// Try to repair a flow that fails because an element or a navigation target moved. A repaired flow
    /// counts as passed and is reported as `repaired`. Files stay as they are without `--apply-heal`.
    #[arg(long)]
    pub heal: bool,

    /// Write the repairs that `--heal` verified to the flow files.
    #[arg(long, requires = "heal")]
    pub apply_heal: bool,

    #[command(flatten)]
    pub watch: WatchArgs,
}

/// Which flows of a suite start first.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum TestOrder {
    /// The order of the suite.
    #[default]
    Default,
    /// Shortest median duration first, flows that never passed last.
    FastestFirst,
    /// Most flaky runs among the last 20 first.
    FlakyFirst,
    /// Flows whose last run failed first, then those whose last run was flaky.
    FailedFirst,
}

/// Watch options of `deja test`.
#[derive(Debug, Clone, Args)]
pub struct WatchArgs {
    /// Keep running: wait for changes of the flows and the files they use, and run the affected flows
    /// again. Ctrl-C ends it with the exit code of the last finished run.
    #[arg(long)]
    pub watch: bool,

    /// Also watch this file or directory (repeatable). A change there runs all selected flows.
    #[arg(long, value_name = "PATH", requires = "watch")]
    pub watch_path: Vec<PathBuf>,

    /// How long files must stay unchanged before the next run starts.
    #[arg(long, value_name = "MS", requires = "watch", default_value_t = DEFAULT_WATCH_DEBOUNCE_MS, value_parser = clap::value_parser!(u64).range(0..=60_000))]
    pub watch_debounce_ms: u64,

    /// Stop after this many runs. For tests.
    #[arg(long, hide = true, value_name = "N", requires = "watch", value_parser = clap::value_parser!(u32).range(1..))]
    pub watch_max_runs: Option<u32>,
}

/// Default of `--watch-debounce-ms`.
pub const DEFAULT_WATCH_DEBOUNCE_MS: u64 = 300;

impl Default for WatchArgs {
    fn default() -> Self {
        Self {
            watch: false,
            watch_path: Vec::new(),
            watch_debounce_ms: DEFAULT_WATCH_DEBOUNCE_MS,
            watch_max_runs: None,
        }
    }
}

/// Arguments for `deja heal <flow-or-goal>`.
#[derive(Debug, Args)]
pub struct HealArgs {
    /// A flow file, or the goal of a remembered flow.
    #[arg(num_args = 1.., required = true, value_name = "FLOW_OR_GOAL")]
    pub target: Vec<String>,

    /// Verify this YAML as the new contents of the flow, instead of searching for a repair.
    #[arg(long, value_name = "FILE")]
    pub candidate: Option<PathBuf>,

    /// Write the verified repair. Without this, only show it.
    #[arg(long)]
    pub apply: bool,

    /// Most steps that a repair may change.
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(1..=50), default_value_t = 6)]
    pub max_changed_steps: u32,

    /// Read the text of a screenshot when the accessibility tree says nothing. Only on macOS, on this Mac.
    #[arg(long, conflicts_with = "candidate")]
    pub ocr_fallback: bool,

    /// Override the target device (`--device` > `DEJA_DEVICE` > `config.device`).
    #[arg(long, value_name = "ID")]
    pub device: Option<String>,

    /// Set a flow variable (repeatable). The repair is then not recorded in the store.
    #[arg(short = 'e', long = "env", value_name = "KEY=VAL")]
    pub env: Vec<String>,
}

/// Arguments for `deja fix [<failure>]`.
#[derive(Debug, Args)]
pub struct FixArgs {
    /// A directory in `.deja/reports/failures/`, or a trace file in one. Defaults to the latest failure.
    #[arg(value_name = "FAILURE")]
    pub failure: Option<PathBuf>,
}

/// Arguments for `deja verify`.
#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct VerifyArgs {
    #[command(subcommand)]
    pub command: Option<VerifyCommand>,

    /// Required goals (plain lines, JSON array, or `deja.walks.json`).
    #[arg(long, value_name = "FILE", conflicts_with = "all")]
    pub goals: Option<PathBuf>,

    /// Every goal of the configured manifest. This is the default without `--goals`.
    #[arg(long)]
    pub all: bool,

    /// Where to write the receipt, inside the workspace.
    #[arg(
        long,
        value_name = "FILE",
        default_value = ".deja/receipts/latest.json"
    )]
    pub out: PathBuf,

    /// Also write the receipt as Markdown (for example to `$GITHUB_STEP_SUMMARY`).
    #[arg(long, value_name = "FILE")]
    pub markdown: Option<PathBuf>,

    /// Check this receipt against the flows and the manifest on disk. Runs nothing.
    #[arg(long, value_name = "RECEIPT", conflicts_with_all = ["out", "markdown", "device", "installed_app", "sign_key"])]
    pub check: Option<PathBuf>,

    /// Sign the receipt with this Ed25519 private key, made with `deja verify keygen`. Only you may be
    /// able to read the file (`0600`). Default: the path in `DEJA_VERIFY_SIGNING_KEY`, if set.
    #[arg(long, value_name = "FILE")]
    pub sign_key: Option<PathBuf>,

    /// With `--check`: the receipt must be signed by the key that belongs to this public key.
    #[arg(long, value_name = "FILE", requires = "check")]
    pub verify_key: Option<PathBuf>,

    /// With `--check`: refuse a receipt whose signature is missing or was not verified. A signature can
    /// only be verified with `--verify-key`, which implies this.
    #[arg(long, requires = "check")]
    pub require_signed: bool,

    /// Override the target device (`--device` > `DEJA_DEVICE` > `config.device`).
    #[arg(long, value_name = "ID")]
    pub device: Option<String>,

    /// Always refused: an app without a build has nothing to verify.
    #[arg(long, hide = true)]
    pub installed_app: bool,
}

/// Subcommands under `deja verify`.
#[derive(Debug, Subcommand)]
pub enum VerifyCommand {
    /// Create an Ed25519 key pair for signing receipts.
    Keygen(VerifyKeygenArgs),
}

/// Arguments for `deja verify keygen`.
#[derive(Debug, Args)]
pub struct VerifyKeygenArgs {
    /// A directory (an existing one, or with a `/` at the end) for `deja-verify.pem` and
    /// `deja-verify.pub.pem`, or else a prefix: `keys/ci` writes `keys/ci.pem` and `keys/ci.pub.pem`.
    #[arg(long, value_name = "DIR_OR_PREFIX")]
    pub out: PathBuf,

    /// Replace keys that are already there. Receipts signed with the old key then need its public key.
    #[arg(long)]
    pub force: bool,
}

/// Platform names accepted on the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Platform {
    Ios,
    Android,
    Web,
}

impl Platform {
    /// The name used in `deja.config.json`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ios => "ios",
            Self::Android => "android",
            Self::Web => "web",
        }
    }
}

/// Arguments for `deja runner <subcommand>`.
#[derive(Debug, Args)]
pub struct RunnerArgs {
    #[command(subcommand)]
    pub command: RunnerCommand,
}

/// Subcommands under `deja runner`.
#[derive(Debug, Subcommand)]
pub enum RunnerCommand {
    /// Print the key of the runner build for this Xcode, without building anything.
    CacheKey(RunnerCacheKeyArgs),

    /// Build the runner now if this Xcode's build is not cached yet.
    Warmup(RunnerWarmupArgs),
}

/// Platforms a device runner is built for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum RunnerPlatform {
    Ios,
    Android,
}

/// Arguments for `deja runner cache-key`.
#[derive(Debug, Args)]
pub struct RunnerCacheKeyArgs {
    #[arg(long, value_enum, default_value = "ios")]
    pub platform: RunnerPlatform,
}

/// Arguments for `deja runner warmup`.
#[derive(Debug, Args)]
pub struct RunnerWarmupArgs {
    #[arg(long, value_enum, default_value = "ios")]
    pub platform: RunnerPlatform,

    /// Also check that this simulator exists. It is never booted; the build fits every simulator.
    #[arg(long, value_name = "UDID")]
    pub device: Option<String>,
}

/// Arguments for `deja remember <goal>... --flow <candidate.yaml>`.
#[derive(Debug, Args)]
pub struct RememberArgs {
    /// Goal to remember (use `--` before goals starting with `-`).
    #[arg(required = true, num_args = 1.., value_name = "GOAL")]
    pub goal: Vec<String>,

    /// Candidate `maestro/v1` YAML flow to verify and remember.
    #[arg(long, value_name = "FILE")]
    pub flow: Option<PathBuf>,

    /// Accept reviewed assertion changes in manifest mode.
    #[arg(long)]
    pub accept_assertion_change: bool,

    /// Override target device / simulator UDID (`--device` > `DEJA_DEVICE` > `config.device`).
    #[arg(long, value_name = "ID")]
    pub device: Option<String>,

    /// Isolated store identifier under `.deja/memory/stores/<id>/`.
    #[arg(long, value_name = "ID")]
    pub store: Option<String>,

    /// Write an additional copy of the redacted run report JSON to this path.
    #[arg(long, value_name = "PATH")]
    pub report: Option<PathBuf>,

    /// Write a redacted JUnit XML report to this path.
    #[arg(long, value_name = "PATH")]
    pub junit: Option<PathBuf>,

    /// Emit a single-line `deja-summary v=1` trailer.
    #[arg(long)]
    pub summary: bool,

    /// Hidden trap so `deja remember --verify` emits a clear exit-2 usage message.
    #[arg(long, hide = true)]
    pub verify: bool,
}

/// Arguments for `deja list`.
#[derive(Debug, Args)]
pub struct ListArgs {
    /// Isolated store identifier under `.deja/memory/stores/<id>/`.
    #[arg(long, value_name = "ID")]
    pub store: Option<String>,
}

/// Arguments for `deja stats`.
#[derive(Debug, Args)]
pub struct StatsArgs {
    /// Only this goal.
    #[arg(long, value_name = "NAME")]
    pub goal: Option<String>,

    /// Only runs from the last N days.
    #[arg(long, value_name = "N", default_value_t = 30, value_parser = clap::value_parser!(u32).range(1..=36_500))]
    pub days: u32,

    /// Number of failing steps to show.
    #[arg(long, value_name = "N", default_value_t = 10, value_parser = clap::value_parser!(u32).range(1..))]
    pub limit: u32,

    /// Store id(s) to read (repeatable, to combine device shards).
    #[arg(long = "store", value_name = "ID")]
    pub stores: Vec<String>,

    /// Exit 10 if the latest passed run of a goal took longer than this.
    #[arg(long, value_name = "MS")]
    pub budget_ms: Option<u64>,

    /// Exit 10 if the latest passed run of a goal took this many percent longer than the p95 of the
    /// passed runs before it.
    #[arg(long, value_name = "PCT", value_parser = parse_percent)]
    pub budget_regression_pct: Option<f64>,

    /// Exit 10 if a goal got slower: more than `--budget-regression-pct`, or `defaultMaxRegressionPct`,
    /// or 25 percent. Also checks the `budgets` of deja.config.json, which win for their goals.
    #[arg(long)]
    pub regressions: bool,
}

/// Arguments for `deja bench`.
#[derive(Debug, Args)]
pub struct BenchArgs {
    /// With `--json`: write the JSON report to this file, and print the table.
    #[arg(value_name = "FILE", conflicts_with = "out")]
    pub json_file: Option<PathBuf>,

    /// Write the JSON report to this file.
    #[arg(long, value_name = "FILE")]
    pub out: Option<PathBuf>,

    /// Write the Markdown table to this file.
    #[arg(long, value_name = "FILE")]
    pub markdown: Option<PathBuf>,

    /// Samples of each microbenchmark (default: up to 200, for at most about half a second).
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(1..=100_000))]
    pub iterations: Option<u32>,

    /// Compare with this JSON report of `deja bench`, and exit 10 if a benchmark got too slow.
    #[arg(long, value_name = "FILE")]
    pub baseline: Option<PathBuf>,

    /// How many percent slower than the baseline a benchmark may be (median and fastest sample).
    #[arg(long, value_name = "PCT", default_value_t = 25.0, value_parser = parse_percent, requires = "baseline")]
    pub max_regression_pct: f64,

    /// Ignore a slowdown of this many milliseconds or less.
    #[arg(long, value_name = "MS", default_value_t = 0.25, value_parser = parse_milliseconds, requires = "baseline")]
    pub min_delta_ms: f64,

    /// Also time `deja run` for remembered goals, on the platform and device of `deja.config.json`.
    #[arg(long)]
    pub live: bool,

    /// Only this remembered goal (repeatable; default: all of this app).
    #[arg(long = "goal", value_name = "NAME", requires = "live")]
    pub goals: Vec<String>,

    /// Timed runs of each goal, after one warm-up run.
    #[arg(long, value_name = "N", default_value_t = 3, value_parser = clap::value_parser!(u32).range(1..=1000), requires = "live")]
    pub live_iterations: u32,

    /// Show recorded timings of flows with the same names next to the live ones.
    #[arg(long, value_name = "FILE", requires = "live")]
    pub live_reference: Option<PathBuf>,
}

/// Arguments for `deja serve`.
#[derive(Args)]
pub struct ServeArgs {
    /// Address to listen on; port `0` picks a free one. Anything but loopback needs a token.
    #[arg(long, value_name = "IP:PORT", default_value = "127.0.0.1:7788", value_parser = parse_bind)]
    pub bind: SocketAddr,

    /// Open the dashboard in the default browser.
    #[arg(long)]
    pub open: bool,

    /// Require `Authorization: Bearer <SECRET>` on `/api/*`. Other users of this computer can see
    /// arguments, so prefer the variable `DEJA_SERVE_TOKEN`.
    #[arg(long, value_name = "SECRET")]
    pub token: Option<String>,
}

impl std::fmt::Debug for ServeArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServeArgs")
            .field("bind", &self.bind)
            .field("open", &self.open)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// An IP address with a port. Of names, only `localhost` is known, since a lookup could lead anywhere.
fn parse_bind(raw: &str) -> Result<SocketAddr, String> {
    let address = match raw.strip_prefix("localhost:") {
        Some(port) => format!("127.0.0.1:{port}"),
        None => raw.to_string(),
    };
    address
        .parse()
        .map_err(|_| "expected an IP address and a port, such as 127.0.0.1:7788".to_string())
}

/// Arguments for `deja graph <command>`.
#[derive(Debug, Args)]
pub struct GraphArgs {
    #[command(subcommand)]
    pub command: GraphCommand,
}

/// `deja graph` subcommands.
#[derive(Debug, Subcommand)]
pub enum GraphCommand {
    /// Print the known screens and the actions between them.
    Show {
        /// `summary` is short plain text for people and agents.
        #[arg(long, value_enum, default_value_t = GraphFormat::Summary)]
        format: GraphFormat,

        #[command(flatten)]
        target: GraphTargetArgs,
    },

    /// Print the fewest actions from one screen to another.
    Path {
        /// Fingerprint, title, or part of a title or element; `launch` starts at the app launch.
        #[arg(value_name = "FROM")]
        from: String,

        /// Fingerprint, title, or part of a title or element.
        #[arg(value_name = "TO")]
        to: String,

        #[command(flatten)]
        target: GraphTargetArgs,
    },

    /// Compare what two builds showed: new and missing screens, new and broken actions.
    Diff {
        /// Build fingerprint to compare from, or the start of one.
        #[arg(long, value_name = "FINGERPRINT")]
        from_build: String,

        /// Build fingerprint to compare to, or the start of one.
        #[arg(long, value_name = "FINGERPRINT")]
        to_build: String,

        #[command(flatten)]
        target: GraphTargetArgs,
    },

    /// Delete the recorded graph of an app on one platform.
    Clear {
        #[command(flatten)]
        target: GraphTargetArgs,
    },
}

/// Which graph a `deja graph` command uses.
#[derive(Debug, Args)]
pub struct GraphTargetArgs {
    /// App to use instead of the configured one.
    #[arg(long, value_name = "ID")]
    pub app_id: Option<String>,

    /// Platform to use instead of the configured one (`ios`, `android`, or `web`).
    #[arg(long, value_name = "PLATFORM")]
    pub platform: Option<String>,

    /// Isolated store identifier under `.deja/memory/stores/<id>/`.
    #[arg(long, value_name = "ID")]
    pub store: Option<String>,
}

/// Output of `deja graph show`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum GraphFormat {
    Summary,
    Json,
    Mermaid,
}

/// Arguments for `deja explore <goal>`.
#[derive(Debug, Args)]
pub struct ExploreArgs {
    /// Goal to reach (use `--` before goals starting with `-`).
    #[arg(required = true, num_args = 1.., value_name = "GOAL")]
    pub goal: Vec<String>,

    /// Most actions to take before giving up.
    #[arg(long, value_name = "N", default_value_t = 15, value_parser = clap::value_parser!(u32).range(1..=500))]
    pub max_steps: u32,

    /// Write the verified flow to this new `.yaml` file inside the workspace.
    #[arg(long, value_name = "FILE")]
    pub out: Option<PathBuf>,

    /// Remember the verified flow, like `deja remember` (needs `--out` with a manifest).
    #[arg(long)]
    pub remember: bool,

    /// Never ask a model, even if `DEJA_MODEL_BASE_URL` is set.
    #[arg(long)]
    pub deterministic: bool,

    /// Read the text of a screenshot when the accessibility tree says nothing. Only on macOS, on this Mac.
    #[arg(long)]
    pub ocr_fallback: bool,

    /// Override target device / simulator UDID (`--device` > `DEJA_DEVICE` > `config.device`).
    #[arg(long, value_name = "ID")]
    pub device: Option<String>,

    /// Isolated store identifier under `.deja/memory/stores/<id>/`.
    #[arg(long, value_name = "ID")]
    pub store: Option<String>,
}

/// Arguments for `deja inspect <target>`.
#[derive(Debug, Args)]
pub struct InspectArgs {
    /// Path to a saved JSON report file OR a goal name stored in SQLite.
    #[arg(value_name = "TARGET")]
    pub target: String,

    /// Always resolve TARGET as a goal name stored in SQLite (even if it looks like a path or exists on disk).
    #[arg(long)]
    pub goal: bool,

    /// Isolated store identifier under `.deja/memory/stores/<id>/`.
    #[arg(long, value_name = "ID")]
    pub store: Option<String>,

    /// Emit a single-line `deja-summary v=1` trailer when inspecting a run report.
    #[arg(long)]
    pub summary: bool,
}

/// Arguments for `deja report`.
#[derive(Debug, Args)]
pub struct ReportArgs {
    /// A JSON report of `deja test` or `deja run`, or a directory with a `batch-latest.json` or
    /// `latest.json`, such as `.deja/reports`.
    #[arg(value_name = "INPUT")]
    pub input: PathBuf,

    /// HTML file to write.
    #[arg(long, value_name = "FILE")]
    pub out: PathBuf,

    /// Heading of the report.
    #[arg(long, value_name = "TITLE")]
    pub title: Option<String>,
}

/// Arguments for `deja trace <subcommand>`.
#[derive(Debug, Args)]
pub struct TraceArgs {
    #[command(subcommand)]
    pub command: TraceCommand,
}

#[derive(Debug, Subcommand)]
pub enum TraceCommand {
    /// Write a self-contained HTML viewer that works offline.
    Build(TraceBuildArgs),

    /// Print the duration, the slowest steps and the failing step.
    Inspect(TraceInspectArgs),
}

#[derive(Debug, Args)]
pub struct TraceBuildArgs {
    /// A `trace.json`, a directory in `.deja/reports/traces/` or `.deja/reports/failures/`, or a JSON
    /// run report.
    #[arg(value_name = "INPUT")]
    pub input: PathBuf,

    /// HTML file to write (default: next to the input).
    #[arg(long, value_name = "FILE")]
    pub out: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct TraceInspectArgs {
    /// Anything that `deja trace build` accepts.
    #[arg(value_name = "INPUT")]
    pub input: PathBuf,
}

/// Arguments for `deja manifest <subcommand>`.
#[derive(Debug, Args)]
pub struct ManifestArgs {
    #[command(subcommand)]
    pub command: ManifestCommand,
}

#[derive(Debug, Subcommand)]
pub enum ManifestCommand {
    /// Check that consumer flow files on disk match `deja.walks.json` without a device or store.
    Check(ManifestCheckArgs),
}

#[derive(Debug, Args)]
pub struct ManifestCheckArgs {
    /// Also list `.yaml`/`.yml` files under `flowsDir` and manifest flow folders not referenced by any entry.
    #[arg(long)]
    pub untracked: bool,
}

/// Arguments for `deja gate`.
#[derive(Debug, Args)]
pub struct GateArgs {
    /// Required goals file (plain lines, JSON array, or `deja.walks.json`).
    #[arg(long, required = true, value_name = "FILE")]
    pub goals: PathBuf,

    /// Build file or `.app` directory to fingerprint (defaults to `config.buildPath`).
    #[arg(long, value_name = "PATH")]
    pub build: Option<PathBuf>,

    /// Opaque release label recorded in evidence (for example a git commit SHA).
    #[arg(long, value_name = "TEXT")]
    pub label: Option<String>,

    /// Evidence JSON output path (defaults to `.deja/gate/evidence.json`).
    #[arg(long, visible_alias = "out", value_name = "FILE")]
    pub evidence: Option<PathBuf>,

    /// Store id(s) to evaluate (repeatable for multi-device shard gates).
    #[arg(long = "store", value_name = "ID")]
    pub stores: Vec<String>,

    /// Optional runtime isolation filter (for example `ios-27.2`).
    #[arg(long, value_name = "VERSION")]
    pub runtime: Option<String>,

    /// Close the gate if the passed run of a goal on this build took longer than this.
    #[arg(long, value_name = "MS")]
    pub budget_ms: Option<u64>,

    /// Close the gate if the passed run of a goal on this build took this many percent longer than the
    /// p95 of the passed runs before it.
    #[arg(long, value_name = "PCT", value_parser = parse_percent)]
    pub max_regression_pct: Option<f64>,

    /// Also enforce the `budgets` and `defaultMaxRegressionPct` of deja.config.json. The other two
    /// budget options do this too.
    #[arg(long)]
    pub enforce_budgets: bool,
}

/// Arguments for `deja doctor`.
#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Optional target device / simulator UDID to verify (read-only, never boots).
    #[arg(long, value_name = "ID")]
    pub device: Option<String>,
}

/// Arguments for `deja migrate`.
#[derive(Debug, Args)]
pub struct MigrateArgs {
    /// Preview migration actions without writing SQLite.
    #[arg(long)]
    pub dry_run: bool,

    /// Isolated store identifier under `.deja/memory/stores/<id>/`.
    #[arg(long, value_name = "ID")]
    pub store: Option<String>,
}

/// Arguments for `deja engine <subcommand>`.
#[derive(Debug, Args)]
pub struct EngineArgs {
    #[command(subcommand)]
    pub command: EngineCommand,
}

#[derive(Debug, Subcommand)]
pub enum EngineCommand {
    /// Retired Maestro installer subcommand (exits 2 with native-runner notice).
    Install,
}

/// Arguments for `deja mcp`.
#[derive(Debug, Args)]
pub struct McpArgs {
    /// Isolated store identifier under `.deja/memory/stores/<id>/`.
    #[arg(long, value_name = "ID")]
    pub store: Option<String>,

    /// Override target device / simulator UDID (`--device` > `DEJA_DEVICE` > `config.device`).
    #[arg(long, value_name = "ID")]
    pub device: Option<String>,
}

/// Arguments for `deja daemon <subcommand>`.
#[derive(Debug, Args)]
pub struct DaemonArgs {
    #[command(subcommand)]
    pub command: DaemonCommand,
}

/// Subcommands under `deja daemon`.
#[derive(Debug, Subcommand)]
pub enum DaemonCommand {
    /// Start the persistent warm driver daemon (idempotent if already running).
    Start(DaemonStartArgs),

    /// Inspect daemon liveness, idle TTL, and warm pooled sessions.
    Status,

    /// Gracefully stop the warm driver daemon and shut down all pooled drivers.
    Stop,
}

/// Arguments for `deja daemon start`.
#[derive(Debug, Args)]
pub struct DaemonStartArgs {
    /// Run the daemon in the foreground until SIGINT, SIGTERM, `deja daemon stop`, or idle TTL.
    #[arg(long)]
    pub foreground: bool,

    /// Shut down automatically after this many idle seconds with zero active leases.
    #[arg(long, value_name = "SECS", default_value_t = crate::daemon::DEFAULT_IDLE_TIMEOUT_SECS)]
    pub idle_timeout: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn clap_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn grouped_help_has_every_visible_command_exactly_once() {
        let mut command = Cli::command();
        let mut visible: Vec<String> = command
            .get_subcommands()
            .filter(|sub| !sub.is_hide_set())
            .map(|sub| sub.get_name().to_string())
            .collect();
        visible.sort();
        assert!(!visible.contains(&"engine".to_string()));

        for help in [command.render_help(), command.render_long_help()] {
            let help = help.to_string();
            let (map, options) = help.split_once("\nOptions:\n").unwrap();
            let mut listed: Vec<&str> = map
                .lines()
                .filter_map(|line| line.strip_prefix("  ")?.split_whitespace().next())
                .collect();
            listed.sort_unstable();
            assert_eq!(listed, visible, "update HELP_TEMPLATE");
            for option in ["--config", "--json", "--no-daemon", "--help", "--version"] {
                assert!(options.contains(option), "{option}");
            }
        }
    }

    #[test]
    fn run_parses_dash_goal_after_double_dash() {
        let cli = Cli::try_parse_from(["deja", "run", "--", "-dash-goal"]).unwrap();
        match cli.command {
            Some(Commands::Run(args)) => assert_eq!(args.goal, vec!["-dash-goal"]),
            other => panic!("expected Run, got {other:?}"),
        }
    }

    #[test]
    fn run_parses_batch_flags_and_devices_delimiter() {
        let cli = Cli::try_parse_from([
            "deja",
            "run",
            "--goals",
            "goals.txt",
            "--devices",
            "sim-1,sim-2",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Run(args)) => {
                assert!(args.goal.is_empty());
                assert_eq!(args.goals, Some(PathBuf::from("goals.txt")));
                assert!(!args.all);
                assert_eq!(args.devices, vec!["sim-1", "sim-2"]);
            }
            other => panic!("expected Run, got {other:?}"),
        }

        let cli_all = Cli::try_parse_from(["deja", "run", "--all"]).unwrap();
        match cli_all.command {
            Some(Commands::Run(args)) => {
                assert!(args.goal.is_empty());
                assert!(args.goals.is_none());
                assert!(args.all);
                assert!(args.devices.is_empty());
            }
            other => panic!("expected Run, got {other:?}"),
        }

        // Empty `--devices ""` and `"d1,,d2"` preserve empty tokens for fail-closed validation.
        let cli_empty_dev = Cli::try_parse_from(["deja", "run", "--all", "--devices", ""]).unwrap();
        match cli_empty_dev.command {
            Some(Commands::Run(args)) => assert_eq!(args.devices, vec![""]),
            other => panic!("expected Run, got {other:?}"),
        }

        let cli_gap_dev =
            Cli::try_parse_from(["deja", "run", "--all", "--devices", "d1,,d2"]).unwrap();
        match cli_gap_dev.command {
            Some(Commands::Run(args)) => assert_eq!(args.devices, vec!["d1", "", "d2"]),
            other => panic!("expected Run, got {other:?}"),
        }

        let cli_changed = Cli::try_parse_from([
            "deja",
            "run",
            "--all",
            "--changed-from",
            "origin/main",
            "--always-include",
            "login",
            "--always-include",
            "flows/smoke/**",
            "--fallback-all-on",
            "Package.swift",
            "--fallback-all-on",
            "ci/**",
        ])
        .unwrap();
        match cli_changed.command {
            Some(Commands::Run(args)) => {
                assert_eq!(args.changed_from.as_deref(), Some("origin/main"));
                assert_eq!(args.always_include, vec!["login", "flows/smoke/**"]);
                assert_eq!(args.fallback_all_on, vec!["Package.swift", "ci/**"]);
            }
            other => panic!("expected Run, got {other:?}"),
        }

        // `--changed-from=--exec=evil` parses into `changed_from` so early flag hygiene rejects it cleanly (exit 2).
        let cli_inject =
            Cli::try_parse_from(["deja", "run", "--all", "--changed-from=--exec=evil"]).unwrap();
        match cli_inject.command {
            Some(Commands::Run(args)) => {
                assert_eq!(args.changed_from.as_deref(), Some("--exec=evil"));
            }
            other => panic!("expected Run, got {other:?}"),
        }
    }

    #[test]
    fn test_parses_repeated_and_comma_separated_lists() {
        let parse = |extra: &[&str]| {
            let args = ["deja", "test", "ios/.maestro"].iter().chain(extra);
            Cli::try_parse_from(args).map(|cli| match cli.command {
                Some(Commands::Test(args)) => args,
                other => panic!("expected Test, got {other:?}"),
            })
        };
        let args = parse(&[
            "--include-tags",
            "core,smoke",
            "--include-tags",
            "new",
            "-e",
            "A=1,2",
            "--env",
            "B=x",
            "--device",
            "d1",
            "--devices",
            "d2,d3",
            "--platform",
            "ios",
        ])
        .unwrap();
        assert_eq!(args.path, PathBuf::from("ios/.maestro"));
        assert_eq!(args.include_tags, ["core", "smoke", "new"]);
        assert_eq!(args.env, ["A=1,2", "B=x"]);
        assert_eq!(args.devices, ["d1", "d2", "d3"]);
        assert_eq!(args.platform.map(Platform::as_str), Some("ios"));

        for bad in [
            &["--shards", "0"][..],
            &["--retries", "11"],
            &["--timeout", "0"],
            &["--fail-fast", "--continue-on-failure"],
            &["--checkpoints", "--no-checkpoints"],
            &["--platform", "windows"],
            &["--record-net", "a.json", "--replay-net", "a.json"],
            &["--https"],
            &["--auto-proxy"],
            &["--offline", "--trust-ca"],
            &["--offline", "--ca-dir", "ca"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        assert!(Cli::try_parse_from(["deja", "test"]).is_err());
        assert!(!args.net.is_active());
        let faults = parse(&["--net-fault", "*:/a=503", "--net-fault", "*=offline"]).unwrap();
        assert_eq!(faults.net.net_fault, ["*:/a=503", "*=offline"]);
        assert!(faults.net.is_active());
        let https = ["--record-net", "a.json", "--https", "--trust-ca"];
        let https = parse(&[&https[..], &["--ca-dir", "ca", "--auto-proxy"]].concat()).unwrap();
        assert!(https.net.https && https.net.trust_ca && https.net.auto_proxy);
    }

    #[test]
    fn net_and_checkpoints_subcommands_parse() {
        for good in [
            &["net", "proxy", "--record", "a.json"][..],
            &["net", "proxy", "--replay", "a.json", "--fault", "*=503"],
            &["net", "proxy", "--offline", "--port", "8080"],
            &["net", "inspect", "a.json", "--json"],
            &["net", "proxy", "--offline", "--https", "--ca-dir", "ca"],
            &["net", "ca", "init", "--ca-dir", "ca"],
            &["net", "ca", "--ca-dir", "ca", "info", "--json"],
            &["net", "ca", "trust", "--ios-udid", "x"],
            &["checkpoints", "list", "--json"],
            &["checkpoints", "prune", "--all"],
            &["checkpoints", "prune", "--max-age-days", "3"],
        ] {
            let args = ["deja"].iter().chain(good);
            assert!(Cli::try_parse_from(args).is_ok(), "{good:?}");
        }
        for bad in [
            &["net", "proxy"][..],
            &["net", "proxy", "--port", "8080"],
            &["net", "proxy", "--https"],
            &["net", "ca", "trust"],
            &[
                "net",
                "ca",
                "trust",
                "--ios-udid",
                "x",
                "--android-serial",
                "y",
            ],
            &["net", "proxy", "--record", "a.json", "--replay", "a.json"],
            &["checkpoints", "prune", "--all", "--max-age-days", "3"],
        ] {
            let args = ["deja"].iter().chain(bad);
            assert!(Cli::try_parse_from(args).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn trace_takes_its_directory_only_with_an_equals_sign() {
        let parse = |argv: &[&str]| match Cli::try_parse_from(argv).unwrap().command {
            Some(Commands::Run(args)) => (args.goal, args.trace),
            other => panic!("expected Run, got {other:?}"),
        };
        let goal = vec!["checkout".to_string()];
        assert_eq!(parse(&["deja", "run", "checkout"]), (goal.clone(), None));
        assert_eq!(
            parse(&["deja", "run", "--trace", "checkout"]),
            (goal.clone(), Some(None))
        );
        assert_eq!(
            parse(&["deja", "run", "--trace=out", "checkout"]),
            (goal, Some(Some(PathBuf::from("out"))))
        );
    }

    #[test]
    fn gate_parses_repeatable_store_and_out_alias() {
        let cli = Cli::try_parse_from([
            "deja",
            "gate",
            "--goals",
            "goals.txt",
            "--store",
            "sim-a",
            "--store",
            "sim-b",
            "--out",
            "out/gate.json",
            "--runtime",
            "ios-27.2",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Gate(args)) => {
                assert_eq!(args.stores, vec!["sim-a", "sim-b"]);
                assert_eq!(args.evidence, Some(PathBuf::from("out/gate.json")));
                assert_eq!(args.runtime.as_deref(), Some("ios-27.2"));
            }
            other => panic!("expected Gate, got {other:?}"),
        }
    }

    #[test]
    fn daemon_subcommands_and_global_no_daemon_parse() {
        let start = Cli::try_parse_from([
            "deja",
            "daemon",
            "start",
            "--foreground",
            "--idle-timeout",
            "45",
        ])
        .unwrap();
        match start.command {
            Some(Commands::Daemon(DaemonArgs {
                command: DaemonCommand::Start(args),
            })) => {
                assert!(args.foreground);
                assert_eq!(args.idle_timeout, 45);
            }
            other => panic!("expected Daemon::Start, got {other:?}"),
        }

        let status = Cli::try_parse_from(["deja", "daemon", "status", "--json"]).unwrap();
        assert!(status.json);
        assert!(matches!(
            status.command,
            Some(Commands::Daemon(DaemonArgs {
                command: DaemonCommand::Status
            }))
        ));

        let stop = Cli::try_parse_from(["deja", "daemon", "stop"]).unwrap();
        assert!(matches!(
            stop.command,
            Some(Commands::Daemon(DaemonArgs {
                command: DaemonCommand::Stop
            }))
        ));

        let bypass = Cli::try_parse_from(["deja", "--no-daemon", "run", "checkout"]).unwrap();
        assert!(bypass.no_daemon);
        assert!(matches!(bypass.command, Some(Commands::Run(_))));
    }
}
