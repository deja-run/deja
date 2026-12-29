//! Capability-scoped `deja.config.json` loading, validation, and legacy migration checks.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use deja_core::{FlowClosure, StaleBuildPolicy, normalize_goal, validate_forbidden_values};
use deja_driver_android::validate_serial;
use deja_driver_ios::{IosDriverError, validate_udid};
use deja_driver_remote::{DEFAULT_REQUEST_TIMEOUT, RedactedToken, validate_remote_url};
use deja_driver_web::{ScreenSize, WebViewport, validate_http_url};
use deja_store::{check_flows_dir, check_manifest_path};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::commands::audit::AuditSettings;
use crate::commands::budgets::{BudgetPolicy, Budgets};
use crate::commands::manifest::has_unsafe_control_or_bidi_char;
use crate::commands::net::NetSession;
use crate::commands::quarantine::quarantine_key;
use crate::fs_safe::{lexical_normalize, read_to_string_nofollow_bounded};
use crate::glob::compile_glob;
use crate::net_proxy::{NET_PROXY_ENV, NET_PROXY_URL_ENV};
use crate::run_approval::RunApproval;

/// Maximum `deja.config.json` file size (1 MiB).
pub(crate) const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
/// Set by `deja mcp` for the commands it runs: keeps flows away from the clipboard of the device.
pub(crate) const NO_DEVICE_CLIPBOARD_ENV: &str = "DEJA_NO_DEVICE_CLIPBOARD";

/// Default command timeout in milliseconds (3 minutes).
pub const DEFAULT_TIMEOUT_MS: u64 = 180_000;

/// Default iOS `.ips` crash report grace period in milliseconds.
pub const DEFAULT_CRASH_REPORT_GRACE_MS: u64 = 10_000;

/// Maximum iOS `.ips` crash report grace period in milliseconds.
pub const MAX_CRASH_REPORT_GRACE_MS: u64 = 120_000;

/// Default `flowsDir` when `manifest` is configured.
pub const DEFAULT_FLOWS_DIR: &str = ".maestro/flows/deja";

/// Default config filename relative to cwd.
pub const DEFAULT_CONFIG_PATH: &str = "./deja.config.json";

/// Capability tier controlling which config fields are required (`DEJA-47`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandCapability {
    /// Does not read `deja.config.json` (`guide`, `engine install`).
    Standalone,
    /// Read-only diagnostics (`doctor`): never requires `buildPath` on disk or `device`.
    Doctor,
    /// Local read-only/static commands (`list`, `inspect`, `manifest check`, `migrate`): never requires `buildPath` or `device`.
    Static,
    /// Release gate (`gate`): requires build path (via `--build` or `config.buildPath`), never requires `device`.
    Gate,
    /// Live device execution (`run`, `remember`): requires `buildPath` on disk and resolved `device`.
    Execute,
    /// Ad-hoc flows (`deja test`): like `Execute`, but on iOS a missing `buildPath`, or
    /// `--installed-app`, means the app that is already on the simulator.
    Test { installed_app: bool },
}

/// Deterministic fixture credential entry configured in `deja.config.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FixtureCredential {
    pub label: String,
    pub value: String,
}

/// Semantic retrieval configuration section.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SemanticConfig {
    pub provider: Option<String>,
    pub minimum_similarity: Option<f64>,
    pub minimum_margin: Option<f64>,
}

/// MCP server configuration section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpConfig {
    #[serde(default)]
    pub explore: bool,
}

/// The device name of a remote runner, unless the project gives it another one.
pub const REMOTE_DEVICE: &str = "remote";

/// The `remote` section: the device is on another machine, behind `docs/REMOTE_DRIVER.md`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteConfig {
    pub url: String,
    pub bearer_token_env: Option<String>,
    /// `None` also if the variable is not set and the command does not drive a device.
    pub bearer_token: Option<RedactedToken>,
    pub timeout_ms: u64,
    pub allow_insecure_http: bool,
    /// The `allowRemoteUrl` of the project, which is not a field of `remote`.
    pub allow_remote_url: bool,
}

/// Loaded, validated Déjà configuration.
#[derive(Debug, Clone)]
pub struct LoadedConfig {
    /// Original config path as passed (or `./deja.config.json`).
    pub raw_config_arg: Option<String>,
    /// Resolved path of the config file.
    pub config_path: PathBuf,
    /// SHA-256 of the text that this was loaded from.
    pub config_sha256: String,
    /// Parent directory of the config file.
    pub config_dir: PathBuf,
    /// Canonicalized workspace root directory.
    pub workspace_root: PathBuf,
    /// Platform (`"ios"`, `"android"`, or `"web"`).
    pub platform: String,
    /// Application bundle ID / package ID / loopback URL.
    pub app_id: String,
    /// Optional execution adapter identifier (e.g. `"maestro-ios/v1"`).
    pub adapter: Option<String>,
    /// Optional browser identifier (required on `"web"`).
    pub browser: Option<String>,
    /// Optional resolved build path (`.app`, `.apk`, static dir).
    pub build_path: Option<PathBuf>,
    /// `true` when `deja test` drives the app already on the simulator. `build_path` is then `None`.
    pub installed_app: bool,
    /// Resolved target device (`--device` > `DEJA_DEVICE` > `config.device`).
    pub device: Option<String>,
    /// Default flow execution timeout in milliseconds.
    pub timeout_ms: u64,
    /// Independent verification timeout in milliseconds.
    pub verification_timeout_ms: u64,
    /// Optional `DEJA_ACTION_FAIL_FAST_MIN_WAIT_MS` override (`0..=30_000`) for how long a missing
    /// action selector keeps polling before settled fail-fast applies (DEJA-88).
    pub action_fail_fast_min_wait_ms: Option<u64>,
    /// Configured default retry count after initial failure.
    pub retries: u8,
    /// iOS `.ips` crash report grace period in milliseconds (`0..=120_000`).
    pub crash_report_grace_ms: u64,
    /// Optional override directory for iOS `.ips` crash reports (test/host seam).
    pub crash_report_directory: Option<PathBuf>,
    /// Whether simulator animations/Reduce Motion are disabled on attach (default `true`).
    pub disable_animations: bool,
    /// Lets `deja explore` and `deja heal` read screenshots when the tree says nothing (default
    /// `false`). Nothing else uses it.
    pub ocr_fallback: bool,
    /// Static flow environment variables configured in `deja.config.json`.
    pub env: BTreeMap<String, String>,
    /// Configured deterministic fixture credentials.
    pub fixture_credentials: Vec<FixtureCredential>,
    /// Combined forbidden/redacted secret values (`fixtureCredentials` + `secrets` + `redact`).
    pub forbidden_values: Vec<String>,
    /// Optional workspace-relative manifest path (`deja.walks.json`).
    pub manifest: Option<String>,
    /// Optional workspace-relative consumer flows directory (when `manifest` is configured).
    pub flows_dir: Option<String>,
    /// Optional resolved JUnit output path.
    pub junit: Option<PathBuf>,
    /// Optional iOS-only stale build replay policy.
    pub stale_build: Option<StaleBuildPolicy>,
    /// Optional headless flag (web).
    pub headless: Option<bool>,
    /// Optional screen size setting (web).
    /// On web, also the emulated device and whether other sites are allowed: see [`WebViewport`].
    pub screen_size: Option<Value>,
    /// Whether web flows may open sites that are not on this computer.
    pub allow_remote_url: bool,
    /// Optional semantic lookup settings.
    pub semantic: Option<SemanticConfig>,
    /// The device runner to use instead of this machine.
    pub remote: Option<RemoteConfig>,
    /// Optional MCP settings.
    pub mcp: Option<McpConfig>,
    /// `budgets` and `defaultMaxRegressionPct`. They fail nothing until a command is told to use them.
    pub budgets: BudgetPolicy,
    /// `quarantine`: flows whose failures do not fail `deja test`, as written.
    pub quarantine: Vec<String>,
    /// Source-to-goal / flow / tag glob mappings used by `--changed-from` (`DEJA-80`).
    pub affected_sources: BTreeMap<String, Vec<String>>,
    /// Non-fatal deprecation warnings to emit to stderr.
    pub warnings: Vec<String>,
    /// `true` when `DEJA_CHECKPOINTS` opts in to verified app-state checkpoints.
    pub checkpoints_requested: bool,
    /// Whether flows may copy to the clipboard of the device. Not when an agent runs them.
    pub device_clipboard: bool,
    /// Resolved checkpoint settings, set by `deja run` once the build fingerprint is known.
    pub checkpoints: Option<deja_flow::CheckpointSettings>,
    /// Command-line `-e KEY=VAL` values, which win over `env` and every flow's own `env`.
    pub env_overrides: BTreeMap<String, String>,
    /// How long one step may wait, from `deja test --step-timeout`.
    pub step_timeout_ms: Option<u64>,
    /// Hooks from the Maestro `config.yaml` of a `deja test` suite.
    pub workspace_hooks: Option<Arc<deja_flow::WorkspaceHooks>>,
    /// What `--audit` asks for.
    pub audit: Option<AuditSettings>,
    /// What `deja mcp` allows this run to do. `None` allows everything.
    pub approval: Option<Arc<RunApproval>>,
    /// The network proxy of this run, set with [`Self::attach_net`].
    pub net: Option<Arc<NetSession>>,
}

impl LoadedConfig {
    /// Whether `-e` values or the network proxy change what the flows do. Such a run says nothing about
    /// the project's own configuration and real servers, so it must not count as a validation.
    #[must_use]
    pub fn is_ad_hoc(&self) -> bool {
        !self.env_overrides.is_empty() || self.net.is_some()
    }

    /// Fails if this run was approved for something else than `closure` with this configuration.
    pub(crate) fn check_approved(&self, closure: &FlowClosure) -> Result<(), String> {
        match &self.approval {
            Some(approval) => approval.check_flow(self, closure),
            None => Ok(()),
        }
    }

    /// Why the network that the flags ask for could not be set up. Then nothing may run.
    #[must_use]
    pub fn net_failure(&self) -> Option<&str> {
        self.net.as_ref()?.failure.as_deref()
    }

    /// Sends the network of this run through a proxy, and tells the flows and the app about it. The
    /// project's own `HTTP_PROXY` and `HTTPS_PROXY` stay as they are.
    pub fn attach_net(&mut self, net: Option<Arc<NetSession>>) {
        if let Some(net) = net.as_ref().filter(|net| net.failure.is_none()) {
            for name in [NET_PROXY_ENV, NET_PROXY_URL_ENV] {
                self.env.insert(name.to_string(), net.proxy_url.clone());
            }
            for name in ["HTTP_PROXY", "HTTPS_PROXY"] {
                self.env
                    .entry(name.to_string())
                    .or_insert_with(|| net.proxy_url.clone());
            }
        }
        self.net = net;
    }
}

/// Configuration loading/validation error (always maps to CLI exit `2`).
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct ConfigError(pub String);

/// Options passed into [`load_config`].
#[derive(Debug, Clone)]
pub struct LoadConfigOptions<'a> {
    pub cwd: &'a Path,
    pub explicit_config: Option<&'a Path>,
    pub capability: CommandCapability,
    pub device_override: Option<&'a str>,
    pub build_override: Option<&'a Path>,
    pub env: &'a BTreeMap<String, String>,
}

/// Set by `--device-profile`.
pub(crate) const DEVICE_PROFILE_ENV: &str = "DEJA_DEVICE_PROFILE";
/// Set by `--allow-remote-url`.
pub(crate) const ALLOW_REMOTE_URL_ENV: &str = "DEJA_ALLOW_REMOTE_URL";

/// Load and validate `deja.config.json` according to `opts.capability` (`DEJA-47`, `DEJA-48`).
pub fn load_config(opts: &LoadConfigOptions<'_>) -> Result<LoadedConfig, ConfigError> {
    // Reject retired `DEJA_MAESTRO` environment override everywhere a config is loaded.
    if opts.env.get("DEJA_MAESTRO").is_some_and(|v| !v.is_empty()) {
        return Err(ConfigError(
            "maestro.executable / DEJA_MAESTRO is no longer supported: Déjà executes maestro/v1 flows natively in Rust; unset DEJA_MAESTRO and remove maestro.executable from deja.config.json"
                .to_string(),
        ));
    }

    let unresolved = opts
        .explicit_config
        .unwrap_or_else(|| Path::new(DEFAULT_CONFIG_PATH));
    let config_path = if unresolved.is_absolute() {
        lexical_normalize(unresolved)
    } else {
        lexical_normalize(&opts.cwd.join(unresolved))
    };

    let contents =
        read_to_string_nofollow_bounded(&config_path, MAX_CONFIG_BYTES).map_err(|err| {
            if err.kind() == ErrorKind::NotFound {
                ConfigError(format!(
                    "configuration file not found: {}",
                    unresolved.display()
                ))
            } else {
                ConfigError(format!(
                    "cannot read configuration file {}: {err}",
                    unresolved.display()
                ))
            }
        })?;

    parse_config(&contents, config_path, opts)
}

/// [`LoadedConfig::config_sha256`] for `contents`.
pub(crate) fn config_sha256(contents: &str) -> String {
    hex::encode(Sha256::digest(contents))
}

/// Validate the text of a `deja.config.json` that is, or will be, at `config_path` (absolute).
/// `deja init` uses it to check a config before anything is written.
pub fn parse_config(
    contents: &str,
    config_path: PathBuf,
    opts: &LoadConfigOptions<'_>,
) -> Result<LoadedConfig, ConfigError> {
    let raw_config_arg = opts
        .explicit_config
        .map(|p| p.to_string_lossy().into_owned());
    let root_val: Value = serde_json::from_str(contents)
        .map_err(|err| ConfigError(format!("invalid JSON in configuration file: {err}")))?;

    if let Some(dup) = find_duplicate_json_key(contents) {
        return Err(ConfigError(format!(
            "configuration file contains duplicate JSON key {dup:?}"
        )));
    }

    let Some(obj) = root_val.as_object() else {
        return Err(ConfigError(
            "configuration root must be a JSON object".to_string(),
        ));
    };

    let mut warnings = Vec::new();

    // Reject retired `openClaw` config section.
    if let Some(val) = obj.get("openClaw")
        && !val.is_null()
    {
        return Err(ConfigError(
            "openClaw config section is no longer supported: Déjà executes flows natively without OpenClaw; remove openClaw from deja.config.json"
                .to_string(),
        ));
    }

    let config_dir = config_path.parent().unwrap_or(opts.cwd).to_path_buf();

    // `workspaceRoot` (default ".") resolved relative to config file parent.
    let ws_raw = match obj.get("workspaceRoot") {
        None | Some(Value::Null) => ".".to_string(),
        Some(Value::String(s)) if !s.trim().is_empty() => s.clone(),
        Some(_) => {
            return Err(ConfigError(
                "`workspaceRoot` must be a non-empty string".to_string(),
            ));
        }
    };
    let ws_joined = if Path::new(&ws_raw).is_absolute() {
        PathBuf::from(&ws_raw)
    } else {
        config_dir.join(&ws_raw)
    };
    let workspace_root = fs::canonicalize(&ws_joined).map_err(|err| {
        ConfigError(format!(
            "`workspaceRoot` ({ws_raw}) cannot be resolved: {err}"
        ))
    })?;
    if !workspace_root.is_dir() {
        return Err(ConfigError(format!(
            "`workspaceRoot` ({ws_raw}) is not a directory"
        )));
    }

    // `platform`
    let platform = req_non_empty_string(obj, "platform")?;
    if !matches!(platform.as_str(), "ios" | "android" | "web") {
        return Err(ConfigError(format!(
            "unsupported `platform` {platform:?}: expected \"ios\", \"android\", or \"web\""
        )));
    }

    // `appId`
    let app_id = req_non_empty_string(obj, "appId")?;
    // Only `parse_web_viewport` reads the web settings; here they decide which sites are allowed.
    let web_viewport = if platform == "web" {
        parse_web_viewport(obj, opts.env)?
    } else {
        if opts.env.contains_key(DEVICE_PROFILE_ENV) || opts.env.contains_key(ALLOW_REMOTE_URL_ENV)
        {
            warnings.push(format!(
                "a device profile and remote URLs only apply to platform \"web\", not to {platform:?}"
            ));
        }
        None
    };
    let allow_remote_url = web_viewport
        .as_ref()
        .is_some_and(|viewport| viewport.allow_remote_url);
    if platform == "web"
        && let Err(err) = validate_http_url(&app_id, allow_remote_url)
    {
        return Err(ConfigError(format!(
            "web `appId` must be a {}http:// or https:// URL (got {app_id:?}): {err}",
            if allow_remote_url { "" } else { "loopback " }
        )));
    }

    // `adapter` and `browser`
    let adapter = opt_non_empty_string(obj, "adapter")?;
    let browser = opt_non_empty_string(obj, "browser")?;
    if platform == "web" {
        if adapter.is_none() {
            return Err(ConfigError(
                "web configuration requires `adapter`".to_string(),
            ));
        }
        if browser.as_deref() != Some("chromium") {
            return Err(ConfigError(
                "web configuration requires `browser: \"chromium\"`".to_string(),
            ));
        }
    }

    // `manifest` & `flowsDir`
    let manifest = match opt_non_empty_string(obj, "manifest")? {
        Some(path) => Some(
            check_manifest_path(&path)
                .map_err(|err| ConfigError(format!("invalid `manifest`: {err}")))?,
        ),
        None => None,
    };
    let flows_dir = match opt_non_empty_string(obj, "flowsDir")? {
        Some(dir) => {
            if manifest.is_none() {
                return Err(ConfigError(
                    "`flowsDir` is only allowed when `manifest` is configured".to_string(),
                ));
            }
            Some(
                check_flows_dir(&dir)
                    .map_err(|err| ConfigError(format!("invalid `flowsDir`: {err}")))?,
            )
        }
        None => manifest.as_ref().map(|_| DEFAULT_FLOWS_DIR.to_string()),
    };

    // `repair` refusal rules
    if let Some(repair_val) = obj.get("repair")
        && !repair_val.is_null()
    {
        if manifest.is_some() {
            return Err(ConfigError(
                "`repair` cannot be used together with `manifest`".to_string(),
            ));
        }
        if matches!(platform.as_str(), "ios" | "web") {
            return Err(ConfigError(format!(
                "`repair` is not supported on platform {platform:?}"
            )));
        }
    }

    // `staleBuild` (iOS-only `"replay-last-verified"`)
    let stale_build = match obj.get("staleBuild") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s == "replay-last-verified" => {
            if platform != "ios" {
                return Err(ConfigError(
                    "`staleBuild: \"replay-last-verified\"` is only supported on platform \"ios\""
                        .to_string(),
                ));
            }
            Some(StaleBuildPolicy::ReplayLastVerified)
        }
        Some(_) => {
            return Err(ConfigError(
                "`staleBuild` must be \"replay-last-verified\" (and is iOS-only)".to_string(),
            ));
        }
    };

    // `maestro` legacy block handling
    let mut legacy_maestro_timeout: Option<u64> = None;
    if let Some(maestro_val) = obj.get("maestro")
        && !maestro_val.is_null()
    {
        let Some(m_obj) = maestro_val.as_object() else {
            return Err(ConfigError(
                "`maestro` must be a JSON object when present".to_string(),
            ));
        };
        if let Some(exec_val) = m_obj.get("executable")
            && !exec_val.is_null()
        {
            return Err(ConfigError(
                "maestro.executable / DEJA_MAESTRO is no longer supported: Déjà executes maestro/v1 flows natively in Rust; remove maestro.executable from deja.config.json"
                    .to_string(),
            ));
        }
        if let Some(t_val) = m_obj.get("timeoutMs")
            && !t_val.is_null()
        {
            legacy_maestro_timeout = Some(parse_positive_u64(t_val, "maestro.timeoutMs")?);
            warnings.push(
                "deja: warning: \"maestro.timeoutMs\" is deprecated; move it to top-level \"timeoutMs\""
                    .to_string(),
            );
        }
        if let Some(allow_val) = m_obj.get("allowUntested")
            && !allow_val.is_null()
        {
            warnings.push(
                "deja: warning: \"maestro.allowUntested\" is deprecated; Déjà executes flows natively without Maestro"
                    .to_string(),
            );
        }
    }

    // `timeoutMs` resolution: top-level `timeoutMs` > `maestro.timeoutMs` > `DEJA_TIMEOUT_MS` > default.
    let top_timeout = match obj.get("timeoutMs") {
        None | Some(Value::Null) => None,
        Some(val) => Some(parse_positive_u64(val, "timeoutMs")?),
    };
    let env_timeout = match opts.env.get("DEJA_TIMEOUT_MS") {
        None => None,
        Some(raw) if raw.trim().is_empty() => {
            return Err(ConfigError(
                "DEJA_TIMEOUT_MS must be a positive integer when set".to_string(),
            ));
        }
        Some(raw) => {
            let parsed = raw.trim().parse::<u64>().map_err(|_| {
                ConfigError(format!(
                    "DEJA_TIMEOUT_MS must be a positive integer (got {raw:?})"
                ))
            })?;
            if parsed == 0 {
                return Err(ConfigError(
                    "DEJA_TIMEOUT_MS must be greater than 0".to_string(),
                ));
            }
            Some(parsed)
        }
    };
    let timeout_ms = top_timeout
        .or(legacy_maestro_timeout)
        .or(env_timeout)
        .unwrap_or(DEFAULT_TIMEOUT_MS);

    let action_fail_fast_min_wait_ms = match opts.env.get("DEJA_ACTION_FAIL_FAST_MIN_WAIT_MS") {
        None => None,
        Some(raw) => {
            let parsed = raw.trim().parse::<u64>().ok().filter(|ms| *ms <= 30_000);
            if parsed.is_none() {
                return Err(ConfigError(format!(
                    "DEJA_ACTION_FAIL_FAST_MIN_WAIT_MS must be an integer from 0 to 30000 (got {raw:?})"
                )));
            }
            parsed
        }
    };

    let verification_timeout_ms = match obj.get("verificationTimeoutMs") {
        None | Some(Value::Null) => timeout_ms,
        Some(val) => parse_positive_u64(val, "verificationTimeoutMs")?,
    };

    // `retries`
    let retries = match obj.get("retries") {
        None | Some(Value::Null) => 0u8,
        Some(val) => {
            let n = parse_non_negative_u64(val, "retries")?;
            if n > 10 {
                return Err(ConfigError(
                    "`retries` must be an integer between 0 and 10".to_string(),
                ));
            }
            n as u8
        }
    };

    // `crashReportGraceMs` (iOS and Android, 0..=120_000, default 10_000)
    let crash_report_grace_ms = match obj.get("crashReportGraceMs") {
        None | Some(Value::Null) => {
            if matches!(platform.as_str(), "ios" | "android") {
                DEFAULT_CRASH_REPORT_GRACE_MS
            } else {
                0
            }
        }
        Some(val) => {
            if !matches!(platform.as_str(), "ios" | "android") {
                return Err(ConfigError(
                    "`crashReportGraceMs` is only supported on platforms \"ios\" and \"android\""
                        .to_string(),
                ));
            }
            let ms = parse_non_negative_u64(val, "crashReportGraceMs")?;
            if ms > MAX_CRASH_REPORT_GRACE_MS {
                return Err(ConfigError(format!(
                    "`crashReportGraceMs` must be between 0 and {MAX_CRASH_REPORT_GRACE_MS}"
                )));
            }
            ms
        }
    };

    // `crashReportDirectory` (iOS only seam)
    let crash_report_directory = match opt_non_empty_string(obj, "crashReportDirectory")? {
        None => None,
        Some(raw) => {
            if platform != "ios" {
                return Err(ConfigError(
                    "`crashReportDirectory` is only supported on platform \"ios\"".to_string(),
                ));
            }
            let p = Path::new(&raw);
            Some(if p.is_absolute() {
                p.to_path_buf()
            } else {
                lexical_normalize(&config_dir.join(p))
            })
        }
    };

    // `disableAnimations` (default true)
    let disable_animations = match obj.get("disableAnimations") {
        None | Some(Value::Null) => true,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            return Err(ConfigError(
                "`disableAnimations` must be a boolean".to_string(),
            ));
        }
    };

    // `ocrFallback` (default false)
    let ocr_fallback = match obj.get("ocrFallback") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            return Err(ConfigError("`ocrFallback` must be a boolean".to_string()));
        }
    };

    // `env`
    let mut flow_env = BTreeMap::new();
    if let Some(env_val) = obj.get("env")
        && !env_val.is_null()
    {
        let Some(env_obj) = env_val.as_object() else {
            return Err(ConfigError("`env` must be a JSON object".to_string()));
        };
        for (k, v) in env_obj {
            let Some(s) = v.as_str() else {
                return Err(ConfigError(format!("`env.{k}` must be a string")));
            };
            flow_env.insert(k.clone(), s.to_string());
        }
    }

    // `fixtureCredentials`, `secrets`, `redact`
    let mut fixture_credentials = Vec::new();
    let mut forbidden_values = Vec::new();
    let mut seen_forbidden = HashSet::new();

    if let Some(fc_val) = obj.get("fixtureCredentials")
        && !fc_val.is_null()
    {
        let Some(arr) = fc_val.as_array() else {
            return Err(ConfigError(
                "`fixtureCredentials` must be an array".to_string(),
            ));
        };
        for item in arr {
            let Some(item_obj) = item.as_object() else {
                return Err(ConfigError(
                    "each `fixtureCredentials` entry must be an object with `label` and `value`"
                        .to_string(),
                ));
            };
            let label = req_non_empty_string(item_obj, "label")?;
            let value = match item_obj.get("value").and_then(Value::as_str) {
                Some(v) => v.to_string(),
                None => {
                    return Err(ConfigError(
                        "each `fixtureCredentials` entry requires a string `value`".to_string(),
                    ));
                }
            };
            if seen_forbidden.insert(value.clone()) {
                forbidden_values.push(value.clone());
            }
            fixture_credentials.push(FixtureCredential { label, value });
        }
    }

    for field in ["secrets", "redact"] {
        if let Some(val) = obj.get(field)
            && !val.is_null()
        {
            let Some(arr) = val.as_array() else {
                return Err(ConfigError(format!(
                    "`{field}` must be an array of strings"
                )));
            };
            for item in arr {
                let Some(s) = item.as_str() else {
                    return Err(ConfigError(format!(
                        "each `{field}` entry must be a string"
                    )));
                };
                if seen_forbidden.insert(s.to_string()) {
                    forbidden_values.push(s.to_string());
                }
            }
        }
    }

    let remote = parse_remote(obj.get("remote"), allow_remote_url, opts)?;
    // Hides the token in everything that a command prints or saves.
    if let Some(token) = remote.as_ref().and_then(|r| r.bearer_token.as_ref())
        && seen_forbidden.insert(token.expose().to_string())
    {
        forbidden_values.push(token.expose().to_string());
    }

    validate_forbidden_values(&forbidden_values).map_err(|err| ConfigError(err.to_string()))?;

    // `junit`
    let junit = opt_non_empty_string(obj, "junit")?.map(|raw| {
        let p = Path::new(&raw);
        if p.is_absolute() {
            lexical_normalize(p)
        } else {
            lexical_normalize(&config_dir.join(p))
        }
    });

    // `headless`, `screenSize`, `semantic`, `mcp`
    let headless = match obj.get("headless") {
        None | Some(Value::Null) => None,
        Some(Value::Bool(b)) => Some(*b),
        Some(_) => return Err(ConfigError("`headless` must be a boolean".to_string())),
    };
    let screen_size = match web_viewport {
        Some(viewport) => Some(viewport.to_value()),
        None => obj.get("screenSize").filter(|v| !v.is_null()).cloned(),
    };
    let semantic = match obj.get("semantic") {
        None | Some(Value::Null) => None,
        Some(val) => Some(
            serde_json::from_value::<SemanticConfig>(val.clone())
                .map_err(|err| ConfigError(format!("invalid `semantic` config: {err}")))?,
        ),
    };
    let mcp = match obj.get("mcp") {
        None | Some(Value::Null) => None,
        Some(val) => Some(
            serde_json::from_value::<McpConfig>(val.clone())
                .map_err(|err| ConfigError(format!("invalid `mcp` config: {err}")))?,
        ),
    };
    let budgets = parse_budgets(obj)?;
    let quarantine = match obj.get("quarantine") {
        None | Some(Value::Null) => Vec::new(),
        Some(val) => parse_flow_list(val)
            .map_err(|err| ConfigError(format!("invalid `quarantine` config: {err}")))?,
    };
    let affected_sources = parse_affected_sources(obj.get("affectedSources"))?;

    // `--installed-app` overrides `buildPath`, so then not even its type matters.
    let installed_app_flag = matches!(
        opts.capability,
        CommandCapability::Test {
            installed_app: true
        }
    );
    if installed_app_flag && platform != "ios" {
        return Err(ConfigError(format!(
            "`--installed-app` is only supported on platform \"ios\" (the config is for {platform:?})"
        )));
    }

    // `buildPath` (capability-scoped!)
    let config_build_raw = match obj.get("buildPath") {
        _ if installed_app_flag => None,
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.clone()),
        Some(_) => {
            return Err(ConfigError(
                "`buildPath` must be a non-empty string when present".to_string(),
            ));
        }
    };
    let build_path = if let Some(override_path) = opts.build_override {
        Some(if override_path.is_absolute() {
            lexical_normalize(override_path)
        } else {
            lexical_normalize(&opts.cwd.join(override_path))
        })
    } else {
        config_build_raw.map(|raw| {
            let p = Path::new(&raw);
            if p.is_absolute() {
                lexical_normalize(p)
            } else {
                lexical_normalize(&config_dir.join(p))
            }
        })
    };

    // `device` precedence (`DEJA-48`): `--device` > `DEJA_DEVICE` > `config.device`
    let config_device = match obj.get("device") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            if s.trim().is_empty() {
                return Err(ConfigError(
                    "`device` in configuration must not be empty or whitespace".to_string(),
                ));
            }
            Some(s.trim().to_string())
        }
        Some(_) => {
            return Err(ConfigError(
                "`device` must be a string when present".to_string(),
            ));
        }
    };
    let device = resolve_device(opts.device_override, opts.env, config_device.as_deref())?
        .or_else(|| remote.as_ref().map(|_| REMOTE_DEVICE.to_string()));

    // Only `deja test` stores nothing that is bound to a build, so only it can go without one.
    let installed_app = installed_app_flag
        || (matches!(opts.capability, CommandCapability::Test { .. })
            && (platform == "ios" || remote.is_some())
            && build_path.is_none());
    let build_path = if installed_app { None } else { build_path };

    // Capability-scoped requirements (`DEJA-47`):
    match opts.capability {
        CommandCapability::Standalone | CommandCapability::Doctor | CommandCapability::Static => {
            // NEVER require `buildPath` on disk or `device`!
            if opts.capability == CommandCapability::Doctor
                && remote.is_none()
                && platform == "ios"
                && let Some(ref udid) = device
            {
                match validate_udid(udid) {
                    // The checks of `deja doctor` explain what a physical device needs.
                    Ok(_) | Err(IosDriverError::PhysicalDevice(_)) => {}
                    Err(err) => {
                        return Err(ConfigError(format!(
                            "invalid iOS simulator UDID {udid:?}: {err}"
                        )));
                    }
                }
            }
            if opts.capability == CommandCapability::Doctor
                && remote.is_none()
                && platform == "android"
                && let Some(ref serial) = device
            {
                let _ = validate_serial(serial).map_err(|err| {
                    ConfigError(format!("invalid Android device serial {serial:?}: {err}"))
                })?;
            }
            if opts.capability == CommandCapability::Doctor
                && remote.is_none()
                && platform == "web"
                && let Some(ref dev) = device
                && dev != "chromium"
            {
                return Err(ConfigError(format!(
                    "web `device` must be \"chromium\" (got {dev:?})"
                )));
            }
        }
        CommandCapability::Gate => {
            // Requires a build path (either `--build` or `config.buildPath`); never requires `device`.
            if build_path.is_none() {
                return Err(ConfigError(
                    "`deja gate` requires `--build <path>` or `buildPath` in deja.config.json"
                        .to_string(),
                ));
            }
        }
        CommandCapability::Execute | CommandCapability::Test { .. } => {
            match build_path {
                Some(ref bp) if !bp.exists() => {
                    return Err(ConfigError(format!(
                        "`buildPath` does not exist on disk: {}",
                        bp.display()
                    )));
                }
                None if !installed_app => {
                    return Err(ConfigError(
                        "`buildPath` is required in deja.config.json for `run` and `remember`, and for `test` on Android and Web"
                            .to_string(),
                    ));
                }
                _ => {}
            }
            let Some(ref dev) = device else {
                return Err(ConfigError(
                    "a target device is required (pass `--device <id>`, set `DEJA_DEVICE`, or configure `device` in deja.config.json)"
                        .to_string(),
                ));
            };
            if remote.is_some() {
                // The runner has the device, so its name does not have to be one of this machine.
            } else if platform == "ios" {
                let _ = validate_udid(dev).map_err(|err| {
                    ConfigError(match err {
                        IosDriverError::PhysicalDevice(message) => message,
                        err => format!(
                            "iOS `device` must be an explicit simulator UDID (got {dev:?}): {err}"
                        ),
                    })
                })?;
            } else if platform == "android" {
                let _ = validate_serial(dev).map_err(|err| {
                    ConfigError(format!(
                        "Android `device` must be an explicit ADB serial (got {dev:?}): {err}"
                    ))
                })?;
            } else if platform == "web" && dev != "chromium" {
                return Err(ConfigError(format!(
                    "web `device` must be \"chromium\" (got {dev:?})"
                )));
            }
        }
    }

    // In manifest mode, `ConsumerFlows` requires `adapter` in `WalkIdentity`.
    if manifest.is_some() && adapter.is_none() {
        return Err(ConfigError(
            "`adapter` is required in deja.config.json when `manifest` is configured".to_string(),
        ));
    }

    Ok(LoadedConfig {
        raw_config_arg,
        config_path,
        config_sha256: config_sha256(contents),
        config_dir,
        workspace_root,
        platform,
        app_id,
        adapter,
        browser,
        build_path,
        installed_app,
        device,
        timeout_ms,
        verification_timeout_ms,
        retries,
        crash_report_grace_ms,
        action_fail_fast_min_wait_ms,
        crash_report_directory,
        disable_animations,
        ocr_fallback,
        env: flow_env,
        fixture_credentials,
        forbidden_values,
        manifest,
        flows_dir,
        junit,
        stale_build,
        headless,
        screen_size,
        allow_remote_url,
        semantic,
        remote,
        mcp,
        budgets,
        quarantine,
        affected_sources,
        warnings,
        checkpoints_requested: is_truthy_env(opts.env, "DEJA_CHECKPOINTS"),
        device_clipboard: !is_truthy_env(opts.env, NO_DEVICE_CLIPBOARD_ENV),
        checkpoints: None,
        env_overrides: BTreeMap::new(),
        step_timeout_ms: None,
        workspace_hooks: None,
        audit: None,
        approval: None,
        net: None,
    })
}

/// Returns `true` when `key` is set to `1`, `true`, or `yes` (case-insensitive).
/// The window and the emulated device of a web config: `deviceProfile` first, then what the single
/// settings change about it. `None` if only `screenSize` or nothing is set, which then stays as it is.
fn parse_web_viewport(
    obj: &serde_json::Map<String, Value>,
    env: &BTreeMap<String, String>,
) -> Result<Option<WebViewport>, ConfigError> {
    let size = obj
        .get("screenSize")
        .filter(|value| !value.is_null())
        .map(ScreenSize::parse)
        .transpose()
        .map_err(|err| ConfigError(format!("invalid `screenSize`: {err}")))?;
    let profile = match env.get(DEVICE_PROFILE_ENV) {
        Some(name) => Some(name.clone()),
        None => opt_non_empty_string(obj, "deviceProfile")?,
    };
    let mut viewport = match profile {
        Some(name) => WebViewport::profile(&name)
            .map_err(|err| ConfigError(format!("invalid `deviceProfile`: {err}")))?,
        None => WebViewport::default(),
    };
    if let Some(size) = size {
        viewport.screen_size = size;
    }
    viewport
        .apply(&mut obj.clone())
        .map_err(|err| ConfigError(err.to_string()))?;
    viewport.allow_remote_url |= is_truthy_env(env, ALLOW_REMOTE_URL_ENV);
    let is_plain = viewport
        == WebViewport {
            screen_size: viewport.screen_size,
            ..WebViewport::default()
        };
    Ok((!is_plain).then_some(viewport))
}

pub(crate) fn is_truthy_env(env: &BTreeMap<String, String>, key: &str) -> bool {
    env.get(key).is_some_and(|raw| {
        let trimmed = raw.trim();
        trimmed == "1"
            || trimmed.eq_ignore_ascii_case("true")
            || trimmed.eq_ignore_ascii_case("yes")
    })
}

/// Checks the `remote` section. No error repeats a value from it, since a secret may be in the wrong
/// place.
fn parse_remote(
    raw: Option<&Value>,
    allow_remote_url: bool,
    opts: &LoadConfigOptions<'_>,
) -> Result<Option<RemoteConfig>, ConfigError> {
    let Some(raw) = raw.filter(|raw| !raw.is_null()) else {
        return Ok(None);
    };
    let obj = raw
        .as_object()
        .ok_or_else(|| ConfigError("`remote` must be a JSON object".to_string()))?;
    for key in obj.keys() {
        match key.as_str() {
            "url" | "bearerTokenEnv" | "timeoutMs" | "allowInsecureHttp" => {}
            "bearerToken" | "token" | "authorization" => {
                return Err(ConfigError(format!(
                    "`remote.{key}` is refused, because a secret must not be in deja.config.json: put the token in an environment variable, name it in `remote.bearerTokenEnv`, and replace a token that was already committed"
                )));
            }
            _ => {
                return Err(ConfigError(
                    "`remote` has an unknown field (known: url, bearerTokenEnv, timeoutMs, allowInsecureHttp)"
                        .to_string(),
                ));
            }
        }
    }
    let allow_insecure_http = match obj.get("allowInsecureHttp") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(allow)) => *allow,
        Some(_) => {
            return Err(ConfigError(
                "`remote.allowInsecureHttp` must be a boolean".to_string(),
            ));
        }
    };
    let url = req_non_empty_string(obj, "url")
        .map_err(|_| ConfigError("`remote.url` must be a non-empty string".to_string()))?;
    let url = validate_remote_url(&url, allow_insecure_http)
        .map_err(|err| ConfigError(format!("invalid `remote.url`: {err}")))?
        .to_string();
    let timeout_ms = match obj.get("timeoutMs") {
        None | Some(Value::Null) => DEFAULT_REQUEST_TIMEOUT.as_millis() as u64,
        Some(value) => parse_positive_u64(value, "remote.timeoutMs")?,
    };
    let is_name = |name: &String| {
        !name.starts_with(|c: char| c.is_ascii_digit())
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    let bearer_token_env = opt_non_empty_string(obj, "bearerTokenEnv")
        .ok()
        .filter(|name| name.as_ref().is_none_or(is_name))
        .ok_or_else(|| {
            ConfigError(
                "`remote.bearerTokenEnv` must be the name of an environment variable, not the token itself"
                    .to_string(),
            )
        })?;
    let mut bearer_token = None;
    if let Some(name) = &bearer_token_env {
        match opts.env.get(name).map(|token| token.trim()) {
            Some(token) if !token.is_empty() => {
                bearer_token = Some(RedactedToken::new(token).map_err(|err| {
                    ConfigError(format!("the value of {name} cannot be used: {err}"))
                })?);
            }
            _ if matches!(
                opts.capability,
                CommandCapability::Execute | CommandCapability::Test { .. }
            ) =>
            {
                return Err(ConfigError(format!(
                    "the environment variable {name}, which `remote.bearerTokenEnv` names, is not set"
                )));
            }
            _ => {}
        }
    }
    Ok(Some(RemoteConfig {
        url,
        bearer_token_env,
        bearer_token,
        timeout_ms,
        allow_insecure_http,
        allow_remote_url,
    }))
}

/// Resolve device with strict precedence `--device` > `DEJA_DEVICE` > `config.device` (`DEJA-48`).
/// Any empty or whitespace-only explicit override fails closed.
pub fn resolve_device(
    cli_override: Option<&str>,
    env: &BTreeMap<String, String>,
    config_device: Option<&str>,
) -> Result<Option<String>, ConfigError> {
    if let Some(raw) = cli_override {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ConfigError(
                "`--device` must not be empty or whitespace".to_string(),
            ));
        }
        return Ok(Some(trimmed.to_string()));
    }
    if let Some(raw) = env.get("DEJA_DEVICE") {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ConfigError(
                "`DEJA_DEVICE` must not be empty or whitespace when set".to_string(),
            ));
        }
        return Ok(Some(trimmed.to_string()));
    }
    Ok(config_device.map(ToString::to_string))
}

/// `budgets` and `defaultMaxRegressionPct`.
fn parse_budgets(obj: &serde_json::Map<String, Value>) -> Result<BudgetPolicy, ConfigError> {
    let percent = |val: Option<&Value>, field: &str| match val {
        None | Some(Value::Null) => Ok(None),
        Some(val) => val
            .as_f64()
            .filter(|pct| pct.is_finite() && *pct > 0.0)
            .map(Some)
            .ok_or_else(|| ConfigError(format!("`{field}` must be a number greater than 0"))),
    };
    let mut policy = BudgetPolicy {
        general: Budgets {
            max_duration_ms: None,
            regression_pct: percent(
                obj.get("defaultMaxRegressionPct"),
                "defaultMaxRegressionPct",
            )?,
        },
        per_goal: BTreeMap::new(),
    };
    let entries = match obj.get("budgets") {
        None | Some(Value::Null) => return Ok(policy),
        Some(val) => val.as_object().ok_or_else(|| {
            ConfigError(
                "`budgets` must be a JSON object that maps goals or flow paths to limits"
                    .to_string(),
            )
        })?,
    };
    for (goal, limits) in entries {
        if has_unsafe_control_or_bidi_char(goal) {
            return Err(ConfigError(format!(
                "`budgets` key {goal:?} contains unsafe control, line-break, bidi, or zero-width characters"
            )));
        }
        let key = normalize_goal(goal)
            .map(|goal| goal.key)
            .map_err(|err| ConfigError(format!("invalid `budgets` key {goal:?}: {err}")))?;
        let field = |name: &str| format!("budgets.{goal}.{name}");
        let Some(limits) = limits.as_object() else {
            return Err(ConfigError(format!(
                "`budgets.{goal}` must be a JSON object"
            )));
        };
        // A misspelled limit would never be enforced.
        if let Some(unknown) = limits
            .keys()
            .find(|name| !matches!(name.as_str(), "maxDurationMs" | "maxRegressionPct"))
        {
            return Err(ConfigError(format!(
                "`{}` is not a budget; use `maxDurationMs` and `maxRegressionPct`",
                field(unknown)
            )));
        }
        let budgets = Budgets {
            max_duration_ms: limits
                .get("maxDurationMs")
                .filter(|val| !val.is_null())
                .map(|val| parse_positive_u64(val, &field("maxDurationMs")))
                .transpose()?,
            regression_pct: percent(limits.get("maxRegressionPct"), &field("maxRegressionPct"))?,
        };
        if budgets.is_empty() {
            return Err(ConfigError(format!(
                "`budgets.{goal}` needs `maxDurationMs` or `maxRegressionPct`"
            )));
        }
        if policy.per_goal.insert(key, budgets).is_some() {
            return Err(ConfigError(format!(
                "`budgets` has more than one entry for the goal {goal:?}"
            )));
        }
    }
    Ok(policy)
}

/// A JSON array of goals or flow paths.
pub(crate) fn parse_flow_list(val: &Value) -> Result<Vec<String>, String> {
    let entries = val
        .as_array()
        .ok_or_else(|| "it must be an array of flow paths".to_string())?;
    entries
        .iter()
        .map(|entry| {
            let entry = entry
                .as_str()
                .ok_or_else(|| "each entry must be a string".to_string())?;
            check_flow_name(entry).map(|()| entry.to_string())
        })
        .collect()
}

pub(crate) fn check_flow_name(entry: &str) -> Result<(), String> {
    if has_unsafe_control_or_bidi_char(entry) {
        return Err(format!(
            "entry contains unsafe control, line-break, bidi, or zero-width characters: {entry:?}"
        ));
    }
    if quarantine_key(entry).trim().is_empty() {
        return Err("a flow path must not be empty".to_string());
    }
    Ok(())
}

fn parse_affected_sources(
    raw: Option<&Value>,
) -> Result<BTreeMap<String, Vec<String>>, ConfigError> {
    let mut out = BTreeMap::new();
    let Some(val) = raw else {
        return Ok(out);
    };
    if val.is_null() {
        return Ok(out);
    }
    let Some(map) = val.as_object() else {
        return Err(ConfigError(
            "`affectedSources` must be a JSON object mapping goal/flow/tag keys to glob arrays"
                .to_string(),
        ));
    };
    for (key, value) in map {
        if key.trim().is_empty() {
            return Err(ConfigError(
                "`affectedSources` keys must be non-empty strings".to_string(),
            ));
        }
        if key.contains('\0') || has_unsafe_control_or_bidi_char(key) {
            return Err(ConfigError(format!(
                "`affectedSources` key {key:?} contains unsafe control, line-break, bidi, or zero-width characters"
            )));
        }
        if let Some(tag) = key.strip_prefix("tag:")
            && tag.trim().is_empty()
        {
            return Err(ConfigError(
                "`affectedSources` `tag:` key must include a non-empty tag name".to_string(),
            ));
        }
        let Some(arr) = value.as_array() else {
            return Err(ConfigError(format!(
                "`affectedSources.{key}` must be an array of glob strings"
            )));
        };
        let mut globs = Vec::with_capacity(arr.len());
        for item in arr {
            let Some(pattern) = item.as_str() else {
                return Err(ConfigError(format!(
                    "each entry in `affectedSources.{key}` must be a glob string"
                )));
            };
            compile_glob(pattern).map_err(|err| {
                ConfigError(format!(
                    "invalid glob {pattern:?} in `affectedSources.{key}`: {err}"
                ))
            })?;
            globs.push(pattern.to_string());
        }
        out.insert(key.clone(), globs);
    }
    Ok(out)
}

fn req_non_empty_string(
    obj: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<String, ConfigError> {
    match obj.get(key) {
        Some(Value::String(s)) if !s.trim().is_empty() => Ok(s.clone()),
        _ => Err(ConfigError(format!(
            "`{key}` is required and must be a non-empty string"
        ))),
    }
}

fn opt_non_empty_string(
    obj: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<Option<String>, ConfigError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if !s.trim().is_empty() => Ok(Some(s.clone())),
        Some(_) => Err(ConfigError(format!(
            "`{key}` must be a non-empty string when present"
        ))),
    }
}

fn parse_non_negative_u64(val: &Value, field: &str) -> Result<u64, ConfigError> {
    if let Some(u) = val.as_u64() {
        return Ok(u);
    }
    if let Some(f) = val.as_f64()
        && f.is_finite()
        && f >= 0.0
        && f.fract() == 0.0
        && f <= 9_007_199_254_740_991.0
    {
        return Ok(f as u64);
    }
    Err(ConfigError(format!(
        "`{field}` must be a non-negative integer"
    )))
}

fn parse_positive_u64(val: &Value, field: &str) -> Result<u64, ConfigError> {
    let n = parse_non_negative_u64(val, field)?;
    if n == 0 {
        return Err(ConfigError(format!("`{field}` must be greater than 0")));
    }
    Ok(n)
}

/// Detect duplicate keys inside any JSON object (assumes syntactically valid JSON).
fn find_duplicate_json_key(text: &str) -> Option<String> {
    struct Scanner<'a> {
        src: &'a str,
        bytes: &'a [u8],
        pos: usize,
    }
    impl<'a> Scanner<'a> {
        fn skip_ws(&mut self) {
            while self.pos < self.bytes.len()
                && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
            {
                self.pos += 1;
            }
        }
        fn scan_string(&mut self) -> Option<String> {
            let start = self.pos;
            if self.pos >= self.bytes.len() || self.bytes[self.pos] != b'"' {
                return None;
            }
            self.pos += 1;
            while self.pos < self.bytes.len() && self.bytes[self.pos] != b'"' {
                if self.bytes[self.pos] == b'\\' {
                    self.pos += 2;
                } else {
                    self.pos += 1;
                }
            }
            if self.pos < self.bytes.len() {
                self.pos += 1;
            }
            serde_json::from_str::<String>(&self.src[start..self.pos]).ok()
        }
        fn scan_value(&mut self) -> Option<String> {
            self.skip_ws();
            let ch = *self.bytes.get(self.pos)?;
            match ch {
                b'{' => {
                    self.pos += 1;
                    let mut seen = HashSet::new();
                    self.skip_ws();
                    while self.pos < self.bytes.len() && self.bytes[self.pos] != b'}' {
                        let iter_start = self.pos;
                        self.skip_ws();
                        let key = self.scan_string()?;
                        if !seen.insert(key.clone()) {
                            return Some(key);
                        }
                        self.skip_ws();
                        if self.pos >= self.bytes.len() || self.bytes[self.pos] != b':' {
                            return None;
                        }
                        self.pos += 1;
                        if let Some(dup) = self.scan_value() {
                            return Some(dup);
                        }
                        self.skip_ws();
                        if self.pos < self.bytes.len() && self.bytes[self.pos] == b',' {
                            self.pos += 1;
                        } else if self.pos < self.bytes.len() && self.bytes[self.pos] != b'}' {
                            return None;
                        }
                        self.skip_ws();
                        if self.pos <= iter_start {
                            return None;
                        }
                    }
                    if self.pos < self.bytes.len() && self.bytes[self.pos] == b'}' {
                        self.pos += 1;
                    }
                    None
                }
                b'[' => {
                    self.pos += 1;
                    self.skip_ws();
                    while self.pos < self.bytes.len() && self.bytes[self.pos] != b']' {
                        let iter_start = self.pos;
                        if let Some(dup) = self.scan_value() {
                            return Some(dup);
                        }
                        self.skip_ws();
                        if self.pos < self.bytes.len() && self.bytes[self.pos] == b',' {
                            self.pos += 1;
                        } else if self.pos < self.bytes.len() && self.bytes[self.pos] != b']' {
                            return None;
                        }
                        self.skip_ws();
                        if self.pos <= iter_start {
                            return None;
                        }
                    }
                    if self.pos < self.bytes.len() && self.bytes[self.pos] == b']' {
                        self.pos += 1;
                    }
                    None
                }
                b'"' => {
                    let _ = self.scan_string()?;
                    None
                }
                _ => {
                    let start = self.pos;
                    while self.pos < self.bytes.len()
                        && !matches!(
                            self.bytes[self.pos],
                            b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n'
                        )
                    {
                        self.pos += 1;
                    }
                    if self.pos == start {
                        // Unexpected closing delimiter in malformed JSON: advance fail-closed.
                        self.pos += 1;
                    }
                    None
                }
            }
        }
    }
    let mut s = Scanner {
        src: text,
        bytes: text.as_bytes(),
        pos: 0,
    };
    s.scan_value()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_ws(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("deja-cfg-{name}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::canonicalize(&dir).unwrap()
    }

    #[test]
    fn action_fail_fast_min_wait_env_is_bounded() {
        let ws = temp_ws("ffmin");
        let cfg = ws.join("deja.config.json");
        fs::write(
            &cfg,
            r#"{"workspaceRoot":".","platform":"ios","appId":"dev.deja.app"}"#,
        )
        .unwrap();
        let load = |value: Option<&str>| {
            let mut env = BTreeMap::new();
            if let Some(v) = value {
                env.insert(
                    "DEJA_ACTION_FAIL_FAST_MIN_WAIT_MS".to_string(),
                    v.to_string(),
                );
            }
            load_config(&LoadConfigOptions {
                cwd: &ws,
                explicit_config: Some(&cfg),
                capability: CommandCapability::Static,
                device_override: None,
                build_override: None,
                env: &env,
            })
        };

        assert_eq!(load(None).unwrap().action_fail_fast_min_wait_ms, None);
        assert_eq!(
            load(Some("0")).unwrap().action_fail_fast_min_wait_ms,
            Some(0)
        );
        assert_eq!(
            load(Some(" 1500 ")).unwrap().action_fail_fast_min_wait_ms,
            Some(1500)
        );
        assert_eq!(
            load(Some("30000")).unwrap().action_fail_fast_min_wait_ms,
            Some(30_000)
        );
        for bad in ["30001", "-1", "", "fast"] {
            let err = load(Some(bad)).unwrap_err();
            assert!(
                err.0.contains("DEJA_ACTION_FAIL_FAST_MIN_WAIT_MS"),
                "{bad:?}: {}",
                err.0
            );
        }
    }

    #[test]
    fn capability_scoping_allows_missing_build_and_device_for_static_and_doctor() {
        let ws = temp_ws("cap");
        let cfg = ws.join("deja.config.json");
        fs::write(
            &cfg,
            r#"{"workspaceRoot":".","platform":"ios","appId":"dev.deja.app"}"#,
        )
        .unwrap();
        let empty = BTreeMap::new();

        for cap in [CommandCapability::Static, CommandCapability::Doctor] {
            let loaded = load_config(&LoadConfigOptions {
                cwd: &ws,
                explicit_config: Some(&cfg),
                capability: cap,
                device_override: None,
                build_override: None,
                env: &empty,
            })
            .expect("static/doctor should not require buildPath or device");
            assert_eq!(loaded.platform, "ios");
            assert!(loaded.build_path.is_none());
            assert!(loaded.device.is_none());
        }

        // Execute requires buildPath and device.
        let err = load_config(&LoadConfigOptions {
            cwd: &ws,
            explicit_config: Some(&cfg),
            capability: CommandCapability::Execute,
            device_override: None,
            build_override: None,
            env: &empty,
        })
        .expect_err("execute must require buildPath");
        assert!(err.to_string().contains("buildPath"));

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn only_the_test_capability_may_go_without_a_build() {
        let ws = temp_ws("installed-app");
        let load_raw = |platform: &str, build: Option<Value>, capability| {
            let mut config = serde_json::json!({
                "platform": platform,
                "appId": if platform == "web" { "http://127.0.0.1:4174" } else { "dev.deja.app" },
                "adapter": "a",
                "browser": "chromium",
                "device": if platform == "web" { "chromium" } else { "11111111-2222-3333-4444-555555555555" },
            });
            if let Some(build) = build {
                config["buildPath"] = build;
            }
            fs::write(ws.join("deja.config.json"), config.to_string()).unwrap();
            load_config(&LoadConfigOptions {
                cwd: &ws,
                explicit_config: None,
                capability,
                device_override: None,
                build_override: None,
                env: &BTreeMap::new(),
            })
        };
        let load = |platform: &str, build: Option<&str>, capability| {
            load_raw(platform, build.map(Value::from), capability)
        };
        let test = |installed_app| CommandCapability::Test { installed_app };
        fs::write(ws.join("App.bin"), "app").unwrap();

        // The flag wins over a `buildPath`, whether or not the build exists.
        for build in [None, Some("App.bin"), Some("gone.app")] {
            let config = load("ios", build, test(true)).unwrap();
            assert!(
                config.installed_app && config.build_path.is_none(),
                "{build:?}"
            );
        }
        for invalid in [Value::from(""), Value::from("  "), Value::from(7)] {
            let config = load_raw("ios", Some(invalid.clone()), test(true)).unwrap();
            assert!(config.installed_app && config.build_path.is_none());
            // Without the flag it is a mistake, not a missing build.
            for capability in [
                test(false),
                CommandCapability::Execute,
                CommandCapability::Gate,
            ] {
                let err = load_raw("ios", Some(invalid.clone()), capability).unwrap_err();
                assert!(err.to_string().contains("non-empty string"), "{err}");
            }
        }
        assert!(load("ios", None, test(false)).unwrap().installed_app);
        let config = load("ios", Some("App.bin"), test(false)).unwrap();
        assert!(!config.installed_app && config.build_path.is_some());
        let err = load("ios", Some("gone.app"), test(false)).unwrap_err();
        assert!(err.to_string().contains("does not exist"), "{err}");

        for platform in ["android", "web"] {
            let err = load(platform, Some("App.bin"), test(true)).unwrap_err();
            assert!(err.to_string().contains("--installed-app"), "{err}");
            let err = load(platform, None, test(false)).unwrap_err();
            assert!(err.to_string().contains("`buildPath` is required"), "{err}");
        }
        for capability in [CommandCapability::Execute, CommandCapability::Gate] {
            let err = load("ios", None, capability).unwrap_err();
            assert!(err.to_string().contains("`buildPath`"), "{err}");
            let config = load("ios", Some("App.bin"), capability).unwrap();
            assert!(!config.installed_app);
        }
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn device_precedence_and_empty_override_fail_closed() {
        let mut env = BTreeMap::new();
        env.insert(
            "DEJA_DEVICE".to_string(),
            "22222222-2222-2222-2222-222222222222".to_string(),
        );
        assert_eq!(
            resolve_device(
                Some("11111111-1111-1111-1111-111111111111"),
                &env,
                Some("33333333-3333-3333-3333-333333333333"),
            )
            .unwrap()
            .as_deref(),
            Some("11111111-1111-1111-1111-111111111111")
        );
        assert_eq!(
            resolve_device(None, &env, Some("33333333-3333-3333-3333-333333333333"))
                .unwrap()
                .as_deref(),
            Some("22222222-2222-2222-2222-222222222222")
        );
        assert!(resolve_device(Some("   "), &env, None).is_err());

        let mut empty_env = BTreeMap::new();
        empty_env.insert("DEJA_DEVICE".to_string(), "  ".to_string());
        assert!(
            resolve_device(
                None,
                &empty_env,
                Some("33333333-3333-3333-3333-333333333333")
            )
            .is_err()
        );
    }

    #[test]
    fn legacy_maestro_timeout_warns_and_executable_fails_closed() {
        let ws = temp_ws("legacy");
        let cfg = ws.join("deja.config.json");
        fs::write(
            &cfg,
            r#"{"workspaceRoot":".","platform":"ios","appId":"dev.deja.app","maestro":{"timeoutMs":45000}}"#,
        )
        .unwrap();
        let empty = BTreeMap::new();
        let loaded = load_config(&LoadConfigOptions {
            cwd: &ws,
            explicit_config: Some(&cfg),
            capability: CommandCapability::Static,
            device_override: None,
            build_override: None,
            env: &empty,
        })
        .unwrap();
        assert_eq!(loaded.timeout_ms, 45_000);
        assert!(
            loaded
                .warnings
                .iter()
                .any(|w| w.contains("maestro.timeoutMs"))
        );

        fs::write(
            &cfg,
            r#"{"workspaceRoot":".","platform":"ios","appId":"dev.deja.app","maestro":{"executable":"/bin/maestro"}}"#,
        )
        .unwrap();
        let err = load_config(&LoadConfigOptions {
            cwd: &ws,
            explicit_config: Some(&cfg),
            capability: CommandCapability::Static,
            device_override: None,
            build_override: None,
            env: &empty,
        })
        .expect_err("maestro.executable must fail closed");
        assert!(err.to_string().contains("no longer supported"));

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn remote_config_takes_its_token_only_from_the_environment() {
        const TOKEN: &str = "remote-token-123";
        let ws = temp_ws("remote");
        let cfg = ws.join("deja.config.json");
        let load = |remote: &str, env: &[(&str, &str)], capability| {
            fs::write(
                &cfg,
                format!(r#"{{"platform":"ios","appId":"dev.deja.app","remote":{remote}}}"#),
            )
            .unwrap();
            let env = env
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect();
            load_config(&LoadConfigOptions {
                cwd: &ws,
                explicit_config: Some(&cfg),
                capability,
                device_override: None,
                build_override: None,
                env: &env,
            })
        };
        let test = CommandCapability::Test {
            installed_app: false,
        };
        let full = r#"{"url":"https://runner.example.com","bearerTokenEnv":"DEJA_REMOTE_TOKEN","timeoutMs":5000}"#;
        let config = load(full, &[("DEJA_REMOTE_TOKEN", TOKEN)], test).unwrap();
        // Neither a simulator nor a build of this machine is needed.
        assert_eq!(config.device.as_deref(), Some(REMOTE_DEVICE));
        assert!(config.installed_app);
        let remote = config.remote.as_ref().unwrap();
        assert_eq!(remote.bearer_token.as_ref().unwrap().expose(), TOKEN);
        assert_eq!(remote.timeout_ms, 5_000);
        assert!(!format!("{remote:?}").contains(TOKEN));
        // So that reports hide it as well.
        assert_eq!(config.forbidden_values, [TOKEN]);

        // Commands without a device, such as `deja gate`, work without the token.
        let config = load(full, &[], CommandCapability::Static).unwrap();
        assert_eq!(config.remote.unwrap().bearer_token, None);
        let err = load(full, &[], test).unwrap_err().to_string();
        assert!(err.contains("DEJA_REMOTE_TOKEN"), "{err}");

        for (remote, expected) in [
            (r#""https://runner.example.com""#, "must be a JSON object"),
            (r#"{}"#, "`remote.url`"),
            (
                r#"{"url":"https://r.example","bearerToken":"remote-token-123"}"#,
                "a secret must not be in deja.config.json",
            ),
            (
                r#"{"url":"https://r.example","bearerTokenEnv":"remote-token-123"}"#,
                "not the token itself",
            ),
            (
                r#"{"url":"https://r.example","remote-token-123":true}"#,
                "unknown field",
            ),
            (
                r#"{"url":"https://me:remote-token-123@r.example"}"#,
                "user name, password",
            ),
            (r#"{"url":"http://runner.example.com"}"#, "plain http://"),
            (r#"{"url":"ws://runner.example.com"}"#, "https://"),
            (r#"{"url":"https://r.example","timeoutMs":0}"#, "timeoutMs"),
        ] {
            let err = load(remote, &[], CommandCapability::Static)
                .unwrap_err()
                .to_string();
            assert!(err.contains(expected), "{remote}: {err}");
            assert!(!err.contains(TOKEN), "{err}");
        }
        for remote in [
            r#"{"url":"http://127.0.0.1:9000"}"#,
            r#"{"url":"http://localhost:9000"}"#,
            r#"{"url":"http://runner.example.com","allowInsecureHttp":true}"#,
        ] {
            assert!(load(remote, &[], test).is_ok(), "{remote}");
        }

        // Without `remote`, a device is still required.
        assert_eq!(
            load("null", &[], CommandCapability::Static).unwrap().remote,
            None
        );
        assert!(
            load("null", &[], test)
                .unwrap_err()
                .to_string()
                .contains("target device")
        );
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn web_config_emulates_devices_and_opts_in_to_remote_urls() {
        let ws = temp_ws("web-emulation");
        fs::create_dir_all(ws.join("public")).unwrap();
        let cfg = ws.join("deja.config.json");
        let load = |platform: &str, app_id: &str, extra: &str, env: &[(&str, &str)]| {
            let device = if platform == "web" {
                "chromium"
            } else {
                "emulator-5554"
            };
            fs::write(
                &cfg,
                format!(
                    r#"{{"platform":"{platform}","appId":"{app_id}","adapter":"maestro-web/v1","browser":"chromium","device":"{device}","buildPath":"public"{extra}}}"#
                ),
            )
            .unwrap();
            let env = env
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect();
            load_config(&LoadConfigOptions {
                cwd: &ws,
                explicit_config: Some(&cfg),
                capability: CommandCapability::Static,
                device_override: None,
                build_override: None,
                env: &env,
            })
        };
        let (local, remote) = ("http://127.0.0.1:4174", "https://staging.example.com");
        let viewport = |config: &LoadedConfig| {
            WebViewport::parse(config.screen_size.as_ref()).expect("a valid viewport")
        };

        // Without the new settings, everything stays as the user wrote it.
        let plain = load("web", local, r#","screenSize":"1440x900""#, &[]).unwrap();
        assert_eq!(plain.screen_size, Some(serde_json::json!("1440x900")));
        assert!(!plain.allow_remote_url);
        assert_eq!(load("web", local, "", &[]).unwrap().screen_size, None);

        let phone = load("web", local, r#","deviceProfile":"iphone-15""#, &[]).unwrap();
        assert_eq!(viewport(&phone), WebViewport::profile("iphone-15").unwrap());
        // The flag wins over the profile of the config, and single settings over both.
        let mixed = load(
            "web",
            local,
            r#","deviceProfile":"iphone-15","screenSize":"400x800","deviceScaleFactor":2,"userAgent":"T""#,
            &[(DEVICE_PROFILE_ENV, "pixel-8")],
        )
        .unwrap();
        let mixed = viewport(&mixed);
        assert_eq!(mixed.runtime_suffix(true), {
            let mut expected = WebViewport::profile("pixel-8").unwrap();
            expected.screen_size = ScreenSize::new(400, 800).unwrap();
            expected.emulation.device_scale_factor = 2.0;
            expected.emulation.user_agent = Some("T".to_string());
            expected.runtime_suffix(true)
        });
        let single = load("web", local, r#","mobile":true"#, &[]).unwrap();
        assert!(viewport(&single).emulation.has_touch);

        let refused = load("web", remote, "", &[]).unwrap_err().to_string();
        assert!(refused.contains("--allow-remote-url"), "{refused}");
        for (extra, env) in [
            (r#","allowRemoteUrl":true"#, &[][..]),
            ("", &[(ALLOW_REMOTE_URL_ENV, "1")]),
        ] {
            let allowed = load("web", remote, extra, env).unwrap();
            assert!(allowed.allow_remote_url);
            assert!(viewport(&allowed).allow_remote_url);
        }

        for (extra, name) in [
            (r#","deviceProfile":"nokia""#, "deviceProfile"),
            (r#","mobile":"yes""#, "mobile"),
            (r#","deviceScaleFactor":-1"#, "deviceScaleFactor"),
            (r#","allowRemoteUrl":"yes""#, "allowRemoteUrl"),
        ] {
            let err = load("web", local, extra, &[]).unwrap_err().to_string();
            assert!(err.contains(name), "{err}");
        }

        let android = load("android", "a.b", "", &[(DEVICE_PROFILE_ENV, "ipad")]).unwrap();
        assert!(android.warnings.iter().any(|w| w.contains("only apply")));
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn web_config_validates_screen_size_device_and_loopback_app_id() {
        let ws = temp_ws("web-cfg");
        fs::create_dir_all(ws.join("public")).unwrap();
        let cfg = ws.join("deja.config.json");
        let empty = BTreeMap::new();

        // Valid string and object `screenSize` forms succeed.
        for sz in [r#""1280x800""#, r#"{"width": 1024, "height": 768}"#] {
            fs::write(
                &cfg,
                format!(
                    r#"{{"workspaceRoot":".","platform":"web","appId":"http://127.0.0.1:4174","adapter":"maestro-web@2.12.0","browser":"chromium","device":"chromium","buildPath":"public","headless":true,"screenSize":{sz}}}"#
                ),
            )
            .unwrap();
            let loaded = load_config(&LoadConfigOptions {
                cwd: &ws,
                explicit_config: Some(&cfg),
                capability: CommandCapability::Execute,
                device_override: None,
                build_override: None,
                env: &empty,
            })
            .expect("valid web config should load");
            assert_eq!(loaded.headless, Some(true));
            assert!(loaded.screen_size.is_some());
        }

        // Invalid `screenSize` fails closed.
        fs::write(
            &cfg,
            r#"{"workspaceRoot":".","platform":"web","appId":"http://127.0.0.1:4174","adapter":"maestro-web@2.12.0","browser":"chromium","device":"chromium","buildPath":"public","screenSize":"50x50"}"#,
        )
        .unwrap();
        let err = load_config(&LoadConfigOptions {
            cwd: &ws,
            explicit_config: Some(&cfg),
            capability: CommandCapability::Static,
            device_override: None,
            build_override: None,
            env: &empty,
        })
        .expect_err("out-of-bounds screenSize must fail closed");
        assert!(err.to_string().contains("screenSize"));

        // Non-`chromium` device fails closed on Execute and Doctor.
        fs::write(
            &cfg,
            r#"{"workspaceRoot":".","platform":"web","appId":"http://127.0.0.1:4174","adapter":"maestro-web@2.12.0","browser":"chromium","device":"firefox","buildPath":"public"}"#,
        )
        .unwrap();
        for cap in [CommandCapability::Execute, CommandCapability::Doctor] {
            let err = load_config(&LoadConfigOptions {
                cwd: &ws,
                explicit_config: Some(&cfg),
                capability: cap,
                device_override: None,
                build_override: None,
                env: &empty,
            })
            .expect_err("non-chromium web device must fail closed");
            assert!(err.to_string().contains("chromium"));
        }

        // Userinfo `@` bypass in web `appId` fails closed.
        fs::write(
            &cfg,
            r#"{"workspaceRoot":".","platform":"web","appId":"http://localhost@evil.com:4174","adapter":"maestro-web@2.12.0","browser":"chromium"}"#,
        )
        .unwrap();
        assert!(
            load_config(&LoadConfigOptions {
                cwd: &ws,
                explicit_config: Some(&cfg),
                capability: CommandCapability::Static,
                device_override: None,
                build_override: None,
                env: &empty,
            })
            .is_err()
        );

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn android_config_allows_crash_report_grace_ms_and_validates_serial() {
        let ws = temp_ws("android-cfg");
        let apk = ws.join("app.apk");
        fs::write(&apk, b"PK\x03\x04dummy").unwrap();
        let cfg = ws.join("deja.config.json");
        let empty = BTreeMap::new();

        fs::write(
            &cfg,
            r#"{"workspaceRoot":".","platform":"android","appId":"com.example.app","buildPath":"app.apk","device":"emulator-5554","crashReportGraceMs":3500}"#,
        )
        .unwrap();
        let loaded = load_config(&LoadConfigOptions {
            cwd: &ws,
            explicit_config: Some(&cfg),
            capability: CommandCapability::Execute,
            device_override: None,
            build_override: None,
            env: &empty,
        })
        .expect("valid android config with crashReportGraceMs should load");
        assert_eq!(loaded.platform, "android");
        assert_eq!(loaded.crash_report_grace_ms, 3_500);
        assert_eq!(loaded.device.as_deref(), Some("emulator-5554"));

        // Invalid Android serial fails closed on Execute and Doctor.
        fs::write(
            &cfg,
            r#"{"workspaceRoot":".","platform":"android","appId":"com.example.app","buildPath":"app.apk","device":"-bad-serial"}"#,
        )
        .unwrap();
        for cap in [CommandCapability::Execute, CommandCapability::Doctor] {
            let err = load_config(&LoadConfigOptions {
                cwd: &ws,
                explicit_config: Some(&cfg),
                capability: cap,
                device_override: None,
                build_override: None,
                env: &empty,
            })
            .expect_err("invalid Android serial must fail closed");
            assert!(err.to_string().contains("serial") || err.to_string().contains("ADB"));
        }

        // Web still rejects crashReportGraceMs.
        fs::write(
            &cfg,
            r#"{"workspaceRoot":".","platform":"web","appId":"http://127.0.0.1:4174","adapter":"maestro-web@2.12.0","browser":"chromium","crashReportGraceMs":1000}"#,
        )
        .unwrap();
        let err = load_config(&LoadConfigOptions {
            cwd: &ws,
            explicit_config: Some(&cfg),
            capability: CommandCapability::Static,
            device_override: None,
            build_override: None,
            env: &empty,
        })
        .expect_err("web must reject crashReportGraceMs");
        assert!(err.to_string().contains("crashReportGraceMs"));

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn budgets_and_quarantine_are_validated() {
        let ws = temp_ws("budgets");
        let load = |extra: Value| {
            let mut config = serde_json::json!({"platform": "ios", "appId": "dev.deja.app"});
            let fields = extra.as_object().unwrap().clone();
            config.as_object_mut().unwrap().extend(fields);
            let opts = LoadConfigOptions {
                cwd: &ws,
                explicit_config: None,
                capability: CommandCapability::Static,
                device_override: None,
                build_override: None,
                env: &BTreeMap::new(),
            };
            parse_config(&config.to_string(), ws.join("deja.config.json"), &opts)
        };
        let plain = load(serde_json::json!({})).unwrap();
        assert!(plain.budgets.is_empty() && plain.quarantine.is_empty());

        let loaded = load(serde_json::json!({
            "defaultMaxRegressionPct": 40,
            "budgets": {
                "./flows/Login.yaml": {"maxDurationMs": 15000, "maxRegressionPct": 12.5},
                "checkout": {"maxDurationMs": 900},
            },
            "quarantine": ["flows/a.yaml"],
        }))
        .unwrap();
        let limits = |key: &str| {
            let budgets = loaded.budgets.for_goal(key);
            (budgets.max_duration_ms, budgets.regression_pct)
        };
        assert_eq!(limits("flows/login.yaml"), (Some(15_000), Some(12.5)));
        assert_eq!(limits("checkout"), (Some(900), Some(40.0)));
        assert_eq!(limits("other"), (None, Some(40.0)));
        assert_eq!(loaded.quarantine, ["flows/a.yaml"]);

        for (bad, reason) in [
            (serde_json::json!({"budgets": []}), "`budgets` must be"),
            (serde_json::json!({"budgets": {"a": 5}}), "`budgets.a` must"),
            (
                serde_json::json!({"budgets": {" ": {"maxDurationMs": 5}}}),
                "key",
            ),
            (
                serde_json::json!({"budgets": {"a": {}}}),
                "`budgets.a` needs",
            ),
            (
                serde_json::json!({"budgets": {"a": {"maxDurationMs": 0}}}),
                "greater than 0",
            ),
            (
                serde_json::json!({"budgets": {"a": {"maxDurationMs": 1.5}}}),
                "integer",
            ),
            (
                serde_json::json!({"budgets": {"a": {"maxRegressionPct": 0}}}),
                "greater than 0",
            ),
            (
                serde_json::json!({"budgets": {"a": {"maxRegressionPct": -5}}}),
                "greater than 0",
            ),
            (
                serde_json::json!({"budgets": {"a": {"maxDuration": 5}}}),
                "not a budget",
            ),
            (
                serde_json::json!({"budgets": {"a": {"maxDurationMs": 5}, " A ": {"maxDurationMs": 6}}}),
                "more than one",
            ),
            (
                serde_json::json!({"defaultMaxRegressionPct": 0}),
                "defaultMaxRegressionPct",
            ),
            (
                serde_json::json!({"defaultMaxRegressionPct": "25"}),
                "defaultMaxRegressionPct",
            ),
            (serde_json::json!({"quarantine": "a.yaml"}), "`quarantine`"),
            (serde_json::json!({"quarantine": [1]}), "`quarantine`"),
            (serde_json::json!({"quarantine": ["a\nb"]}), "`quarantine`"),
        ] {
            let err = load(bad.clone()).expect_err(&bad.to_string()).to_string();
            assert!(err.contains(reason), "{bad}: {err}");
        }
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn affected_sources_validates_keys_tags_and_globs() {
        let ws = temp_ws("affected-sources");
        let cfg = ws.join("deja.config.json");
        let empty = BTreeMap::new();

        fs::write(
            &cfg,
            r#"{
                "workspaceRoot": ".",
                "platform": "ios",
                "appId": "dev.deja.app",
                "affectedSources": {
                    "checkout": ["src/checkout/**", "src/shared/{cart,pay}.swift"],
                    "Checkout [guest": ["src/guest/**"],
                    "flows/auth/*.yaml": ["ios/Auth/**"],
                    "tag:payments": ["src/billing/**"]
                }
            }"#,
        )
        .unwrap();
        let loaded = load_config(&LoadConfigOptions {
            cwd: &ws,
            explicit_config: Some(&cfg),
            capability: CommandCapability::Static,
            device_override: None,
            build_override: None,
            env: &empty,
        })
        .expect("valid affectedSources must load");
        assert_eq!(loaded.affected_sources.len(), 4);
        assert_eq!(
            loaded.affected_sources.get("tag:payments").unwrap(),
            &vec!["src/billing/**".to_string()]
        );
        assert_eq!(
            loaded.affected_sources.get("Checkout [guest").unwrap(),
            &vec!["src/guest/**".to_string()]
        );

        // Invalid shapes / unsafe keys / invalid value globs must fail closed.
        for bad_json in [
            r#"{"workspaceRoot":".","platform":"ios","appId":"dev.deja.app","affectedSources":[]}"#,
            r#"{"workspaceRoot":".","platform":"ios","appId":"dev.deja.app","affectedSources":{"":"src/**"}}"#,
            r#"{"workspaceRoot":".","platform":"ios","appId":"dev.deja.app","affectedSources":{"bad\nkey":["src/**"]}}"#,
            r#"{"workspaceRoot":".","platform":"ios","appId":"dev.deja.app","affectedSources":{"checkout":"src/**"}}"#,
            r#"{"workspaceRoot":".","platform":"ios","appId":"dev.deja.app","affectedSources":{"checkout":["../escape/**"]}}"#,
            r#"{"workspaceRoot":".","platform":"ios","appId":"dev.deja.app","affectedSources":{"checkout":["src/[unclosed"]}}"#,
            r#"{"workspaceRoot":".","platform":"ios","appId":"dev.deja.app","affectedSources":{"tag:":["src/**"]}}"#,
        ] {
            fs::write(&cfg, bad_json).unwrap();
            assert!(
                load_config(&LoadConfigOptions {
                    cwd: &ws,
                    explicit_config: Some(&cfg),
                    capability: CommandCapability::Static,
                    device_override: None,
                    build_override: None,
                    env: &empty,
                })
                .is_err(),
                "expected invalid affectedSources config to fail: {bad_json}"
            );
        }

        let _ = fs::remove_dir_all(&ws);
    }
}
