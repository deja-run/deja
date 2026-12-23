//! `deja runner cache-key` and `deja runner warmup` — build the native device runner ahead of time,
//! so that CI can cache it and the first test does not wait for `xcodebuild`.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::time::Instant;

use deja_driver_ios::{
    IosDriverError, IosRunnerCacheKey, Simctl, SimctlEnv, ios_runner_cache_dir,
    ios_runner_cache_key, resolve_deja_home, validate_udid, warmup_ios_runner,
};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use crate::CliDeps;
use crate::cli::{RunnerArgs, RunnerCommand, RunnerPlatform};
use crate::driver_factory::simctl_env_from_map;
use crate::exit_codes::{EXIT_FAILURE, EXIT_OK, EXIT_USAGE_OR_CONFIG, exit_code_for_cancel_signal};
use crate::output::RedactionContext;

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A finished runner build.
struct Warmed {
    cache_hit: bool,
    build_dir: PathBuf,
}

/// The parts that need Xcode, so that tests run without it.
trait RunnerBuilder: Send + Sync {
    fn cache_key<'a>(
        &'a self,
        cancel: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<IosRunnerCacheKey, IosDriverError>>;

    fn warmup<'a>(
        &'a self,
        deja_home: &'a Path,
        key: &'a IosRunnerCacheKey,
        cancel: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<Warmed, IosDriverError>>;

    /// Whether a simulator with this UDID exists.
    fn has_simulator<'a>(&'a self, udid: &'a str) -> BoxFuture<'a, Result<bool, IosDriverError>>;
}

struct XcodeBuilder {
    env: SimctlEnv,
}

impl RunnerBuilder for XcodeBuilder {
    fn cache_key<'a>(
        &'a self,
        cancel: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<IosRunnerCacheKey, IosDriverError>> {
        Box::pin(ios_runner_cache_key(&self.env, cancel))
    }

    fn warmup<'a>(
        &'a self,
        deja_home: &'a Path,
        key: &'a IosRunnerCacheKey,
        cancel: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<Warmed, IosDriverError>> {
        Box::pin(async move {
            let build = warmup_ios_runner(deja_home, key, &self.env, cancel).await?;
            Ok(Warmed {
                cache_hit: build.was_cache_hit,
                build_dir: build.cache_dir,
            })
        })
    }

    fn has_simulator<'a>(&'a self, udid: &'a str) -> BoxFuture<'a, Result<bool, IosDriverError>> {
        Box::pin(async move {
            let devices = Simctl::with_env(self.env.clone()).list_devices().await?;
            Ok(devices
                .iter()
                .any(|device| device.is_available && device.udid.eq_ignore_ascii_case(udid)))
        })
    }
}

pub async fn run(args: &RunnerArgs, json_mode: bool, deps: &CliDeps) -> u8 {
    let builder = XcodeBuilder {
        env: simctl_env_from_map(&deps.env),
    };
    run_with(args, json_mode, deps, &builder).await
}

struct RunnerError {
    code: &'static str,
    message: String,
    exit_code: u8,
}

impl RunnerError {
    fn usage(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            exit_code: EXIT_USAGE_OR_CONFIG,
        }
    }

    fn cancelled(deps: &CliDeps) -> Self {
        let signal = deps.cancel_signal.load(std::sync::atomic::Ordering::SeqCst);
        Self {
            code: "CANCELLED",
            message: "cancelled".to_string(),
            exit_code: exit_code_for_cancel_signal(signal),
        }
    }
}

async fn run_with(
    args: &RunnerArgs,
    json_mode: bool,
    deps: &CliDeps,
    builder: &dyn RunnerBuilder,
) -> u8 {
    let redaction = RedactionContext::new(&deps.cwd, deps.home_dir.as_deref(), &[], &deps.env);
    match execute(args, deps, builder).await {
        Ok((payload, text)) => {
            // Paths are printed as they are: a CI step passes them on to its cache.
            if json_mode {
                deps.output.writeln_stdout(
                    &serde_json::to_string_pretty(&payload).expect("runner JSON serializes"),
                );
            } else {
                deps.output.writeln_stdout(&text);
            }
            EXIT_OK
        }
        Err(err) => {
            let message = redaction.redact_str(&err.message);
            if json_mode {
                let payload = json!({ "error": { "code": err.code, "message": message } });
                deps.output.writeln_stdout(
                    &serde_json::to_string_pretty(&payload).expect("error JSON serializes"),
                );
            } else {
                deps.output
                    .writeln_stderr(&format!("deja runner error: {message}"));
            }
            err.exit_code
        }
    }
}

async fn execute(
    args: &RunnerArgs,
    deps: &CliDeps,
    builder: &dyn RunnerBuilder,
) -> Result<(Value, String), RunnerError> {
    let platform = match args.command {
        RunnerCommand::CacheKey(ref args) => args.platform,
        RunnerCommand::Warmup(ref args) => args.platform,
    };
    if platform == RunnerPlatform::Android {
        return Err(RunnerError::usage(
            "UNSUPPORTED_PLATFORM",
            "the Android agent ships inside Déjà, so there is nothing to build; only `--platform ios` is supported",
        ));
    }
    let home_override = deps.env.get("DEJA_HOME").filter(|home| !home.is_empty());
    let deja_home = resolve_deja_home(home_override.map(Path::new))
        .map_err(|err| RunnerError::usage("DEJA_HOME_ERROR", err.to_string()))?;

    let started = Instant::now();
    let key = match builder.cache_key(&deps.cancel).await {
        Ok(key) => key,
        Err(_) if deps.cancel.is_cancelled() => return Err(RunnerError::cancelled(deps)),
        Err(err) => {
            return Err(RunnerError::usage(
                "XCODE_UNAVAILABLE",
                format!("the iOS runner needs macOS with Xcode and an iOS simulator SDK: {err}"),
            ));
        }
    };
    let cache_dir = ios_runner_cache_dir(&deja_home, &key.cache_key);

    let RunnerCommand::Warmup(ref warmup) = args.command else {
        let payload = json!({
            "platform": "ios",
            "cache_key": key.cache_key,
            "cache_dir": cache_dir,
            "xcode_version": key.toolchain.xcode_version,
            "xcode_build": key.toolchain.xcode_build,
            "ios_sdk": key.toolchain.ios_sdk,
            "arch": key.arch,
        });
        return Ok((payload, key.cache_key));
    };

    if let Some(ref device) = warmup.device {
        let udid = validate_udid(device.trim())
            .map_err(|err| RunnerError::usage("INVALID_DEVICE", err.to_string()))?;
        let found = tokio::select! {
            biased;
            () = deps.cancel.cancelled() => return Err(RunnerError::cancelled(deps)),
            found = builder.has_simulator(&udid) => found,
        };
        match found {
            Ok(true) => {}
            Ok(false) => {
                return Err(RunnerError::usage(
                    "DEVICE_NOT_FOUND",
                    format!("no available simulator has the UDID {udid}"),
                ));
            }
            Err(err) => {
                return Err(RunnerError::usage(
                    "XCODE_UNAVAILABLE",
                    format!("cannot list simulators: {err}"),
                ));
            }
        }
    }

    let warmed = match builder.warmup(&deja_home, &key, &deps.cancel).await {
        Ok(warmed) => warmed,
        Err(_) if deps.cancel.is_cancelled() => return Err(RunnerError::cancelled(deps)),
        Err(err) => {
            return Err(RunnerError {
                code: "RUNNER_BUILD_FAILED",
                message: err.to_string(),
                exit_code: EXIT_FAILURE,
            });
        }
    };
    let duration_ms = started.elapsed().as_millis() as u64;
    let text = format!(
        "Déjà runner ready ({}, {duration_ms}ms)\n  cache key: {}\n  build dir: {}",
        if warmed.cache_hit {
            "already built"
        } else {
            "built now"
        },
        key.cache_key,
        warmed.build_dir.display()
    );
    let payload = json!({
        "platform": "ios",
        "cache_hit": warmed.cache_hit,
        "cache_key": key.cache_key,
        "build_dir": warmed.build_dir,
        "duration_ms": duration_ms,
    });
    Ok((payload, text))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use deja_driver_ios::ToolchainInfo;

    use super::*;
    use crate::cli::{RunnerCacheKeyArgs, RunnerWarmupArgs};
    use crate::driver_factory::{
        DoctorCheck, DoctorProbeRequest, DoctorProbes, FactoryFuture, RealDriverFactory,
    };
    use crate::exit_codes::{CANCEL_SIGNAL_SIGTERM, EXIT_SIGTERM};
    use crate::output::{CapturedOutput, OutputSink};

    const UDID: &str = "11111111-2222-3333-4444-555555555555";

    struct NoProbes;
    impl DoctorProbes for NoProbes {
        fn probe<'a>(
            &'a self,
            _req: &'a DoctorProbeRequest,
        ) -> FactoryFuture<'a, Vec<DoctorCheck>> {
            Box::pin(async { Vec::new() })
        }
    }

    /// Builds on the first warmup and has the build cached after that.
    #[derive(Default)]
    struct StubBuilder {
        no_xcode: bool,
        broken: bool,
        warmups: AtomicUsize,
    }

    impl RunnerBuilder for StubBuilder {
        fn cache_key<'a>(
            &'a self,
            _cancel: &'a CancellationToken,
        ) -> BoxFuture<'a, Result<IosRunnerCacheKey, IosDriverError>> {
            Box::pin(async move {
                if self.no_xcode {
                    return Err(IosDriverError::CommandSpawn {
                        program: "xcodebuild".to_string(),
                        source: std::io::ErrorKind::NotFound.into(),
                    });
                }
                Ok(IosRunnerCacheKey::new(ToolchainInfo {
                    xcode_version: "27.2".to_string(),
                    xcode_build: "27B52".to_string(),
                    ios_sdk: "27.2".to_string(),
                }))
            })
        }

        fn warmup<'a>(
            &'a self,
            deja_home: &'a Path,
            key: &'a IosRunnerCacheKey,
            cancel: &'a CancellationToken,
        ) -> BoxFuture<'a, Result<Warmed, IosDriverError>> {
            Box::pin(async move {
                if cancel.is_cancelled() {
                    return Err(IosDriverError::Cancelled);
                }
                if self.broken {
                    return Err(IosDriverError::AgentStartupFailed("no luck".to_string()));
                }
                Ok(Warmed {
                    cache_hit: self.warmups.fetch_add(1, Ordering::SeqCst) > 0,
                    build_dir: ios_runner_cache_dir(deja_home, &key.cache_key),
                })
            })
        }

        fn has_simulator<'a>(
            &'a self,
            udid: &'a str,
        ) -> BoxFuture<'a, Result<bool, IosDriverError>> {
            Box::pin(async move { Ok(udid == UDID) })
        }
    }

    fn deps() -> (CliDeps, Arc<Mutex<CapturedOutput>>) {
        let (output, captured) = OutputSink::captured();
        let deps = CliDeps {
            cwd: std::env::temp_dir(),
            home_dir: None,
            env: BTreeMap::from([("DEJA_HOME".to_string(), "/deja-home".to_string())]),
            output,
            driver_factory: Arc::new(RealDriverFactory),
            doctor_probes: Arc::new(NoProbes),
            cancel: CancellationToken::new(),
            cancel_signal: Arc::new(AtomicU8::new(0)),
            net: None,
        };
        (deps, captured)
    }

    fn cache_key(platform: RunnerPlatform) -> RunnerArgs {
        RunnerArgs {
            command: RunnerCommand::CacheKey(RunnerCacheKeyArgs { platform }),
        }
    }

    fn warmup(device: Option<&str>) -> RunnerArgs {
        RunnerArgs {
            command: RunnerCommand::Warmup(RunnerWarmupArgs {
                platform: RunnerPlatform::Ios,
                device: device.map(ToString::to_string),
            }),
        }
    }

    async fn run_json(args: &RunnerArgs, builder: &StubBuilder) -> (u8, Value) {
        let (deps, captured) = deps();
        let code = run_with(args, true, &deps, builder).await;
        let stdout = captured.lock().unwrap().stdout.clone();
        (code, serde_json::from_str(&stdout).unwrap())
    }

    #[tokio::test]
    async fn cache_key_prints_only_the_key_and_never_builds() {
        let builder = StubBuilder::default();
        let (deps, captured) = deps();
        let args = cache_key(RunnerPlatform::Ios);
        assert_eq!(run_with(&args, false, &deps, &builder).await, EXIT_OK);
        let key = captured.lock().unwrap().stdout.trim().to_string();
        assert!(key.starts_with("27B52-27.2-"), "{key}");

        let (code, out) = run_json(&args, &builder).await;
        assert_eq!(code, EXIT_OK);
        assert_eq!(out["cache_key"], key);
        assert_eq!(
            out["cache_dir"],
            format!("/deja-home/ios-runner/builds/{key}")
        );
        assert_eq!(builder.warmups.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn warmup_builds_once_and_then_hits_the_cache() {
        let builder = StubBuilder::default();
        for hit in [false, true] {
            let (code, out) = run_json(&warmup(Some(UDID)), &builder).await;
            assert_eq!(code, EXIT_OK, "{out}");
            assert_eq!(out["cache_hit"], hit);
            assert!(out["duration_ms"].is_u64());
            let key = out["cache_key"].as_str().unwrap();
            assert_eq!(
                out["build_dir"],
                format!("/deja-home/ios-runner/builds/{key}")
            );
        }
    }

    #[tokio::test]
    async fn problems_have_their_own_exit_codes() {
        let no_xcode = StubBuilder {
            no_xcode: true,
            ..StubBuilder::default()
        };
        let broken = StubBuilder {
            broken: true,
            ..StubBuilder::default()
        };
        let ok = StubBuilder::default();
        for (args, builder, exit_code, code) in [
            (
                cache_key(RunnerPlatform::Android),
                &ok,
                2,
                "UNSUPPORTED_PLATFORM",
            ),
            (
                cache_key(RunnerPlatform::Ios),
                &no_xcode,
                2,
                "XCODE_UNAVAILABLE",
            ),
            (warmup(None), &no_xcode, 2, "XCODE_UNAVAILABLE"),
            (warmup(Some("iPhone 17")), &ok, 2, "INVALID_DEVICE"),
            (
                warmup(Some("99999999-2222-3333-4444-555555555555")),
                &ok,
                2,
                "DEVICE_NOT_FOUND",
            ),
            (warmup(None), &broken, 1, "RUNNER_BUILD_FAILED"),
        ] {
            let (actual, out) = run_json(&args, builder).await;
            assert_eq!(actual, exit_code, "{out}");
            assert_eq!(out["error"]["code"], code);
        }
        assert_eq!(ok.warmups.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn cancelling_a_warmup_exits_with_the_signal_code() {
        let (deps, _) = deps();
        deps.cancel_signal
            .store(CANCEL_SIGNAL_SIGTERM, Ordering::SeqCst);
        deps.cancel.cancel();
        let code = run_with(&warmup(None), true, &deps, &StubBuilder::default()).await;
        assert_eq!(code, EXIT_SIGTERM);
    }
}
