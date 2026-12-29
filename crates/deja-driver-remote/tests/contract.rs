//! `deja-remote-driver/v1` against a mock runner on loopback.

mod support;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use deja_driver_remote::{
    ObservationSink, RedactedToken, RemoteDriver, RemoteDriverConfig, RemoteObservation,
};
use deja_flow::{
    ActAction, ActPayload, CancellationToken, DriverCapability, DriverError, FlowExecutionConfig,
    FlowExecutor, LaunchOptions, OpenLinkOptions, PlatformDriver, Selector, UiPoint,
    WaitSelectorRequest,
};
use serde_json::json;
use support::{
    APP_ID, CAPABILITIES, MockRunner, PNG, Request, Response, VERSION, capabilities, health, shop,
    shop_on,
};

const TOKEN: &str = "s3cr3t/token+value==";

fn config(runner: &MockRunner) -> RemoteDriverConfig {
    RemoteDriverConfig::new(&runner.url, "ios")
        .with_token(Some(RedactedToken::new(TOKEN).unwrap()))
        .with_request_timeout(Duration::from_secs(5))
}

fn driver(runner: &MockRunner) -> RemoteDriver {
    RemoteDriver::new(config(runner)).unwrap()
}

/// A runner that connects, and answers every other request with `answer`.
async fn runner(answer: impl Fn(&Request) -> Response + Send + Sync + 'static) -> MockRunner {
    MockRunner::start(move |request| match request.path.as_str() {
        "/health" => health(),
        "/capabilities" => capabilities(&CAPABILITIES),
        _ => answer(request),
    })
    .await
}

fn tap(return_hierarchy: bool) -> ActPayload {
    ActPayload {
        app_id: APP_ID.to_string(),
        action: ActAction::Tap { x: 1.0, y: 2.0 },
        post_action_delay_ms: None,
        return_hierarchy,
        include_system_ui: false,
        known_hash: None,
    }
}

fn temp_workspace(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("deja-remote-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test]
async fn negotiation_maps_what_both_sides_know() {
    let runner = MockRunner::start(shop(&CAPABILITIES)).await;
    let driver = driver(&runner);
    let cancel = CancellationToken::new();
    assert_eq!(driver.platform(), "ios");
    assert_eq!(driver.capabilities().iter().count(), 0);
    driver.ensure_session(&cancel).await.unwrap();
    assert_eq!(runner.names(), ["/health", "/capabilities"]);
    assert!(
        driver
            .capabilities()
            .supports(DriverCapability::CompoundAct)
    );
    assert!(!driver.capabilities().supports(DriverCapability::SystemBack));
    assert_eq!(driver.capabilities().iter().count(), CAPABILITIES.len() - 1);
    assert_eq!(driver.session_id(), Some("session-1"));

    driver.ensure_session(&cancel).await.unwrap();
    assert_eq!(runner.names(), ["/health", "/capabilities", "/health"]);
    assert_eq!(driver.session_attach_count(), Some(1));
}

#[tokio::test]
async fn negotiation_refuses_other_versions_and_platforms() {
    let health_with = |version: &str, platform: &str, ok: bool| json!({ "ok": ok, "protocolVersion": version, "platform": platform });
    for (body, expected) in [
        (
            health_with("deja-remote-driver/v2", "ios", true),
            "speaks protocol",
        ),
        (json!({ "status": "up" }), "speaks protocol \"unknown\""),
        (health_with(VERSION, "windows", true), "unknown platform"),
        (health_with(VERSION, "android", true), "drives \"android\""),
        (health_with(VERSION, "ios", false), "not ready"),
    ] {
        let runner = MockRunner::start(move |_| Response::json(200, &body)).await;
        let driver = driver(&runner);
        let cancel = CancellationToken::new();
        let err = driver.ensure_session(&cancel).await.unwrap_err();
        assert!(err.to_string().contains(expected), "{err}");
        // Not usable afterwards either.
        assert!(driver.stop_app(APP_ID, &cancel).await.is_err());
        assert!(runner.names().iter().all(|name| name == "/health"));
    }

    // The second answer is checked like the first.
    let runner = MockRunner::start(|request| match request.path.as_str() {
        "/health" => health(),
        _ => Response::json(
            200,
            &json!({ "protocolVersion": "v9", "platform": "ios", "capabilities": [] }),
        ),
    })
    .await;
    let err = driver(&runner)
        .ensure_session(&CancellationToken::new())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("\"v9\""), "{err}");
}

#[tokio::test]
async fn missing_capabilities_fail_before_any_request() {
    let runner = MockRunner::start(shop(&["compound_act"])).await;
    let driver = driver(&runner);
    let cancel = CancellationToken::new();
    let clear = LaunchOptions {
        clear_state: true,
        ..LaunchOptions::default()
    };
    let wait =
        WaitSelectorRequest::visible(APP_ID, Selector::by_text("Shop"), Duration::from_secs(1));
    for (result, expected) in [
        (
            driver.back(APP_ID, &cancel).await,
            DriverCapability::SystemBack,
        ),
        (
            driver.clear_state(APP_ID, &cancel).await,
            DriverCapability::ClearState,
        ),
        (
            driver.clear_keychain(&cancel).await,
            DriverCapability::ClearKeychain,
        ),
        (
            driver.launch_app(APP_ID, &clear, &cancel).await,
            DriverCapability::ClearState,
        ),
        (
            driver.check_app_crash(APP_ID, 0, &cancel).await.map(drop),
            DriverCapability::AppCrashReports,
        ),
        (
            driver
                .hierarchy(APP_ID, false, None, &cancel)
                .await
                .map(drop),
            DriverCapability::AccessibilityTree,
        ),
        (
            driver.wait_for_selector(&wait, &cancel).await.map(drop),
            DriverCapability::AccessibilityTree,
        ),
        (
            driver
                .hierarchy_with_css(APP_ID, &["a".to_string()], &cancel)
                .await
                .map(drop),
            DriverCapability::AccessibilityTree,
        ),
        (
            driver.set_clipboard("x", &cancel).await,
            DriverCapability::Clipboard,
        ),
    ] {
        match result {
            Err(DriverError::Unsupported(err)) => {
                assert_eq!(err.capability, expected);
                assert_eq!(err.platform, "ios");
            }
            other => panic!("{expected}: {other:?}"),
        }
    }
    assert_eq!(runner.names(), ["/health", "/capabilities"]);
}

#[tokio::test]
async fn errors_of_the_runner_become_driver_errors() {
    let fail = |status, body| async move {
        let runner = runner(move |_| Response::json(status, &body)).await;
        let driver = driver(&runner);
        let cancel = CancellationToken::new();
        let act = driver
            .tap_point(APP_ID, UiPoint::new(1.0, 1.0), &cancel)
            .await;
        let capture = driver.hierarchy(APP_ID, false, None, &cancel).await;
        (act.unwrap_err(), capture.unwrap_err())
    };
    let (act, _) = fail(
        501,
        json!({ "code": "unsupported_capability", "message": "no", "capability": "system_back" }),
    )
    .await;
    assert!(
        matches!(&act, DriverError::Unsupported(err) if err.capability == DriverCapability::SystemBack),
        "{act:?}"
    );
    // Not a capability that Déjà has a name for.
    let (act, _) = fail(501, json!({ "code": "unsupported_capability" })).await;
    assert!(
        matches!(&act, DriverError::InvalidArgument(detail) if detail.contains("`tap_point`")),
        "{act:?}"
    );
    let (act, capture) = fail(504, json!({ "code": "timeout", "message": "slow" })).await;
    assert!(matches!(act, DriverError::Timeout { .. }), "{act:?}");
    assert!(capture.is_unreadable_tree(), "{capture:?}");
    let (act, _) = fail(400, json!({ "code": "invalid_argument", "message": "bad" })).await;
    assert!(matches!(act, DriverError::InvalidArgument(_)), "{act:?}");
    let (act, _) = fail(500, json!({ "code": "app_crashed", "message": "SIGSEGV" })).await;
    assert!(matches!(act, DriverError::AppCrashed(_)), "{act:?}");
    let (act, capture) = fail(
        503,
        json!({ "code": "transport", "message": "device gone" }),
    )
    .await;
    assert!(
        matches!(
            act,
            DriverError::Transport {
                transient: false,
                ..
            }
        ),
        "{act:?}"
    );
    assert!(capture.is_unreadable_tree(), "{capture:?}");
    let (act, capture) = fail(500, json!({ "code": "internal", "message": "bug" })).await;
    assert!(matches!(act, DriverError::Transport { .. }), "{act:?}");
    assert!(!capture.is_unreadable_tree(), "{capture:?}");
    let (act, _) = fail(401, json!("who are you")).await;
    assert!(
        act.to_string().contains("HTTP 401 (check the bearer token"),
        "{act}"
    );
}

const FLOW: &str = r#"
appId: com.example.shop
---
- launchApp
- extendedWaitUntil:
    visible: "Log in"
    timeout: 5000
- tapOn:
    id: name
- inputText: Ada
- tapOn: "Log in"
- assertVisible: "Hello Ada"
- assertVisible: "Hello .*"
- assertNotVisible: "Log in"
- takeScreenshot: greeting
- stopApp
"#;

/// The same flow gives the same result, whether the runner does as much as possible itself or only the
/// least.
#[tokio::test]
async fn flows_replay_with_and_without_the_optional_capabilities() {
    for (name, names) in [
        ("full", &CAPABILITIES[..]),
        ("least", &["accessibility_tree"][..]),
    ] {
        let names: &'static [&'static str] = names;
        let runner = MockRunner::start(shop(names)).await;
        let driver = driver(&runner);
        let workspace = temp_workspace(name);
        let outcome = FlowExecutor::new(FlowExecutionConfig::new(workspace.clone()))
            .execute_yaml(&driver, FLOW, &CancellationToken::new())
            .await;
        assert!(outcome.passed, "{name}: {:?}", outcome.failed_step);
        assert_eq!(outcome.assertions_executed, 3, "{name}");
        assert_eq!(outcome.screenshots.len(), 1, "{name}");
        assert_eq!(std::fs::read(&outcome.screenshots[0]).unwrap(), PNG);

        let requests = runner.requests();
        let actions: Vec<String> = requests
            .iter()
            .filter(|request| request.path == "/act")
            .map(Request::name)
            .collect();
        assert_eq!(
            actions,
            ["launchApp", "tap", "inputText", "tap", "stopApp"],
            "{name}"
        );
        let waits = requests
            .iter()
            .filter(|r| r.path == "/waitForSelector")
            .count();
        assert_eq!(waits > 0, name == "full");
        driver.shutdown().await.unwrap();
        driver.shutdown().await.unwrap();
        assert_eq!(
            runner.names().iter().filter(|n| *n == "shutdown").count(),
            1
        );
        let _ = std::fs::remove_dir_all(workspace);
    }
}

#[tokio::test]
async fn a_failed_assertion_is_a_product_failure_and_no_transport_error() {
    let runner = MockRunner::start(shop(&CAPABILITIES)).await;
    let workspace = temp_workspace("assertion");
    let flow = "appId: com.example.shop\n---\n- launchApp\n- extendedWaitUntil:\n    visible: Goodbye\n    timeout: 200\n";
    let outcome = FlowExecutor::new(FlowExecutionConfig::new(workspace.clone()))
        .execute_yaml(&driver(&runner), flow, &CancellationToken::new())
        .await;
    assert!(!outcome.passed);
    let step = outcome.failed_step.unwrap();
    let seen = step.visible_context.unwrap().format_summary();
    assert!(seen.contains("Log in"), "{seen}");
    let _ = std::fs::remove_dir_all(workspace);
}

#[tokio::test]
async fn the_token_is_sent_but_never_shown() {
    let runner = runner(|request| {
        // A runner that repeats what it was sent, in every field.
        let echo = format!("denied: {}", request.headers["authorization"]);
        Response::json(
            403,
            &json!({ "code": "unsupported_capability", "message": echo, "capability": echo }),
        )
    })
    .await;
    let connected = driver(&runner);
    let cancel = CancellationToken::new();
    let echoed = connected.stop_app(APP_ID, &cancel).await.unwrap_err();
    for request in runner.requests() {
        assert_eq!(request.headers["authorization"], format!("Bearer {TOKEN}"));
    }
    assert!(
        echoed.to_string().contains("denied: Bearer [REDACTED]"),
        "{echoed}"
    );

    let version = MockRunner::start(|request| {
        Response::json(
            200,
            &json!({ "protocolVersion": request.headers["authorization"] }),
        )
    })
    .await;
    let bad_version = driver(&version).ensure_session(&cancel).await.unwrap_err();

    let partial = MockRunner::start(|request| match request.path.as_str() {
        "/health" => health(),
        "/capabilities" => capabilities(&CAPABILITIES),
        _ => Response::json(
            200,
            &json!({ "ok": true, "hierarchyError": request.headers["authorization"] }),
        ),
    })
    .await;
    let outcome = driver(&partial)
        .act_and_observe(&tap(true), &cancel)
        .await
        .unwrap();
    assert!(outcome.action_ok);

    // Nobody listens on this port any more.
    let gone = MockRunner::start(|_| health()).await;
    let unreachable = driver(&gone);
    drop(gone);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let refused = unreachable.ensure_session(&cancel).await.unwrap_err();
    assert!(refused.to_string().contains("cannot connect"), "{refused}");

    for text in [
        format!("{echoed} {echoed:?}"),
        format!("{bad_version} {bad_version:?}"),
        format!("{refused} {refused:?}"),
        format!("{outcome:?}"),
        format!("{connected:?} {:?}", config(&runner)),
    ] {
        assert!(!text.contains(TOKEN), "{text}");
        assert!(!text.contains("s3cr3t"), "{text}");
    }
    assert!(!refused.to_string().contains("http://"), "{refused}");
}

#[tokio::test]
async fn redirects_are_not_followed() {
    let target = MockRunner::start(|_| health()).await;
    let location = format!("{}/health", target.url);
    let runner = MockRunner::start(move |_| {
        let mut response = Response::bytes("text/plain", Vec::new()).with_status(307);
        response.headers.push(("location", location.clone()));
        response
    })
    .await;
    let err = driver(&runner)
        .ensure_session(&CancellationToken::new())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("HTTP 307"), "{err}");
    assert!(
        target.requests().is_empty(),
        "the token must stay with its runner"
    );
}

#[test]
fn plain_http_is_only_for_loopback() {
    let new = |url: &str, allow| {
        RemoteDriver::new(RemoteDriverConfig::new(url, "ios").with_allow_insecure_http(allow))
    };
    assert!(new("http://runner.example.com", false).is_err());
    assert!(new("http://runner.example.com", true).is_ok());
    assert!(new("https://runner.example.com", false).is_ok());
    assert!(new("http://127.0.0.1:1", false).is_ok());
    assert!(new("http://localhost:1", false).is_ok());
    assert!(RemoteDriver::new(RemoteDriverConfig::new("https://x.example", "mock")).is_err());
}

#[tokio::test]
async fn cancelling_ends_a_request_at_once() {
    // Once while waiting for the answer, and once in the middle of its body.
    for (delay, body_delay) in [(30, 0), (0, 30)] {
        let runner = runner(move |_| {
            let mut response = Response::json(200, &json!({ "ok": true }));
            response.delay = Duration::from_secs(delay);
            response.body_delay = Duration::from_secs(body_delay);
            response
        })
        .await;
        let driver = driver(&runner);
        let cancel = CancellationToken::new();
        driver.ensure_session(&cancel).await.unwrap();
        let started = Instant::now();
        let (result, ()) = tokio::join!(driver.stop_app(APP_ID, &cancel), async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            cancel.cancel();
        });
        assert!(matches!(result, Err(DriverError::Cancelled)), "{result:?}");
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(matches!(
            driver.stop_app(APP_ID, &cancel).await,
            Err(DriverError::Cancelled)
        ));
        assert_eq!(runner.names(), ["/health", "/capabilities", "stopApp"]);
    }
}

#[tokio::test]
async fn a_timeout_never_repeats_an_action() {
    let runner = runner(|_| {
        let mut response = Response::json(200, &json!({ "ok": true }));
        response.body_delay = Duration::from_secs(30);
        response
    })
    .await;
    let config = config(&runner).with_request_timeout(Duration::from_millis(200));
    let driver = RemoteDriver::new(config).unwrap();
    let cancel = CancellationToken::new();
    let err = driver.stop_app(APP_ID, &cancel).await.unwrap_err();
    assert!(
        matches!(&err, DriverError::Timeout { operation, .. } if operation == "stop_app"),
        "{err:?}"
    );
    let capture = driver
        .hierarchy(APP_ID, false, None, &cancel)
        .await
        .unwrap_err();
    assert!(capture.is_unreadable_tree(), "{capture:?}");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let actions = runner
        .names()
        .iter()
        .filter(|name| *name == "stopApp")
        .count();
    assert_eq!(actions, 1);
}

#[tokio::test]
async fn large_answers_are_cut_off() {
    let runner = runner(|request| match request.path.as_str() {
        "/screenshot" => {
            let mut png = PNG.to_vec();
            png.resize(5_000, 0);
            Response::bytes("image/png", png)
        }
        _ => Response::json(200, &json!({ "nodes": [], "state": "x".repeat(5_000) })),
    })
    .await;
    let mut config = config(&runner);
    config.max_json_bytes = 4_000;
    config.max_screenshot_bytes = 4_000;
    let driver = RemoteDriver::new(config).unwrap();
    let cancel = CancellationToken::new();
    let err = driver
        .hierarchy(APP_ID, false, None, &cancel)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("larger than 4000 bytes"), "{err}");
    let err = driver.take_screenshot(APP_ID, &cancel).await.unwrap_err();
    assert!(err.to_string().contains("larger than 4000 bytes"), "{err}");
}

#[tokio::test]
async fn screenshots_can_be_base64_but_must_be_png() {
    // `PNG` and `not a png` in base64.
    for (encoded, is_png) in [
        ("iVBORw0KGgotbW9jay1zY3JlZW4=", true),
        ("bm90IGEgcG5n", false),
        ("%%%", false),
    ] {
        let runner = runner(move |_| Response::json(200, &json!({ "pngBase64": encoded }))).await;
        let result = driver(&runner)
            .take_screenshot(APP_ID, &CancellationToken::new())
            .await;
        match result {
            Ok(png) => assert!(is_png && png == PNG),
            Err(err) => assert!(!is_png, "{err}"),
        }
    }
}

#[tokio::test]
async fn a_screen_that_proves_nothing_is_not_trusted() {
    let cancel = CancellationToken::new();
    // `unchanged`, although nothing was named that it could equal.
    let runner_unchanged = runner(|request| {
        let screen = json!({ "unchanged": true, "nodes": [] });
        Response::json(
            200,
            &match request.path.as_str() {
                "/act" => json!({ "ok": true, "hierarchy": screen }),
                _ => screen,
            },
        )
    })
    .await;
    let unchanged = driver(&runner_unchanged);
    assert!(
        unchanged
            .hierarchy(APP_ID, false, None, &cancel)
            .await
            .is_err()
    );
    assert_eq!(
        runner_unchanged.requests().pop().unwrap().query,
        "appId=com.example.shop&includeSystemUi=false"
    );
    let known = Some("0123456789abcdef");
    assert!(
        unchanged
            .hierarchy(APP_ID, false, known, &cancel)
            .await
            .is_ok()
    );
    let outcome = unchanged
        .act_and_observe(&tap(true), &cancel)
        .await
        .unwrap();
    assert!(outcome.action_ok && outcome.hierarchy.is_none());
    assert!(outcome.hierarchy_error.is_some());

    // "Gone", but the list of elements is incomplete.
    let truncated = runner(|_| {
        Response::json(
            200,
            &json!({ "matched": true, "hierarchy": { "truncated": true, "nodes": [] } }),
        )
    })
    .await;
    let truncated = driver(&truncated);
    let selector = Selector::by_text("Save");
    let gone = WaitSelectorRequest::not_visible(APP_ID, selector.clone(), Duration::from_secs(1));
    let outcome = truncated.wait_for_selector(&gone, &cancel).await.unwrap();
    assert!(!outcome.matched);
    // "There", but not in the list.
    let there = WaitSelectorRequest::visible(APP_ID, selector, Duration::from_secs(1));
    assert!(truncated.wait_for_selector(&there, &cancel).await.is_err());
}

#[tokio::test]
async fn media_is_sent_by_content_and_without_its_directory() {
    let runner = runner(|_| Response::json(200, &json!({ "ok": true }))).await;
    let dir = temp_workspace("media");
    let path = dir.join("cat.png");
    std::fs::write(&path, PNG).unwrap();
    driver(&runner)
        .add_media(&[path], &CancellationToken::new())
        .await
        .unwrap();
    let request = runner.requests().pop().unwrap();
    assert_eq!(request.method, "POST");
    assert_eq!(
        request.body["action"],
        json!({
            "type": "addMedia",
            "files": [{ "name": "cat.png", "contentBase64": "iVBORw0KGgotbW9jay1zY3JlZW4=" }]
        })
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn a_crash_is_reported_with_both_clocks() {
    let runner = runner(|_| {
        Response::json(
            200,
            &json!({ "ok": true, "crash": { "source": "crash-report", "process": "Shop" } }),
        )
    })
    .await;
    let crash = driver(&runner)
        .check_app_crash(APP_ID, 42, &CancellationToken::new())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(crash.process.as_deref(), Some("Shop"));
    let action = &runner.requests().pop().unwrap().body["action"];
    assert_eq!(action["sinceEpochMs"], 42);
    assert!(action["clientEpochMs"].as_u64().unwrap() > 42);
}

#[tokio::test]
async fn a_base_path_is_kept() {
    let runner = MockRunner::start(|_| health()).await;
    let config = RemoteDriverConfig::new(format!("{}/devices/7", runner.url), "ios");
    let _ = RemoteDriver::new(config)
        .unwrap()
        .ensure_session(&CancellationToken::new())
        .await;
    assert_eq!(runner.requests()[0].path, "/devices/7/health");
}

#[derive(Default)]
struct Recorder(Mutex<Vec<String>>);

impl ObservationSink for Recorder {
    fn on_observation(&self, observation: RemoteObservation<'_>) {
        self.0.lock().unwrap().push(match observation {
            RemoteObservation::SessionReady { session_id, .. } => format!("session {session_id:?}"),
            RemoteObservation::ActionCompleted { operation, .. } => format!("action {operation}"),
            RemoteObservation::Hierarchy { hierarchy, .. } => {
                format!("hierarchy {}", hierarchy.nodes.len())
            }
            RemoteObservation::Screenshot { png } => format!("screenshot {}", png.len()),
            _ => "other".to_string(),
        });
    }
}

#[tokio::test]
async fn a_sink_sees_every_observation() {
    let runner = MockRunner::start(shop(&CAPABILITIES)).await;
    let recorder = Arc::new(Recorder::default());
    let sink: Arc<dyn ObservationSink> = recorder.clone();
    let driver = driver(&runner).with_observation_sink(sink);
    let cancel = CancellationToken::new();
    let options = LaunchOptions::default();
    driver.launch_app(APP_ID, &options, &cancel).await.unwrap();
    driver.act_and_observe(&tap(true), &cancel).await.unwrap();
    driver.take_screenshot(APP_ID, &cancel).await.unwrap();
    assert_eq!(
        *recorder.0.lock().unwrap(),
        [
            "session Some(\"session-1\")".to_string(),
            "action launch_app".to_string(),
            "action tap_point".to_string(),
            "hierarchy 3".to_string(),
            format!("screenshot {}", PNG.len()),
        ]
    );
    let viewport = driver.last_viewport(&cancel).await.unwrap().unwrap();
    assert_eq!(viewport.width, 390.0);
}

#[tokio::test]
async fn web_flows_only_open_loopback_urls_unless_allowed() {
    const LOCAL: &str = "http://127.0.0.1:4174/";
    const OUTSIDE: &str = "https://example.com";
    let cancel = CancellationToken::new();
    let launch = LaunchOptions::default();
    let link = OpenLinkOptions::default();
    for allow in [false, true] {
        let runner = MockRunner::start(shop_on("web", &CAPABILITIES)).await;
        let config = RemoteDriverConfig::new(&runner.url, "web").with_allow_remote_url(allow);
        let driver = RemoteDriver::new(config).unwrap();
        for result in [
            driver.launch_app(OUTSIDE, &launch, &cancel).await,
            driver.open_link(Some(LOCAL), OUTSIDE, &link, &cancel).await,
        ] {
            match result {
                Ok(()) => assert!(allow),
                Err(DriverError::InvalidArgument(message)) => {
                    assert!(
                        !allow && message.contains("--allow-remote-url"),
                        "{message}"
                    );
                }
                other => panic!("{other:?}"),
            }
        }
        if !allow {
            assert!(runner.requests().is_empty());
        }
        // Never allowed, because it is no page.
        let file = driver
            .open_link(None, "file:///etc/passwd", &link, &cancel)
            .await;
        assert!(matches!(file, Err(DriverError::InvalidArgument(_))));

        driver.launch_app(LOCAL, &launch, &cancel).await.unwrap();
        driver
            .open_link(None, "http://localhost:4174/cart", &link, &cancel)
            .await
            .unwrap();
        let opened = runner.names().iter().filter(|n| *n == "openLink").count();
        assert_eq!(opened, if allow { 2 } else { 1 });
    }

    // Links into apps are not web pages.
    let runner = MockRunner::start(shop(&CAPABILITIES)).await;
    driver(&runner)
        .open_link(None, "shop://cart", &link, &cancel)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_hierarchy_without_nodes_is_an_error() {
    let cancel = CancellationToken::new();
    for screen in [
        json!({}),
        json!({ "nodes": null, "viewport": { "width": 390, "height": 844 } }),
    ] {
        let runner = runner(move |request| {
            Response::json(
                200,
                &match request.path.as_str() {
                    "/hierarchy" => screen.clone(),
                    "/act" => json!({ "ok": true, "hierarchy": screen }),
                    _ => json!({ "matched": true, "hierarchy": screen }),
                },
            )
        })
        .await;
        let driver = driver(&runner);
        let err = driver
            .hierarchy(APP_ID, false, None, &cancel)
            .await
            .unwrap_err();
        assert!(matches!(err, DriverError::Transport { .. }), "{err:?}");
        assert!(err.to_string().contains("without `nodes`"), "{err}");
        let gone = WaitSelectorRequest::not_visible(
            APP_ID,
            Selector::by_text("Save"),
            Duration::from_secs(1),
        );
        assert!(driver.wait_for_selector(&gone, &cancel).await.is_err());
        // The tap has run, so only its screen is missing.
        let outcome = driver.act_and_observe(&tap(true), &cancel).await.unwrap();
        assert!(outcome.action_ok && outcome.hierarchy.is_none());
        assert!(outcome.hierarchy_error.is_some());
    }

    let same = runner(|_| Response::json(200, &json!({ "unchanged": true }))).await;
    let hierarchy = driver(&same)
        .hierarchy(APP_ID, false, Some("0123456789abcdef"), &cancel)
        .await
        .unwrap();
    assert!(hierarchy.unchanged && hierarchy.nodes.is_empty());
    let empty = runner(|_| Response::json(200, &json!({ "nodes": [] }))).await;
    let hierarchy = driver(&empty)
        .hierarchy(APP_ID, false, None, &cancel)
        .await
        .unwrap();
    assert!(!hierarchy.unchanged && hierarchy.nodes.is_empty());
}

#[tokio::test]
async fn css_lookups_send_every_documented_parameter() {
    let runner = MockRunner::start(shop(&["accessibility_tree", "css_selectors"])).await;
    driver(&runner)
        .hierarchy_with_css(
            APP_ID,
            &["a".to_string(), "b".to_string()],
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(
        runner.requests().pop().unwrap().query,
        "appId=com.example.shop&includeSystemUi=false&css=a&css=b"
    );
}

#[tokio::test]
async fn a_failed_shutdown_is_reported() {
    let runner = runner(|_| Response::json(200, &json!({ "ok": false }))).await;
    let driver = driver(&runner);
    driver
        .ensure_session(&CancellationToken::new())
        .await
        .unwrap();
    let err = driver.shutdown().await.unwrap_err();
    assert!(matches!(err, DriverError::Transport { .. }), "{err:?}");
    assert!(err.to_string().contains("action failed"), "{err}");
}

#[tokio::test]
async fn only_ios_apps_get_the_flow_variables() {
    const PASSWORD: &str = "hunter2-password";
    let options = LaunchOptions {
        env: [("PASSWORD".to_string(), PASSWORD.to_string())].into(),
        ..LaunchOptions::default()
    };
    for (platform, app_id, expected) in [
        ("web", "http://127.0.0.1:4174/", json!({})),
        ("android", APP_ID, json!({})),
        ("ios", APP_ID, json!({ "PASSWORD": PASSWORD })),
    ] {
        let runner = MockRunner::start(shop_on(platform, &CAPABILITIES)).await;
        RemoteDriver::new(RemoteDriverConfig::new(&runner.url, platform))
            .unwrap()
            .launch_app(app_id, &options, &CancellationToken::new())
            .await
            .unwrap();
        let request = runner.requests().pop().unwrap();
        assert_eq!(request.name(), "launchApp");
        assert_eq!(
            request.body["action"]["options"]["env"], expected,
            "{platform}"
        );
    }
}

#[tokio::test]
async fn a_malformed_screen_does_not_hide_that_the_action_ran() {
    for screen in [
        json!({ "nodes": [{ "frame": { "x": "bad" } }] }),
        json!("no object"),
    ] {
        let runner =
            runner(move |_| Response::json(200, &json!({ "ok": true, "hierarchy": screen }))).await;
        let driver = driver(&runner);
        let cancel = CancellationToken::new();
        let outcome = driver.act_and_observe(&tap(true), &cancel).await.unwrap();
        assert!(outcome.action_ok && outcome.hierarchy.is_none());
        let error = outcome.hierarchy_error.unwrap();
        assert!(error.contains("does not fit the protocol"), "{error}");
        assert!(!error.contains("bad"), "{error}");
        // Nobody asked for this screen, so it does not matter.
        let outcome = driver.act_and_observe(&tap(false), &cancel).await.unwrap();
        assert!(outcome.action_ok && outcome.hierarchy_error.is_none());
        assert_eq!(runner.names().iter().filter(|n| *n == "tap").count(), 2);
    }
}

#[tokio::test]
async fn numbers_and_keys_of_a_bad_screen_do_not_hide_that_the_action_ran() {
    for screen in [
        r#"{ "density": 1e400, "nodes": [] }"#,
        r#"{ "nodes": [], "nodes": [] }"#,
    ] {
        let runner = runner(move |_| {
            let body = format!(r#"{{ "ok": true, "hierarchy": {screen} }}"#);
            Response::bytes("application/json", body.into_bytes())
        })
        .await;
        let driver = driver(&runner);
        let cancel = CancellationToken::new();
        // Alone, nobody looks at the screen.
        driver
            .tap_point(APP_ID, UiPoint::new(1.0, 2.0), &cancel)
            .await
            .unwrap();
        let outcome = driver.act_and_observe(&tap(true), &cancel).await.unwrap();
        assert!(outcome.action_ok && outcome.hierarchy.is_none(), "{screen}");
        let error = outcome.hierarchy_error.unwrap();
        assert!(error.contains("does not fit the protocol"), "{error}");
        assert_eq!(runner.names().iter().filter(|n| *n == "tap").count(), 2);
    }
}

#[tokio::test]
async fn a_health_probe_opens_no_session() {
    let cancel = CancellationToken::new();
    let healthy = MockRunner::start(shop(&CAPABILITIES)).await;
    let probed = driver(&healthy);
    probed.probe_health(&cancel).await.unwrap();
    assert_eq!(probed.session_attach_count(), Some(0));
    // Without a session, there is nothing to end.
    probed.shutdown().await.unwrap();
    assert_eq!(healthy.names(), ["/health"]);
    assert_eq!(
        healthy.requests()[0].headers["authorization"],
        format!("Bearer {TOKEN}")
    );

    let health_with = |ok: bool, version: &str, platform: &str| {
        Response::json(
            200,
            &json!({ "ok": ok, "protocolVersion": version, "platform": platform }),
        )
    };
    for answer in [
        health_with(false, VERSION, "ios"),
        health_with(true, "deja-remote-driver/v2", "ios"),
        health_with(true, VERSION, "android"),
        Response::error(401, "invalid_argument", "bad token"),
    ] {
        let runner = MockRunner::start(move |_| answer.clone()).await;
        assert!(driver(&runner).probe_health(&cancel).await.is_err());
    }
}
