//! Comprehensive deterministic tests for `deja-driver-web` covering all 6 Phase 5 areas:
//! 1. Chromium binary discovery & loopback URL / `ScreenSize` safety
//! 2. Multiplexed CDP WebSocket client & RAII cancellation cleanup
//! 3. Warm browser reuse, `BrowserContext` isolation, and `prefers-reduced-motion` default/opt-out
//! 4. AX-DOM hierarchy conversion & `known_hash` short-circuiting
//! 5. Pointer, keyboard, wheel swipe, base64 PNG, `act_and_observe`, and fail-closed checks
//! 6. Target crash signals & zero-`unsafe` process-group teardown

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use deja_core::{CrashSignalSource, LaunchArgumentValue};
use deja_flow::{
    ActAction, ActPayload, ColorScheme, DeviceOrientation, DriverCapability, DriverError, GeoPoint,
    KeyPress, LaunchOptions, ObservationSource, OpenLinkOptions, PlatformDriver, SwipeParams,
    UiPoint,
};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_tungstenite::accept_async;
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;

use crate::browser::{
    BrowserLaunchOptions, ManagedBrowser, TempProfileDir, discover_chromium_with_cwd_and_fallbacks,
    discover_chromium_with_fallbacks, discover_working_chromium_with_cwd_and_fallbacks,
    extract_devtools_ws_url_from_line, kill_group_args, launch_first_working_with_fallbacks,
    parse_chromium_version_output, probe_chromium_version, resolve_browser_version_with_fallbacks,
    safe_pgid,
};
use crate::cdp::{CdpClient, RecordedCrash, now_epoch_ms};
use crate::dom::{
    clipped_geometry_hash, decode_base64, decode_base64_png, dom_snapshot_to_hierarchy,
};
use crate::driver::{WebDriver, WebDriverConfig};
use crate::emulation::WebViewport;
use crate::error::WebDriverError;
use crate::input::{
    MODIFIER_ALT, MODIFIER_CTRL, MODIFIER_META, MODIFIER_SHIFT, ResolvedKeyAction, ScreenSize,
    resolve_key_press, validate_http_url, validate_loopback_http_url, validate_loopback_ws_url,
};
use crate::{CRATE_NAME, UPSTREAM_CRATES};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(name: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "deja-web-test-{name}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write_executable(path: &Path, contents: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, contents).unwrap();
    #[cfg(unix)]
    {
        crate::test_executable::make_executable(path);
    }
}

fn write_non_executable(path: &Path, contents: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, contents).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
    }
}

#[test]
fn crate_identity_matches() {
    assert_eq!(CRATE_NAME, "deja-driver-web");
    assert_eq!(UPSTREAM_CRATES, &["deja-core", "deja-flow"]);
}

// ===========================================================================
// Area 1: Discovery, version probing, loopback URLs, ScreenSize
// ===========================================================================

#[test]
fn discovery_precedence_and_fail_closed_overrides() {
    let dir = TempDir::new("discover");
    let deja_bin = dir.path().join("deja-chrome");
    let chrome_bin = dir.path().join("chrome-path");
    let path_dir = dir.path().join("bin");
    let path_bin = path_dir.join("google-chrome");
    let fallback_bin = dir.path().join("fallback/chromium");
    let non_exec = dir.path().join("not-exec");

    write_executable(&deja_bin, "#!/bin/sh\necho 'Google Chrome 131.0.0.1'\n");
    write_executable(&chrome_bin, "#!/bin/sh\necho 'Chromium 130.0.0.2'\n");
    write_executable(&path_bin, "#!/bin/sh\necho 'Google Chrome 129.0.0.3'\n");
    write_executable(&fallback_bin, "#!/bin/sh\necho 'Chromium 128.0.0.4'\n");
    write_non_executable(&non_exec, "not executable");

    let fb_str = fallback_bin.to_string_lossy().into_owned();
    let fallbacks = [fb_str.as_str()];

    // 1. DEJA_CHROME wins over CHROME_PATH, PATH, and fallback.
    let mut env = BTreeMap::new();
    env.insert(
        "DEJA_CHROME".into(),
        deja_bin.to_string_lossy().into_owned(),
    );
    env.insert(
        "CHROME_PATH".into(),
        chrome_bin.to_string_lossy().into_owned(),
    );
    env.insert("PATH".into(), path_dir.to_string_lossy().into_owned());
    assert_eq!(
        discover_chromium_with_fallbacks(&env, &fallbacks).unwrap(),
        deja_bin
    );

    // 2. CHROME_PATH wins when DEJA_CHROME unset.
    env.remove("DEJA_CHROME");
    assert_eq!(
        discover_chromium_with_fallbacks(&env, &fallbacks).unwrap(),
        chrome_bin
    );

    // 3. PATH wins when overrides unset.
    env.remove("CHROME_PATH");
    assert_eq!(
        discover_chromium_with_fallbacks(&env, &fallbacks).unwrap(),
        path_bin
    );

    // 4. OS fallback used when PATH has no chromium.
    env.insert(
        "PATH".into(),
        dir.path().join("empty").to_string_lossy().into_owned(),
    );
    assert_eq!(
        discover_chromium_with_fallbacks(&env, &fallbacks).unwrap(),
        fallback_bin
    );

    // 5. Missing explicit DEJA_CHROME fails closed (never falls back to PATH or OS!).
    let mut bad_env = BTreeMap::new();
    bad_env.insert(
        "DEJA_CHROME".into(),
        dir.path()
            .join("does-not-exist")
            .to_string_lossy()
            .into_owned(),
    );
    bad_env.insert("PATH".into(), path_dir.to_string_lossy().into_owned());
    let err = discover_chromium_with_fallbacks(&bad_env, &fallbacks)
        .expect_err("missing DEJA_CHROME must fail closed");
    assert!(matches!(
        err,
        WebDriverError::InvalidChromiumPath { ref source_var, .. } if source_var == "DEJA_CHROME"
    ));

    // 6. Non-executable CHROME_PATH fails closed on Unix.
    #[cfg(unix)]
    {
        let mut non_exec_env = BTreeMap::new();
        non_exec_env.insert(
            "CHROME_PATH".into(),
            non_exec.to_string_lossy().into_owned(),
        );
        non_exec_env.insert("PATH".into(), path_dir.to_string_lossy().into_owned());
        let err = discover_chromium_with_fallbacks(&non_exec_env, &fallbacks)
            .expect_err("non-executable CHROME_PATH must fail closed");
        assert!(matches!(
            err,
            WebDriverError::InvalidChromiumPath { ref source_var, .. } if source_var == "CHROME_PATH"
        ));
    }
}

#[tokio::test]
async fn probe_chromium_version_parses_output_and_honors_cancel() {
    assert_eq!(
        parse_chromium_version_output("Google Chrome 158.0.8127.38 \n").as_deref(),
        Some("158.0.8127.38")
    );
    assert_eq!(
        parse_chromium_version_output("Chromium 131.0.6778.85 snap").as_deref(),
        Some("131.0.6778.85")
    );

    let dir = TempDir::new("version");
    let ok_bin = dir.path().join("fake-chrome");
    write_executable(&ok_bin, "#!/bin/sh\necho 'Google Chrome 142.0.1234.56'\n");
    let cancel = CancellationToken::new();
    let version = probe_chromium_version(&ok_bin, &cancel).await.unwrap();
    assert_eq!(version, "142.0.1234.56");

    let fail_bin = dir.path().join("fail-chrome");
    write_executable(&fail_bin, "#!/bin/sh\necho 'boom' >&2\nexit 1\n");
    assert!(probe_chromium_version(&fail_bin, &cancel).await.is_err());

    let cancelled = CancellationToken::new();
    cancelled.cancel();
    assert!(matches!(
        probe_chromium_version(&ok_bin, &cancelled).await,
        Err(WebDriverError::Cancelled)
    ));
}

#[test]
fn loopback_http_and_ws_url_validators_fail_closed() {
    for valid in [
        "http://127.0.0.1:4174",
        "http://127.0.0.1:4174/checkout?a=1#done",
        "https://localhost:8443/app",
        "http://localhost",
        "http://[::1]:3000/test",
        "https://[::1]/",
    ] {
        assert!(
            validate_loopback_http_url(valid).is_ok(),
            "expected valid loopback HTTP URL: {valid}"
        );
    }

    for invalid in [
        "",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "data:text/html,<h1>hi</h1>",
        "chrome://settings",
        "ws://127.0.0.1:9222/devtools/browser/abc",
        "http://example.com",
        "http://127.0.0.1.evil.com:4174",
        "http://127.0.0.1@evil.com:4174",
        "http://localhost@evil.com/path",
        "http://127.0.0.1\\@evil.com",
        "http://127.0.0.1:0/app",
        "http://127.0.0.1:99999/app",
        "http://[::2]:3000",
        "http://127.0.0.1:4174/path with space",
        "http://127.0.0.1:4174/\n",
    ] {
        assert!(
            validate_loopback_http_url(invalid).is_err(),
            "expected invalid loopback HTTP URL to fail closed: {invalid:?}"
        );
    }

    assert_eq!(
        extract_devtools_ws_url_from_line(
            "\nDevTools listening on ws://127.0.0.1:9222/devtools/browser/1234-abcd\r\n"
        )
        .unwrap()
        .unwrap(),
        "ws://127.0.0.1:9222/devtools/browser/1234-abcd"
    );
    assert!(validate_loopback_ws_url("ws://[::1]:9222/devtools/browser/xyz").is_ok());
    assert!(validate_loopback_ws_url("ws://localhost:9222/devtools/browser/xyz").is_ok());

    for bad_ws in [
        "wss://127.0.0.1:9222/devtools/browser/xyz",
        "ws://127.0.0.1/devtools/browser/xyz",
        "ws://127.0.0.1:0/devtools/browser/xyz",
        "ws://127.0.0.1@evil.com:9222/devtools/browser/xyz",
        "ws://evil.com:9222/devtools/browser/xyz",
        "ws://127.0.0.1:9222/other/path",
        "ws://127.0.0.1:9222/devtools/browser/",
    ] {
        assert!(
            validate_loopback_ws_url(bad_ws).is_err(),
            "expected bad WS URL to fail closed: {bad_ws:?}"
        );
    }
}

#[test]
fn screen_size_parsing_and_bounds() {
    assert_eq!(
        ScreenSize::default(),
        ScreenSize {
            width: 1280,
            height: 720
        }
    );
    assert_eq!(
        ScreenSize::parse(&json!("1280x800")).unwrap(),
        ScreenSize {
            width: 1280,
            height: 800
        }
    );
    assert_eq!(
        ScreenSize::parse(&json!("1920X1080")).unwrap(),
        ScreenSize {
            width: 1920,
            height: 1080
        }
    );
    assert_eq!(
        ScreenSize::parse(&json!({ "width": 1024, "height": 768 })).unwrap(),
        ScreenSize {
            width: 1024,
            height: 768
        }
    );

    for bad in [
        json!("99x800"),
        json!("1280x99"),
        json!("8000x800"),
        json!("1280x5000"),
        json!("1280x800x2"),
        json!("abc"),
        json!({ "width": 1280.5, "height": 800 }),
        json!({ "width": -10, "height": 800 }),
        json!({ "width": 1280, "height": 800, "extra": true }),
        json!(1280),
    ] {
        assert!(
            ScreenSize::parse(&bad).is_err(),
            "expected invalid screenSize to fail: {bad}"
        );
    }
}

// ===========================================================================
// Mock CDP Server Harness
// ===========================================================================

#[derive(Debug, Clone)]
struct RecordedCdpCall {
    id: u64,
    session_id: Option<String>,
    method: String,
    params: Value,
}

type MockCdpHandler =
    Arc<dyn Fn(RecordedCdpCall, mpsc::UnboundedSender<Value>) -> Option<Value> + Send + Sync>;

struct MockCdpServer {
    ws_url: String,
    calls: Arc<StdMutex<Vec<RecordedCdpCall>>>,
    event_tx: Arc<StdMutex<Option<mpsc::UnboundedSender<Value>>>>,
    drop_tx: Arc<StdMutex<Option<tokio::sync::oneshot::Sender<()>>>>,
    task: tokio::task::JoinHandle<()>,
}

impl MockCdpServer {
    async fn start(handler: MockCdpHandler) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ws_url = format!("ws://127.0.0.1:{}/devtools/browser/mock", addr.port());
        let calls: Arc<StdMutex<Vec<RecordedCdpCall>>> = Arc::new(StdMutex::new(Vec::new()));
        let event_tx: Arc<StdMutex<Option<mpsc::UnboundedSender<Value>>>> =
            Arc::new(StdMutex::new(None));
        let drop_tx: Arc<StdMutex<Option<tokio::sync::oneshot::Sender<()>>>> =
            Arc::new(StdMutex::new(None));

        let calls_clone = Arc::clone(&calls);
        let event_slot = Arc::clone(&event_tx);
        let drop_slot = Arc::clone(&drop_tx);
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let Ok(ws) = accept_async(stream).await else {
                    continue;
                };
                let (mut sink, mut source) = ws.split();
                let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Value>();
                let (conn_drop_tx, mut conn_drop_rx) = tokio::sync::oneshot::channel::<()>();
                {
                    let mut slot = event_slot.lock().unwrap();
                    *slot = Some(out_tx.clone());
                }
                {
                    let mut dslot = drop_slot.lock().unwrap();
                    *dslot = Some(conn_drop_tx);
                }
                let writer = tokio::spawn(async move {
                    while let Some(msg) = out_rx.recv().await {
                        let txt = serde_json::to_string(&msg).unwrap();
                        if sink.send(Message::Text(txt.into())).await.is_err() {
                            break;
                        }
                    }
                });

                let handler_c = Arc::clone(&handler);
                let calls_c = Arc::clone(&calls_clone);
                loop {
                    tokio::select! {
                        biased;
                        _ = &mut conn_drop_rx => break,
                        next_item = source.next() => {
                            let Some(Ok(frame)) = next_item else {
                                break;
                            };
                            let Message::Text(txt) = frame else {
                                continue;
                            };
                            let Ok(val) = serde_json::from_str::<Value>(txt.as_str()) else {
                                continue;
                            };
                            let call = RecordedCdpCall {
                                id: val.get("id").and_then(Value::as_u64).unwrap_or(0),
                                session_id: val
                                    .get("sessionId")
                                    .and_then(Value::as_str)
                                    .map(ToString::to_string),
                                method: val
                                    .get("method")
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .to_string(),
                                params: val.get("params").cloned().unwrap_or(Value::Null),
                            };
                            calls_c.lock().unwrap().push(call.clone());
                            if let Some(resp) = handler_c(call, out_tx.clone()) {
                                let _ = out_tx.send(resp);
                            }
                        }
                    }
                }
                writer.abort();
            }
        });

        Self {
            ws_url,
            calls,
            event_tx,
            drop_tx,
            task,
        }
    }

    fn calls(&self) -> Vec<RecordedCdpCall> {
        self.calls.lock().unwrap().clone()
    }

    fn push_event(&self, event: Value) {
        if let Some(tx) = self.event_tx.lock().unwrap().as_ref() {
            let _ = tx.send(event);
        }
    }

    fn drop_active_connection(&self) {
        if let Some(tx) = self.drop_tx.lock().unwrap().take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for MockCdpServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Standard mock handler implementing target lifecycle, emulation, navigation, input, DOM,
/// screenshot, and navigation history.
fn standard_mock_handler(
    dom_snapshot: Arc<StdMutex<Value>>,
    fail_dom_eval: Arc<StdMutex<Option<String>>>,
) -> MockCdpHandler {
    let ctx_seq = Arc::new(AtomicUsize::new(0));
    let target_seq = Arc::new(AtomicUsize::new(0));
    let session_seq = Arc::new(AtomicUsize::new(0));

    Arc::new(
        move |call: RecordedCdpCall, out_tx: mpsc::UnboundedSender<Value>| {
            let id = call.id;
            let result = match call.method.as_str() {
                "Target.setDiscoverTargets"
                | "Target.disposeBrowserContext"
                | "Target.closeTarget"
                | "Page.enable"
                | "Runtime.enable"
                | "Network.enable"
                | "Emulation.setDeviceMetricsOverride"
                | "Emulation.setEmulatedMedia"
                | "Emulation.setTouchEmulationEnabled"
                | "Emulation.setUserAgentOverride"
                | "Emulation.setGeolocationOverride"
                | "Browser.setPermission"
                | "Input.dispatchMouseEvent"
                | "Input.dispatchKeyEvent"
                | "Input.insertText"
                | "Browser.close" => json!({}),
                "Target.createBrowserContext" => {
                    let n = ctx_seq.fetch_add(1, Ordering::SeqCst) + 1;
                    json!({ "browserContextId": format!("ctx-{n}") })
                }
                "Target.createTarget" => {
                    let n = target_seq.fetch_add(1, Ordering::SeqCst) + 1;
                    json!({ "targetId": format!("target-{n}") })
                }
                "Target.attachToTarget" => {
                    let n = session_seq.fetch_add(1, Ordering::SeqCst) + 1;
                    json!({ "sessionId": format!("sess-{n}") })
                }
                "Page.getFrameTree" => json!({
                    "frameTree": {
                        "frame": { "id": "f1", "url": "about:blank" }
                    }
                }),
                "Page.navigate" => {
                    let url = call.params.get("url").and_then(Value::as_str).unwrap_or("");
                    if url.contains("fail-nav") {
                        json!({ "frameId": "f1", "errorText": "net::ERR_CONNECTION_REFUSED" })
                    } else {
                        if let Some(sid) = call.session_id.clone() {
                            let _ = out_tx.send(json!({
                                "method": "Page.loadEventFired",
                                "sessionId": sid,
                                "params": { "timestamp": 1.0 }
                            }));
                        }
                        json!({ "frameId": "f1", "loaderId": "loader-1" })
                    }
                }
                "Page.getNavigationHistory" => json!({
                    "currentIndex": 2,
                    "entries": [
                        { "id": 10, "url": "about:blank" },
                        { "id": 11, "url": "http://127.0.0.1:4174/page1" },
                        { "id": 12, "url": "http://127.0.0.1:4174/page2" }
                    ]
                }),
                "Page.navigateToHistoryEntry" => {
                    if let Some(sid) = call.session_id.clone() {
                        let _ = out_tx.send(json!({
                            "method": "Page.frameNavigated",
                            "sessionId": sid,
                            "params": { "frame": { "id": "f1", "url": "http://127.0.0.1:4174/page1" } }
                        }));
                    }
                    json!({})
                }
                "Page.captureScreenshot" => {
                    // Valid 8-byte PNG magic header + IHDR bytes encoded in RFC 4648 base64:
                    // \x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR
                    json!({ "data": "iVBORw0KGgoAAAAN" })
                }
                "Runtime.evaluate" => {
                    let expr = call
                        .params
                        .get("expression")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if expr == "document.readyState" {
                        json!({ "result": { "type": "string", "value": "complete" } })
                    } else if expr.contains("requestAnimationFrame") {
                        json!({ "result": { "type": "boolean", "value": true } })
                    } else if let Some(err_msg) = fail_dom_eval.lock().unwrap().clone() {
                        return Some(json!({
                            "id": id,
                            "error": { "code": -32000, "message": err_msg }
                        }));
                    } else {
                        let snap = dom_snapshot.lock().unwrap().clone();
                        json!({ "result": { "type": "object", "value": snap } })
                    }
                }
                other => {
                    return Some(json!({
                        "id": id,
                        "error": { "code": -32601, "message": format!("unhandled method {other}") }
                    }));
                }
            };
            Some(json!({ "id": id, "result": result }))
        },
    )
}

fn sample_dom_snapshot(truncated: bool) -> Value {
    json!({
        "url": "http://127.0.0.1:4174/",
        "viewport": { "width": 1280, "height": 720 },
        "truncated": truncated,
        "nodes": [
            {
                "index": 0,
                "parentIndex": null,
                "depth": 0,
                "elementType": "Region",
                "identifier": "screen_login",
                "label": "Déjà Web Shop",
                "title": "",
                "value": null,
                "placeholderValue": null,
                "enabled": true,
                "checked": false,
                "selected": false,
                "hasFocus": false,
                "hittable": true,
                "isOnScreen": true,
                "frame": { "x": 100, "y": 50, "width": 500, "height": 400 }
            },
            {
                "index": 1,
                "parentIndex": 0,
                "depth": 1,
                "elementType": "Button",
                "identifier": "login_button",
                "label": "Sign in",
                "title": "Submit form",
                "value": null,
                "placeholderValue": null,
                "enabled": true,
                "checked": false,
                "selected": false,
                "hasFocus": false,
                "hittable": true,
                "isOnScreen": true,
                "frame": { "x": 120, "y": 300, "width": 140, "height": 44 }
            },
            {
                "index": 2,
                "parentIndex": 0,
                "depth": 1,
                "elementType": "StaticText",
                "identifier": "below_fold",
                "label": "Footer item",
                "title": "",
                "value": null,
                "placeholderValue": null,
                "enabled": true,
                "checked": false,
                "selected": false,
                "hasFocus": false,
                "hittable": false,
                "isOnScreen": false,
                "frame": { "x": 120, "y": 1500, "width": 200, "height": 30 }
            }
        ]
    })
}

// ===========================================================================
// Area 2: CDP multiplexing & RAII cancellation cleanup
// ===========================================================================

#[tokio::test]
async fn cdp_multiplexing_out_of_order_and_cancellation_cleanup() {
    let server = MockCdpServer::start(Arc::new(|call, out_tx| {
        if call.method == "Slow.hang" {
            // Never responds -> exercises cancellation and PendingCallGuard drop cleanup.
            return None;
        }
        if call.method == "Test.delayed" {
            let id = call.id;
            let val = call.params.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(60)).await;
                let _ = out_tx.send(json!({ "id": id, "result": { "echo": val } }));
            });
            return None;
        }
        Some(json!({ "id": call.id, "result": { "echo": call.params, "sid": call.session_id } }))
    }))
    .await;

    let crashes = Arc::new(StdMutex::new(None));
    let cancel = CancellationToken::new();
    let client = CdpClient::connect(&server.ws_url, Duration::from_secs(5), crashes, &cancel)
        .await
        .unwrap();

    // Concurrent out-of-order browser + session-scoped calls.
    let (slow_res, fast_res) = tokio::join!(
        client.call_browser(
            "Test.delayed",
            json!({ "order": 1 }),
            Duration::from_secs(5),
            &cancel
        ),
        client.call_session(
            "sess-42",
            "Test.fast",
            json!({ "order": 2 }),
            Duration::from_secs(5),
            &cancel
        )
    );
    assert_eq!(slow_res.unwrap()["echo"]["order"], 1);
    let fast_val = fast_res.unwrap();
    assert_eq!(fast_val["echo"]["order"], 2);
    assert_eq!(fast_val["sid"], "sess-42");

    // Cancel an in-flight hung RPC -> PendingCallGuard removes entry so pending_len == 0.
    let call_cancel = CancellationToken::new();
    let cancel_trigger = call_cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(30)).await;
        cancel_trigger.cancel();
    });
    let err = client
        .call_browser("Slow.hang", json!({}), Duration::from_secs(5), &call_cancel)
        .await
        .expect_err("hung call must cancel");
    assert!(matches!(err, WebDriverError::Cancelled));
    assert_eq!(client.pending_len(), 0);

    // Dropped future (via outer timeout) also cleans up `pending` and never wedges subsequent calls.
    let dropped = tokio::time::timeout(
        Duration::from_millis(30),
        client.call_browser("Slow.hang", json!({}), Duration::from_secs(5), &cancel),
    )
    .await;
    assert!(dropped.is_err());
    assert_eq!(client.pending_len(), 0);

    // Internal response timeout (Codex R1 Finding 4) MUST remove the timed-out entry from
    // `pending` immediately so warm connections never leak map entries.
    let timed_out = client
        .call_browser("Slow.hang", json!({}), Duration::from_millis(40), &cancel)
        .await
        .expect_err("hung RPC must hit internal response timeout");
    assert!(matches!(timed_out, WebDriverError::Timeout { .. }));
    assert_eq!(
        client.pending_len(),
        0,
        "timed-out CDP request must be removed from pending map"
    );

    // Follow-up RPC succeeds cleanly.
    let ok = client
        .call_browser(
            "Test.afterCancel",
            json!({ "ok": true }),
            Duration::from_secs(5),
            &cancel,
        )
        .await
        .unwrap();
    assert_eq!(ok["echo"]["ok"], true);
    client.close().await;
}

// ===========================================================================
// Area 3: Warm reuse, BrowserContext isolation, prefers-reduced-motion
// ===========================================================================

#[tokio::test]
async fn warm_reuse_context_isolation_and_reduced_motion_toggle() {
    let snap = Arc::new(StdMutex::new(sample_dom_snapshot(false)));
    let fail = Arc::new(StdMutex::new(None));
    let server = MockCdpServer::start(standard_mock_handler(snap, fail)).await;
    let cancel = CancellationToken::new();

    // Default `disable_animations: true`: advertises capability + sets prefers-reduced-motion.
    let driver = WebDriver::with_cdp_url_for_tests(
        WebDriverConfig::new().with_screen_size(ScreenSize::new(1280, 800).unwrap()),
        server.ws_url.clone(),
    );
    assert!(
        driver
            .capabilities()
            .supports(DriverCapability::DisableAnimations)
    );
    driver.ensure_session(&cancel).await.unwrap();
    driver.ensure_session(&cancel).await.unwrap();
    assert_eq!(driver.attach_count(), 1, "warm browser must be reused");

    let initial_calls = server.calls();
    assert!(initial_calls.iter().any(|c| {
        c.method == "Emulation.setEmulatedMedia"
            && c.params["features"][0]["name"] == "prefers-reduced-motion"
            && c.params["features"][0]["value"] == "reduce"
    }));
    assert!(initial_calls.iter().any(|c| {
        c.method == "Emulation.setDeviceMetricsOverride"
            && c.params["width"] == 1280
            && c.params["height"] == 800
    }));

    // `stop_app` closes target and opens a fresh target in the SAME BrowserContext (`ctx-1`).
    driver
        .stop_app("http://127.0.0.1:4174", &cancel)
        .await
        .unwrap();
    let after_stop = server.calls();
    assert!(
        after_stop
            .iter()
            .any(|c| c.method == "Target.closeTarget" && c.params["targetId"] == "target-1")
    );
    let second_create = after_stop
        .iter()
        .filter(|c| c.method == "Target.createTarget")
        .nth(1)
        .expect("second Target.createTarget after stop_app");
    assert_eq!(second_create.params["browserContextId"], "ctx-1");
    assert_eq!(driver.attach_count(), 1);

    // `clear_state` disposes `ctx-1` and creates a brand new BrowserContext (`ctx-2`).
    driver
        .clear_state("http://127.0.0.1:4174", &cancel)
        .await
        .unwrap();
    let after_clear = server.calls();
    assert!(after_clear.iter().any(|c| {
        c.method == "Target.disposeBrowserContext" && c.params["browserContextId"] == "ctx-1"
    }));
    let third_create = after_clear
        .iter()
        .filter(|c| c.method == "Target.createTarget")
        .nth(2)
        .expect("third Target.createTarget after clear_state");
    assert_eq!(third_create.params["browserContextId"], "ctx-2");
    for create_call in after_clear
        .iter()
        .filter(|c| c.method == "Target.createTarget")
    {
        assert!(
            create_call.params.get("width").is_none() && create_call.params.get("height").is_none(),
            "Target.createTarget must omit width/height and rely on Emulation.setDeviceMetricsOverride: {:?}",
            create_call.params
        );
    }
    assert_eq!(driver.attach_count(), 1);
    driver.shutdown().await.unwrap();

    // Opt-out `disable_animations: false`: no DisableAnimations cap, no Emulation.setEmulatedMedia.
    let server2 = MockCdpServer::start(standard_mock_handler(
        Arc::new(StdMutex::new(sample_dom_snapshot(false))),
        Arc::new(StdMutex::new(None)),
    ))
    .await;
    let driver2 = WebDriver::with_cdp_url_for_tests(
        WebDriverConfig::new().with_disable_animations(false),
        server2.ws_url.clone(),
    );
    assert!(
        !driver2
            .capabilities()
            .supports(DriverCapability::DisableAnimations)
    );
    driver2.ensure_session(&cancel).await.unwrap();
    assert!(
        !server2
            .calls()
            .iter()
            .any(|c| c.method == "Emulation.setEmulatedMedia"),
        "disable_animations=false must not call Emulation.setEmulatedMedia"
    );
    driver2.shutdown().await.unwrap();
}

#[tokio::test]
async fn location_and_orientation_last_for_the_flow() {
    let server = MockCdpServer::start(standard_mock_handler(
        Arc::new(StdMutex::new(sample_dom_snapshot(false))),
        Arc::new(StdMutex::new(None)),
    ))
    .await;
    let driver = WebDriver::with_cdp_url_for_tests(
        WebDriverConfig::new().with_screen_size(ScreenSize::new(1280, 800).unwrap()),
        server.ws_url.clone(),
    );
    let cancel = CancellationToken::new();
    let app = "http://127.0.0.1:4174";
    let calls_of = |method: &str| -> Vec<(Option<String>, Value)> {
        server
            .calls()
            .into_iter()
            .filter(|call| call.method == method)
            .map(|call| (call.session_id, call.params))
            .collect()
    };

    driver.ensure_session(&cancel).await.unwrap();
    driver
        .set_location(GeoPoint::new(37.5, -122.25).unwrap(), &cancel)
        .await
        .unwrap();
    let (session, params) = calls_of("Emulation.setGeolocationOverride").remove(0);
    assert_eq!(session.as_deref(), Some("sess-1"));
    assert_eq!(
        params,
        json!({ "latitude": 37.5, "longitude": -122.25, "accuracy": 1 })
    );
    let (_, params) = calls_of("Browser.setPermission").remove(0);
    assert_eq!(params["browserContextId"], "ctx-1");
    assert_eq!(params["permission"]["name"], "geolocation");

    for (orientation, width, height, kind) in [
        (
            DeviceOrientation::LandscapeRight,
            1280,
            800,
            "landscapeSecondary",
        ),
        (
            DeviceOrientation::UpsideDown,
            800,
            1280,
            "portraitSecondary",
        ),
        (
            DeviceOrientation::LandscapeLeft,
            1280,
            800,
            "landscapePrimary",
        ),
        (DeviceOrientation::Portrait, 800, 1280, "portraitPrimary"),
    ] {
        driver
            .set_orientation(app, orientation, &cancel)
            .await
            .unwrap();
        let (_, params) = calls_of("Emulation.setDeviceMetricsOverride")
            .pop()
            .unwrap();
        assert_eq!(params["width"], width);
        assert_eq!(params["height"], height);
        assert_eq!(params["screenOrientation"]["type"], kind);
    }

    // A restarted app is on a new page, and `clear_state` even makes a new browser context.
    driver.stop_app(app, &cancel).await.unwrap();
    driver.clear_state(app, &cancel).await.unwrap();
    let sessions: Vec<_> = calls_of("Emulation.setGeolocationOverride")
        .into_iter()
        .filter_map(|(session, _)| session)
        .collect();
    assert_eq!(sessions, ["sess-1", "sess-2", "sess-3"]);
    let (session, params) = calls_of("Emulation.setDeviceMetricsOverride")
        .pop()
        .unwrap();
    assert_eq!(session.as_deref(), Some("sess-3"));
    assert_eq!(params["width"], 800);

    // The next flow starts with neither.
    driver.ensure_session(&cancel).await.unwrap();
    assert_eq!(calls_of("Emulation.setGeolocationOverride").len(), 3);
    let (session, params) = calls_of("Emulation.setDeviceMetricsOverride")
        .pop()
        .unwrap();
    assert_eq!(session.as_deref(), Some("sess-4"));
    assert_eq!(params["width"], 1280);

    assert!(matches!(
        driver.set_airplane_mode(Some(true), &cancel).await,
        Err(DriverError::Unsupported(_))
    ));
    driver.shutdown().await.unwrap();
}

#[tokio::test]
async fn the_color_scheme_is_on_every_page_until_it_is_reset() {
    for disable_animations in [true, false] {
        let handler = standard_mock_handler(
            Arc::new(StdMutex::new(sample_dom_snapshot(false))),
            Arc::new(StdMutex::new(None)),
        );
        let server = MockCdpServer::start(handler).await;
        let config = WebDriverConfig::new().with_disable_animations(disable_animations);
        let driver = WebDriver::with_cdp_url_for_tests(config, server.ws_url.clone());
        let cancel = CancellationToken::new();
        let app = "http://127.0.0.1:4174";
        // The session of the last call, and the features it leaves set.
        let last = || {
            let call = server
                .calls()
                .into_iter()
                .rfind(|call| call.method == "Emulation.setEmulatedMedia")
                .expect("a call");
            (call.session_id.unwrap(), call.params["features"].clone())
        };
        let features = |scheme: Option<&str>| {
            let motion = json!({ "name": "prefers-reduced-motion", "value": "reduce" });
            let scheme = scheme.map(|s| json!({ "name": "prefers-color-scheme", "value": s }));
            let all = disable_animations
                .then_some(motion)
                .into_iter()
                .chain(scheme);
            Value::Array(all.collect())
        };

        driver.ensure_session(&cancel).await.unwrap();
        let light = Some(ColorScheme::Light);
        driver.set_color_scheme(light, &cancel).await.unwrap();
        assert_eq!(last(), ("sess-1".to_string(), features(Some("light"))));
        let dark = Some(ColorScheme::Dark);
        driver.set_color_scheme(dark, &cancel).await.unwrap();
        assert_eq!(last(), ("sess-1".to_string(), features(Some("dark"))));

        // A restarted app, a cleared one and the next flow all get a new page.
        driver.stop_app(app, &cancel).await.unwrap();
        assert_eq!(last(), ("sess-2".to_string(), features(Some("dark"))));
        driver.clear_state(app, &cancel).await.unwrap();
        assert_eq!(last(), ("sess-3".to_string(), features(Some("dark"))));
        driver
            .launch_app(app, &LaunchOptions::default(), &cancel)
            .await
            .unwrap();
        driver.ensure_session(&cancel).await.unwrap();
        let (session, set) = last();
        assert_ne!(session, "sess-3");
        assert_eq!(set, features(Some("dark")));

        driver.set_color_scheme(None, &cancel).await.unwrap();
        assert_eq!(last(), (session, features(None)));
        driver.shutdown().await.unwrap();
    }
}

// ===========================================================================
// Area 4: AX-DOM conversion & known_hash short-circuit
// ===========================================================================

#[test]
fn ax_dom_conversion_and_known_hash_short_circuit() {
    let full = dom_snapshot_to_hierarchy(sample_dom_snapshot(false), "http://127.0.0.1:4174", None)
        .unwrap();
    assert!(!full.unchanged);
    assert!(!full.truncated);
    assert_eq!(full.nodes.len(), 3);
    assert_eq!(full.nodes[0].source, "web");
    assert_eq!(full.nodes[0].observation_source, ObservationSource::Tree);
    assert_eq!(full.nodes[1].identifier, "login_button");
    assert_eq!(full.nodes[1].label, "Sign in");
    assert!(!full.nodes[2].is_on_screen && !full.nodes[2].hittable);
    assert_eq!(full.hierarchy_hash, full.hierarchy_hash_hex());

    // Matching `known_hash` on non-truncated snapshot short-circuits cleanly.
    let cached = dom_snapshot_to_hierarchy(
        sample_dom_snapshot(false),
        "http://127.0.0.1:4174",
        Some(&full.hierarchy_hash),
    )
    .unwrap();
    assert!(cached.unchanged);
    assert!(cached.nodes.is_empty());
    assert_eq!(cached.hierarchy_hash, full.hierarchy_hash);

    // Truncated snapshot NEVER short-circuits even when hashes match.
    let trunc_base =
        dom_snapshot_to_hierarchy(sample_dom_snapshot(true), "http://127.0.0.1:4174", None)
            .unwrap();
    let trunc_again = dom_snapshot_to_hierarchy(
        sample_dom_snapshot(true),
        "http://127.0.0.1:4174",
        Some(&trunc_base.hierarchy_hash),
    )
    .unwrap();
    assert!(trunc_again.truncated);
    assert!(!trunc_again.unchanged);
    assert_eq!(trunc_again.nodes.len(), 3);
}

// ===========================================================================
// Area 5: Actions, keys, wheel swipe, base64 PNG, act_and_observe, fail-closed
// ===========================================================================

#[test]
fn key_mapping_and_base64_png_validation() {
    let enter = resolve_key_press(&KeyPress::single("Return")).unwrap();
    match enter {
        ResolvedKeyAction::Dispatch { spec, count } => {
            assert_eq!(count, 1);
            assert_eq!(spec.key, "Enter");
            assert_eq!(spec.windows_virtual_key_code, 13);
            assert_eq!(spec.text.as_deref(), Some("\r"));
        }
        _ => panic!("expected Dispatch"),
    }

    let combo = resolve_key_press(&KeyPress {
        key: "a".into(),
        modifiers: vec!["Meta".into(), "Shift".into(), "Ctrl".into(), "Alt".into()],
        count: 2,
    })
    .unwrap();
    match combo {
        ResolvedKeyAction::Dispatch { spec, count } => {
            assert_eq!(count, 2);
            assert_eq!(spec.key, "A");
            assert_eq!(spec.code, "KeyA");
            assert_eq!(
                spec.modifiers,
                MODIFIER_META | MODIFIER_SHIFT | MODIFIER_CTRL | MODIFIER_ALT
            );
            assert!(
                spec.text.is_none(),
                "shortcut modifier should suppress text insertion"
            );
        }
        _ => panic!("expected Dispatch"),
    }

    assert_eq!(
        resolve_key_press(&KeyPress::single("Back")).unwrap(),
        ResolvedKeyAction::BrowserBack { count: 1 }
    );
    assert!(
        resolve_key_press(&KeyPress {
            key: "a".into(),
            modifiers: vec!["Hyper".into()],
            count: 1,
        })
        .is_err()
    );
    assert!(resolve_key_press(&KeyPress::single("VolumeUp")).is_err());

    // Base64 + PNG validation.
    assert_eq!(decode_base64("aGVsbG8=").unwrap(), b"hello");
    assert!(decode_base64("not!valid").is_err());
    assert!(decode_base64("abc").is_err());
    let png = decode_base64_png("iVBORw0KGgoAAAAN").unwrap();
    assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
    assert!(decode_base64_png("aGVsbG8=").is_err());
}

#[tokio::test]
async fn actions_swipe_keys_back_screenshot_act_and_observe_and_fail_closed() {
    let snap = Arc::new(StdMutex::new(sample_dom_snapshot(false)));
    let fail_dom = Arc::new(StdMutex::new(None));
    let server = MockCdpServer::start(standard_mock_handler(
        Arc::clone(&snap),
        Arc::clone(&fail_dom),
    ))
    .await;
    let driver = WebDriver::with_cdp_url_for_tests(WebDriverConfig::new(), server.ws_url.clone());
    let cancel = CancellationToken::new();
    let app = "http://127.0.0.1:4174";

    // Fail-closed checks.
    assert!(matches!(
        driver.clear_keychain(&cancel).await,
        Err(DriverError::Unsupported(u)) if u.capability == DriverCapability::ClearKeychain
    ));
    assert!(matches!(
        driver
            .launch_app(
                app,
                &LaunchOptions {
                    clear_keychain: true,
                    ..LaunchOptions::default()
                },
                &cancel
            )
            .await,
        Err(DriverError::Unsupported(u)) if u.capability == DriverCapability::ClearKeychain
    ));
    assert!(matches!(
        driver
            .add_media(&[PathBuf::from("photo.png")], &cancel)
            .await,
        Err(DriverError::InvalidArgument(_))
    ));
    let mut bad_args = LaunchOptions::default();
    bad_args
        .arguments
        .insert("flag".into(), LaunchArgumentValue::Bool(true));
    assert!(matches!(
        driver.launch_app(app, &bad_args, &cancel).await,
        Err(DriverError::InvalidArgument(_))
    ));
    let bad_perms = LaunchOptions {
        permissions: Some(BTreeMap::from([("camera".into(), "allow".into())])),
        ..LaunchOptions::default()
    };
    assert!(matches!(
        driver.launch_app(app, &bad_perms, &cancel).await,
        Err(DriverError::InvalidArgument(_))
    ));
    assert!(matches!(
        driver
            .open_link(
                None,
                "https://example.com",
                &OpenLinkOptions::default(),
                &cancel
            )
            .await,
        Err(DriverError::InvalidArgument(_))
    ));

    // `launch_app` MUST accept non-empty `opts.env` (populated by FlowExecutor).
    let mut ok_launch = LaunchOptions::default();
    ok_launch
        .env
        .insert("EMAIL".into(), "qa@example.com".into());
    ok_launch.permissions = Some(BTreeMap::new());
    driver.launch_app(app, &ok_launch, &cancel).await.unwrap();

    // Navigation errorText maps to DriverError::NavigationFailed.
    let nav_err = driver
        .open_link(
            Some(app),
            "http://127.0.0.1:4174/fail-nav",
            &OpenLinkOptions::default(),
            &cancel,
        )
        .await
        .expect_err("errorText must fail navigation");
    assert!(matches!(nav_err, DriverError::NavigationFailed { .. }));

    // Tap, double-tap, long-press, input, erase, pressKey, hideKeyboard, back, screenshot.
    driver
        .tap_point(app, UiPoint::new(150.0, 220.0), &cancel)
        .await
        .unwrap();
    driver
        .double_tap_point(app, UiPoint::new(150.0, 220.0), &cancel)
        .await
        .unwrap();
    driver
        .long_press_point(app, UiPoint::new(150.0, 220.0), Some(15), &cancel)
        .await
        .unwrap();
    driver
        .input_text(app, "qa@example.com", &cancel)
        .await
        .unwrap();
    driver.erase_text(app, 3, &cancel).await.unwrap();
    driver
        .press_key(app, &KeyPress::single("Enter"), &cancel)
        .await
        .unwrap();
    driver
        .press_key(app, &KeyPress::single("Back"), &cancel)
        .await
        .unwrap();
    driver.hide_keyboard(app, &cancel).await.unwrap();
    let png = driver.take_screenshot(app, &cancel).await.unwrap();
    assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));

    // Swipe dispatches mouseWheel chunks summing to exact (start.x - end.x, start.y - end.y).
    driver
        .swipe(
            &SwipeParams {
                app_id: app.to_string(),
                start: UiPoint::new(500.0, 600.0),
                end: UiPoint::new(300.0, 200.0),
                duration_ms: 120,
                hold_duration_ms: None,
            },
            &cancel,
        )
        .await
        .unwrap();

    let calls = server.calls();
    let wheel_events: Vec<&RecordedCdpCall> = calls
        .iter()
        .filter(|c| c.method == "Input.dispatchMouseEvent" && c.params["type"] == "mouseWheel")
        .collect();
    assert!(!wheel_events.is_empty());
    let sum_dx: f64 = wheel_events
        .iter()
        .map(|c| c.params["deltaX"].as_f64().unwrap())
        .sum();
    let sum_dy: f64 = wheel_events
        .iter()
        .map(|c| c.params["deltaY"].as_f64().unwrap())
        .sum();
    assert!((sum_dx - 200.0).abs() < 1e-6, "sum_dx={sum_dx}");
    assert!((sum_dy - 400.0).abs() < 1e-6, "sum_dy={sum_dy}");

    // `back` navigated to entryId 11 (skipping `about:blank` entry 10).
    assert!(
        calls
            .iter()
            .any(|c| { c.method == "Page.navigateToHistoryEntry" && c.params["entryId"] == 11 })
    );

    // `act_and_observe` succeeds and returns hierarchy.
    let act_ok = driver
        .act_and_observe(
            &ActPayload {
                app_id: app.to_string(),
                action: ActAction::Tap { x: 100.0, y: 100.0 },
                post_action_delay_ms: Some(10),
                return_hierarchy: true,
                include_system_ui: false,
                known_hash: None,
            },
            &cancel,
        )
        .await
        .unwrap();
    assert!(act_ok.action_ok);
    assert!(act_ok.hierarchy.is_some());
    assert!(act_ok.hierarchy_error.is_none());

    // When follow-up hierarchy fails (non-cancelled), `act_and_observe` preserves `action_ok: true`
    // and records `hierarchy_error` so callers never replay the action.
    *fail_dom.lock().unwrap() = Some("execution context destroyed".to_string());
    let act_partial = driver
        .act_and_observe(
            &ActPayload {
                app_id: app.to_string(),
                action: ActAction::Tap { x: 100.0, y: 100.0 },
                post_action_delay_ms: None,
                return_hierarchy: true,
                include_system_ui: false,
                known_hash: None,
            },
            &cancel,
        )
        .await
        .unwrap();
    assert!(act_partial.action_ok);
    assert!(act_partial.hierarchy.is_none());
    assert!(
        act_partial
            .hierarchy_error
            .as_deref()
            .is_some_and(|m| m.contains("execution context destroyed"))
    );

    driver.shutdown().await.unwrap();
}

// ===========================================================================
// Area 6: Crash signals & zero-unsafe process-group teardown
// ===========================================================================

#[tokio::test]
async fn cdp_target_crash_signals_surface_via_check_app_crash() {
    let server = MockCdpServer::start(standard_mock_handler(
        Arc::new(StdMutex::new(sample_dom_snapshot(false))),
        Arc::new(StdMutex::new(None)),
    ))
    .await;
    let driver = WebDriver::with_cdp_url_for_tests(WebDriverConfig::new(), server.ws_url.clone());
    let cancel = CancellationToken::new();
    let app = "http://127.0.0.1:4174";
    let before = now_epoch_ms();

    driver.ensure_session(&cancel).await.unwrap();
    assert!(
        driver
            .check_app_crash(app, before, &cancel)
            .await
            .unwrap()
            .is_none()
    );

    // Crash for an unrelated targetId is ignored.
    server.push_event(json!({
        "method": "Target.targetCrashed",
        "params": { "targetId": "target-other", "status": "crashed", "errorCode": 11 }
    }));
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        driver
            .check_app_crash(app, before, &cancel)
            .await
            .unwrap()
            .is_none()
    );

    // Crash for active targetId is captured.
    server.push_event(json!({
        "method": "Target.targetCrashed",
        "params": { "targetId": "target-1", "status": "killed", "errorCode": 9 }
    }));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let sig = loop {
        if let Some(s) = driver.check_app_crash(app, before, &cancel).await.unwrap() {
            break s;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "crash signal must be reported within 2s"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    assert_eq!(sig.source, CrashSignalSource::CrashReport);
    assert_eq!(sig.process.as_deref(), Some("chromium-renderer"));
    assert!(sig.detail.as_deref().unwrap().contains("errorCode=9"));

    // Future `since_epoch_ms` filters out older crash.
    assert!(
        driver
            .check_app_crash(app, now_epoch_ms() + 60_000, &cancel)
            .await
            .unwrap()
            .is_none()
    );

    // Inspector.targetCrashed on active session also records a crash.
    let before_insp = now_epoch_ms();
    server.push_event(json!({
        "method": "Inspector.targetCrashed",
        "sessionId": "sess-1",
        "params": {}
    }));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let insp_sig = loop {
        if let Some(s) = driver
            .check_app_crash(app, before_insp, &cancel)
            .await
            .unwrap()
            && s.detail
                .as_deref()
                .is_some_and(|d| d.contains("Inspector.targetCrashed"))
        {
            break s;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "Inspector.targetCrashed must be reported within 2s"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    assert!(
        insp_sig
            .detail
            .as_deref()
            .unwrap()
            .contains("Inspector.targetCrashed")
    );

    driver.shutdown().await.unwrap();
}

#[test]
fn kill_group_args_separate_the_negative_pgid_with_double_dash() {
    assert_eq!(kill_group_args("KILL", 4242), ["-s", "KILL", "--", "-4242"]);
    assert_eq!(kill_group_args("0", 7), ["-s", "0", "--", "-7"]);
}

#[cfg(unix)]
#[test]
fn process_group_signals_hit_only_the_target_group() {
    // DEJA-70: with procps-ng `kill`, `kill -0 -<pgid>` / `kill -KILL -<pgid>` signalled group 0
    // (this test process's own group). Under that bug the liveness probe reports a dead group as
    // alive and the KILL takes down the test runner instead of the child.
    use std::os::unix::process::CommandExt;
    let mut child = std::process::Command::new("/bin/sleep")
        .arg("30")
        .process_group(0)
        .spawn()
        .expect("spawn sleep");
    let pgid = child.id();
    assert!(crate::browser::process_group_alive_sync(pgid));
    crate::browser::signal_process_group_sync(pgid, "KILL");
    let status = child.wait().expect("wait sleep");
    assert!(!status.success(), "child group should have been killed");
    assert!(
        !crate::browser::process_group_alive_sync(pgid),
        "a reaped group must not report alive"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn managed_browser_process_group_teardown_and_profile_cleanup() {
    // Verify safe_pgid rejects dangerous PIDs.
    assert!(safe_pgid(0).is_none());
    assert!(safe_pgid(1).is_none());
    assert!(safe_pgid(std::process::id()).is_none());

    // Verify TempProfileDir creates private 0o700 dir and cleans up on Drop.
    let profile_path = {
        let dir = TempProfileDir::create(&std::env::temp_dir()).unwrap();
        let p = dir.path().to_path_buf();
        assert!(p.is_dir());
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        p
    };
    assert!(!profile_path.exists());

    // Spawn a fake browser script that emits a valid DevTools URL and spawns a child sleeper
    // in the same process group, recording the child's PID to a file so we verify the ENTIRE
    // process group is terminated cleanly without leaving orphans or temp profile dirs!
    let ws_dir = TempDir::new("proc-group");
    let child_pid_file = ws_dir.path().join("child.pid");
    let fake_chrome = ws_dir.path().join("fake-chrome.sh");
    write_executable(
        &fake_chrome,
        &format!(
            "#!/bin/sh\n/bin/sleep 60 &\necho $! > \"{}\"\necho \"DevTools listening on ws://127.0.0.1:45555/devtools/browser/fake-pg\" >&2\nwait\n",
            child_pid_file.display()
        ),
    );

    let cancel = CancellationToken::new();
    let mut browser = ManagedBrowser::launch(
        &BrowserLaunchOptions {
            executable: fake_chrome.clone(),
            headless: true,
            screen_size: ScreenSize::default(),
            startup_timeout: Duration::from_secs(5),
            env: BTreeMap::new(),
            isolate_network: false,
            trusted_spki: None,
            temp_dir: None,
        },
        &cancel,
    )
    .await
    .unwrap();

    assert_eq!(
        browser.ws_url(),
        "ws://127.0.0.1:45555/devtools/browser/fake-pg"
    );
    let temp_profile = browser.profile_path().unwrap().to_path_buf();
    assert!(temp_profile.is_dir());

    // Wait briefly until child PID file is written.
    let mut child_pid = None;
    for _ in 0..40 {
        if let Ok(raw) = fs::read_to_string(&child_pid_file)
            && let Ok(pid) = raw.trim().parse::<u32>()
        {
            child_pid = Some(pid);
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let child_pid = child_pid.expect("fake chrome should have spawned child sleep");

    browser.terminate_now().await;
    assert!(
        !temp_profile.exists(),
        "temp profile dir must be removed on shutdown"
    );

    // Confirm the background grandchild sleep process was terminated by process-group signal.
    let mut alive = true;
    for _ in 0..20 {
        let status = std::process::Command::new("/bin/kill")
            .args(["-0", &child_pid.to_string()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        if !status.success() {
            alive = false;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        !alive,
        "child process {child_pid} in Chromium process group must not survive teardown"
    );

    // Early exit surfaces BrowserExitedEarly with captured stderr tail and removes temp profile, also
    // when stderr closes well before the exit status is there.
    for (name, last_lines) in [
        ("crash-chrome.sh", "exit 42"),
        ("slow-crash-chrome.sh", "exec 2>&-\n/bin/sleep 0.2\nexit 42"),
    ] {
        let crash_chrome = ws_dir.path().join(name);
        write_executable(
            &crash_chrome,
            &format!("#!/bin/sh\necho 'fatal gpu error' >&2\n{last_lines}\n"),
        );
        let err = ManagedBrowser::launch(
            &BrowserLaunchOptions {
                executable: crash_chrome,
                headless: true,
                screen_size: ScreenSize::default(),
                startup_timeout: Duration::from_secs(5),
                env: BTreeMap::new(),
                isolate_network: false,
                trusted_spki: None,
                temp_dir: None,
            },
            &cancel,
        )
        .await
        .expect_err("early exit must fail launch");
        match err {
            WebDriverError::BrowserExitedEarly {
                status,
                stderr_tail,
            } => {
                assert_eq!(status, Some(42), "{name}");
                assert!(stderr_tail.contains("fatal gpu error"), "{name}");
            }
            other => panic!("expected BrowserExitedEarly, got {other:?}"),
        }
    }
}

/// A helper process keeps stderr open past the startup deadline, but the exit was seen before it.
#[cfg(unix)]
#[tokio::test]
async fn an_exit_seen_before_the_startup_deadline_is_never_reported_as_a_timeout() {
    let dir = TempDir::new("exit-near-deadline");
    let chrome = dir.path().join("chrome.sh");
    write_executable(
        &chrome,
        "#!/bin/sh\necho 'fatal gpu error' >&2\n/bin/sleep 5 &\nexit 42\n",
    );
    let options = BrowserLaunchOptions {
        executable: chrome,
        headless: true,
        screen_size: ScreenSize::default(),
        // Shorter than the wait for the end of stderr.
        startup_timeout: Duration::from_millis(400),
        env: BTreeMap::new(),
        isolate_network: false,
        trusted_spki: None,
        temp_dir: None,
    };
    // On a busy computer the script itself can take too long to start, which is a real timeout.
    for _ in 0..10 {
        let started = std::time::Instant::now();
        let err = ManagedBrowser::launch(&options, &CancellationToken::new())
            .await
            .expect_err("early exit must fail launch");
        assert!(started.elapsed() < Duration::from_secs(4), "{err:?}");
        match err {
            WebDriverError::BrowserExitedEarly {
                status,
                stderr_tail,
            } => {
                assert_eq!(status, Some(42));
                assert!(stderr_tail.contains("fatal gpu error"), "{stderr_tail}");
                return;
            }
            WebDriverError::Timeout { .. } => {}
            other => panic!("unexpected error: {other:?}"),
        }
    }
    panic!("the exit was always reported as a timeout");
}

#[test]
fn recorded_crash_struct_roundtrip_fields() {
    let crash = RecordedCrash {
        epoch_ms: 1_700_000_000_000,
        process: "chromium".to_string(),
        detail: "unexpected exit".to_string(),
    };
    assert_eq!(crash.process, "chromium");
}

// ===========================================================================
// Codex Round 1 Regression Tests (Findings 1 through 7)
// ===========================================================================

#[tokio::test]
async fn codex_r1_f1_ensure_session_rotates_dirty_context_while_keeping_browser_warm() {
    let server = MockCdpServer::start(standard_mock_handler(
        Arc::new(StdMutex::new(sample_dom_snapshot(false))),
        Arc::new(StdMutex::new(None)),
    ))
    .await;
    let mut cfg = WebDriverConfig::new();
    cfg.network_quiet_window = Duration::from_millis(10);
    let driver = WebDriver::with_cdp_url_for_tests(cfg, server.ws_url.clone());
    let cancel = CancellationToken::new();

    // Pre-run `ensure_session` followed by attempt-1 `ensure_session` incurs 0 extra rotation.
    driver.ensure_session(&cancel).await.unwrap();
    driver.ensure_session(&cancel).await.unwrap();
    assert_eq!(driver.attach_count(), 1);
    assert_eq!(
        server
            .calls()
            .iter()
            .filter(|c| c.method == "Target.createBrowserContext")
            .count(),
        1
    );
    assert_eq!(
        server
            .calls()
            .iter()
            .filter(|c| c.method == "Target.disposeBrowserContext")
            .count(),
        0
    );

    // Attempt 1 runs an `openLink`-only flow, marking the BrowserContext dirty.
    driver
        .open_link(
            None,
            "http://127.0.0.1:4174/",
            &OpenLinkOptions::default(),
            &cancel,
        )
        .await
        .unwrap();

    // Attempt 2 / sequential Flow #2 calls `ensure_session`: rotates to a fresh isolated
    // BrowserContext (`ctx-2`) while keeping the warm browser connection alive (`attach_count == 1`).
    driver.ensure_session(&cancel).await.unwrap();
    assert_eq!(
        driver.attach_count(),
        1,
        "context rotation must keep warm browser alive"
    );
    let calls = server.calls();
    assert!(calls.iter().any(|c| {
        c.method == "Target.disposeBrowserContext" && c.params["browserContextId"] == "ctx-1"
    }));
    assert_eq!(
        calls
            .iter()
            .filter(|c| c.method == "Target.createBrowserContext")
            .count(),
        2
    );

    // Calling `ensure_session` again before mutating the fresh context does NOT rotate again.
    driver.ensure_session(&cancel).await.unwrap();
    assert_eq!(
        server
            .calls()
            .iter()
            .filter(|c| c.method == "Target.createBrowserContext")
            .count(),
        2
    );
    driver.shutdown().await.unwrap();
}

#[test]
fn codex_r1_f2_and_f7_dom_visible_frame_and_ancestor_opacity_script() {
    let snap = json!({
        "url": "http://127.0.0.1:4174/",
        "viewport": { "width": 1280, "height": 720 },
        "truncated": false,
        "nodes": [
            {
                "index": 0,
                "parentIndex": null,
                "depth": 0,
                "elementType": "Button",
                "identifier": "clipped_btn",
                "label": "Pay now",
                "title": "",
                "value": null,
                "placeholderValue": null,
                "enabled": true,
                "checked": false,
                "selected": false,
                "hasFocus": false,
                "hittable": true,
                "isOnScreen": true,
                "frame": { "x": 100, "y": 660, "width": 200, "height": 120 },
                "visibleFrame": { "x": 100, "y": 660, "width": 200, "height": 60 }
            },
            {
                "index": 1,
                "parentIndex": null,
                "depth": 0,
                "elementType": "Button",
                "identifier": "hidden_by_ancestor_opacity",
                "label": "Ghost",
                "title": "",
                "value": null,
                "placeholderValue": null,
                "enabled": true,
                "checked": false,
                "selected": false,
                "hasFocus": false,
                "hittable": false,
                "isOnScreen": false,
                "frame": { "x": 10, "y": 10, "width": 100, "height": 40 },
                "visibleFrame": null
            }
        ]
    });

    let h = dom_snapshot_to_hierarchy(snap, "http://127.0.0.1:4174", None).unwrap();
    let clipped = &h.nodes[0];
    assert_eq!(
        clipped.frame,
        deja_flow::UiRect::new(100.0, 660.0, 200.0, 120.0)
    );
    assert_eq!(
        clipped.visible_frame,
        Some(deja_flow::UiRect::new(100.0, 660.0, 200.0, 60.0))
    );
    assert_eq!(clipped.tap_point(), UiPoint::new(200.0, 690.0));
    assert!(
        (clipped
            .frame
            .visible_fraction_in(deja_flow::UiSize::new(1280.0, 720.0))
            - 0.5)
            .abs()
            < 1e-6
    );
    assert!(h.nodes[1].visible_frame.is_none());
    assert!(!h.nodes[1].is_on_screen && !h.nodes[1].hittable);

    // Ensure `AX_DOM_SCRIPT` carries `ancestorOpaque` and emits `visibleFrame`.
    assert!(crate::dom::AX_DOM_SCRIPT.contains("ancestorOpaque"));
    assert!(crate::dom::AX_DOM_SCRIPT.contains("effectiveOpaque"));
    assert!(crate::dom::AX_DOM_SCRIPT.contains("visibleFrame"));
}

#[tokio::test]
async fn codex_r1_f3_back_waits_for_cross_document_and_same_document_history_commit() {
    use std::sync::atomic::AtomicBool;

    // 1. Cross-document back: subframe `Page.frameNavigated` is ignored; `document.readyState`
    // MUST NOT be evaluated until after main-frame `Page.frameNavigated` commits.
    let main_committed = Arc::new(AtomicBool::new(false));
    let saw_premature_ready_state = Arc::new(AtomicBool::new(false));
    let main_committed_c = Arc::clone(&main_committed);
    let premature_c = Arc::clone(&saw_premature_ready_state);
    let server = MockCdpServer::start(Arc::new(move |call, out_tx| {
        let id = call.id;
        let res = match call.method.as_str() {
            "Target.setDiscoverTargets"
            | "Page.enable"
            | "Runtime.enable"
            | "Network.enable"
            | "Emulation.setDeviceMetricsOverride"
            | "Emulation.setEmulatedMedia" => json!({}),
            "Target.createBrowserContext" => json!({ "browserContextId": "ctx-1" }),
            "Target.createTarget" => json!({ "targetId": "target-1" }),
            "Target.attachToTarget" => json!({ "sessionId": "sess-1" }),
            "Page.getFrameTree" => json!({ "frameTree": { "frame": { "id": "main" } } }),
            "Page.getNavigationHistory" => json!({
                "currentIndex": 1,
                "entries": [
                    { "id": 1, "url": "http://127.0.0.1:4174/first" },
                    { "id": 2, "url": "http://127.0.0.1:4174/second" }
                ]
            }),
            "Page.navigateToHistoryEntry" => {
                let sid = call.session_id.clone().unwrap();
                let flag = Arc::clone(&main_committed_c);
                tokio::spawn(async move {
                    // Subframe navigation arrives first and MUST be ignored.
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    let _ = out_tx.send(json!({
                        "method": "Page.frameNavigated",
                        "sessionId": sid,
                        "params": { "frame": { "id": "sub", "parentId": "main", "url": "http://127.0.0.1:4174/iframe" } }
                    }));
                    // Main-frame commit arrives later.
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    flag.store(true, Ordering::SeqCst);
                    let _ = out_tx.send(json!({
                        "method": "Page.frameNavigated",
                        "sessionId": sid,
                        "params": { "frame": { "id": "main", "url": "http://127.0.0.1:4174/first" } }
                    }));
                });
                json!({})
            }
            "Runtime.evaluate" => {
                let expr = call
                    .params
                    .get("expression")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if expr == "document.readyState" {
                    if !main_committed_c.load(Ordering::SeqCst) {
                        premature_c.store(true, Ordering::SeqCst);
                    }
                    json!({ "result": { "type": "string", "value": "complete" } })
                } else {
                    json!({ "result": { "type": "boolean", "value": true } })
                }
            }
            _ => json!({}),
        };
        Some(json!({ "id": id, "result": res }))
    }))
    .await;

    let mut cfg = WebDriverConfig::new();
    cfg.network_quiet_window = Duration::from_millis(10);
    let driver = WebDriver::with_cdp_url_for_tests(cfg, server.ws_url.clone());
    let cancel = CancellationToken::new();
    driver.ensure_session(&cancel).await.unwrap();
    driver.back("http://127.0.0.1:4174", &cancel).await.unwrap();
    assert!(main_committed.load(Ordering::SeqCst));
    assert!(
        !saw_premature_ready_state.load(Ordering::SeqCst),
        "back() must wait for main-frame commit before checking document.readyState"
    );
    driver.shutdown().await.unwrap();

    // 2. Same-document SPA/hash back: waits for `Page.navigatedWithinDocument`.
    let spa_committed = Arc::new(AtomicBool::new(false));
    let spa_premature = Arc::new(AtomicBool::new(false));
    let spa_committed_c = Arc::clone(&spa_committed);
    let spa_premature_c = Arc::clone(&spa_premature);
    let spa_server = MockCdpServer::start(Arc::new(move |call, out_tx| {
        let id = call.id;
        let res = match call.method.as_str() {
            "Target.createBrowserContext" => json!({ "browserContextId": "ctx-1" }),
            "Target.createTarget" => json!({ "targetId": "target-1" }),
            "Target.attachToTarget" => json!({ "sessionId": "sess-1" }),
            "Page.getFrameTree" => json!({ "frameTree": { "frame": { "id": "main" } } }),
            "Page.getNavigationHistory" => json!({
                "currentIndex": 1,
                "entries": [
                    { "id": 1, "url": "http://127.0.0.1:4174/#a" },
                    { "id": 2, "url": "http://127.0.0.1:4174/#b" }
                ]
            }),
            "Page.navigateToHistoryEntry" => {
                let sid = call.session_id.clone().unwrap();
                let flag = Arc::clone(&spa_committed_c);
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(45)).await;
                    flag.store(true, Ordering::SeqCst);
                    let _ = out_tx.send(json!({
                        "method": "Page.navigatedWithinDocument",
                        "sessionId": sid,
                        "params": { "frameId": "main", "url": "http://127.0.0.1:4174/#a" }
                    }));
                });
                json!({})
            }
            "Runtime.evaluate" => {
                let expr = call
                    .params
                    .get("expression")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if expr == "document.readyState" {
                    if !spa_committed_c.load(Ordering::SeqCst) {
                        spa_premature_c.store(true, Ordering::SeqCst);
                    }
                    json!({ "result": { "type": "string", "value": "complete" } })
                } else {
                    json!({ "result": { "type": "boolean", "value": true } })
                }
            }
            _ => json!({}),
        };
        Some(json!({ "id": id, "result": res }))
    }))
    .await;

    let mut spa_cfg = WebDriverConfig::new();
    spa_cfg.network_quiet_window = Duration::from_millis(10);
    let spa_driver = WebDriver::with_cdp_url_for_tests(spa_cfg, spa_server.ws_url.clone());
    spa_driver.ensure_session(&cancel).await.unwrap();
    spa_driver
        .back("http://127.0.0.1:4174", &cancel)
        .await
        .unwrap();
    assert!(spa_committed.load(Ordering::SeqCst));
    assert!(
        !spa_premature.load(Ordering::SeqCst),
        "back() must wait for Page.navigatedWithinDocument before settling"
    );
    spa_driver.shutdown().await.unwrap();
}

#[tokio::test]
async fn codex_r1_f5_failed_context_or_target_replacement_invalidates_old_handle_and_recovers() {
    let create_target_calls = Arc::new(AtomicUsize::new(0));
    let fail_on_target_call = Arc::new(AtomicUsize::new(2));
    let ctx_seq = Arc::new(AtomicUsize::new(0));
    let sess_seq = Arc::new(AtomicUsize::new(0));
    let snap = sample_dom_snapshot(false);

    let ct_c = Arc::clone(&create_target_calls);
    let fail_c = Arc::clone(&fail_on_target_call);
    let ctx_c = Arc::clone(&ctx_seq);
    let sess_c = Arc::clone(&sess_seq);
    let server = MockCdpServer::start(Arc::new(move |call, _out_tx| {
        let id = call.id;
        match call.method.as_str() {
            "Target.createBrowserContext" => {
                let n = ctx_c.fetch_add(1, Ordering::SeqCst) + 1;
                Some(json!({ "id": id, "result": { "browserContextId": format!("ctx-{n}") } }))
            }
            "Target.createTarget" => {
                let n = ct_c.fetch_add(1, Ordering::SeqCst) + 1;
                if n == fail_c.load(Ordering::SeqCst) {
                    return Some(json!({
                        "id": id,
                        "error": { "code": -32000, "message": "simulated Target.createTarget failure" }
                    }));
                }
                Some(json!({ "id": id, "result": { "targetId": format!("target-{n}") } }))
            }
            "Target.attachToTarget" => {
                let n = sess_c.fetch_add(1, Ordering::SeqCst) + 1;
                Some(json!({ "id": id, "result": { "sessionId": format!("sess-{n}") } }))
            }
            "Runtime.evaluate" => Some(json!({
                "id": id,
                "result": { "result": { "type": "object", "value": snap } }
            })),
            _ => Some(json!({ "id": id, "result": {} })),
        }
    }))
    .await;

    let driver = WebDriver::with_cdp_url_for_tests(WebDriverConfig::new(), server.ws_url.clone());
    let cancel = CancellationToken::new();

    // 1. Initial session attaches `sess-1`.
    driver.ensure_session(&cancel).await.unwrap();
    assert_eq!(driver.attach_count(), 1);

    // 2. `clear_state` disposes `ctx-1` and fails on the 2nd `Target.createTarget`.
    let err = driver
        .clear_state("http://127.0.0.1:4174", &cancel)
        .await
        .expect_err("simulated createTarget failure must surface");
    assert!(matches!(err, DriverError::Transport { .. }));

    // 3. Because the old handle was invalidated BEFORE disposal, `ensure_session` MUST NOT reuse
    // `sess-1` and instead cleanly recovers a brand-new session (`sess-2`, `attach_count == 2`).
    driver.ensure_session(&cancel).await.unwrap();
    assert_eq!(driver.attach_count(), 2);
    let h = driver
        .hierarchy("http://127.0.0.1:4174", false, None, &cancel)
        .await
        .unwrap();
    assert_eq!(h.nodes.len(), 3);
    let last_eval = server
        .calls()
        .into_iter()
        .rev()
        .find(|c| c.method == "Runtime.evaluate")
        .unwrap();
    assert_eq!(last_eval.session_id.as_deref(), Some("sess-2"));

    // 4. Same check for `stop_app` failing on the 4th `Target.createTarget` after `Target.closeTarget`.
    fail_on_target_call.store(4, Ordering::SeqCst);
    assert!(
        driver
            .stop_app("http://127.0.0.1:4174", &cancel)
            .await
            .is_err()
    );
    driver.ensure_session(&cancel).await.unwrap();
    assert_eq!(driver.attach_count(), 3);
    driver.shutdown().await.unwrap();
}

#[tokio::test]
async fn codex_r1_f6_open_link_waits_for_post_load_network_settle_and_caps_streaming() {
    use std::sync::atomic::AtomicBool;

    // 1. Post-load fetch stays in-flight for 100ms after `Page.loadEventFired`; `open_link`
    // MUST wait until `Network.loadingFinished` arrives before completing!
    let fetch_finished = Arc::new(AtomicBool::new(false));
    let fetch_finished_c = Arc::clone(&fetch_finished);
    let server = MockCdpServer::start(Arc::new(move |call, out_tx| {
        let id = call.id;
        let res = match call.method.as_str() {
            "Target.createBrowserContext" => json!({ "browserContextId": "ctx-1" }),
            "Target.createTarget" => json!({ "targetId": "target-1" }),
            "Target.attachToTarget" => json!({ "sessionId": "sess-1" }),
            "Page.navigate" => {
                let sid = call.session_id.clone().unwrap();
                let url = call.params.get("url").and_then(Value::as_str).unwrap_or("");
                if url.contains("sse") {
                    let _ = out_tx.send(json!({
                        "method": "Page.loadEventFired",
                        "sessionId": sid,
                        "params": { "timestamp": 1.0 }
                    }));
                    let _ = out_tx.send(json!({
                        "method": "Network.requestWillBeSent",
                        "sessionId": sid,
                        "params": { "requestId": "req-sse", "request": { "url": "http://127.0.0.1:4174/events" } }
                    }));
                } else {
                    let flag = Arc::clone(&fetch_finished_c);
                    let _ = out_tx.send(json!({
                        "method": "Page.loadEventFired",
                        "sessionId": sid,
                        "params": { "timestamp": 1.0 }
                    }));
                    let _ = out_tx.send(json!({
                        "method": "Network.requestWillBeSent",
                        "sessionId": sid,
                        "params": { "requestId": "req-1", "request": { "url": "http://127.0.0.1:4174/api/init" } }
                    }));
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        flag.store(true, Ordering::SeqCst);
                        let _ = out_tx.send(json!({
                            "method": "Network.loadingFinished",
                            "sessionId": sid,
                            "params": { "requestId": "req-1" }
                        }));
                    });
                }
                json!({ "frameId": "f1", "loaderId": "loader-1" })
            }
            "Runtime.evaluate" => {
                let expr = call
                    .params
                    .get("expression")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if expr == "document.readyState" {
                    json!({ "result": { "type": "string", "value": "complete" } })
                } else {
                    json!({ "result": { "type": "boolean", "value": true } })
                }
            }
            _ => json!({}),
        };
        Some(json!({ "id": id, "result": res }))
    }))
    .await;

    let mut cfg = WebDriverConfig::new();
    cfg.network_quiet_window = Duration::from_millis(25);
    cfg.network_settle_cap = Duration::from_millis(120);
    let driver = WebDriver::with_cdp_url_for_tests(cfg, server.ws_url.clone());
    let cancel = CancellationToken::new();

    driver.ensure_session(&cancel).await.unwrap();
    assert!(
        server.calls().iter().any(|c| c.method == "Network.enable"),
        "target setup must enable Network domain"
    );

    let started = std::time::Instant::now();
    driver
        .open_link(
            None,
            "http://127.0.0.1:4174/app",
            &OpenLinkOptions::default(),
            &cancel,
        )
        .await
        .unwrap();
    assert!(
        fetch_finished.load(Ordering::SeqCst),
        "open_link must wait for post-load fetch req-1 to finish"
    );
    assert!(
        started.elapsed() >= Duration::from_millis(95),
        "open_link returned too early before post-load fetch completed: {:?}",
        started.elapsed()
    );

    // 2. Perpetual SSE/long-polling request hits `network_settle_cap` cleanly without hanging.
    let sse_started = std::time::Instant::now();
    driver
        .open_link(
            None,
            "http://127.0.0.1:4174/sse",
            &OpenLinkOptions::default(),
            &cancel,
        )
        .await
        .unwrap();
    assert!(
        sse_started.elapsed() >= Duration::from_millis(100)
            && sse_started.elapsed() < Duration::from_secs(2),
        "SSE page must exit cleanly at network_settle_cap, took {:?}",
        sse_started.elapsed()
    );
    driver.shutdown().await.unwrap();
}

// ===========================================================================
// Codex Round 2 Regression Tests (Findings 3 through 7)
// ===========================================================================

#[tokio::test]
async fn codex_r2_f3_hierarchy_cache_invalidates_when_visible_frame_changes() {
    let make_snap = |vis_x: f64, vis_w: f64| {
        json!({
            "url": "http://127.0.0.1:4174/",
            "viewport": { "width": 1280, "height": 720 },
            "truncated": false,
            "nodes": [
                {
                    "index": 0,
                    "parentIndex": null,
                    "depth": 0,
                    "elementType": "Button",
                    "identifier": "clipped_btn",
                    "label": "Checkout",
                    "title": "",
                    "value": null,
                    "placeholderValue": null,
                    "enabled": true,
                    "checked": false,
                    "selected": false,
                    "hasFocus": false,
                    "hittable": true,
                    "isOnScreen": true,
                    "frame": { "x": 100.0, "y": 200.0, "width": 300.0, "height": 60.0 },
                    "visibleFrame": { "x": vis_x, "y": 200.0, "width": vis_w, "height": 60.0 }
                }
            ]
        })
    };

    let snap = Arc::new(StdMutex::new(make_snap(100.0, 120.0)));
    let server = MockCdpServer::start(standard_mock_handler(
        Arc::clone(&snap),
        Arc::new(StdMutex::new(None)),
    ))
    .await;
    let driver = WebDriver::with_cdp_url_for_tests(WebDriverConfig::new(), server.ws_url.clone());
    let cancel = CancellationToken::new();
    let app = "http://127.0.0.1:4174";

    // 1. Cold fetch seeds `last_clipped_hash` and returns full nodes with initial `visible_frame`.
    let h1 = driver.hierarchy(app, false, None, &cancel).await.unwrap();
    assert!(!h1.unchanged);
    assert_eq!(h1.nodes.len(), 1);
    assert_eq!(
        h1.nodes[0].visible_frame,
        Some(deja_flow::UiRect::new(100.0, 200.0, 120.0, 60.0))
    );
    let hash_before = clipped_geometry_hash(&h1.nodes);

    // 2. Identical snapshot + matching `known_hash` short-circuits cleanly.
    let h2 = driver
        .hierarchy(app, false, Some(&h1.hierarchy_hash), &cancel)
        .await
        .unwrap();
    assert!(h2.unchanged);
    assert!(h2.nodes.is_empty());

    // 3. Container clip changes so `visibleFrame` shifts while `frame`, `hittable`, and all
    // Swift-parity hash fields remain IDENTICAL -> MUST return `unchanged: false` with new rect!
    *snap.lock().unwrap() = make_snap(160.0, 240.0);
    let h3 = driver
        .hierarchy(app, false, Some(&h1.hierarchy_hash), &cancel)
        .await
        .unwrap();
    assert_eq!(
        h3.hierarchy_hash, h1.hierarchy_hash,
        "deja_flow::hash_hierarchy_nodes must preserve Swift↔Rust parity"
    );
    assert!(
        !h3.unchanged,
        "changing visible_frame must invalidate WebDriver known_hash cache"
    );
    assert_eq!(h3.nodes.len(), 1);
    assert_eq!(
        h3.nodes[0].visible_frame,
        Some(deja_flow::UiRect::new(160.0, 200.0, 240.0, 60.0))
    );
    assert_ne!(clipped_geometry_hash(&h3.nodes), hash_before);

    // 4. Subsequent poll with the updated clip short-circuits again.
    let h4 = driver
        .hierarchy(app, false, Some(&h3.hierarchy_hash), &cancel)
        .await
        .unwrap();
    assert!(h4.unchanged);
    assert!(h4.nodes.is_empty());

    driver.shutdown().await.unwrap();
}

#[tokio::test]
async fn codex_r2_f4_back_ignores_iframe_load_and_subframe_same_document_nav() {
    use std::sync::atomic::AtomicBool;

    // 1. Slow cross-document `back()`: iframe fires `Page.frameStoppedLoading`, `Page.loadEventFired`,
    // AND subframe `Page.navigatedWithinDocument` before main-frame `Page.frameNavigated` commits.
    let main_committed = Arc::new(AtomicBool::new(false));
    let saw_premature_ready = Arc::new(AtomicBool::new(false));
    let main_c = Arc::clone(&main_committed);
    let premature_c = Arc::clone(&saw_premature_ready);
    let server = MockCdpServer::start(Arc::new(move |call, out_tx| {
        let id = call.id;
        let res = match call.method.as_str() {
            "Target.createBrowserContext" => json!({ "browserContextId": "ctx-1" }),
            "Target.createTarget" => json!({ "targetId": "target-1" }),
            "Target.attachToTarget" => json!({ "sessionId": "sess-1" }),
            "Page.getFrameTree" => json!({
                "frameTree": { "frame": { "id": "main-frame-1", "url": "about:blank" } }
            }),
            "Page.getNavigationHistory" => json!({
                "currentIndex": 1,
                "entries": [
                    { "id": 1, "url": "http://127.0.0.1:4174/first" },
                    { "id": 2, "url": "http://127.0.0.1:4174/second" }
                ]
            }),
            "Page.navigateToHistoryEntry" => {
                let sid = call.session_id.clone().unwrap();
                let flag = Arc::clone(&main_c);
                tokio::spawn(async move {
                    // Unrelated iframe finishes loading and fires load events -> MUST be ignored!
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    let _ = out_tx.send(json!({
                        "method": "Page.frameStoppedLoading",
                        "sessionId": sid,
                        "params": { "frameId": "iframe-child" }
                    }));
                    let _ = out_tx.send(json!({
                        "method": "Page.loadEventFired",
                        "sessionId": sid,
                        "params": { "timestamp": 1.0 }
                    }));
                    // Subframe same-document hash nav -> MUST be ignored!
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    let _ = out_tx.send(json!({
                        "method": "Page.navigatedWithinDocument",
                        "sessionId": sid,
                        "params": { "frameId": "iframe-child", "url": "http://127.0.0.1:4174/iframe#x" }
                    }));
                    // Finally the requested main-frame history traversal commits.
                    tokio::time::sleep(Duration::from_millis(45)).await;
                    flag.store(true, Ordering::SeqCst);
                    let _ = out_tx.send(json!({
                        "method": "Page.frameNavigated",
                        "sessionId": sid,
                        "params": { "frame": { "id": "main-frame-1", "url": "http://127.0.0.1:4174/first" } }
                    }));
                });
                json!({})
            }
            "Runtime.evaluate" => {
                let expr = call
                    .params
                    .get("expression")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if expr == "document.readyState" {
                    if !main_c.load(Ordering::SeqCst) {
                        premature_c.store(true, Ordering::SeqCst);
                    }
                    json!({ "result": { "type": "string", "value": "complete" } })
                } else {
                    json!({ "result": { "type": "boolean", "value": true } })
                }
            }
            _ => json!({}),
        };
        Some(json!({ "id": id, "result": res }))
    }))
    .await;

    let mut cfg = WebDriverConfig::new();
    cfg.network_quiet_window = Duration::from_millis(10);
    let driver = WebDriver::with_cdp_url_for_tests(cfg, server.ws_url.clone());
    let cancel = CancellationToken::new();
    driver.ensure_session(&cancel).await.unwrap();
    driver.back("http://127.0.0.1:4174", &cancel).await.unwrap();
    assert!(main_committed.load(Ordering::SeqCst));
    assert!(
        !saw_premature_ready.load(Ordering::SeqCst),
        "back() must ignore iframe frameStoppedLoading, loadEventFired, and subframe navigatedWithinDocument"
    );
    driver.shutdown().await.unwrap();

    // 2. Main-frame same-document `Page.navigatedWithinDocument` commits only when `frameId == main_frame_id`.
    let spa_committed = Arc::new(AtomicBool::new(false));
    let spa_premature = Arc::new(AtomicBool::new(false));
    let spa_c = Arc::clone(&spa_committed);
    let spa_p = Arc::clone(&spa_premature);
    let spa_server = MockCdpServer::start(Arc::new(move |call, out_tx| {
        let id = call.id;
        let res = match call.method.as_str() {
            "Target.createBrowserContext" => json!({ "browserContextId": "ctx-1" }),
            "Target.createTarget" => json!({ "targetId": "target-1" }),
            "Target.attachToTarget" => json!({ "sessionId": "sess-1" }),
            "Page.getFrameTree" => json!({
                "frameTree": { "frame": { "id": "main-spa", "url": "about:blank" } }
            }),
            "Page.getNavigationHistory" => json!({
                "currentIndex": 1,
                "entries": [
                    { "id": 1, "url": "http://127.0.0.1:4174/#a" },
                    { "id": 2, "url": "http://127.0.0.1:4174/#b" }
                ]
            }),
            "Page.navigateToHistoryEntry" => {
                let sid = call.session_id.clone().unwrap();
                let flag = Arc::clone(&spa_c);
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    let _ = out_tx.send(json!({
                        "method": "Page.navigatedWithinDocument",
                        "sessionId": sid,
                        "params": { "frameId": "iframe-other", "url": "http://127.0.0.1:4174/frame#a" }
                    }));
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    flag.store(true, Ordering::SeqCst);
                    let _ = out_tx.send(json!({
                        "method": "Page.navigatedWithinDocument",
                        "sessionId": sid,
                        "params": { "frameId": "main-spa", "url": "http://127.0.0.1:4174/#a" }
                    }));
                });
                json!({})
            }
            "Runtime.evaluate" => {
                let expr = call
                    .params
                    .get("expression")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if expr == "document.readyState" {
                    if !spa_c.load(Ordering::SeqCst) {
                        spa_p.store(true, Ordering::SeqCst);
                    }
                    json!({ "result": { "type": "string", "value": "complete" } })
                } else {
                    json!({ "result": { "type": "boolean", "value": true } })
                }
            }
            _ => json!({}),
        };
        Some(json!({ "id": id, "result": res }))
    }))
    .await;

    let mut spa_cfg = WebDriverConfig::new();
    spa_cfg.network_quiet_window = Duration::from_millis(10);
    let spa_driver = WebDriver::with_cdp_url_for_tests(spa_cfg, spa_server.ws_url.clone());
    spa_driver.ensure_session(&cancel).await.unwrap();
    spa_driver
        .back("http://127.0.0.1:4174", &cancel)
        .await
        .unwrap();
    assert!(spa_committed.load(Ordering::SeqCst));
    assert!(
        !spa_premature.load(Ordering::SeqCst),
        "same-document back() must ignore subframe navigatedWithinDocument and wait for main frameId"
    );
    spa_driver.shutdown().await.unwrap();
}

#[test]
fn codex_r2_f6_dom_preserves_visible_text_alongside_accessible_name() {
    use deja_flow::{CompiledSelector, Selector};

    assert!(crate::dom::AX_DOM_SCRIPT.contains("extractAccessibleName"));
    assert!(crate::dom::AX_DOM_SCRIPT.contains("extractVisibleText"));

    let snap = json!({
        "url": "http://127.0.0.1:4174/",
        "viewport": { "width": 1280, "height": 720 },
        "truncated": false,
        "nodes": [
            {
                "index": 0,
                "parentIndex": null,
                "depth": 0,
                "elementType": "Button",
                "identifier": "pay_btn",
                "label": "Submit order",
                "title": "Pay now",
                "value": null,
                "placeholderValue": null,
                "enabled": true,
                "checked": false,
                "selected": false,
                "hasFocus": false,
                "hittable": true,
                "isOnScreen": true,
                "frame": { "x": 100, "y": 100, "width": 160, "height": 44 },
                "visibleFrame": { "x": 100, "y": 100, "width": 160, "height": 44 }
            }
        ]
    });
    let h = dom_snapshot_to_hierarchy(snap, "http://127.0.0.1:4174", None).unwrap();
    assert_eq!(h.nodes[0].label, "Submit order");
    assert_eq!(h.nodes[0].title, "Pay now");

    let by_accessible = CompiledSelector::compile(&Selector::by_text("Submit order"))
        .unwrap()
        .match_one(&h.nodes)
        .expect("selector by accessible name must match");
    assert_eq!(by_accessible.identifier, "pay_btn");

    let by_visible = CompiledSelector::compile(&Selector::by_text("Pay now"))
        .unwrap()
        .match_one(&h.nodes)
        .expect("selector by visible button text must match");
    assert_eq!(by_visible.identifier, "pay_btn");
}

/// What the script reports for editable elements. `live_web_typed_text_is_only_ever_a_value` in
/// `deja-cli` checks the script itself in a browser.
#[test]
fn a_contenteditable_element_is_a_text_area_that_the_graph_reads_nothing_from() {
    let script = crate::dom::AX_DOM_SCRIPT;
    let body = &script[script.find("function normalizeElementType").unwrap()..];
    let (editable, role) = (body.find("el.isContentEditable"), body.find("if (role)"));
    assert!(editable.unwrap() < role.unwrap(), "roles must not hide it");
    assert!(
        !script.contains("cleanText(ref.textContent)"),
        "it holds typed text"
    );

    const TYPED: &str = "my-private-typed-text";
    // `<p>Dear <span contenteditable></span></p>` and `<p contenteditable></p>`
    let snapshot = |typed: Option<&str>| {
        let node = |index: usize, parent: Option<usize>, kind: &str, label: &str| {
            json!({
                "index": index, "parentIndex": parent, "depth": 0, "elementType": kind,
                "identifier": "", "label": label, "title": "", "value": null,
                "placeholderValue": null, "enabled": true, "checked": false, "selected": false,
                "hasFocus": false, "hittable": true, "isOnScreen": true,
                "frame": { "x": 0, "y": 100 * index, "width": 300, "height": 40 },
            })
        };
        let mut nodes = vec![
            node(0, None, "StaticText", "Dear"),
            node(1, Some(0), "TextArea", ""),
            node(2, None, "TextArea", ""),
        ];
        nodes[1]["value"] = json!(typed);
        nodes[2]["value"] = json!(typed);
        let snapshot = json!({
            "url": "http://127.0.0.1:4174/", "viewport": { "width": 1280, "height": 720 },
            "truncated": false, "nodes": nodes,
        });
        dom_snapshot_to_hierarchy(snapshot, "http://127.0.0.1:4174", None).unwrap()
    };
    let redact = |text: &str| text.to_string();
    let filled = snapshot(Some(TYPED));
    let screen = deja_flow::observe_screen(&filled, &redact);
    assert_eq!(screen, deja_flow::observe_screen(&snapshot(None), &redact));
    assert!(!format!("{screen:?}").contains(TYPED));
    // Flows can still find it.
    let selector = deja_flow::Selector::by_text(TYPED);
    let found = deja_flow::CompiledSelector::compile(&selector).unwrap();
    assert!(found.match_one(&filled.nodes).is_some());
}

#[tokio::test]
async fn codex_r2_f7_bare_relative_override_resolves_to_absolute_path_never_path_lookup() {
    let dir = TempDir::new("bare-override");
    let cwd_dir = dir.path().join("cwd");
    let path_dir = dir.path().join("path-bin");
    let cwd_chrome = cwd_dir.join("my-chrome");
    let path_chrome = path_dir.join("my-chrome");

    write_executable(&cwd_chrome, "#!/bin/sh\necho 'Google Chrome 199.0.0.1'\n");
    write_executable(&path_chrome, "#!/bin/sh\necho 'Google Chrome 100.0.0.9'\n");

    let mut env = BTreeMap::new();
    env.insert("DEJA_CHROME".to_string(), "my-chrome".to_string());
    env.insert("PATH".to_string(), path_dir.to_string_lossy().into_owned());

    let resolved = discover_chromium_with_cwd_and_fallbacks(&env, Some(&cwd_dir), &[]).unwrap();
    assert!(
        resolved.is_absolute(),
        "bare DEJA_CHROME override must resolve to an absolute path, got {}",
        resolved.display()
    );
    assert_eq!(resolved, cwd_chrome);

    // Probing the returned path executes the validated cwd binary (`199.0.0.1`), never PATH (`100.0.0.9`).
    let cancel = CancellationToken::new();
    let version = probe_chromium_version(&resolved, &cancel).await.unwrap();
    assert_eq!(version, "199.0.0.1");

    // Relative override missing from cwd MUST fail closed even if a same-named binary exists on PATH.
    let mut missing_env = BTreeMap::new();
    missing_env.insert("CHROME_PATH".to_string(), "other-chrome".to_string());
    write_executable(
        &path_dir.join("other-chrome"),
        "#!/bin/sh\necho 'Google Chrome 100.0.0.9'\n",
    );
    missing_env.insert("PATH".to_string(), path_dir.to_string_lossy().into_owned());
    let err = discover_chromium_with_cwd_and_fallbacks(&missing_env, Some(&cwd_dir), &[])
        .expect_err("missing relative CHROME_PATH must fail closed");
    assert!(matches!(
        err,
        WebDriverError::InvalidChromiumPath { ref source_var, ref path, .. }
            if source_var == "CHROME_PATH" && path.is_absolute()
    ));
}

// ===========================================================================
// Codex Round 3 Regression Tests (Findings 1, 3, 4, 5, 6, 7)
// ===========================================================================

#[tokio::test]
async fn codex_r3_f1_crash_and_disconnect_fail_active_flow_and_defer_recovery_to_ensure_session() {
    use deja_flow::{Selector, WaitSelectorRequest, wait_local};

    let server = MockCdpServer::start(standard_mock_handler(
        Arc::new(StdMutex::new(sample_dom_snapshot(false))),
        Arc::new(StdMutex::new(None)),
    ))
    .await;
    let driver = WebDriver::with_cdp_url_for_tests(WebDriverConfig::new(), server.ws_url.clone());
    let cancel = CancellationToken::new();
    let app = "http://127.0.0.1:4174";

    // 1. Renderer crash (`Inspector.targetCrashed`) between steps MUST fail the very next
    // `hierarchy()` and `assertNotVisible` (`wait_local`) with `AppCrashed` without respawning!
    driver.ensure_session(&cancel).await.unwrap();
    assert_eq!(driver.attach_count(), 1);
    let _ = driver.hierarchy(app, false, None, &cancel).await.unwrap();

    server.push_event(json!({
        "method": "Inspector.targetCrashed",
        "sessionId": "sess-1",
        "params": {}
    }));
    let crash_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !driver.has_session_crash_for_tests() {
        assert!(
            tokio::time::Instant::now() < crash_deadline,
            "driver must observe pushed Inspector.targetCrashed within 2s"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let h_err = driver
        .hierarchy(app, false, None, &cancel)
        .await
        .expect_err("hierarchy after renderer crash must fail instead of respawning");
    assert!(
        matches!(h_err, DriverError::AppCrashed(_)),
        "expected AppCrashed, got {h_err:?}"
    );
    assert_eq!(
        driver.attach_count(),
        1,
        "mid-flow crash must NEVER silently respawn a fresh browser"
    );

    // An `assertNotVisible` poll right after the crash MUST ALSO fail with `AppCrashed`, never
    // passing against a silently respawned `about:blank` page!
    let nv_err = wait_local(
        &driver,
        &WaitSelectorRequest::not_visible(
            app,
            Selector::by_text("Sign in"),
            Duration::from_millis(500),
        ),
        &cancel,
    )
    .await
    .expect_err("assertNotVisible must fail with AppCrashed after renderer crash");
    assert!(
        matches!(nv_err, DriverError::AppCrashed(_)),
        "expected AppCrashed from assertNotVisible, got {nv_err:?}"
    );
    assert_eq!(driver.attach_count(), 1);

    // Explicit `ensure_session` recovers cleanly!
    driver.ensure_session(&cancel).await.unwrap();
    assert_eq!(driver.attach_count(), 2);
    let recovered = driver.hierarchy(app, false, None, &cancel).await.unwrap();
    assert_eq!(recovered.nodes.len(), 3);

    // 2. Unexpected WebSocket disconnect MUST fail the active flow cleanly (no silent respawn)
    // and recover only on the next explicit `ensure_session`.
    server.drop_active_connection();
    let close_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !driver.is_cdp_closed_for_tests() {
        assert!(
            tokio::time::Instant::now() < close_deadline,
            "driver must observe dropped CDP connection within 2s"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let drop_err = driver
        .hierarchy(app, false, None, &cancel)
        .await
        .expect_err("hierarchy after unexpected CDP disconnect must fail closed");
    assert!(
        matches!(drop_err, DriverError::SessionClosed(_)),
        "expected SessionClosed after socket drop, got {drop_err:?}"
    );
    assert_eq!(driver.attach_count(), 2);

    driver.ensure_session(&cancel).await.unwrap();
    assert_eq!(driver.attach_count(), 3);
    let recovered2 = driver.hierarchy(app, false, None, &cancel).await.unwrap();
    assert_eq!(recovered2.nodes.len(), 3);
    driver.shutdown().await.unwrap();
}

#[tokio::test]
async fn codex_r3_f3_discover_working_chromium_skips_broken_path_candidate_and_fails_closed_on_override()
 {
    let dir = TempDir::new("working-chromium");
    let path_dir = dir.path().join("bin");
    let broken_chromium = path_dir.join("chromium");
    let working_chrome = path_dir.join("google-chrome");

    write_executable(
        &broken_chromium,
        "#!/bin/sh\necho 'missing lib' >&2\nexit 1\n",
    );
    write_executable(
        &working_chrome,
        "#!/bin/sh\necho 'Google Chrome 147.0.1.2'\n",
    );

    let cancel = CancellationToken::new();

    // 1. Implicit PATH discovery skips broken `chromium` and returns working `google-chrome`.
    let mut env = BTreeMap::new();
    env.insert("PATH".to_string(), path_dir.to_string_lossy().into_owned());
    let (chosen, version) =
        discover_working_chromium_with_cwd_and_fallbacks(&env, None, &[], &cancel)
            .await
            .expect("should skip broken chromium and find working google-chrome");
    assert_eq!(chosen, working_chrome);
    assert_eq!(version, "147.0.1.2");

    // 2. Explicit broken `DEJA_CHROME` still fails closed and NEVER falls back to PATH.
    env.insert(
        "DEJA_CHROME".to_string(),
        broken_chromium.to_string_lossy().into_owned(),
    );
    let err = discover_working_chromium_with_cwd_and_fallbacks(&env, None, &[], &cancel)
        .await
        .expect_err("explicit broken DEJA_CHROME must fail closed");
    assert!(
        matches!(
            err,
            WebDriverError::BrowserExitedEarly {
                status: Some(1),
                ..
            }
        ),
        "expected BrowserExitedEarly on broken explicit override, got {err:?}"
    );
}

/// The version must be the one of the browser that the run starts, which can depend on the window.
#[cfg(unix)]
#[tokio::test]
async fn the_browser_version_is_resolved_with_or_without_a_window_like_the_run() {
    let dir = TempDir::new("headed-version");
    let bin = dir.path().join("bin");
    let browser = |version: &str, refused: &str| {
        format!(
            "#!/bin/sh\n[ \"$1\" = --version ] && echo 'Chromium {version}' && exit 0\n\
             case \"$*\" in *--headless*) headless=1 ;; *) headless=0 ;; esac\n\
             [ $headless = {refused} ] && exit 1\n\
             echo \"DevTools listening on ws://127.0.0.1:45555/devtools/browser/x\" >&2\nexec /bin/sleep 60\n"
        )
    };
    // The first one only starts with a window.
    write_executable(&bin.join("chromium"), &browser("120.0.0.1", "1"));
    write_executable(&bin.join("google-chrome"), &browser("121.0.0.1", "2"));
    let env = BTreeMap::from([("PATH".to_string(), bin.to_string_lossy().into_owned())]);
    let cancel = CancellationToken::new();
    for (headless, expected) in [(true, "121.0.0.1"), (false, "120.0.0.1")] {
        let version =
            crate::resolve_browser_version(&env, headless, Duration::from_secs(5), None, &cancel)
                .await
                .unwrap();
        assert_eq!(version, expected, "headless: {headless}");
    }
}

#[cfg(unix)]
#[tokio::test]
async fn a_browser_that_does_not_start_is_skipped_unless_it_was_chosen() {
    let dir = TempDir::new("launch-fallback");
    let bin = dir.path().join("bin");
    // Has a version, but does not start, like Chromium without a sandbox.
    write_executable(
        &bin.join("chromium"),
        "#!/bin/sh\n[ \"$1\" = --version ] && echo 'Chromium 120.0.0.1' && exit 0\necho 'No usable sandbox!' >&2\nexit 1\n",
    );
    write_executable(
        &bin.join("google-chrome"),
        "#!/bin/sh\n[ \"$1\" = --version ] && echo 'Google Chrome 121.0.0.1' && exit 0\necho \"DevTools listening on ws://127.0.0.1:45555/devtools/browser/x\" >&2\nexec /bin/sleep 60\n",
    );
    let options = || BrowserLaunchOptions {
        executable: PathBuf::new(),
        headless: true,
        screen_size: ScreenSize::default(),
        startup_timeout: Duration::from_secs(5),
        env: BTreeMap::new(),
        isolate_network: false,
        trusted_spki: None,
        temp_dir: None,
    };
    let cancel = CancellationToken::new();
    let mut env = BTreeMap::from([("PATH".to_string(), bin.to_string_lossy().into_owned())]);
    let (mut browser, version) =
        launch_first_working_with_fallbacks(&env, &[], None, options(), &cancel)
            .await
            .expect("the second browser starts");
    assert_eq!(browser.ws_url(), "ws://127.0.0.1:45555/devtools/browser/x");
    assert_eq!(version, "121.0.0.1");
    browser.terminate_now().await;

    // The runtime of the run is the version of the browser that runs, and no other one starts then.
    let resolved = resolve_browser_version_with_fallbacks(&env, &[], options(), &cancel)
        .await
        .unwrap();
    assert_eq!(resolved, "121.0.0.1");
    let launch = async |version| {
        launch_first_working_with_fallbacks(&env, &[], Some(version), options(), &cancel).await
    };
    let (mut browser, version) = launch("121.0.0.1").await.unwrap();
    assert_eq!(version, "121.0.0.1");
    browser.terminate_now().await;
    let err = launch("120.0.0.1").await.expect_err("it does not start");
    assert!(err.to_string().contains("No usable sandbox"), "{err}");
    let err = launch("119.0.0.1").await.expect_err("not installed");
    assert!(err.to_string().contains("119.0.0.1"), "{err}");

    let chosen = bin.join("chromium").to_string_lossy().into_owned();
    env.insert("DEJA_CHROME".to_string(), chosen);
    let err = launch_first_working_with_fallbacks(&env, &[], None, options(), &cancel)
        .await
        .expect_err("a chosen browser is never replaced");
    assert!(err.to_string().contains("No usable sandbox"), "{err}");
}

#[tokio::test]
async fn an_emulated_device_and_css_queries_reach_the_page() {
    let mut snapshot = sample_dom_snapshot(false);
    snapshot["nodes"][0]["cssMatches"] = json!(["#login"]);
    snapshot["nodes"][0]["cssOnly"] = json!(true);
    let snapshot = Arc::new(StdMutex::new(snapshot));
    let server = MockCdpServer::start(standard_mock_handler(
        Arc::clone(&snapshot),
        Arc::new(StdMutex::new(None)),
    ))
    .await;
    let mut viewport = WebViewport::profile("pixel-8").unwrap();
    let app = "https://staging.example.com/login";
    let config = |viewport: &WebViewport| WebDriverConfig::new().with_viewport(viewport.clone());
    let cancel = CancellationToken::new();

    let strict = WebDriver::with_cdp_url_for_tests(config(&viewport), server.ws_url.clone());
    let err = strict
        .launch_app(app, &LaunchOptions::default(), &cancel)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("--allow-remote-url"), "{err}");
    assert!(err.contains("allowRemoteUrl"), "{err}");

    viewport.allow_remote_url = true;
    let driver = WebDriver::with_cdp_url_for_tests(config(&viewport), server.ws_url.clone());
    driver
        .launch_app(app, &LaunchOptions::default(), &cancel)
        .await
        .unwrap();
    let last = |method: &str| {
        let calls = server.calls();
        let call = calls.iter().rev().find(|c| c.method == method);
        call.unwrap_or_else(|| panic!("no {method}")).params.clone()
    };
    assert_eq!(last("Page.navigate")["url"], app);
    let metrics = last("Emulation.setDeviceMetricsOverride");
    assert_eq!(metrics["mobile"], true);
    assert_eq!(metrics["deviceScaleFactor"], 2.625);
    assert_eq!(last("Emulation.setTouchEmulationEnabled")["enabled"], true);
    let agent = last("Emulation.setUserAgentOverride");
    assert!(agent["userAgent"].as_str().unwrap().contains("Pixel 8"));

    // Turning the phone keeps the rest of the device.
    driver
        .set_orientation(app, DeviceOrientation::LandscapeLeft, &cancel)
        .await
        .unwrap();
    let metrics = last("Emulation.setDeviceMetricsOverride");
    assert_eq!(metrics["width"], 915);
    assert_eq!(metrics["mobile"], true);
    assert_eq!(metrics["deviceScaleFactor"], 2.625);

    let css = ["#login".to_string(), "a[href=\"x\"]".to_string()];
    let found = driver.hierarchy_with_css(app, &css, &cancel).await.unwrap();
    assert_eq!(found.nodes[0].css_matches, ["#login"]);
    assert!(found.nodes[0].css_only && !found.nodes[1].css_only);
    let evaluated = last("Runtime.evaluate");
    let script = evaluated["expression"].as_str().unwrap();
    assert!(script.contains(r##"CSS_QUERIES = ["#login","a[href=\"x\"]"];"##));

    *snapshot.lock().unwrap() = json!({ "invalidCss": "a[" });
    let err = driver
        .hierarchy_with_css(app, &["a[".to_string()], &cancel)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("`a[` is not a valid CSS selector"));
    driver.shutdown().await.unwrap();
}

#[test]
fn remote_urls_are_checked_too() {
    for url in [
        "https://staging.example.com/a?b=c",
        "http://10.0.0.5:8080",
        "https://[2001:db8::1]:8443/",
        "http://localhost:3000",
    ] {
        assert_eq!(validate_http_url(url, true).unwrap(), url);
    }
    for url in [
        "https://user:pw@example.com",
        "https://example.com\\@evil.example",
        "https://exa mple.com",
        "https://example.com:0",
        "https://example.com:x",
        "https://exam%70le.com",
        "https://[::zz]/",
        "https:///a",
        "file:///etc/hosts",
        "javascript:alert(1)",
        "",
    ] {
        assert!(validate_http_url(url, true).is_err(), "{url}");
    }
    let err = validate_http_url("https://example.com", false).unwrap_err();
    assert!(err.to_string().contains("--allow-remote-url"), "{err}");
}

#[test]
fn codex_r3_f6_shift_maps_digits_and_punctuation_preserving_physical_code() {
    let cases = [
        ("1", "!", "Digit1", i32::from(b'1')),
        ("2", "@", "Digit2", i32::from(b'2')),
        ("3", "#", "Digit3", i32::from(b'3')),
        ("4", "$", "Digit4", i32::from(b'4')),
        ("5", "%", "Digit5", i32::from(b'5')),
        ("6", "^", "Digit6", i32::from(b'6')),
        ("7", "&", "Digit7", i32::from(b'7')),
        ("8", "*", "Digit8", i32::from(b'8')),
        ("9", "(", "Digit9", i32::from(b'9')),
        ("0", ")", "Digit0", i32::from(b'0')),
        ("`", "~", "Backquote", 192),
        ("-", "_", "Minus", 189),
        ("=", "+", "Equal", 187),
        ("[", "{", "BracketLeft", 219),
        ("]", "}", "BracketRight", 221),
        ("\\", "|", "Backslash", 220),
        (";", ":", "Semicolon", 186),
        ("'", "\"", "Quote", 222),
        (",", "<", "Comma", 188),
        (".", ">", "Period", 190),
        ("/", "?", "Slash", 191),
    ];

    for (raw, expected_shifted, expected_code, expected_vk) in cases {
        let resolved = resolve_key_press(&KeyPress {
            key: raw.to_string(),
            modifiers: vec!["Shift".to_string()],
            count: 1,
        })
        .unwrap();
        match resolved {
            ResolvedKeyAction::Dispatch { spec, count } => {
                assert_eq!(count, 1);
                assert_eq!(spec.key, expected_shifted, "raw={raw}");
                assert_eq!(spec.text.as_deref(), Some(expected_shifted), "raw={raw}");
                assert_eq!(spec.unmodified_text.as_deref(), Some(raw), "raw={raw}");
                assert_eq!(spec.code, expected_code, "raw={raw}");
                assert_eq!(spec.windows_virtual_key_code, expected_vk, "raw={raw}");
                assert_eq!(spec.modifiers, MODIFIER_SHIFT, "raw={raw}");
            }
            other => panic!("expected Dispatch for Shift+{raw}, got {other:?}"),
        }
    }
}

#[test]
fn codex_r3_f4_f5_f7_dom_script_scrollport_labelledby_and_native_disabled_invariants() {
    let script = crate::dom::AX_DOM_SCRIPT;
    // Finding 4: scrollport clipping uses borderLeftWidth/borderTopWidth + clientWidth/clientHeight.
    assert!(script.contains("borderLeftWidth"));
    assert!(script.contains("borderTopWidth"));
    assert!(script.contains("el.clientWidth"));
    assert!(script.contains("el.clientHeight"));
    // Finding 5: `resolveAriaLabelledBy` precedes `aria-label` in `extractAccessibleName`.
    let fn_start = script.find("function extractAccessibleName").unwrap();
    let fn_slice = &script[fn_start..fn_start + 350];
    let pos_labelledby = fn_slice.find("resolveAriaLabelledBy").unwrap();
    let pos_aria_label = fn_slice.find("getAttribute('aria-label')").unwrap();
    assert!(
        pos_labelledby < pos_aria_label,
        "aria-labelledby must resolve before aria-label per W3C AccName"
    );
    // Finding 7: native `:disabled` matching replaces manual fieldset ancestor walk.
    assert!(script.contains("el.matches(':disabled')"));
    assert!(!script.contains("fieldset[disabled]"));
}

#[cfg(unix)]
#[tokio::test]
async fn a_configured_temp_dir_holds_the_profile_and_is_the_tmpdir_of_the_browser() {
    let dir = TempDir::new("browser-temp");
    let temp_dir = dir.path().join("t");
    fs::create_dir(&temp_dir).unwrap();
    let tmpdir_file = dir.path().join("tmpdir");
    let fake_chrome = dir.path().join("fake-chrome.sh");
    write_executable(
        &fake_chrome,
        &format!(
            "#!/bin/sh\nprintf '%s' \"$TMPDIR\" > \"{}\"\necho \"DevTools listening on ws://127.0.0.1:45555/devtools/browser/x\" >&2\nexec /bin/sleep 60\n",
            tmpdir_file.display()
        ),
    );
    let mut browser = ManagedBrowser::launch(
        &BrowserLaunchOptions {
            executable: fake_chrome,
            headless: true,
            screen_size: ScreenSize::default(),
            startup_timeout: Duration::from_secs(5),
            env: BTreeMap::new(),
            isolate_network: false,
            trusted_spki: None,
            temp_dir: Some(temp_dir.clone()),
        },
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    let profile = browser.profile_path().unwrap().to_path_buf();
    assert_eq!(profile.parent(), Some(temp_dir.as_path()));
    browser.terminate_now().await;
    assert_eq!(
        fs::read_to_string(&tmpdir_file).unwrap(),
        temp_dir.to_str().unwrap()
    );
    assert_eq!(fs::read_dir(&temp_dir).unwrap().count(), 0);
}

#[cfg(unix)]
#[tokio::test]
async fn with_a_proxy_the_browser_itself_has_no_network() {
    let dir = TempDir::new("proxy-args");
    let args_file = dir.path().join("args");
    let fake_chrome = dir.path().join("fake-chrome.sh");
    write_executable(
        &fake_chrome,
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"{}\"\necho \"DevTools listening on ws://127.0.0.1:45555/devtools/browser/x\" >&2\nexec /bin/sleep 60\n",
            args_file.display()
        ),
    );
    for (isolate_network, trusted_spki) in [(false, None), (true, None), (true, Some("c3BraQ=="))] {
        let mut browser = ManagedBrowser::launch(
            &BrowserLaunchOptions {
                executable: fake_chrome.clone(),
                headless: true,
                screen_size: ScreenSize::default(),
                startup_timeout: Duration::from_secs(5),
                env: BTreeMap::new(),
                isolate_network,
                trusted_spki: trusted_spki.map(ToString::to_string),
                temp_dir: None,
            },
            &CancellationToken::new(),
        )
        .await
        .unwrap();
        browser.terminate_now().await;
        let args = fs::read_to_string(&args_file).unwrap();
        for arg in [
            "--proxy-server=127.0.0.1:1",
            "--proxy-bypass-list=<-loopback>",
        ] {
            assert_eq!(
                args.lines().any(|line| line == arg),
                isolate_network,
                "{arg}"
            );
        }
        // Never the flags that accept every certificate.
        let certificate_flags: Vec<&str> = args
            .lines()
            .filter(|line| line.contains("certificate"))
            .collect();
        assert_eq!(
            certificate_flags,
            trusted_spki.map_or(vec![], |_| vec![
                "--ignore-certificate-errors-spki-list=c3BraQ=="
            ])
        );
    }
}

#[tokio::test]
async fn the_app_context_sends_everything_to_the_proxy() {
    for proxy in [None, Some("http://127.0.0.1:4567")] {
        let server = MockCdpServer::start(standard_mock_handler(
            Arc::new(StdMutex::new(sample_dom_snapshot(false))),
            Arc::new(StdMutex::new(None)),
        ))
        .await;
        let cfg = WebDriverConfig::new().with_proxy_server(proxy.map(ToString::to_string));
        let driver = WebDriver::with_cdp_url_for_tests(cfg, server.ws_url.clone());
        driver
            .ensure_session(&CancellationToken::new())
            .await
            .unwrap();
        let calls = server.calls();
        let context = calls
            .iter()
            .find(|call| call.method == "Target.createBrowserContext")
            .unwrap();
        assert_eq!(context.params["proxyServer"].as_str(), proxy);
        assert_eq!(
            context.params["proxyBypassList"].as_str(),
            proxy.map(|_| "<-loopback>")
        );
    }
}

// ===========================================================================
// App-state checkpoints
// ===========================================================================

const CHECKPOINT_APP: &str = "http://127.0.0.1:4174/";
const CHECKPOINT_OTHER: &str = "http://127.0.0.1:5000";
const SECRET: &str = "s3cr3t-token";

/// The part of a browser that a checkpoint saves. A new context starts empty.
#[derive(Default)]
struct FakeProfile {
    url: String,
    cookies: Vec<Value>,
    /// `localStorage` and `sessionStorage` by origin.
    storage: BTreeMap<String, (Value, Value)>,
    /// What the page keeps besides simple storage.
    unsaved: Vec<&'static str>,
    /// `Storage.getUsageAndQuota` by origin.
    usage: BTreeMap<String, f64>,
    /// Cookies that the browser refuses, by name.
    refused_cookie: Option<String>,
    /// Which of the two answers for an empty page comes later than the other one.
    late: Option<LateAnswer>,
    /// The navigation that waits for its content.
    pending: Option<(u64, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LateAnswer {
    Navigate,
    Fulfill,
    /// The page is not intercepted, so only the navigation is answered.
    NoInterception,
}

impl FakeProfile {
    fn origin(&self) -> String {
        self.url.split('/').take(3).collect::<Vec<_>>().join("/")
    }
}

fn stateful_mock_handler(profile: Arc<StdMutex<FakeProfile>>) -> MockCdpHandler {
    let standard = standard_mock_handler(
        Arc::new(StdMutex::new(sample_dom_snapshot(false))),
        Arc::new(StdMutex::new(None)),
    );
    Arc::new(move |call, out_tx| {
        let mut state = profile.lock().unwrap();
        let param = |name: &str| {
            call.params
                .get(name)
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string()
        };
        let event = |method: &str, params: Value| {
            let _ = out_tx.send(json!({
                "method": method, "sessionId": call.session_id, "params": params
            }));
        };
        let result = match call.method.as_str() {
            "Browser.getVersion" => json!({ "product": "Chrome/1.2.3.4", "revision": "@abc" }),
            "Target.createBrowserContext" => {
                let refused_cookie = state.refused_cookie.take();
                *state = FakeProfile {
                    refused_cookie,
                    late: state.late,
                    ..FakeProfile::default()
                };
                return standard(call, out_tx.clone());
            }
            "Network.getAllCookies" => json!({ "cookies": state.cookies }),
            "Network.setCookies" => {
                let refused = state.refused_cookie.clone();
                let cookies = call.params["cookies"].as_array().unwrap().iter();
                let kept: Vec<Value> = cookies
                    .filter(|cookie| cookie["name"].as_str() != refused.as_deref())
                    .cloned()
                    .collect();
                state.cookies.extend(kept);
                json!({})
            }
            "Storage.getUsageAndQuota" => {
                let usage = state.usage.get(&param("origin")).copied().unwrap_or(0.0);
                json!({ "usage": usage, "quota": 1000.0 })
            }
            "Fetch.enable" | "Fetch.disable" | "Page.resetNavigationHistory" => json!({}),
            "Page.createIsolatedWorld" => json!({ "executionContextId": 7 }),
            "Page.navigate" => {
                let url = param("url");
                event(
                    "Network.requestWillBeSent",
                    json!({
                        "requestId": "doc", "type": "Document", "frameId": "f1",
                        "request": { "url": url }
                    }),
                );
                event("Network.loadingFinished", json!({ "requestId": "doc" }));
                state.url.clone_from(&url);
                if url.contains("__deja") && state.late != Some(LateAnswer::NoInterception) {
                    state.pending = Some((call.id, url.clone()));
                    event(
                        "Fetch.requestPaused",
                        json!({ "requestId": "paused-1", "request": { "url": url } }),
                    );
                    return None;
                }
                return standard(call, out_tx.clone());
            }
            "Fetch.fulfillRequest" => {
                let (id, _) = state.pending.take().unwrap();
                event("Page.loadEventFired", json!({ "timestamp": 1.0 }));
                let navigated = json!({
                    "id": id, "result": { "frameId": "f1", "loaderId": "blank" }
                });
                let fulfilled = json!({ "id": call.id, "result": {} });
                let (first, second) = match state.late {
                    Some(LateAnswer::Navigate) => (fulfilled, navigated),
                    _ => (navigated, fulfilled),
                };
                let _ = out_tx.send(first);
                let is_late = state.late.is_some();
                let out_tx = out_tx.clone();
                tokio::spawn(async move {
                    if is_late {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    let _ = out_tx.send(second);
                });
                return None;
            }
            "Runtime.evaluate" if call.params.get("contextId").is_some() => {
                let origin = state.origin();
                let empty = (json!([]), json!([]));
                let (local, session) = state.storage.get(&origin).cloned().unwrap_or(empty);
                json!({ "result": { "type": "object", "value": {
                    "url": state.url, "origin": origin, "localStorage": local,
                    "sessionStorage": session, "unsaved": state.unsaved
                } } })
            }
            "Runtime.evaluate" if param("expression").contains("a value was not kept") => {
                let expression = param("expression");
                let data = expression.rsplit_once("\n})(").unwrap().1;
                let data: Value = serde_json::from_str(&data[..data.len() - 1]).unwrap();
                let origin = state.origin();
                assert_eq!(data["origin"].as_str(), Some(origin.as_str()));
                state.storage.insert(
                    origin,
                    (data["localStorage"].clone(), data["sessionStorage"].clone()),
                );
                json!({ "result": { "type": "string", "value": "ok" } })
            }
            _ => return standard(call, out_tx.clone()),
        };
        Some(json!({ "id": call.id, "result": result }))
    })
}

fn checkpoint_config(server: &MockCdpServer) -> WebDriverConfig {
    WebDriverConfig {
        cdp_ws_url_override: Some(server.ws_url.clone()),
        request_timeout: Duration::from_secs(2),
        navigation_timeout: Duration::from_secs(2),
        ..WebDriverConfig::default()
    }
}

fn clean_launch() -> LaunchOptions {
    LaunchOptions {
        clear_state: true,
        stop_app: true,
        ..LaunchOptions::default()
    }
}

fn relaunch() -> LaunchOptions {
    LaunchOptions {
        clear_state: false,
        stop_app: true,
        ..LaunchOptions::default()
    }
}

/// Signs in: two origins with storage, two cookies, and a page with a token in its URL.
async fn signed_in(driver: &WebDriver, profile: &StdMutex<FakeProfile>) {
    let cancel = CancellationToken::new();
    driver.ensure_session(&cancel).await.unwrap();
    driver
        .launch_app(CHECKPOINT_APP, &clean_launch(), &cancel)
        .await
        .unwrap();
    for url in [
        format!("{CHECKPOINT_OTHER}/login"),
        format!("{CHECKPOINT_APP}home?token={SECRET}#tab"),
    ] {
        driver
            .open_link(
                Some(CHECKPOINT_APP),
                &url,
                &OpenLinkOptions::default(),
                &cancel,
            )
            .await
            .unwrap();
    }
    let mut state = profile.lock().unwrap();
    state.cookies = vec![
        json!({
            "name": "sid", "value": SECRET, "domain": "127.0.0.1", "path": "/", "expires": -1,
            "size": 9, "httpOnly": true, "secure": false, "session": true, "priority": "Medium",
            "sourceScheme": "NonSecure", "sourcePort": 4174
        }),
        json!({
            "name": "theme", "value": "dark", "domain": "127.0.0.1", "path": "/app",
            "expires": 4_000_000_000.5, "size": 9, "httpOnly": false, "secure": false,
            "session": false, "sameSite": "Lax", "priority": "Medium",
            "sourceScheme": "NonSecure", "sourcePort": 4174
        }),
    ];
    state.storage = BTreeMap::from([
        (
            "http://127.0.0.1:4174".to_string(),
            (
                json!([{ "name": "user", "value": "ada" }]),
                json!([{ "name": "tab", "value": SECRET }]),
            ),
        ),
        (
            CHECKPOINT_OTHER.to_string(),
            (json!([{ "name": "sso", "value": SECRET }]), json!([])),
        ),
    ]);
}

fn assert_signed_in(profile: &StdMutex<FakeProfile>) {
    let state = profile.lock().unwrap();
    assert_eq!(
        state.url,
        format!("{CHECKPOINT_APP}home?token={SECRET}#tab")
    );
    let names: Vec<_> = state.cookies.iter().map(|c| c["name"].clone()).collect();
    assert_eq!(names, ["sid", "theme"]);
    assert_eq!(state.cookies[0]["value"], SECRET);
    assert_eq!(state.cookies[0]["httpOnly"], true);
    assert!(state.cookies[0].get("expires").is_none());
    assert_eq!(state.cookies[1]["expires"], 4_000_000_000.5);
    assert_eq!(state.cookies[1]["path"], "/app");
    assert_eq!(state.storage.len(), 2);
    let app = &state.storage["http://127.0.0.1:4174"];
    assert_eq!(app.0, json!([{ "name": "user", "value": "ada" }]));
    assert_eq!(app.1, json!([{ "name": "tab", "value": SECRET }]));
    let other = &state.storage[CHECKPOINT_OTHER];
    assert_eq!(other.0, json!([{ "name": "sso", "value": SECRET }]));
}

fn assert_unsupported(err: &DriverError, reason: &str) {
    match err {
        DriverError::Unsupported(err) => {
            assert_eq!(err.capability, DriverCapability::StateCheckpoints);
            assert!(err.reason.contains(reason), "{}", err.reason);
            assert!(!err.reason.contains(SECRET), "{}", err.reason);
        }
        other => panic!("expected unsupported, got {other:?}"),
    }
}

#[tokio::test]
async fn a_web_checkpoint_brings_back_cookies_storage_and_url() {
    let profile = Arc::new(StdMutex::new(FakeProfile::default()));
    let server = MockCdpServer::start(stateful_mock_handler(Arc::clone(&profile))).await;
    let cancel = CancellationToken::new();
    let temp = TempDir::new("checkpoint");
    let saved = temp.path().join("state");

    let driver = WebDriver::new(checkpoint_config(&server));
    signed_in(&driver, &profile).await;
    assert_eq!(
        driver.checkpoint_scope(&cancel).await.unwrap().as_deref(),
        Some("web:Chrome/1.2.3.4:@abc")
    );
    driver
        .snapshot_app_state(CHECKPOINT_APP, &saved, &cancel)
        .await
        .unwrap();
    // The run that created the checkpoint continues on the restored state.
    driver
        .launch_app(CHECKPOINT_APP, &relaunch(), &cancel)
        .await
        .unwrap();
    assert_signed_in(&profile);

    let file = saved.join("storage-state.json");
    let text = fs::read_to_string(&file).unwrap();
    assert!(text.contains(SECRET));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&file), 0o600);
        assert_eq!(mode(&saved), 0o700);
    }

    // Another process, another browser.
    let profile = Arc::new(StdMutex::new(FakeProfile::default()));
    let server = MockCdpServer::start(stateful_mock_handler(Arc::clone(&profile))).await;
    let driver = WebDriver::new(checkpoint_config(&server));
    driver.ensure_session(&cancel).await.unwrap();
    driver
        .restore_app_state(CHECKPOINT_APP, &saved, &cancel)
        .await
        .unwrap();
    driver
        .launch_app(CHECKPOINT_APP, &relaunch(), &cancel)
        .await
        .unwrap();
    assert_signed_in(&profile);
    let calls = server.calls();
    let position = |method: &str| calls.iter().rposition(|c| c.method == method).unwrap();
    assert!(position("Fetch.disable") < position("Page.navigate"));
    assert!(position("Page.navigate") < position("Page.resetNavigationHistory"));

    // Only the first launch continues on the saved page.
    driver
        .launch_app(CHECKPOINT_APP, &relaunch(), &cancel)
        .await
        .unwrap();
    assert_eq!(profile.lock().unwrap().url, CHECKPOINT_APP);
}

/// Chromium does not promise which of `Page.navigate` and `Fetch.fulfillRequest` it answers first.
#[tokio::test]
async fn storage_pages_open_with_the_answers_in_either_order() {
    for late in [
        LateAnswer::Navigate,
        LateAnswer::Fulfill,
        LateAnswer::NoInterception,
    ] {
        let profile = Arc::new(StdMutex::new(FakeProfile::default()));
        let server = MockCdpServer::start(stateful_mock_handler(Arc::clone(&profile))).await;
        let cancel = CancellationToken::new();
        let temp = TempDir::new("checkpoint-order");
        let saved = temp.path().join("state");
        let driver = WebDriver::new(checkpoint_config(&server));
        signed_in(&driver, &profile).await;
        profile.lock().unwrap().late = Some(late);
        let result = driver
            .snapshot_app_state(CHECKPOINT_APP, &saved, &cancel)
            .await;
        if late == LateAnswer::NoInterception {
            let err = result.unwrap_err().to_string();
            assert!(err.contains("was not intercepted"), "{err}");
            continue;
        }
        result.unwrap_or_else(|err| panic!("{late:?}: {err}"));
        driver
            .launch_app(CHECKPOINT_APP, &relaunch(), &cancel)
            .await
            .unwrap();
        assert_signed_in(&profile);
    }
}

#[tokio::test]
async fn a_web_app_with_other_data_is_refused_before_it_is_touched() {
    let profile = Arc::new(StdMutex::new(FakeProfile::default()));
    let server = MockCdpServer::start(stateful_mock_handler(Arc::clone(&profile))).await;
    let cancel = CancellationToken::new();
    let temp = TempDir::new("checkpoint-refused");
    let saved = temp.path().join("state");
    let driver = WebDriver::new(checkpoint_config(&server));
    signed_in(&driver, &profile).await;
    let loads = |calls: Vec<RecordedCdpCall>| {
        let changes = [
            "Page.navigate",
            "Target.createBrowserContext",
            "Fetch.enable",
        ];
        let changing = |c: &&RecordedCdpCall| changes.contains(&c.method.as_str());
        calls.iter().filter(changing).count()
    };
    let before = loads(server.calls());
    let refuse = async |reason: &str| {
        let err = driver
            .snapshot_app_state(CHECKPOINT_APP, &saved, &cancel)
            .await
            .unwrap_err();
        assert_unsupported(&err, reason);
        assert!(!saved.exists());
    };

    profile.lock().unwrap().unsaved = vec!["IndexedDB"];
    refuse("IndexedDB").await;
    profile.lock().unwrap().unsaved.clear();

    let usage = BTreeMap::from([(CHECKPOINT_OTHER.to_string(), 512.0)]);
    profile.lock().unwrap().usage = usage;
    refuse(CHECKPOINT_OTHER).await;
    profile.lock().unwrap().usage.clear();

    let url = std::mem::replace(
        &mut profile.lock().unwrap().url,
        "https://login.example.com/".to_string(),
    );
    refuse("not on this computer").await;
    profile.lock().unwrap().url = url;

    let session = server
        .calls()
        .iter()
        .rev()
        .find_map(|c| c.session_id.clone());
    let frame = |url: &str| {
        json!({
            "method": "Network.requestWillBeSent", "sessionId": session, "params": {
                "requestId": "frame", "type": "Document", "frameId": "f2",
                "request": { "url": url }
            }
        })
    };
    let popup = |kind: &str| {
        let calls = server.calls();
        let context = calls
            .iter()
            .rev()
            .find(|c| c.method == "Target.createTarget")
            .unwrap();
        json!({ "method": "Target.targetCreated", "params": { "targetInfo": {
            "targetId": format!("extra-{kind}"), "type": kind,
            "browserContextId": context.params["browserContextId"]
        } } })
    };
    // A worker is no window, and a frame of the same site shares the storage of the page.
    server.push_event(popup("service_worker"));
    server.push_event(frame("http://127.0.0.1:4999/frame"));
    server.push_event(frame("https://widget.example.com/"));
    refuse("a frame of another site").await;
    server.push_event(popup("page"));
    refuse("another tab or window").await;

    assert_eq!(loads(server.calls()), before);
    assert_signed_in_page(&profile);
}

fn remote_cookie(domain: &str) -> Value {
    json!({
        "name": "session", "value": SECRET, "domain": domain, "path": "/", "expires": -1,
        "httpOnly": true, "secure": true
    })
}

#[tokio::test]
async fn sessions_of_remote_sites_never_get_into_a_web_checkpoint() {
    let profile = Arc::new(StdMutex::new(FakeProfile::default()));
    let server = MockCdpServer::start(stateful_mock_handler(Arc::clone(&profile))).await;
    let cancel = CancellationToken::new();
    let temp = TempDir::new("checkpoint-remote");
    let saved = temp.path().join("state");

    // The flow goes to a remote site and comes back to the app.
    let driver = WebDriver::new(WebDriverConfig {
        allow_remote_url: true,
        ..checkpoint_config(&server)
    });
    signed_in(&driver, &profile).await;
    for url in ["https://staging.example.com/login", CHECKPOINT_APP] {
        let options = OpenLinkOptions::default();
        driver
            .open_link(Some(CHECKPOINT_APP), url, &options, &cancel)
            .await
            .unwrap();
    }
    profile
        .lock()
        .unwrap()
        .cookies
        .push(remote_cookie(".example.com"));
    let calls = server.calls().len();
    let err = driver
        .snapshot_app_state(CHECKPOINT_APP, &saved, &cancel)
        .await
        .unwrap_err();
    assert_unsupported(&err, "may open sites that are not on this computer");
    // Not even looked for, so that no prefix is planned as one either.
    let err = driver.checkpoint_scope(&cancel).await.unwrap_err();
    assert_unsupported(&err, "may open sites");
    let err = driver
        .restore_app_state(CHECKPOINT_APP, &saved, &cancel)
        .await
        .unwrap_err();
    assert_unsupported(&err, "may open sites");
    assert_eq!(server.calls().len(), calls);
    assert!(!saved.exists());

    // Without the permission, a page can still lead there, or load something that sets a cookie.
    let server = MockCdpServer::start(stateful_mock_handler(Arc::clone(&profile))).await;
    let driver = WebDriver::new(checkpoint_config(&server));
    signed_in(&driver, &profile).await;
    for domain in [".example.com", "localhost.example.com", ""] {
        profile.lock().unwrap().cookies.push(remote_cookie(domain));
        let err = driver
            .snapshot_app_state(CHECKPOINT_APP, &saved, &cancel)
            .await
            .unwrap_err();
        assert_unsupported(&err, "cookies of a site that is not on this computer");
        profile.lock().unwrap().cookies.pop();
    }
    let partitioned = |key: Value| {
        let mut cookie = remote_cookie("localhost");
        cookie["partitionKey"] = key;
        cookie
    };
    let site = |site: &str| json!({ "topLevelSite": site, "hasCrossSiteAncestor": true });
    for key in [
        site("https://example.com"),
        site(""),
        json!({}),
        json!("https://example.com"),
    ] {
        profile.lock().unwrap().cookies.push(partitioned(key));
        let err = driver
            .snapshot_app_state(CHECKPOINT_APP, &saved, &cancel)
            .await
            .unwrap_err();
        assert_unsupported(&err, "cookies of a site that is not on this computer");
        profile.lock().unwrap().cookies.pop();
    }
    let session = server
        .calls()
        .iter()
        .rev()
        .find_map(|call| call.session_id.clone());
    server.push_event(json!({
        "method": "Network.requestWillBeSent", "sessionId": session, "params": {
            "requestId": "redirect", "type": "Document", "frameId": "f1",
            "request": { "url": "https://login.example.com/" }
        }
    }));
    let err = driver
        .snapshot_app_state(CHECKPOINT_APP, &saved, &cancel)
        .await
        .unwrap_err();
    assert_unsupported(&err, "visited a site that is not on this computer");
    assert!(!saved.exists());

    // Files with such cookies are not used.
    let server = MockCdpServer::start(stateful_mock_handler(Arc::clone(&profile))).await;
    let driver = WebDriver::new(checkpoint_config(&server));
    signed_in(&driver, &profile).await;
    driver
        .snapshot_app_state(CHECKPOINT_APP, &saved, &cancel)
        .await
        .unwrap();
    let file = saved.join("storage-state.json");
    let clean: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    for (cookie, is_refused) in [
        (remote_cookie(".example.com"), true),
        (partitioned(site("https://example.com")), true),
        (partitioned(site("http://localhost")), false),
    ] {
        let mut state = clean.clone();
        state["cookies"].as_array_mut().unwrap().push(cookie);
        fs::write(&file, state.to_string()).unwrap();
        let restored = driver
            .restore_app_state(CHECKPOINT_APP, &saved, &cancel)
            .await;
        let err = restored
            .err()
            .map(|err| err.to_string())
            .unwrap_or_default();
        assert_eq!(err.contains("not on this computer"), is_refused, "{err}");
        assert!(!err.contains(SECRET), "{err}");
    }
}

fn assert_signed_in_page(profile: &StdMutex<FakeProfile>) {
    let state = profile.lock().unwrap();
    assert!(state.url.ends_with("#tab"));
    assert_eq!(state.cookies.len(), 2);
}

#[tokio::test]
async fn a_web_checkpoint_that_cannot_be_restored_leaves_a_clean_browser() {
    let profile = Arc::new(StdMutex::new(FakeProfile::default()));
    let server = MockCdpServer::start(stateful_mock_handler(Arc::clone(&profile))).await;
    let cancel = CancellationToken::new();
    let temp = TempDir::new("checkpoint-damaged");
    let saved = temp.path().join("state");
    let driver = WebDriver::new(checkpoint_config(&server));
    signed_in(&driver, &profile).await;
    driver
        .snapshot_app_state(CHECKPOINT_APP, &saved, &cancel)
        .await
        .unwrap();
    let file = saved.join("storage-state.json");
    let text = fs::read_to_string(&file).unwrap();

    // A bad file is noticed before the browser is touched.
    let calls = server.calls().len();
    for damaged in [
        text[..text.len() / 2].to_string(),
        text.replace("\"version\":1", "\"version\":9"),
        text.replace("\"url\":\"http://127.0.0.1", "\"url\":\"http://example.com"),
        text.replace(
            "\"origin\":\"http://127.0.0.1:5000\"",
            "\"origin\":\"javascript:x\"",
        ),
        text.replace("\"cookies\":[", &format!("\"cookies\":[\"{SECRET}\",")),
    ] {
        assert_ne!(damaged, text);
        fs::write(&file, damaged).unwrap();
        let err = driver
            .restore_app_state(CHECKPOINT_APP, &saved, &cancel)
            .await
            .unwrap_err();
        assert!(!format!("{err:?} {err}").contains(SECRET), "{err}");
    }
    assert_eq!(server.calls().len(), calls);

    // The browser refuses a cookie after the others are in place.
    fs::write(&file, &text).unwrap();
    profile.lock().unwrap().refused_cookie = Some("theme".to_string());
    let err = driver
        .restore_app_state(CHECKPOINT_APP, &saved, &cancel)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("did not accept"), "{err}");
    assert!(profile.lock().unwrap().cookies.is_empty());

    // The cold replay starts on the first page of the app, not on the saved one.
    driver
        .launch_app(CHECKPOINT_APP, &clean_launch(), &cancel)
        .await
        .unwrap();
    let state = profile.lock().unwrap();
    assert_eq!(state.url, CHECKPOINT_APP);
    assert!(state.cookies.is_empty() && state.storage.is_empty());
}
