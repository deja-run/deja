//! `deja serve` through the real binary. Everything stays on loopback.
#![cfg(unix)]

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use deja_core::{
    EdgeObservation, GraphActionKind, GraphEdge, LAUNCH_SCREEN, ObservedElement, ScreenNode,
    WalkIdentity,
};
use deja_store::{
    FailedStepEvent, RunEvent, RunEventStatus, SqliteStoreOptions, SqliteWalkStore, now_iso8601,
};
use serde_json::{Value, json};

const APP: &str = "dev.deja.test.app";
const SECRET: &str = "Hunter2-Horse";
const TOKEN: &str = "correct-horse-battery";
const XSS: &str = "<img src=x onerror=alert(1)>";
const PNG: &[u8] = b"\x89PNG\r\n\x1a\npixels";
const RUN: &str = "run-1700000000000-1-1";

struct Ws(PathBuf);

impl Ws {
    fn empty(name: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("deja-serve-{name}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        let ws = Self(path.canonicalize().unwrap());
        let config = json!({
            "workspaceRoot": ".", "platform": "ios", "appId": APP, "buildPath": "build",
            "device": "11111111-2222-3333-4444-555555555555", "secrets": [SECRET],
        });
        ws.write("deja.config.json", config.to_string());
        ws
    }

    /// With runs, a graph, a trace, a failure and screenshots, all of which hold the secret.
    fn full(name: &str) -> Self {
        let ws = Self::empty(name);
        ws.write(
            "flows/login.yaml",
            format!("appId: {APP}\n---\n- launchApp\n- tapOn: \"Buy {SECRET}\"\n"),
        );
        let store = SqliteWalkStore::open_writable(SqliteStoreOptions::new(&ws.0)).unwrap();
        for (status, duration_ms) in [
            (RunEventStatus::Passed, 1000),
            (RunEventStatus::Flaky, 4000),
            (RunEventStatus::Failed, 3000),
            (RunEventStatus::Passed, 1500),
        ] {
            let failed = status != RunEventStatus::Passed;
            let step = FailedStepEvent {
                attempt: 1,
                failure_category: Some("selector".to_string()),
                flow_file: Some("flows/login.yaml".to_string()),
                flow_line: Some(4),
                step_index: 1,
                command: "tapOn".to_string(),
                duration_ms,
            };
            let event = RunEvent {
                status,
                failure_category: failed.then(|| "selector".to_string()),
                runtime: Some("iOS 26.0".to_string()),
                duration_ms,
                created_at: now_iso8601(),
                failed_steps: failed.then_some(step).into_iter().collect(),
            };
            store.record_run_event(&identity(), &event).unwrap();
        }
        let element = |key: &str, label: String| ObservedElement {
            element_key: key.to_string(),
            role: "Button".to_string(),
            id: String::new(),
            label,
            interactive: true,
            bounds_bucket: [0; 4],
            source: Default::default(),
        };
        let node = ScreenNode {
            screen_fingerprint: "a".repeat(64),
            title: format!("Home {SECRET} {XSS}"),
            app_id: APP.to_string(),
            platform: "ios".to_string(),
            elements: vec![
                element("text=buy", "Buy".to_string()),
                element("text=user", format!("User {SECRET}")),
            ],
            visit_count: 1,
            first_seen_at: now_iso8601(),
            last_seen_at: now_iso8601(),
            last_build_fingerprint: "f".repeat(64),
        };
        store.record_screen_observation(&node).unwrap();
        let edge = GraphEdge {
            from_screen: LAUNCH_SCREEN.to_string(),
            to_screen: "a".repeat(64),
            app_id: APP.to_string(),
            platform: "ios".to_string(),
            action_kind: GraphActionKind::Launch,
            selector: String::new(),
            label: String::new(),
            success_count: 0,
            failure_count: 0,
            avg_duration_ms: 0,
            last_build_fingerprint: "f".repeat(64),
            last_observed_at: now_iso8601(),
        };
        let observation = EdgeObservation {
            edge,
            succeeded: true,
            duration_ms: 5,
        };
        store
            .record_graph_observations(&[], &[observation])
            .unwrap();
        store.close();

        let trace = json!({
            "schemaVersion": 1, "kind": "deja-trace", "goal": format!("login {SECRET}"),
            "outcome": "failed", "passed": false, "durationMs": 100, "failingStep": 1,
            "logs": [XSS, format!("{}/private", ws.0.display())],
            "steps": [{
                "index": 1, "attempt": 1, "command": format!("Tap on \"{SECRET}\""),
                "action": "tapOn", "status": "failed", "startedAtMs": 0, "durationMs": 100,
                "screenshot": "0001.png",
                "tapPoint": {"x": 1.0, "y": 2.0, "viewportWidth": 10.0, "viewportHeight": 20.0},
            }],
        });
        ws.write(
            &format!(".deja/reports/traces/{RUN}/trace.json"),
            trace.to_string(),
        );
        ws.write(&format!(".deja/reports/traces/{RUN}/0001.png"), PNG);
        let network = json!({
            "schemaVersion": 1, "kind": "deja-network", "shared": false, "dropped": 0,
            "events": [{"seq": 1, "startedAtMs": 5, "durationMs": 20, "method": "GET",
                "url": format!("https://api.example.com/{SECRET}?token=hunter2-url&page=1"),
                "status": 200, "mode": "replay"}],
        });
        ws.write(
            &format!(".deja/reports/traces/{RUN}/network.json"),
            network.to_string(),
        );
        for run in [RUN, "test-1700000000001-1-1"] {
            let failure = json!({
                "schemaVersion": 1, "attempt": 1, "command": "tapOn", "durationMs": 40,
                "failedStep": {"stepIndex": 1, "command": "tapOn", "kind": "selector_not_found",
                    "flowFile": "flows/login.yaml", "flowLine": 4},
                "failureCategory": "selector", "errorCode": "selector_not_found",
                "errorMessage": format!("no element \"Buy {SECRET}\""),
            });
            let dir = format!(".deja/reports/failures/{run}");
            ws.write(
                &format!("{dir}/failure-attempt-1-trace.json"),
                failure.to_string(),
            );
            ws.write(&format!("{dir}/failure-attempt-1.png"), PNG);
        }
        let shots = json!({
            "schemaVersion": 1, "kind": "deja-shots", "passed": true,
            "shots": [{"flow": format!("login {SECRET}"), "name": "home", "images": [
                {"theme": "light", "path": ".deja/shots/light/login/home.png"},
                {"theme": "dark", "path": "flows/login.png"},
            ]}],
        });
        ws.write(".deja/shots/shots.json", shots.to_string());
        ws.write(".deja/shots/light/login/home.png", PNG);
        ws
    }

    fn write(&self, name: &str, bytes: impl AsRef<[u8]>) {
        let path = self.0.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_deja"));
        command
            .args(["--json", "serve"])
            .args(args)
            .current_dir(&self.0)
            .env_remove("DEJA_SERVE_TOKEN")
            .env_remove("DEJA_DEVICE")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }
}

impl Drop for Ws {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn identity() -> WalkIdentity {
    WalkIdentity {
        goal: format!("login {SECRET}"),
        app_id: APP.to_string(),
        platform: "ios".to_string(),
        flow_schema_version: "maestro/v1".to_string(),
        build_fingerprint: "f".repeat(64),
        adapter: None,
        browser: None,
    }
}

struct Answer {
    status: u16,
    head: String,
    body: Vec<u8>,
}

impl Answer {
    fn text(&self) -> String {
        String::from_utf8(self.body.clone()).unwrap()
    }

    fn json(&self) -> Value {
        assert_eq!(self.status, 200, "{}", self.text());
        serde_json::from_slice(&self.body).unwrap()
    }
}

/// A running server, killed when dropped.
struct Server {
    child: Child,
    port: u16,
    started: Value,
}

impl Server {
    fn start(command: &mut Command) -> Self {
        let mut child = command.spawn().unwrap();
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let started: Value = serde_json::from_str(&line).unwrap_or_else(|_| {
            let _ = child.kill();
            panic!("the server did not start: {line:?}")
        });
        let url = started["url"].as_str().unwrap_or_else(|| panic!("{line}"));
        let port = url.trim_end_matches('/').rsplit(':').next().unwrap();
        Self {
            port: port.parse().unwrap(),
            child,
            started,
        }
    }

    fn send(&self, request: &str) -> Answer {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).unwrap();
        let end = bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = String::from_utf8(bytes[..end].to_vec()).unwrap();
        Answer {
            status: head.split(' ').nth(1).unwrap().parse().unwrap(),
            body: bytes[end + 4..].to_vec(),
            head,
        }
    }

    fn get_with(&self, path: &str, headers: &str) -> Answer {
        let port = self.port;
        self.send(&format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{headers}\r\n"
        ))
    }

    fn get(&self, path: &str) -> Answer {
        self.get_with(path, "")
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn refused(output: &Output) -> Value {
    assert_eq!(output.status.code(), Some(2));
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn other_addresses_than_loopback_need_a_token() {
    let ws = Ws::empty("bind");
    for bind in ["0.0.0.0:0", "[::]:0", "192.0.2.1:0", "[::ffff:127.0.0.1]:0"] {
        let output = ws.command(&["--bind", bind]).output().unwrap();
        assert_eq!(
            refused(&output)["error"]["code"],
            "TOKEN_REQUIRED",
            "{bind}"
        );
    }
    // An empty token is a mistake, and not the same as no token, on loopback too.
    for token in ["", " ", "two words"] {
        for bind in ["0.0.0.0:0", "127.0.0.1:0"] {
            let output = ws.command(&["--bind", bind, "--token", token]).output();
            assert_eq!(refused(&output.unwrap())["error"]["code"], "INVALID_TOKEN");
            let output = ws
                .command(&["--bind", bind])
                .env("DEJA_SERVE_TOKEN", token)
                .output();
            assert_eq!(refused(&output.unwrap())["error"]["code"], "INVALID_TOKEN");
        }
    }
    let output = ws.command(&["--bind", "example.com:80"]).output().unwrap();
    assert_eq!(output.status.code(), Some(2), "names are not looked up");

    let server = Server::start(
        ws.command(&["--bind", "0.0.0.0:0"])
            .env("DEJA_SERVE_TOKEN", TOKEN),
    );
    assert_eq!(server.started["authRequired"], true);
    assert_eq!(server.get("/api/overview").status, 401);
}

#[test]
fn a_token_is_required_for_everything_but_the_page() {
    let ws = Ws::full("token");
    let server = Server::start(&mut ws.command(&["--bind", "127.0.0.1:0", "--token", TOKEN]));
    let page = server.get("/");
    assert_eq!(page.status, 200);
    assert!(!page.text().contains(TOKEN));

    let picture = format!("/api/artifacts/reports/traces/{RUN}/0001.png");
    let paths = [
        "/api/overview",
        "/api/runs",
        "/api/graph",
        "/api/traces",
        "/api/shots",
        "/%61pi/overview",
        "//api/overview",
        "/api/nothing",
        &picture,
    ];
    for path in paths {
        for header in [
            String::new(),
            "Authorization: Bearer wrong\r\n".to_string(),
            format!("Authorization: Basic {TOKEN}\r\n"),
            format!("Authorization: Bearer {TOKEN}x\r\n"),
        ] {
            let answer = server.get_with(path, &header);
            assert_eq!(answer.status, 401, "{path} {header}");
            assert!(answer.head.contains("WWW-Authenticate: Bearer"));
        }
        // In a query, it would end up in histories and logs.
        assert_eq!(server.get(&format!("{path}?token={TOKEN}")).status, 401);
    }
    let bearer = format!("Authorization: Bearer {TOKEN}\r\n");
    for path in [paths[0], paths[1], paths[2], paths[3], paths[4], &picture] {
        assert_eq!(server.get_with(path, &bearer).status, 200, "{path}");
    }
}

#[test]
fn dashboard_and_api_answer_with_redacted_data() {
    let ws = Ws::full("api");
    let server = Server::start(&mut ws.command(&["--bind", "127.0.0.1:0"]));
    assert_eq!(server.started["authRequired"], false);

    let page = server.get("/");
    assert_eq!(page.status, 200);
    assert!(page.head.contains("Content-Type: text/html; charset=utf-8"));
    assert!(page.text().contains("Déjà dashboard"));

    let trace_path = format!("/api/traces/{RUN}");
    let paths = [
        "/api/overview",
        "/api/runs",
        "/api/graph",
        "/api/traces",
        "/api/shots",
        &trace_path,
        "/api/traces/test-1700000000001-1-1",
        "/api/missing",
    ];
    for path in paths.into_iter().chain(["/"]) {
        let answer = server.get(path);
        for header in [
            "Content-Security-Policy: default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:",
            "X-Content-Type-Options: nosniff",
            "X-Frame-Options: DENY",
            "Cache-Control: no-store",
        ] {
            assert!(answer.head.contains(header), "{path}: {header}");
        }
        assert!(!answer.head.to_lowercase().contains("access-control"));
        if path != "/" {
            let text = answer.text();
            assert!(answer.head.contains("Content-Type: application/json"));
            assert!(!text.contains(['<', '>']), "{path}: {text}");
            assert!(!text.to_lowercase().contains("hunter2"), "{path}: {text}");
            assert!(!text.contains(ws.0.to_str().unwrap()), "{path}: {text}");
        }
    }

    let overview = server.get("/api/overview").json();
    assert_eq!(overview["runs"]["total"], 4);
    assert_eq!(overview["runs"]["passRate"], 0.5);
    assert_eq!(overview["runs"]["flakeRate"], 0.25);
    assert_eq!(overview["runs"]["p50DurationMs"], 2250);
    assert_eq!(overview["runs"]["p95DurationMs"], 4000);
    assert_eq!(overview["walks"], 0);
    assert_eq!(
        overview["graph"],
        json!({"screens": 1, "actions": 1, "unexplored": 2})
    );
    assert_eq!(overview["flakyGoals"][0]["flaky"], 1);
    let failures = overview["recentFailures"].as_array().unwrap();
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0]["failedSteps"][0]["flowLine"], 4);

    let runs = server.get("/api/runs?limit=2").json();
    assert_eq!((&runs["total"], &runs["limit"]), (&json!(4), &json!(2)));
    assert_eq!(runs["runs"].as_array().unwrap().len(), 2);
    assert_eq!(runs["runs"][0]["previousDurationMs"], 1000);
    assert_eq!(runs["runs"][0]["durationChangePct"], 50.0);
    assert_eq!(runs["runs"][1]["status"], "failed");
    let flaky = server.get("/api/runs?status=flaky").json();
    assert_eq!(flaky["total"], 1);
    assert_eq!(flaky["runs"][0]["flaky"], true);
    let rest = server.get("/api/runs?offset=3").json();
    assert_eq!(rest["runs"].as_array().unwrap().len(), 1);
    for query in [
        "limit=0",
        "limit=x",
        "limit=201",
        "offset=-1",
        "status=x",
        "days=0",
    ] {
        assert_eq!(server.get(&format!("/api/runs?{query}")).status, 400);
    }

    let graph = server.get("/api/graph").json();
    assert_eq!(graph["graph"]["nodes"].as_array().unwrap().len(), 1);
    assert_eq!(graph["graph"]["edges"][0]["successCount"], 1);
    assert!(graph["mermaid"].as_str().unwrap().starts_with("flowchart"));
    assert_eq!(
        graph["frontier"][0]["elements"].as_array().unwrap().len(),
        2
    );

    let traces = server.get("/api/traces").json();
    assert_eq!(traces["total"], 2);
    let entry = |id: &str| {
        let entries = traces["traces"].as_array().unwrap();
        entries.iter().find(|entry| entry["id"] == id).unwrap()
    };
    assert_eq!(entry(RUN)["hasTrace"], true);
    assert_eq!(entry(RUN)["hasFailure"], true);
    assert_eq!(entry("test-1700000000001-1-1")["hasTrace"], false);

    let trace = server.get(&trace_path).json();
    assert_eq!(trace["trace"]["steps"][0]["tapPoint"]["x"], 1.0);
    assert_eq!(trace["trace"]["logs"][0], XSS);
    assert_eq!(trace["fixPacket"]["category"], "selector-drift");
    assert!(trace["fixMarkdown"].as_str().is_some());
    let request = &trace["network"]["events"][0];
    assert_eq!(
        (&request["seq"], &request["mode"]),
        (&json!(1), &json!("replay"))
    );
    let url = request["url"].as_str().unwrap();
    assert!(url.ends_with("?token=REDACTED&page=1"), "{url}");
    assert_eq!(trace["snippets"], json!([[]]));
    // The evidence of a failure alone becomes a trace as well.
    let failure = server.get("/api/traces/test-1700000000001-1-1").json();
    for (data, name) in [(&trace, "0001.png"), (&failure, "failure-attempt-1.png")] {
        assert_eq!(data["trace"]["steps"][0]["screenshot"], name);
        let base = data["artifactBase"].as_str().unwrap();
        let picture = server.get(&format!("/api/artifacts/{base}/{name}"));
        assert_eq!((picture.status, &picture.body[..]), (200, PNG));
        assert!(picture.head.contains("Content-Type: image/png"));
        assert!(picture.head.contains("nosniff"));
    }

    let shots = server.get("/api/shots").json();
    let images = shots["sets"][0]["shots"][0]["images"].as_array().unwrap();
    assert_eq!(images.len(), 1, "a file outside .deja is left out");
    assert_eq!(images[0]["artifact"], "shots/light/login/home.png");
}

#[test]
fn a_new_project_has_an_empty_dashboard() {
    let ws = Ws::empty("new");
    let server = Server::start(&mut ws.command(&["--bind", "localhost:0"]));
    let overview = server.get("/api/overview").json();
    assert_eq!(overview["runs"]["total"], 0);
    assert_eq!(overview["runs"]["passRate"], Value::Null);
    assert_eq!(server.get("/api/runs").json()["runs"], json!([]));
    assert_eq!(server.get("/api/graph").json()["graph"]["nodes"], json!([]));
    assert_eq!(server.get("/api/traces").json()["traces"], json!([]));
    assert_eq!(server.get("/api/shots").json()["sets"], json!([]));
    assert_eq!(server.get("/api/junit").json()["reports"], json!([]));
    assert!(!ws.0.join(".deja").exists(), "serving writes nothing");
}

#[test]
fn nothing_outside_the_deja_directory_is_read() {
    let ws = Ws::full("paths");
    let marker = "outside-marker";
    let outside = [PNG, marker.as_bytes()].concat();
    ws.write("outside.png", &outside);
    ws.write("outside/0001.png", &outside);
    let trace = json!({
        "schemaVersion": 1, "kind": "deja-trace", "goal": marker, "outcome": "passed",
        "passed": true, "durationMs": 1, "steps": [],
    });
    ws.write("outside/trace.json", trace.to_string());
    ws.write(".deja/reports/note.txt", marker);
    ws.write(".deja/reports/note.png", marker);
    let link = |from: &str, to: &str| {
        std::os::unix::fs::symlink(ws.0.join(from), ws.0.join(to)).unwrap();
    };
    link("outside.png", ".deja/reports/link.png");
    link("outside", ".deja/reports/linked");
    link("outside", ".deja/reports/traces/linked");
    let request = json!({
        "schemaVersion": 1, "kind": "deja-network", "shared": false, "dropped": 0,
        "events": [{"seq": 1, "startedAtMs": 0, "durationMs": 1, "method": "GET",
            "url": format!("https://example.com/{marker}"), "status": 200, "mode": "record"}],
    });
    ws.write("outside/network.json", request.to_string());
    let sidecar = format!(".deja/reports/traces/{RUN}/network.json");
    fs::remove_file(ws.0.join(&sidecar)).unwrap();
    link("outside/network.json", &sidecar);
    fs::create_dir_all(ws.0.join(".deja/reports/traces/inner")).unwrap();
    link(
        "outside/trace.json",
        ".deja/reports/traces/inner/trace.json",
    );

    let server = Server::start(&mut ws.command(&["--bind", "127.0.0.1:0"]));
    for path in [
        "/api/artifacts/../outside.png",
        "/api/artifacts/reports/../../outside.png",
        "/api/artifacts/%2e%2e/outside.png",
        "/api/artifacts/%2E%2E%2Foutside.png",
        "/api/artifacts/%252e%252e/outside.png",
        "/api/artifacts/..%5coutside.png",
        "/api/artifacts/reports/..;/outside.png",
        "/api/artifacts//etc/passwd",
        "/api/artifacts/%2fetc%2fpasswd",
        "/api/artifacts/outside.png%00.png",
        "/api/artifacts/",
        "/api/artifacts/reports",
        "/api/artifacts/reports/link.png",
        "/api/artifacts/reports/linked/0001.png",
        "/api/artifacts/reports/note.txt",
        "/api/artifacts/reports/note.png",
        "/api/artifacts/shots/shots.json",
        "/api/artifacts/memory/walks.sqlite",
        "/api/traces/..",
        "/api/traces/%2e%2e",
        "/api/traces/%2e%2e%2f%2e%2e%2f%2e%2e%2foutside",
        "/api/traces/../../../outside",
        "/api/traces/linked",
        "/api/traces/inner",
        "/api/traces/",
        "/../outside.png",
        "/outside.png",
        "/%zz",
    ] {
        let answer = server.get(path);
        assert!(
            matches!(answer.status, 400 | 403 | 404 | 500),
            "{path}: {}",
            answer.status
        );
        assert_eq!(answer.status == 500, path.ends_with("/inner"), "{path}");
        let text = String::from_utf8_lossy(&answer.body).into_owned();
        assert!(!text.contains(marker), "{path}: {text}");
        assert!(!text.contains(ws.0.to_str().unwrap()), "{path}: {text}");
    }
    // A trace without the requests that a link leads to.
    let trace = server.get(&format!("/api/traces/{RUN}")).json();
    assert_eq!(trace["network"], Value::Null);
    let list = server.get("/api/traces").text();
    assert!(!list.contains(marker) && !list.contains("linked"), "{list}");
}

#[test]
fn a_store_behind_a_link_is_not_opened() {
    let ws = Ws::full("store-link");
    let outside = ws.0.join("outside-memory");
    let memory = ws.0.join(".deja/memory");
    let server = Server::start(&mut ws.command(&["--bind", "127.0.0.1:0"]));
    let check = |what: &str| {
        for path in ["/api/overview", "/api/runs", "/api/graph"] {
            let answer = server.get(path);
            assert_eq!(answer.status, 403, "{what}: {path}");
            assert!(answer.text().contains("STORE_REFUSED"), "{what}: {path}");
        }
    };
    assert_eq!(server.get("/api/runs").json()["total"], 4);

    // Inside the workspace, where the store itself would accept it.
    fs::rename(&memory, &outside).unwrap();
    std::os::unix::fs::symlink(&outside, &memory).unwrap();
    check("directory");
    fs::remove_file(&memory).unwrap();

    fs::create_dir(&memory).unwrap();
    let database = memory.join("walks.sqlite");
    std::os::unix::fs::symlink(outside.join("walks.sqlite"), &database).unwrap();
    check("database");
    fs::remove_file(&database).unwrap();

    fs::copy(outside.join("walks.sqlite"), &database).unwrap();
    assert_eq!(server.get("/api/runs").json()["total"], 4);
    std::os::unix::fs::symlink(outside.join("wal"), memory.join("walks.sqlite-wal")).unwrap();
    check("write-ahead log");
}

#[test]
fn a_page_of_runs_is_compared_with_runs_outside_of_it() {
    let ws = Ws::full("run-pages");
    let server = Server::start(&mut ws.command(&["--bind", "127.0.0.1:0"]));
    let page = server.get("/api/runs?status=passed&limit=1").json();
    assert_eq!((&page["total"], &page["offset"]), (&json!(2), &json!(0)));
    assert_eq!(page["runs"].as_array().unwrap().len(), 1);
    assert_eq!(page["runs"][0]["durationMs"], 1500);
    assert_eq!(page["runs"][0]["previousDurationMs"], 1000);
    let page = server
        .get("/api/runs?status=passed&limit=1&offset=1")
        .json();
    assert_eq!(page["runs"][0]["durationMs"], 1000);
    assert_eq!(page["runs"][0]["previousDurationMs"], Value::Null);
}

#[test]
fn the_newest_fifty_valid_screenshot_sets_are_listed() {
    let ws = Ws::empty("shot-sets");
    let write = |name: &str, age: u64, text: &str| {
        let path = format!(".deja/shots/{name}/shots.json");
        ws.write(&path, text);
        let file = fs::File::options().write(true).open(ws.0.join(path));
        let modified = SystemTime::now() - Duration::from_secs(age);
        file.unwrap().set_modified(modified).unwrap();
    };
    let valid = json!({"kind": "deja-shots", "passed": true, "shots": []}).to_string();
    // Written and named so that neither order matches the age.
    for at in 0..55 {
        write(
            &format!("set-{:02}", at * 7 % 55),
            1000 + at * 7 % 55,
            &valid,
        );
    }
    // Unusable ones do not take a place, although they are the newest.
    for (at, text) in ["{", "{}", r#"{"kind": "other"}"#].into_iter().enumerate() {
        write(&format!("bad-{at}"), 10, text);
    }
    let server = Server::start(&mut ws.command(&["--bind", "127.0.0.1:0"]));
    let shots = server.get("/api/shots").json();
    let ids: Vec<&str> = shots["sets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|set| set["id"].as_str().unwrap())
        .collect();
    let expected: Vec<String> = (0..50).map(|at| format!("shots/set-{at:02}")).collect();
    assert_eq!(ids, expected);
}

#[test]
fn requests_from_other_sites_and_unknown_methods_are_refused() {
    let ws = Ws::empty("http");
    let server = Server::start(&mut ws.command(&["--bind", "127.0.0.1:0"]));
    // What a page gets that points its own domain at this address.
    for host in [
        "Host: evil.example\r\n",
        "Host: 127.0.0.1.evil.example\r\n",
        "",
    ] {
        let answer = server.send(&format!("GET /api/overview HTTP/1.1\r\n{host}\r\n"));
        assert_eq!(answer.status, 403, "{host}");
    }
    for method in ["POST", "PUT", "DELETE", "OPTIONS"] {
        let request = format!("{method} /api/runs HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert_eq!(server.send(&request).status, 405, "{method}");
    }
    let head = server.send("HEAD / HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert_eq!((head.status, head.body.len()), (200, 0));
    let long = format!("GET /{} HTTP/1.1\r\n\r\n", "a".repeat(40_000));
    for request in ["nonsense\r\n\r\n", "GET / HTTP/3\r\n\r\n", &long] {
        assert_eq!(server.send(request).status, 400);
    }
}

#[test]
fn signals_stop_the_server_although_a_connection_is_open() {
    for (signal, code) in [("-TERM", 143), ("-INT", 130)] {
        let ws = Ws::empty("stop");
        let mut server = Server::start(&mut ws.command(&["--bind", "127.0.0.1:0"]));
        let _idle = TcpStream::connect(("127.0.0.1", server.port)).unwrap();
        assert_eq!(server.get("/").status, 200);
        let pid = server.child.id().to_string();
        let sent = Command::new("kill").args([signal, &pid]).status().unwrap();
        assert!(sent.success());
        let deadline = Instant::now() + Duration::from_secs(10);
        let status = loop {
            if let Some(status) = server.child.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < deadline, "still running after {signal}");
            std::thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(status.code(), Some(code), "{signal}");
        assert!(TcpStream::connect(("127.0.0.1", server.port)).is_err());
    }
}

/// A client names a run report. Only the path in that report is read, and only inside the workspace.
#[test]
fn junit_files_are_only_read_from_the_path_that_a_report_recorded() {
    let ws = Ws::empty("junit");
    let outside = Ws::empty("junit-outside");
    let marker = "outside-marker";
    let suite = |name: &str| format!("<testsuites><testsuite name=\"{name}\"/></testsuites>");
    outside.write("junit.xml", suite(marker));
    ws.write("private.xml", suite(marker));
    ws.write("out/notes.xml", format!("<notes>{marker}</notes>"));
    ws.write(
        "out/junit.xml",
        // The secret is also there with an escaped character.
        format!("<?xml version=\"1.0\"?>\n<testsuites><testsuite name=\"{SECRET} Hunter2&#45;Horse\" tests=\"1\"/></testsuites>"),
    );
    std::os::unix::fs::symlink(outside.0.join("junit.xml"), ws.0.join("out/link.xml")).unwrap();
    let report = |id: &str, path: &str| {
        let report = json!({
            "schemaVersion": 1, "outcome": "passed", "passed": true,
            "identity": {"goal": format!("login {SECRET}"), "appId": APP, "platform": "ios"},
            "artifacts": [{"kind": "yaml", "path": "private.xml"}, {"kind": "junit", "path": path}],
        });
        ws.write(&format!(".deja/reports/{id}.json"), report.to_string());
    };
    report("run-old", "out/junit.xml");
    let recent = SystemTime::now() + Duration::from_secs(5);
    report("run-new", "out/junit.xml");
    fs::File::options()
        .write(true)
        .open(ws.0.join(".deja/reports/run-new.json"))
        .unwrap()
        .set_modified(recent)
        .unwrap();
    report("latest", "out/junit.xml");
    let absolute = outside.0.join("junit.xml");
    let sibling = format!(
        "../{}/junit.xml",
        outside.0.file_name().unwrap().to_str().unwrap()
    );
    report("run-absolute", absolute.to_str().unwrap());
    report("run-parent", &sibling);
    report("run-link", "out/link.xml");
    report("run-notes", "out/notes.xml");
    report("run-config", "deja.config.json");
    ws.write(
        ".deja/reports/run-plain.json",
        json!({"outcome": "passed", "passed": true, "appId": APP, "platform": "ios", "artifacts": [{"kind": "yaml", "path": "private.xml"}]})
            .to_string(),
    );

    let server = Server::start(&mut ws.command(&["--bind", "127.0.0.1:0"]));
    let list = server.get("/api/junit");
    assert!(!list.text().to_lowercase().contains("hunter2"));
    let list = list.json();
    let ids: Vec<&str> = list["reports"]
        .as_array()
        .unwrap()
        .iter()
        .map(|report| report["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids[0], "run-new", "{list:#}");
    // Listed once per file, and only if it can be shown.
    for id in [
        "run-old",
        "latest",
        "run-absolute",
        "run-parent",
        "run-config",
        "run-link",
        "run-notes",
    ] {
        assert!(!ids.contains(&id), "{id}: {list:#}");
    }

    let answer = server.get("/api/junit/run-new");
    assert!(answer.head.contains("Content-Type: application/json"));
    assert!(!answer.text().contains(['<', '>']));
    let answer = answer.json();
    assert_eq!(answer["path"], "out/junit.xml");
    let xml = answer["xml"].as_str().unwrap();
    assert!(xml.contains("<testsuite name=") && xml.contains("tests=\"1\""));
    assert!(!xml.contains("Hunter2") && !xml.contains("&#45;"), "{xml}");

    for path in [
        "/api/junit/run-absolute",
        "/api/junit/run-parent",
        "/api/junit/run-link",
        "/api/junit/run-notes",
        "/api/junit/run-config",
        "/api/junit/run-plain",
        "/api/junit/missing",
        "/api/junit/",
        "/api/junit/..",
        "/api/junit/private.xml",
        "/api/junit/../../private.xml",
        "/api/junit/%2e%2e%2f%2e%2e%2fprivate",
        "/api/junit/..%5c..%5cprivate",
        "/api/junit/out/junit.xml",
        "/api/junit/run-new.json",
        "/api/junit/run-plain?path=private.xml",
        "/api/artifacts/../out/junit.xml",
    ] {
        let answer = server.get(path);
        assert!(
            matches!(answer.status, 400 | 403 | 404),
            "{path}: {}",
            answer.status
        );
        let text = answer.text();
        assert!(!text.contains(marker), "{path}: {text}");
        assert!(!text.contains(ws.0.to_str().unwrap()), "{path}: {text}");
    }
}

/// A command that fails early replaces the JUnit file and writes no run report. The file must not get
/// the result of the run before.
#[test]
fn a_junit_file_that_was_replaced_or_deleted_does_not_keep_its_old_result() {
    let ws = Ws::empty("junit-stale");
    let passed = "<testsuites><testsuite><testcase status=\"SUCCESS\"/></testsuite></testsuites>";
    let failed = "<testsuites><testsuite><testcase status=\"ERROR\"><failure message=\"m\"/></testcase></testsuite></testsuites>";
    let start = SystemTime::now() - Duration::from_secs(1000);
    let write = |path: &str, text: &str, seconds: u64| {
        ws.write(path, text);
        fs::File::options()
            .write(true)
            .open(ws.0.join(path))
            .unwrap()
            .set_modified(start + Duration::from_secs(seconds))
            .unwrap();
    };
    let report = |id: &str, passed: bool, seconds: u64| {
        let outcome = if passed { "passed" } else { "failed" };
        let report = json!({
            "outcome": outcome, "passed": passed,
            "identity": {"goal": id, "appId": APP, "platform": "ios"},
            "artifacts": [{"kind": "junit", "path": format!("out/{id}.xml")}],
        });
        let path = format!(".deja/reports/{id}.json");
        write(&path, &report.to_string(), seconds);
    };
    // More deleted files than the list can hold, all newer than the others.
    for index in 0..60 {
        report(&format!("deleted-{index}"), true, 100 + index);
    }
    for (id, passes, xml, written) in [
        ("good", true, passed, 9),
        ("bad", false, failed, 9),
        ("replaced", true, failed, 11),
        ("replaced-by-a-pass", true, passed, 11),
        ("same-time", true, failed, 10),
    ] {
        report(id, passes, 10);
        write(&format!("out/{id}.xml"), xml, written);
    }

    let server = Server::start(&mut ws.command(&["--bind", "127.0.0.1:0"]));
    let list = server.get("/api/junit").json();
    let mut found: Vec<Value> = list["reports"]
        .as_array()
        .unwrap()
        .iter()
        .map(|report| {
            json!([
                report["id"],
                report["goal"],
                report["outcome"],
                report["passed"],
                report["isCurrent"]
            ])
        })
        .collect();
    found.sort_by_key(|row| row[0].to_string());
    assert_eq!(
        json!(found),
        json!([
            ["bad", "bad", "failed", false, true],
            ["good", "good", "passed", true, true],
            ["replaced", null, "unknown", null, false],
            ["replaced-by-a-pass", null, "unknown", null, false],
            ["same-time", null, "unknown", null, false],
        ])
    );
    for listed in list["reports"].as_array().unwrap() {
        let id = listed["id"].as_str().unwrap();
        assert_eq!(server.get(&format!("/api/junit/{id}")).status, 200, "{id}");
    }
    assert_eq!(server.get("/api/junit/deleted-0").status, 404);
}

/// Writes `text` to `path`, `seconds` after some time in the past.
fn write_at(ws: &Ws, path: &str, text: &str, seconds: u64) {
    ws.write(path, text);
    let time = SystemTime::now() - Duration::from_secs(100_000) + Duration::from_secs(seconds);
    let file = fs::File::options().write(true).open(ws.0.join(path));
    file.unwrap().set_modified(time).unwrap();
}

fn junit_xml(name: &str) -> String {
    format!("<testsuites><testsuite name=\"{name}\"/></testsuites>")
}

fn junit_report(goal: &str, path: &str, xml: &str) -> Value {
    use sha2::Digest as _;
    json!({
        "outcome": "passed", "passed": true,
        "identity": {"goal": goal, "appId": APP, "platform": "ios"},
        "artifacts": [{"kind": "junit", "path": path, "sha256": hex::encode(sha2::Sha256::digest(xml))}],
    })
}

/// The time of a file says little: a copy is newer, and a replaced file can be older.
#[test]
fn a_junit_file_belongs_to_the_run_whose_digest_it_has() {
    let ws = Ws::empty("junit-digest");
    let report = |id: &str, goal: &str, path: &str, xml: &str, seconds: u64| {
        let report = junit_report(goal, path, xml).to_string();
        write_at(&ws, &format!(".deja/reports/{id}.json"), &report, seconds);
    };
    let (first, second) = (junit_xml("first"), junit_xml("second"));
    // Copied by a later step of CI.
    report("run-1", "copied", "out/copied.xml", &first, 10);
    write_at(&ws, "out/copied.xml", &first, 90);
    // Replaced by another passed run without a report, but with an old time.
    report("run-2", "replaced", "out/replaced.xml", &first, 20);
    write_at(&ws, "out/replaced.xml", &second, 5);
    // Two runs at once: the one that wrote the file last was the first to write its report.
    report("run-3", "owner", "out/shared.xml", &second, 30);
    report("run-4", "other", "out/shared.xml", &first, 31);
    write_at(&ws, "out/shared.xml", &second, 29);

    let server = Server::start(&mut ws.command(&["--bind", "127.0.0.1:0"]));
    let list = server.get("/api/junit").json();
    let found: Vec<Value> = list["reports"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| json!([r["path"], r["id"], r["goal"], r["outcome"], r["isCurrent"]]))
        .collect();
    assert_eq!(
        json!(found),
        json!([
            ["out/copied.xml", "run-1", "copied", "passed", true],
            ["out/shared.xml", "run-3", "owner", "passed", true],
            ["out/replaced.xml", "run-2", null, "unknown", false],
        ])
    );
    for (id, is_current) in [
        ("run-1", true),
        ("run-2", false),
        ("run-3", true),
        ("run-4", false),
    ] {
        let answer = server.get(&format!("/api/junit/{id}")).json();
        assert_eq!(answer["isCurrent"], is_current, "{id}: {answer}");
    }
}

/// Two targets can write to the same `--junit` path. The file is of the one that wrote it last.
#[test]
fn a_junit_file_that_another_target_wrote_last_is_not_shown() {
    let ws = Ws::empty("junit-overwritten");
    let (ours, theirs) = (junit_xml("ours"), junit_xml("theirs"));
    let report = |id: &str, platform: &str, path: &str, xml: Option<&str>, seconds: u64| {
        let mut report = junit_report(id, path, xml.unwrap_or_default());
        report["identity"]["platform"] = json!(platform);
        if xml.is_none() {
            report["artifacts"][0]
                .as_object_mut()
                .unwrap()
                .remove("sha256");
        }
        let path = format!(".deja/reports/{id}.json");
        write_at(&ws, &path, &report.to_string(), seconds);
    };
    report("digest-a", "ios", "out/digest.xml", Some(&ours), 10);
    report("digest-b", "android", "out/digest.xml", Some(&theirs), 20);
    write_at(&ws, "out/digest.xml", &theirs, 19);
    // Our report is newer and has no digest, so its time and result fit.
    report("mixed-b", "android", "out/mixed.xml", Some(&theirs), 20);
    report("mixed-a", "ios", "out/mixed.xml", None, 30);
    write_at(&ws, "out/mixed.xml", &theirs, 19);
    // Neither has a digest: the newest report that fits counts.
    report("legacy-a", "ios", "out/legacy.xml", None, 10);
    report("legacy-b", "android", "out/legacy.xml", None, 20);
    write_at(&ws, "out/legacy.xml", &junit_xml("legacy"), 9);
    // We wrote last.
    report("back-b", "android", "out/back.xml", Some(&theirs), 10);
    report("back-a", "ios", "out/back.xml", Some(&ours), 20);
    write_at(&ws, "out/back.xml", &ours, 19);
    // Of nobody that is known.
    report("lost-b", "android", "out/lost.xml", Some(&theirs), 10);
    report("lost-a", "ios", "out/lost.xml", Some(&ours), 20);
    write_at(&ws, "out/lost.xml", &junit_xml("lost"), 18);

    let server = Server::start(&mut ws.command(&["--bind", "127.0.0.1:0"]));
    let list = server.get("/api/junit").json();
    let found: Vec<Value> = list["reports"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| json!([r["id"], r["outcome"], r["isCurrent"]]))
        .collect();
    assert_eq!(
        json!(found),
        json!([["back-a", "passed", true], ["lost-a", "unknown", false]])
    );
    for id in ["digest", "mixed", "legacy"] {
        for target in ["a", "b"] {
            let answer = server.get(&format!("/api/junit/{id}-{target}"));
            assert_eq!(answer.status, 404, "{id}-{target}");
        }
    }
    for (id, is_current) in [("back-a", true), ("lost-a", false)] {
        let answer = server.get(&format!("/api/junit/{id}")).json();
        assert_eq!(answer["isCurrent"], is_current, "{id}: {answer}");
    }
}

#[test]
fn a_digest_counts_more_than_a_newer_report_without_one() {
    let ws = Ws::empty("junit-legacy");
    let xml = junit_xml("a");
    let owner = junit_report("owner", "out/junit.xml", &xml);
    let mut legacy = junit_report("legacy", "out/junit.xml", &xml);
    legacy["artifacts"][0]
        .as_object_mut()
        .unwrap()
        .remove("sha256");
    write_at(&ws, "out/junit.xml", &xml, 9);
    write_at(&ws, ".deja/reports/run-1.json", &owner.to_string(), 10);
    write_at(&ws, ".deja/reports/run-2.json", &legacy.to_string(), 20);

    let server = Server::start(&mut ws.command(&["--bind", "127.0.0.1:0"]));
    let list = server.get("/api/junit").json();
    let reports = list["reports"].as_array().unwrap();
    assert_eq!(reports.len(), 1, "{list}");
    assert_eq!(reports[0]["id"], "run-1", "{list}");
    assert_eq!(reports[0]["goal"], "owner", "{list}");
    for (id, is_current) in [("run-1", true), ("run-2", false)] {
        let answer = server.get(&format!("/api/junit/{id}")).json();
        assert_eq!(answer["isCurrent"], is_current, "{id}: {answer}");
    }
}

/// The limit keeps the files that were written last, whatever order the reports are in.
#[test]
fn the_newest_junit_files_are_listed() {
    let ws = Ws::empty("junit-newest");
    for at in 0..55_u64 {
        let (path, xml) = (format!("out/{at:02}.xml"), junit_xml("a"));
        let report = junit_report("a", &path, &xml).to_string();
        write_at(&ws, &path, &xml, 1000 + at);
        write_at(
            &ws,
            &format!(".deja/reports/run-{at}.json"),
            &report,
            3000 - at,
        );
    }
    // The newest of all, but it cannot be shown and takes no place.
    write_at(&ws, "out/notes.xml", "<notes/>", 5000);
    let report = junit_report("a", "out/notes.xml", "<notes/>").to_string();
    write_at(&ws, ".deja/reports/run-notes.json", &report, 5000);

    let server = Server::start(&mut ws.command(&["--bind", "127.0.0.1:0"]));
    let list = server.get("/api/junit").json();
    let paths: Vec<&str> = list["reports"]
        .as_array()
        .unwrap()
        .iter()
        .map(|report| report["path"].as_str().unwrap())
        .collect();
    let expected: Vec<String> = (5..55).rev().map(|at| format!("out/{at:02}.xml")).collect();
    assert_eq!(paths, expected);
}

#[test]
fn junit_files_of_other_targets_and_unavailable_paths_are_not_served() {
    let ws = Ws::empty("junit-target");
    let config = json!({
        "workspaceRoot": ".", "platform": "ios", "appId": format!("dev.{SECRET}"), "buildPath": "build",
        "device": "11111111-2222-3333-4444-555555555555", "secrets": [SECRET], "adapter": "maestro-ios/v1",
    });
    ws.write("deja.config.json", config.to_string());
    let xml = junit_xml("a");
    let write = |id: &str, target: Value, is_batch: bool, unavailable: bool| {
        let path = format!("out/{id}.xml");
        ws.write(&path, &xml);
        let mut report = junit_report(id, &path, &xml);
        if is_batch {
            report.as_object_mut().unwrap().remove("identity");
            report
                .as_object_mut()
                .unwrap()
                .extend(target.as_object().unwrap().clone());
        } else {
            report["identity"] = target;
            report["identity"]["goal"] = json!(id);
        }
        if unavailable {
            report["artifacts"][0]["unavailable"] = json!(true);
        }
        ws.write(&format!(".deja/reports/{id}.json"), report.to_string());
    };
    // As a report has it.
    let app = "dev.<redacted-fixture-value>";
    let target = |app: &str, platform: &str, adapter: Value| json!({"appId": app, "platform": platform, "adapter": adapter});
    let ours = target(app, "ios", json!("maestro-ios/v1"));
    write("run-ours", ours.clone(), false, false);
    write("batch-ours", ours.clone(), true, false);
    write("run-lossy", ours, false, true);
    for (name, other) in [
        ("app", target("dev.other", "ios", json!("maestro-ios/v1"))),
        ("platform", target(app, "android", json!("maestro-ios/v1"))),
        ("adapter", target(app, "ios", json!("other/v1"))),
        ("no-adapter", target(app, "ios", Value::Null)),
        ("nothing", json!({})),
    ] {
        write(&format!("run-{name}"), other.clone(), false, false);
        write(&format!("batch-{name}"), other, true, false);
    }

    let server = Server::start(&mut ws.command(&["--bind", "127.0.0.1:0"]));
    let list = server.get("/api/junit").json();
    let reports = list["reports"].as_array().unwrap().iter();
    let mut ids: Vec<&str> = reports.map(|r| r["id"].as_str().unwrap()).collect();
    ids.sort_unstable();
    assert_eq!(ids, ["batch-ours", "run-ours"], "{list:#}");
    for file in fs::read_dir(ws.0.join(".deja/reports")).unwrap().flatten() {
        let name = file.file_name().into_string().unwrap();
        let id = name.strip_suffix(".json").unwrap();
        let expected = if id.ends_with("-ours") { 200 } else { 404 };
        assert_eq!(
            server.get(&format!("/api/junit/{id}")).status,
            expected,
            "{id}"
        );
    }
}

#[test]
fn secrets_in_the_status_and_time_of_a_junit_file_are_hidden() {
    let ws = Ws::empty("junit-fields");
    let xml = format!(
        "<testsuites time=\"1.250\"><testsuite tests=\"1\"><testcase status=\"{SECRET}\" time='Hunter2&#45;Horse'/><testcase status=\"SUCCESS\"/></testsuite></testsuites>"
    );
    ws.write("out/junit.xml", &xml);
    let report = junit_report("a", "out/junit.xml", &xml);
    ws.write(".deja/reports/run-1.json", report.to_string());
    let server = Server::start(&mut ws.command(&["--bind", "127.0.0.1:0"]));
    let answer = server.get("/api/junit/run-1").json();
    let shown = answer["xml"].as_str().unwrap();
    assert!(
        !shown.contains("Hunter2") && !shown.contains("Horse"),
        "{shown}"
    );
    for kept in ["time=\"1.250\"", "tests=\"1\"", "status=\"SUCCESS\""] {
        assert!(shown.contains(kept), "{kept}: {shown}");
    }
}

/// The real path from `--junit` to the dashboard.
#[test]
fn junit_of_a_real_run_can_be_viewed() {
    let ws = Ws::empty("junit-run");
    let config = json!({
        "workspaceRoot": ".", "platform": "web", "appId": "http://127.0.0.1:9", "browser": "chromium",
        "adapter": "maestro-web/v1", "device": "chromium", "buildPath": "build",
    });
    ws.write("deja.config.json", config.to_string());
    ws.write("build/index.html", "<p>hi</p>");
    let output = Command::new(env!("CARGO_BIN_EXE_deja"))
        .args(["run", "not remembered", "--junit", "out/junit.xml"])
        .current_dir(&ws.0)
        .env("DEJA_NO_DAEMON", "1")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3), "{output:?}");

    let server = Server::start(&mut ws.command(&["--bind", "127.0.0.1:0"]));
    let list = server.get("/api/junit").json();
    let report = &list["reports"][0];
    assert_eq!(report["path"], "out/junit.xml", "{list:#}");
    assert_eq!(report["goal"], "not remembered");
    assert_eq!(report["isCurrent"], true, "{list:#}");
    let id = report["id"].as_str().unwrap();
    let xml = server.get(&format!("/api/junit/{id}")).json()["xml"].clone();
    assert_eq!(
        xml.as_str().unwrap(),
        fs::read_to_string(ws.0.join("out/junit.xml")).unwrap()
    );
    // The report knows the file by its contents.
    let recorded = fs::read_to_string(ws.0.join(format!(".deja/reports/{id}.json"))).unwrap();
    let recorded: Value = serde_json::from_str(&recorded).unwrap();
    let artifact = &recorded["artifacts"][0];
    assert_eq!(artifact["kind"], "junit", "{recorded:#}");
    assert_eq!(artifact["sha256"].as_str().unwrap().len(), 64);
    assert!(artifact.get("unavailable").is_none(), "{recorded:#}");
    ws.write("out/junit.xml", junit_xml("other"));
    let list = server.get("/api/junit").json();
    assert_eq!(list["reports"][0]["isCurrent"], false, "{list:#}");
}
