//! The scripts of the pages that are one offline file, and `deja report` through the real binary.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

use deja_cli::commands::report::{Source, render};
use deja_cli::output::RedactionContext;
use deja_cli::trace::html::{TraceImages, render_html};
use deja_core::{NetworkTimeline, RunTraceDocument};
use serde_json::{Value, json};

#[path = "support/browser.rs"]
mod browser;

use browser::Page;

const SECRET: &str = "hunter2-secret";
const PNG_MAGIC: &[u8] = b"\x89PNG\r\n\x1a\n";
const XSS: &str = "</script><img src=x onerror=alert(1)>";

struct Ws(PathBuf);

impl Ws {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("deja-report-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir.canonicalize().unwrap())
    }

    fn write(&self, path: &str, bytes: impl AsRef<[u8]>) {
        let path = self.0.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }

    fn deja(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_deja"))
            .args(args)
            .current_dir(&self.0)
            .env("API_TOKEN", SECRET)
            .output()
            .unwrap()
    }

    /// Writes the page and returns it with its data.
    fn report(&self, input: &str) -> (String, Value) {
        let out = self.deja(&["report", input, "--out", "out/report.html"]);
        assert!(out.status.success(), "{out:?}");
        let html = fs::read_to_string(self.0.join("out/report.html")).unwrap();
        let data = embedded(&html, "deja-report-data");
        (html, data)
    }
}

impl Drop for Ws {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn embedded(html: &str, id: &str) -> Value {
    let start = format!("<script id=\"{id}\" type=\"application/json\">");
    let (_, rest) = html.split_once(&start).unwrap();
    serde_json::from_str(rest.split_once("</script>").unwrap().0).unwrap()
}

fn png(len: usize) -> Vec<u8> {
    let mut bytes = PNG_MAGIC.to_vec();
    bytes.resize(len, 7);
    bytes
}

fn run_report(goal: &str, outcome: &str) -> Value {
    json!({
        "schemaVersion": 1, "command": "run", "goalKey": goal, "cacheStatus": "not-checked",
        "identity": {"goal": goal, "appId": "dev.deja.shop", "platform": "ios",
            "buildFingerprint": "abcdef".repeat(10) + "0123", "flowSchemaVersion": "maestro/v1"},
        "outcome": outcome, "passed": outcome != "failed", "failure": null, "durationMs": 1500,
        "startedAt": "2026-01-01T00:00:00Z", "endedAt": "2026-01-01T00:00:02Z",
        "modelCallBasis": "", "repairCount": 0, "artifacts": [], "diffs": [], "errors": [],
    })
}

/// The evidence of a failure in `dir`, with pictures of `size` bytes.
fn add_failure(ws: &Ws, report: &mut Value, dir: &str, size: usize) {
    let mut artifacts = Vec::new();
    for (kind, name) in [
        ("failure-screenshot", "failure-attempt-1.png"),
        ("failure-screenshot", "failure-attempt-1-current.png"),
        ("diff", "failure-attempt-1-diff.png"),
    ] {
        let path = format!(".deja/reports/failures/{dir}/{name}");
        ws.write(&path, png(size));
        artifacts.push(json!({"kind": kind, "path": path, "attempt": 1}));
    }
    report["artifacts"] = json!(artifacts);
    report["errors"] = json!([format!("no element \"{SECRET}\" {XSS}")]);
    report["failure"] = json!({"category": "selector", "advisory": true, "failingStep": null, "rawArtifactPath": null, "repairEligible": true});
}

fn batch(reports: &[Value]) -> Value {
    let goals: Vec<Value> = (0..)
        .zip(reports)
        .map(|(index, report)| {
            json!({"index": index, "goal": report["identity"]["goal"], "goalKey": "k",
                "outcome": report["outcome"], "passed": report["passed"], "exitCode": 0,
                "durationMs": 1500, "device": "sim-1", "report": report,
                "errors": report["errors"]})
        })
        .collect();
    json!({
        "schemaVersion": 1, "kind": "deja-batch-run", "command": "test", "mode": "suite",
        "outcome": "failed", "passed": false, "cancelled": false, "exitCode": 1,
        "startedAt": "2026-01-01T00:00:00Z", "endedAt": "2026-01-01T00:00:05Z", "durationMs": 5000,
        "buildFingerprint": "f".repeat(64), "buildFingerprintMs": 1, "appId": "dev.deja.shop",
        "platform": "ios", "devices": ["sim-1"], "shards": [], "scheduledOrder": [],
        "counts": {"total": 0, "passed": 0, "flaky": 0, "failed": 0, "cancelled": 0, "drifted": 0, "skipped": 0, "errored": 0},
        "goals": goals,
    })
}

fn mixed(ws: &Ws) -> Value {
    let mut failed = run_report("flows/pay.yaml", "failed");
    add_failure(ws, &mut failed, "pay", 300);
    failed["audit"] = json!({
        "schemaVersion": 1, "categories": ["a11y"], "strict": false, "errorCount": 1, "warningCount": 0,
        "passed": true, "findings": [{"category": "a11y", "ruleId": "a11y.missing-label",
            "severity": "error", "stepIndex": 1, "elementKey": format!("id={SECRET}"),
            "summary": "The icon has no label", "remediation": "Add one"}],
    });
    let mut flaky = run_report("flows/login.yaml", "flaky");
    flaky["attempts"] = json!([
        {"attempt": 1, "passed": false, "startedAt": "", "endedAt": "", "durationMs": 700, "artifacts": [],
            "failure": {"category": "timeout", "advisory": true, "failingStep": null, "rawArtifactPath": null, "repairEligible": false}},
        {"attempt": 2, "passed": true, "startedAt": "", "endedAt": "", "durationMs": 800, "artifacts": [], "failure": null},
    ]);
    batch(&[run_report("flows/home.yaml", "passed"), flaky, failed])
}

#[test]
fn a_batch_report_becomes_one_private_and_redacted_page() {
    let ws = Ws::new("batch");
    ws.write(".deja/reports/batch-latest.json", mixed(&ws).to_string());
    // The batch is preferred to a single run.
    ws.write(
        ".deja/reports/latest.json",
        run_report("other", "passed").to_string(),
    );
    let (html, data) = ws.report(".deja/reports");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(ws.0.join("out/report.html"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    assert!(!html.contains(SECRET));
    assert!(!html.contains(ws.0.to_str().unwrap()));
    assert!(!html.contains("<img src=x"));
    assert_eq!(
        data["counts"],
        json!({"total": 3, "passed": 1, "flaky": 1, "failed": 1, "skipped": 0})
    );
    let pay = &data["flows"][2];
    assert_eq!(pay["status"], "failed");
    assert_eq!(pay["images"].as_array().unwrap().len(), 3);
    assert_eq!(pay["audit"]["findings"][0]["ruleId"], "a11y.missing-label");
    assert!(
        pay["summary"]
            .as_str()
            .unwrap()
            .starts_with("deja-summary v=1")
    );
    assert_eq!(data["flows"][1]["attempts"].as_array().unwrap().len(), 2);

    let mut page = Page::open(&html, "");
    let cards = "document.getElementById('flows').children";
    let shown = format!(
        "{cards}.filter((card) => !card.hidden).map((card) => card.children[0].children[1].textContent)"
    );
    assert_eq!(page.run(&shown).as_array().unwrap().len(), 3);
    // Failed flows are open. What they show is text.
    let body = page.run(&format!("{cards}[2].textContent"));
    let body = body.as_str().unwrap();
    for text in [
        "What failed",
        XSS,
        "The icon has no label",
        "Changed pixels",
        "deja-summary v=1",
    ] {
        assert!(body.contains(text), "{text}: {body}");
    }
    assert_eq!(page.run(&format!("{cards}[0].open ?? false")), json!(false));
    let chip = |name: &str| {
        format!(
            "document.getElementById('filters').children.find((c) => c.dataset?.status === '{name}').click(); null"
        )
    };
    for (name, flow) in [
        ("failed", "flows/pay.yaml"),
        ("flaky", "flows/login.yaml"),
        ("passed", "flows/home.yaml"),
    ] {
        page.run(&chip(name));
        assert_eq!(page.run(&shown), json!([flow]));
    }
    page.run(&chip("all"));
    page.run("{ const search = document.getElementById('search'); search.value = 'NO ELEMENT'; search.fire('input'); } null");
    assert_eq!(page.run(&shown), json!(["flows/pay.yaml"]));
    // The overlay fades the changes over the compared screen.
    let overlay = "{ const range = all(document.getElementById('flows')).find((e) => e.type === 'range'); range.value = '25'; range.fire('input');
        all(document.getElementById('flows')).find((e) => e.className === 'overlay').children.map((image) => image.style.opacity ?? null) }";
    assert_eq!(page.run(overlay), json!([null, "0.25"]));
}

#[test]
fn a_single_report_and_a_batch_with_paths_only_work_too() {
    let ws = Ws::new("single");
    let mut failed = run_report("pay", "failed");
    add_failure(&ws, &mut failed, "pay", 100);
    ws.write(".deja/reports/latest.json", failed.to_string());
    let (_, data) = ws.report(".deja/reports");
    assert_eq!(data["counts"]["failed"], 1);
    assert_eq!(data["flows"][0]["goal"], "pay");
    assert_eq!(data["flows"][0]["images"].as_array().unwrap().len(), 3);

    let mut batch = batch(&[failed.clone(), failed.clone(), failed]);
    let goals = batch["goals"].as_array_mut().unwrap();
    for (goal, path) in
        goals
            .iter_mut()
            .zip([".deja/reports/latest.json", "../x.json", "gone.json"])
    {
        goal.as_object_mut().unwrap().remove("report");
        goal["reportPath"] = json!(path);
    }
    ws.write("batch.json", batch.to_string());
    let (html, data) = ws.report("batch.json");
    let images: Vec<_> = (0..3)
        .map(|at| data["flows"][at]["images"].as_array().unwrap().len())
        .collect();
    assert_eq!(images, [3, 0, 0]);
    Page::open(&html, "");
}

#[test]
fn images_stay_within_the_limit_and_failed_flows_go_first() {
    let ws = Ws::new("limit");
    let mut flaky = run_report("flaky", "flaky");
    add_failure(&ws, &mut flaky, "flaky", 300);
    let mut failed = run_report("failed", "failed");
    add_failure(&ws, &mut failed, "failed", 300);
    let source = Source::Batch(serde_json::from_value(batch(&[flaky, failed])).unwrap());
    let redaction = RedactionContext::new(&ws.0, None, &[], &Default::default());
    // 300 bytes are 422 as text, so there is room for four.
    let page = render(&source, &ws.0, &redaction, None, 4 * 422);
    assert_eq!((page.embedded_images, page.omitted_images), (4, 2));
    let images = embedded(&page.html, "deja-report-images");
    let total: usize = images
        .as_object()
        .unwrap()
        .values()
        .map(|uri| uri.as_str().unwrap().len())
        .sum();
    assert!(total <= 4 * 422);
    let data = embedded(&page.html, "deja-report-data");
    assert_eq!(data["omittedImages"], 2);
    let kept = |flow: usize| {
        let list = data["flows"][flow]["images"].as_array().unwrap();
        list.iter()
            .filter(|image| images.get(image["key"].as_str().unwrap()).is_some())
            .count()
    };
    assert_eq!((kept(0), kept(1)), (1, 3));
    let mut opened = Page::open(&page.html, "");
    let note = opened.run("document.getElementById('problems').textContent");
    assert!(note.as_str().unwrap().starts_with("2 images did not fit"));
}

/// The real limit, with a picture that is larger than all of it.
#[test]
fn a_huge_screenshot_is_left_out_of_the_file() {
    let ws = Ws::new("huge");
    let mut failed = run_report("pay", "failed");
    add_failure(&ws, &mut failed, "pay", 100);
    let huge = ".deja/reports/failures/pay/failure-attempt-1.png";
    ws.write(huge, PNG_MAGIC);
    fs::File::options()
        .write(true)
        .open(ws.0.join(huge))
        .unwrap()
        .set_len(25 * 1024 * 1024)
        .unwrap();
    ws.write("run.json", failed.to_string());
    let out = ws.deja(&[
        "report", "run.json", "--out", "r.html", "--title", "Nightly", "--json",
    ]);
    assert!(out.status.success(), "{out:?}");
    let result: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        (
            &result["embeddedScreenshots"],
            &result["omittedScreenshots"]
        ),
        (&json!(2), &json!(1))
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("did not fit"));
    let html = fs::read_to_string(ws.0.join("r.html")).unwrap();
    assert!(html.len() < 1024 * 1024);
    assert_eq!(embedded(&html, "deja-report-data")["title"], "Nightly");
}

#[test]
fn unsafe_inputs_images_and_outputs_are_refused() {
    let (ws, outside) = (Ws::new("unsafe"), Ws::new("unsafe-outside"));
    outside.write("x.png", png(50));
    ws.write("text.png", "no picture");
    let mut report = run_report("pay", "failed");
    let name = outside.0.file_name().unwrap().to_str().unwrap();
    let mut paths = vec![
        format!("../{name}/x.png"),
        outside.0.join("x.png").display().to_string(),
        "text.png".into(),
    ];
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(outside.0.join("x.png"), ws.0.join("link.png")).unwrap();
        std::os::unix::fs::symlink(&outside.0, ws.0.join("linked")).unwrap();
        paths.extend(["link.png".to_string(), "linked/x.png".to_string()]);
    }
    let artifact =
        |path: &String| json!({"kind": "failure-screenshot", "path": path, "attempt": 1});
    report["artifacts"] = paths.iter().map(artifact).collect();
    ws.write("run.json", report.to_string());
    let (html, _) = ws.report("run.json");
    assert_eq!(embedded(&html, "deja-report-images"), json!({}));

    let refused = |input: &str, out: &str, code: &str| {
        let output = ws.deja(&["report", input, "--out", out, "--json"]);
        assert_eq!(output.status.code(), Some(2), "{input} {out}: {output:?}");
        let error: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(error["error"]["code"], code, "{input} {out}: {error}");
    };
    for input in ["gone.json", "text.png", "."] {
        refused(input, "a.html", "INVALID_REPORT");
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(ws.0.join("run.json"), ws.0.join("link.json")).unwrap();
        fs::create_dir(ws.0.join("reports")).unwrap();
        std::os::unix::fs::symlink(ws.0.join("run.json"), ws.0.join("reports/latest.json"))
            .unwrap();
        refused("link.json", "a.html", "INVALID_REPORT");
        refused("reports", "a.html", "INVALID_REPORT");
        refused("run.json", "linked/a.html", "OUTPUT_PATH_REFUSED");
    }
    refused("run.json", "run.json", "OUTPUT_PATH_REFUSED");
    refused(
        "run.json",
        &format!("../{name}/a.html"),
        "OUTPUT_PATH_REFUSED",
    );
    ws.write("old.json", json!({"schemaVersion": 99}).to_string());
    refused("old.json", "a.html", "INVALID_REPORT");
    assert!(!outside.0.join("a.html").exists() && !ws.0.join("a.html").exists());
}

/// `link/../x` names a file next to the target of the link, although it looks like the harmless `x`.
#[cfg(unix)]
#[test]
fn a_link_followed_by_a_parent_does_not_lead_out_of_the_workspace() {
    let (ws, outside) = (Ws::new("parent"), Ws::new("parent-outside"));
    fs::create_dir(outside.0.join("sub")).unwrap();
    std::os::unix::fs::symlink(outside.0.join("sub"), ws.0.join("link")).unwrap();
    let marker = "outside-marker";
    let mut foreign = run_report("pay", "failed");
    foreign["errors"] = json!([marker]);
    let step = json!({
        "schemaVersion": 1, "attempt": 1, "command": marker, "durationMs": 40,
        "failedStep": {"stepIndex": 1, "command": marker, "kind": "selector_not_found"},
        "failureCategory": "selector", "errorCode": "selector_not_found", "errorMessage": marker,
    });
    let files = [
        ("shot.png", png(60)),
        ("run.json", foreign.to_string().into_bytes()),
        (
            "failure-attempt-1-trace.json",
            step.to_string().into_bytes(),
        ),
    ];
    for (name, bytes) in files {
        outside.write(name, &bytes);
        // What a check of the shortened path would see.
        ws.write(
            name,
            if name == "shot.png" {
                png(50)
            } else {
                b"{}".to_vec()
            },
        );
        assert_eq!(fs::read(ws.0.join("link/..").join(name)).unwrap(), bytes);
    }

    let mut report = run_report("pay", "failed");
    report["artifacts"] = json!([
        {"kind": "failure-screenshot", "path": "link/../shot.png", "attempt": 1},
        {"kind": "failure-trace", "path": "link/../failure-attempt-1-trace.json", "attempt": 1},
    ]);
    let mut batch = batch(&[report.clone(), report]);
    let goal = batch["goals"][1].as_object_mut().unwrap();
    goal.remove("report");
    goal.insert("reportPath".to_string(), json!("link/../run.json"));
    ws.write("batch.json", batch.to_string());
    let (html, data) = ws.report("batch.json");
    assert_eq!(embedded(&html, "deja-report-images"), json!({}));
    assert!(!html.contains(marker));
    assert_eq!(data["flows"][1]["errors"], json!([]));
}

#[test]
fn the_trace_viewer_finds_elements_and_requests() {
    let node = |kind: &str, id: &str, [x, y, width, height]: [f64; 4]| {
        json!({"depth": 0, "type": kind, "id": id,
            "frame": {"x": x, "y": y, "width": width, "height": height}})
    };
    let step = |index: u32, start: u64| {
        json!({"index": index, "attempt": 1, "command": format!("step {index}"), "action": "tapOn",
        "status": "passed", "startedAtMs": start, "durationMs": 100, "hierarchy": {
            "viewportWidth": 100.0, "viewportHeight": 200.0, "totalNodes": 3, "truncated": false,
            "nodes": [node("TextField", "email", [10.0, 20.0, 50.0, 40.0]),
                node("Window", "root", [0.0, 0.0, 100.0, 200.0]), node("Cell", "email", [0.0, 150.0, 9.0, 9.0])],
        }})
    };
    let doc: RunTraceDocument = serde_json::from_value(json!({
        "schemaVersion": 1, "kind": "deja-trace", "goal": "login", "outcome": "passed", "passed": true,
        "durationMs": 300, "steps": [step(1, 0), step(2, 200)],
    }))
    .unwrap();
    let network: NetworkTimeline = serde_json::from_value(json!({
        "schemaVersion": 1, "kind": "deja-network", "shared": false, "dropped": 0, "events": [
            {"seq": 1, "startedAtMs": 90, "durationMs": 50, "method": "GET", "url": "/one", "status": 200, "mode": "record"},
            {"seq": 2, "startedAtMs": 250, "durationMs": 5, "method": "POST", "url": "/two", "status": 503, "mode": "fault"},
        ],
    }))
    .unwrap();
    let html = render_html(&doc, &TraceImages::default(), Some(&network));
    let mut page = Page::open(&html, "");
    let text = |page: &mut Page, id: &str| {
        let text = page.run(&format!("document.getElementById('{id}').textContent"));
        text.as_str().unwrap().to_string()
    };
    page.run("document.getElementById('screen').click({ clientX: 30, clientY: 30 }); null");
    let snippets = text(&mut page, "snippets");
    assert!(
        snippets.contains("matches 2 nodes — add index"),
        "{snippets}"
    );
    assert!(
        snippets.contains("- tapOn:\n    id: email\n- inputText: \"your text\"\n"),
        "{snippets}"
    );
    assert_eq!(
        page.run("document.getElementById('picked').style.left"),
        "10%"
    );
    page.run("document.getElementById('screen').click({ clientX: 80, clientY: 100 }); null");
    assert!(text(&mut page, "snippets").contains("unique id"));

    let marked = "document.getElementById('panel-network').querySelector('.dj-now').textContent";
    assert!(page.run(marked).as_str().unwrap().contains("/one"));
    page.run("press('ArrowRight'); null");
    assert!(page.run(marked).as_str().unwrap().contains("503 POST /two"));
    assert_eq!(text(&mut page, "position"), "2 / 2");
    page.run("press('ArrowLeft'); null");
    assert_eq!(text(&mut page, "position"), "1 / 2");
    // A row of the waterfall leads to its step.
    page.run("all(document.getElementById('panel-timing')).filter((e) => e.tag === 'button')[1].click(); null");
    assert_eq!(text(&mut page, "position"), "2 / 2");
}
