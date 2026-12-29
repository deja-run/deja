//! Runs the script of the `deja serve` page. The test decides when each request is answered.

use deja_cli::commands::serve::dashboard_page;
use serde_json::{Value, json};

#[path = "support/browser.rs"]
mod browser;

use browser::Page;

fn open(tab: &str) -> Page {
    Page::open(dashboard_page(), tab)
}

fn trace_entry(id: &str) -> Value {
    json!({"id": id, "hasTrace": false, "hasFailure": true, "modifiedUnixMs": 0,
        "goal": format!("goal of {id}"), "outcome": "failed", "passed": false, "durationMs": 1})
}

#[test]
fn copied_fix_command_is_safe_in_a_shell() {
    let id = "it's $(touch x); `id` \"&\" *";
    let mut page = open("traces");
    page.answer(0, &json!({"total": 1, "traces": [trace_entry(id)]}));
    let packet = json!({
        "category": "infra-error", "confidence": 0.5, "repairableFlow": false, "errorSummary": "",
        "recommendedCommand": "deja doctor", "candidateReplacements": [], "codeSearchHints": [],
        "proposedPatch": null,
    });
    let trace = json!({"goal": "login", "outcome": "failed", "passed": false, "durationMs": 1, "steps": []});
    page.answer(
        1,
        &json!({"id": id, "artifactBase": "x", "trace": trace, "fixMarkdown": "", "fixPacket": packet}),
    );
    page.click("Copy deja fix");
    let copied = page.run("copied[0]");
    let command = copied.as_str().unwrap();
    assert_eq!(
        command,
        r#"deja fix '.deja/reports/failures/it'\''s $(touch x); `id` "&" *'"#
    );

    #[cfg(unix)]
    {
        let words = command.strip_prefix("deja fix ").unwrap();
        let output = std::process::Command::new("sh")
            .args(["-c", &format!("printf '%s\\n' {words}")])
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            format!(".deja/reports/failures/{id}\n")
        );
    }
}

#[test]
fn late_answers_do_not_replace_a_newer_selection_of_runs() {
    let runs = |goal: &str, total: u32| {
        json!({"total": total, "runs": [{
            "goal": goal, "status": "passed", "createdAt": "2026-01-01T00:00:00Z", "durationMs": 1,
            "durationChangePct": null, "failureCategory": null, "failedSteps": [], "runtime": null,
        }]})
    };
    let mut page = open("overview");
    let counts = json!({"total": 0, "passed": 0, "flaky": 0, "failed": 0, "passRate": null,
        "flakeRate": null, "p50DurationMs": null, "p95DurationMs": null});
    page.answer(
        0,
        &json!({"appId": "app", "platform": "ios", "days": 30, "walks": 0, "runs": counts,
            "trend": [], "flakyGoals": [], "recentFailures": [],
            "graph": {"screens": 0, "actions": 0, "unexplored": 0}}),
    );
    page.click("failed");
    page.click("flaky");
    let urls = page.urls();
    assert_eq!(urls.len(), 4, "{urls:?}");
    assert!(urls[2].ends_with("offset=0&status=failed"), "{urls:?}");
    assert!(urls[3].ends_with("offset=0&status=flaky"), "{urls:?}");

    page.answer(3, &runs("newest-goal", 60));
    page.answer(2, &runs("stale-goal", 1));
    page.run("requests[1].fail(); null");
    let text = page.text();
    assert!(text.contains("newest-goal") && text.contains("1–1 of 60"));
    assert!(!text.contains("stale-goal") && !text.contains("connection lost"));

    // The same for pages. The newest request may still fail visibly.
    page.click("Older");
    page.click("Older");
    page.answer(5, &runs("third-page", 60));
    page.answer(4, &runs("second-page", 60));
    let text = page.text();
    assert!(text.contains("third-page") && text.contains("51–51 of 60"));
    assert!(!text.contains("second-page"));
    page.click("Newer");
    page.run("requests[6].fail(); null");
    assert!(page.text().contains("connection lost"));
}

#[test]
fn a_page_of_traces_is_only_loaded_once() {
    let mut page = open("traces");
    page.answer(0, &json!({"total": 3, "traces": [trace_entry("a")]}));
    assert_eq!(page.urls().len(), 2, "the list and the first trace");

    // Past the disabled button too, as with a click that was already on its way.
    let twice = "{ const more = button('Load more'); more.click(); more.click();
        for (const listener of more.listeners.click) listener({}); more.disabled }";
    assert_eq!(page.run(twice), json!(true));
    let urls = page.urls();
    assert_eq!(urls[2..], ["/api/traces?offset=1"]);

    page.run("requests[2].fail(); null");
    assert_eq!(page.run("button('Load more').disabled"), json!(false));
    page.click("Load more");
    page.answer(3, &json!({"total": 3, "traces": [trace_entry("b")]}));
    assert_eq!(page.run("button('Load more').disabled"), json!(false));
    page.click("Load more");
    let urls = page.urls();
    assert_eq!(urls[3..], ["/api/traces?offset=1", "/api/traces?offset=2"]);
    assert_eq!(page.text().matches("goal of b").count(), 1);
}

#[test]
fn junit_is_shown_as_text_and_only_for_the_selected_run() {
    let report = |id: &str| {
        json!({"id": id, "path": format!("out/{id}.xml"), "goal": format!("goal of {id}"),
            "outcome": "passed", "passed": true, "isCurrent": true, "modifiedUnixMs": 0})
    };
    let mut page = open("junit");
    page.answer(
        0,
        &json!({"reports": [report("run a"), report("run-b"), {
        "id": "run-c", "path": "out/run-c.xml", "goal": null, "outcome": "unknown", "passed": null,
        "isCurrent": false, "modifiedUnixMs": 0}]}),
    );
    assert!(page.text().contains("Changed since the last recorded run"));
    assert!(!page.text().contains("Several flows"));
    page.run("all(view()).filter((element) => element.className === 'item')[1].click(); null");
    assert_eq!(
        page.urls(),
        ["/api/junit", "/api/junit/run%20a", "/api/junit/run-b"]
    );
    let xml = "<testsuites><script>alert(1)</script></testsuites>";
    page.answer(
        2,
        &json!({"id": "run-b", "path": "out/run-b.xml", "xml": xml}),
    );
    page.answer(
        1,
        &json!({"id": "run a", "path": "out/run a.xml", "xml": "late"}),
    );
    let shown = page.run(
        "all(view()).filter((element) => element.tag === 'pre').map((element) => element.children)",
    );
    assert_eq!(shown, json!([[xml]]));

    let mut page = open("junit");
    page.answer(0, &json!({"reports": []}));
    assert!(page.text().contains("No JUnit files yet"));
}

#[test]
fn a_trace_can_be_inspected_scrubbed_and_compared_with_its_requests() {
    let mut page = open("traces");
    page.answer(0, &json!({"total": 1, "traces": [trace_entry("a")]}));
    let screen = json!({
        "viewportWidth": 100.0, "viewportHeight": 200.0, "totalNodes": 2, "truncated": false,
        "nodes": [
            {"depth": 0, "type": "Window", "frame": {"x": 0.0, "y": 0.0, "width": 100.0, "height": 200.0}},
            {"depth": 1, "type": "Button", "label": "Pay: now",
                "frame": {"x": 10.0, "y": 20.0, "width": 30.0, "height": 40.0}},
        ],
    });
    let step = |index: u32, start: u64| {
        json!({"index": index, "attempt": 1, "command": format!("step {index}"), "status": "passed",
            "startedAtMs": start, "durationMs": 100, "screenshot": "1.png", "hierarchy": screen})
    };
    let request = |seq: u32, start: u64| {
        json!({"seq": seq, "startedAtMs": start, "durationMs": 10, "method": "GET",
            "url": format!("/request-{seq}"), "status": 200, "mode": "replay"})
    };
    let snippet = json!({"node": 1, "key": "text", "selector": "\"Pay: now\"", "matches": 1});
    page.answer(
        1,
        &json!({
            "id": "a", "artifactBase": "x", "fixPacket": null, "fixMarkdown": null,
            "snippets": [[snippet], [snippet]],
            "network": {"shared": false, "dropped": 0, "events": [request(1, 20), request(2, 180)]},
            "trace": {"goal": "login", "outcome": "passed", "passed": true, "durationMs": 1,
                "steps": [step(1, 0), step(2, 150)]},
        }),
    );

    // The smallest element at the place, although the window is there as well.
    page.run("all(view()).find((e) => e.className === 'screen').click({ clientX: 20, clientY: 30 }); null");
    let text = page.text();
    assert!(
        text.contains("only match among the recorded labels and values"),
        "{text}"
    );
    assert!(!text.contains("unique"), "{text}");
    let yaml = "- tapOn:\n    text: \"Pay: now\"\n";
    assert!(text.contains(yaml), "{text}");
    page.click("Copy");
    assert_eq!(page.run("copied[0]"), yaml);
    let row = "all(view()).filter((e) => e.attributes['aria-current'] === 'true').map((e) => e.textContent)";
    assert_eq!(page.run(row), json!(["Button \"Pay: now\""]));

    page.click("Network");
    let marked = "all(view()).filter((e) => e.matches('.dj-now')).map((e) => e.textContent)";
    let now = |page: &mut Page| page.run(marked).to_string();
    let first = now(&mut page);
    assert!(
        first.contains("/request-1") && !first.contains("/request-2"),
        "{first}"
    );
    page.run("press('ArrowRight'); null");
    let second = now(&mut page);
    assert!(
        second.contains("/request-2") && !second.contains("/request-1"),
        "{second}"
    );
    page.run("press('ArrowRight'); press('ArrowLeft'); null");
    assert_eq!(now(&mut page), first);
    page.run("press('ArrowRight', { target: { tagName: 'INPUT' } }); null");
    assert_eq!(now(&mut page), first, "a key for a text field");

    page.click("Timing");
    let bars = page.run(
        "all(view()).filter((e) => e.matches('.dj-bar')).map((e) => [e.style.left, e.style.width])",
    );
    assert_eq!(bars, json!([["0%", "40%"], ["60%", "40%"]]));
}
