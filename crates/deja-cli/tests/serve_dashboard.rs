//! Runs the script of the `deja serve` page against a small stand-in for the browser, in which the test
//! decides when each request is answered.

use boa_engine::{Context, Source};
use serde_json::{Value, json};

const PAGE: &str = include_str!("../src/commands/serve/dashboard.html");

/// The parts of a browser that the page uses, without layout.
const BROWSER: &str = r##"
class Node {}
class Element extends Node {
  constructor(tag) {
    super();
    Object.assign(this, { tag, children: [], attributes: {}, listeners: {}, dataset: {}, style: {}, classList: { add() {} } });
  }
  append(...children) { this.children.push(...children); }
  replaceChildren(...children) { this.children = children; }
  setAttribute(name, value) { this.attributes[name] = value; }
  addEventListener(name, listener) { (this.listeners[name] ??= []).push(listener); }
  get childElementCount() { return this.children.length; }
  get textContent() { return this.children.map((child) => child instanceof Node ? child.textContent : String(child)).join(""); }
  set textContent(text) { this.children = [text]; }
  focus() {}
  click() { if (!this.disabled) for (const listener of this.listeners.click ?? []) listener({}); }
}
const elements = {};
const document = {
  documentElement: new Element("html"),
  body: new Element("body"),
  getElementById: (id) => elements[id] ??= new Element(id),
  createElement: (tag) => Object.assign(new Element(tag), tag === "input" ? { value: "" } : {}),
  createElementNS: (_, tag) => new Element(tag),
};
const store = () => ({ getItem: () => null, setItem() {} });
const [sessionStorage, localStorage] = [store(), store()];
const matchMedia = () => ({ matches: false });
const addEventListener = () => {};
const setTimeout = () => {};
const copied = [];
const navigator = { clipboard: { writeText: async (text) => { copied.push(text); } } };
const requests = [];
const fetch = (url) => new Promise((resolve, reject) => {
  requests.push({
    url,
    answer: (body) => resolve({ status: 200, ok: true, json: async () => body }),
    fail: () => reject(new Error("connection lost")),
  });
});

// This engine has no locales.
Date.prototype.toLocaleString = Date.prototype.toISOString;

// For the test.
const all = (element) => [element, ...element.children.filter((child) => child instanceof Node).flatMap(all)];
const view = () => document.getElementById("view");
const button = (label) => all(view()).find((element) => element.tag === "button" && element.textContent === label);
"##;

struct Page(Context);

impl Page {
    fn open(tab: &str) -> Self {
        let (_, script) = PAGE.split_once("<script>").unwrap();
        let (script, _) = script.split_once("</script>").unwrap();
        let mut page = Self(Context::default());
        page.run(BROWSER);
        page.run(&format!("const location = {{ hash: '#{tab}' }};"));
        page.run(script);
        page
    }

    /// Runs `code` and everything that waits for it. Gives its value as JSON.
    fn run(&mut self, code: &str) -> Value {
        let value = self
            .0
            .eval(Source::from_bytes(code))
            .unwrap_or_else(|err| panic!("{err}\n{code:.200}"));
        self.0.run_jobs().unwrap();
        value.to_json(&mut self.0).unwrap().unwrap_or_default()
    }

    fn urls(&mut self) -> Vec<String> {
        serde_json::from_value(self.run("requests.map((request) => request.url)")).unwrap()
    }

    fn answer(&mut self, request: usize, body: &Value) {
        self.run(&format!("requests[{request}].answer({body}); null"));
    }

    fn click(&mut self, label: &str) {
        self.run(&format!("button({}).click(); null", json!(label)));
    }

    fn text(&mut self) -> String {
        self.run("view().textContent").as_str().unwrap().to_string()
    }
}

fn trace_entry(id: &str) -> Value {
    json!({"id": id, "hasTrace": false, "hasFailure": true, "modifiedUnixMs": 0,
        "goal": format!("goal of {id}"), "outcome": "failed", "passed": false, "durationMs": 1})
}

#[test]
fn copied_fix_command_is_safe_in_a_shell() {
    let id = "it's $(touch x); `id` \"&\" *";
    let mut page = Page::open("traces");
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
    let mut page = Page::open("overview");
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
    let mut page = Page::open("traces");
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
    let mut page = Page::open("junit");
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

    let mut page = Page::open("junit");
    page.answer(0, &json!({"reports": []}));
    assert!(page.text().contains("No JUnit files yet"));
}
