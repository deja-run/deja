//! A small stand-in for a browser, without layout, to run the scripts of the pages in.
#![allow(dead_code, reason = "each test uses a part of it")]

use boa_engine::{Context, Source};
use serde_json::{Value, json};

/// Every element is 100 × 200 pixels at 0, 0.
const BROWSER: &str = r##"
class Node {}
class Element extends Node {
  constructor(tag) {
    super();
    Object.assign(this, { tag, children: [], attributes: {}, listeners: {}, dataset: {}, style: {}, className: "" });
    this.classList = { add: (name) => { this.className = `${this.className} ${name}`.trim(); } };
  }
  append(...children) {
    for (const child of children) if (child instanceof Node) child.parent = this;
    this.children.push(...children);
  }
  appendChild(child) { this.append(child); return child; }
  replaceChildren(...children) { this.children = []; this.append(...children); }
  remove() { if (this.parent) this.parent.children = this.parent.children.filter((child) => child !== this); }
  setAttribute(name, value) { this.attributes[name] = value; }
  removeAttribute(name) { delete this.attributes[name]; }
  addEventListener(name, listener) { (this.listeners[name] ??= []).push(listener); }
  matches(selector) {
    const name = selector.slice(1);
    return selector[0] === "." ? this.className.split(" ").includes(name) : name.slice(0, -1) in this.attributes;
  }
  querySelector(selector) { return all(this).slice(1).find((element) => element.matches(selector)) ?? null; }
  getBoundingClientRect() { return { left: 0, top: 0, width: 100, height: 200 }; }
  get childElementCount() { return this.children.length; }
  get tagName() { return this.tag.toUpperCase(); }
  get textContent() { return this.children.map((child) => child instanceof Node ? child.textContent : String(child)).join(""); }
  set textContent(text) { this.children = [text]; }
  focus() {}
  scrollIntoView() {}
  fire(name, event = {}) { for (const listener of this.listeners[name] ?? []) listener(event); }
  click(event) { if (!this.disabled) this.fire("click", event); }
}
const elements = {};
const document = Object.assign(new Element("document"), {
  documentElement: new Element("html"),
  body: new Element("body"),
  getElementById: (id) => elements[id] ??= Object.assign(new Element(id), { id, value: "" }),
  createElement: (tag) => Object.assign(new Element(tag), tag === "input" ? { value: "" } : {}),
  createElementNS: (_, tag) => new Element(tag),
  querySelectorAll: () => [],
});
const store = () => ({ getItem: () => null, setItem() {} });
const [sessionStorage, localStorage] = [store(), store()];
const matchMedia = () => ({ matches: false });
const addEventListener = (name, listener) => document.addEventListener(name, listener);
const setTimeout = () => {};
const clearInterval = () => {};
const requestAnimationFrame = (task) => task();
class ResizeObserver { observe() {} }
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
const press = (key, more) => document.fire("keydown", { key, target: document.body, preventDefault() {}, ...more });
"##;

pub struct Page(Context);

impl Page {
    /// Runs the script of `html`, with the data that is embedded in it.
    pub fn open(html: &str, tab: &str) -> Self {
        let (head, script) = html.split_once("<script>").unwrap();
        let (script, _) = script.split_once("</script>").unwrap();
        let mut page = Self(Context::default());
        page.run(BROWSER);
        page.run(&format!("const location = {{ hash: '#{tab}' }};"));
        for data in head.split("<script id=\"").skip(1) {
            let (id, data) = data.split_once("\" type=\"application/json\">").unwrap();
            let (data, _) = data.split_once("</script>").unwrap();
            let (id, data) = (json!(id), json!(data));
            page.run(&format!(
                "document.getElementById({id}).textContent = {data}; null"
            ));
        }
        page.run(script);
        page
    }

    /// Runs `code` and everything that waits for it. Gives its value as JSON.
    pub fn run(&mut self, code: &str) -> Value {
        let value = self
            .0
            .eval(Source::from_bytes(code))
            .unwrap_or_else(|err| panic!("{err}\n{code:.200}"));
        self.0.run_jobs().unwrap();
        value.to_json(&mut self.0).unwrap().unwrap_or_default()
    }

    pub fn urls(&mut self) -> Vec<String> {
        serde_json::from_value(self.run("requests.map((request) => request.url)")).unwrap()
    }

    pub fn answer(&mut self, request: usize, body: &Value) {
        self.run(&format!("requests[{request}].answer({body}); null"));
    }

    pub fn click(&mut self, label: &str) {
        self.run(&format!("button({}).click(); null", json!(label)));
    }

    pub fn text(&mut self) -> String {
        self.run("view().textContent").as_str().unwrap().to_string()
    }
}
