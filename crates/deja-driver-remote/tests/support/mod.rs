//! A small HTTP/1.1 server that plays the remote runner. Also used by the tests of `deja-cli`.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

pub const APP_ID: &str = "com.example.shop";
pub const VERSION: &str = "deja-remote-driver/v1";
/// Only the start of a PNG, which is all that anyone here looks at.
pub const PNG: &[u8] = b"\x89PNG\r\n\x1a\n-mock-screen";

#[derive(Debug, Clone)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: BTreeMap<String, String>,
    pub body: Value,
}

impl Request {
    /// `launchApp` for an action, otherwise the path.
    pub fn name(&self) -> String {
        match self.body["action"]["type"].as_str() {
            Some(action) => action.to_string(),
            None => self.path.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
    pub headers: Vec<(&'static str, String)>,
    /// How long to wait before the answer, and between its head and its body.
    pub delay: Duration,
    pub body_delay: Duration,
}

impl Response {
    pub fn json(status: u16, body: &Value) -> Self {
        Self::bytes("application/json", body.to_string().into_bytes()).with_status(status)
    }

    pub fn bytes(content_type: &'static str, body: Vec<u8>) -> Self {
        Self {
            status: 200,
            content_type,
            body,
            headers: Vec::new(),
            delay: Duration::ZERO,
            body_delay: Duration::ZERO,
        }
    }

    pub fn error(status: u16, code: &str, message: &str) -> Self {
        Self::json(status, &json!({ "code": code, "message": message }))
    }

    pub fn with_status(mut self, status: u16) -> Self {
        self.status = status;
        self
    }
}

type Handler = dyn Fn(&Request) -> Response + Send + Sync;

pub struct MockRunner {
    pub url: String,
    log: Arc<Mutex<Vec<Request>>>,
    task: JoinHandle<()>,
}

impl Drop for MockRunner {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockRunner {
    pub async fn start(handler: impl Fn(&Request) -> Response + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let log = Arc::new(Mutex::new(Vec::new()));
        let handler: Arc<Handler> = Arc::new(handler);
        let requests = Arc::clone(&log);
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (requests, handler) = (Arc::clone(&requests), Arc::clone(&handler));
                tokio::spawn(async move {
                    let _ = serve(stream, &requests, &*handler).await;
                });
            }
        });
        Self { url, log, task }
    }

    /// Everything that was asked, in order.
    pub fn requests(&self) -> Vec<Request> {
        self.log.lock().unwrap().clone()
    }

    pub fn names(&self) -> Vec<String> {
        self.requests().iter().map(Request::name).collect()
    }
}

fn serve<'a>(
    mut stream: TcpStream,
    log: &'a Mutex<Vec<Request>>,
    handler: &'a Handler,
) -> Pin<Box<dyn Future<Output = std::io::Result<()>> + Send + 'a>> {
    Box::pin(async move {
        let mut raw = Vec::new();
        let head_end = loop {
            if let Some(at) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
                break at;
            }
            if stream.read_buf(&mut raw).await? == 0 {
                return Ok(());
            }
        };
        let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
        let mut lines = head.lines();
        let mut start = lines.next().unwrap_or_default().split(' ');
        let method = start.next().unwrap_or_default().to_string();
        let target = start.next().unwrap_or_default();
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let headers: BTreeMap<String, String> = lines
            .filter_map(|line| line.split_once(": "))
            .map(|(name, value)| (name.to_ascii_lowercase(), value.to_string()))
            .collect();
        let length: usize = headers
            .get("content-length")
            .map_or(0, |length| length.parse().unwrap());
        let mut body = raw.split_off(head_end + 4);
        while body.len() < length {
            if stream.read_buf(&mut body).await? == 0 {
                return Ok(());
            }
        }
        let request = Request {
            method,
            path: path.to_string(),
            query: query.to_string(),
            headers,
            body: serde_json::from_slice(&body).unwrap_or(Value::Null),
        };
        log.lock().unwrap().push(request.clone());
        let response = handler(&request);
        tokio::time::sleep(response.delay).await;
        let mut head = format!(
            "HTTP/1.1 {} Mock\r\ncontent-type: {}\r\ncontent-length: {}\r\nconnection: close\r\n",
            response.status,
            response.content_type,
            response.body.len()
        );
        for (name, value) in &response.headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str("\r\n");
        stream.write_all(head.as_bytes()).await?;
        stream.flush().await?;
        tokio::time::sleep(response.body_delay).await;
        stream.write_all(&response.body).await?;
        stream.shutdown().await
    })
}

pub const CAPABILITIES: [&str; 8] = [
    "accessibility_tree",
    "clear_state",
    "clear_keychain",
    "compound_act",
    "server_side_wait",
    "hierarchy_hash_short_circuit",
    "app_crash_reports",
    // From a later version.
    "tap_point",
];

pub fn health() -> Response {
    health_of("ios")
}

pub fn health_of(platform: &str) -> Response {
    Response::json(
        200,
        &json!({ "ok": true, "protocolVersion": VERSION, "platform": platform }),
    )
}

pub fn capabilities(names: &[&str]) -> Response {
    capabilities_of("ios", names)
}

pub fn capabilities_of(platform: &str, names: &[&str]) -> Response {
    Response::json(
        200,
        &json!({
            "protocolVersion": VERSION,
            "platform": platform,
            "capabilities": names,
            "sessionId": "session-1",
        }),
    )
}

/// An app with a login screen: a field, a button, and a greeting after the button was tapped.
#[derive(Default)]
struct App {
    is_running: bool,
    is_focused: bool,
    name: String,
    is_logged_in: bool,
}

impl App {
    fn tree(&self) -> Value {
        let node = |index: usize, kind: &str, id: &str, label: &str, y: f64| {
            json!({
                "index": index, "parentIndex": 0, "depth": 1, "source": "app",
                "elementType": kind, "identifier": id, "label": label, "hittable": true,
                "isOnScreen": true,
                "frame": { "x": 20.0, "y": y, "width": 200.0, "height": 40.0 }
            })
        };
        let mut nodes = vec![json!({
            "index": 0, "depth": 0, "source": "app", "elementType": "Application", "label": "Shop",
            "hittable": true, "isOnScreen": true,
            "frame": { "x": 0.0, "y": 0.0, "width": 390.0, "height": 844.0 }
        })];
        if self.is_logged_in {
            nodes.push(node(
                1,
                "StaticText",
                "greeting",
                &format!("Hello {}", self.name),
                100.0,
            ));
        } else if self.is_running {
            let mut field = node(1, "TextField", "name", "Name", 100.0);
            field["hasFocus"] = json!(self.is_focused);
            field["value"] = json!(self.name);
            nodes.push(field);
            nodes.push(node(2, "Button", "login", "Log in", 200.0));
        }
        json!({
            "appId": APP_ID, "state": "running_foreground",
            "viewport": { "width": 390.0, "height": 844.0 }, "nodes": nodes
        })
    }

    fn act(&mut self, action: &Value) -> bool {
        match action["type"].as_str().unwrap() {
            "launchApp" => {
                *self = Self {
                    is_running: true,
                    ..Self::default()
                };
            }
            "tap" => match action["y"].as_f64().unwrap() {
                y if (100.0..140.0).contains(&y) => self.is_focused = true,
                y if (200.0..240.0).contains(&y) => self.is_logged_in = true,
                _ => {}
            },
            "inputText" if self.is_focused => self.name.push_str(action["text"].as_str().unwrap()),
            "inputText" => return false,
            "stopApp" => self.is_running = false,
            _ => {}
        }
        true
    }

    fn wait(&self, request: &Value) -> Value {
        let tree = self.tree();
        let selector = &request["selector"];
        let is_hit = |node: &&Value| {
            (selector["text"].is_null() || selector["text"] == node["label"])
                && (selector["id"].is_null() || selector["id"] == node["identifier"])
        };
        let node = tree["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .find(is_hit)
            .cloned();
        let matched = node.is_some() != request["notVisible"].as_bool().unwrap();
        json!({ "matched": matched, "elapsedMs": 1, "polls": 1, "node": node, "hierarchy": tree })
    }
}

/// A runner that behaves, for an app that asks for a name and greets it.
pub fn shop(capability_names: &'static [&'static str]) -> impl Fn(&Request) -> Response {
    shop_on("ios", capability_names)
}

pub fn shop_on(
    platform: &'static str,
    capability_names: &'static [&'static str],
) -> impl Fn(&Request) -> Response {
    let app = Mutex::new(App::default());
    move |request| {
        let mut app = app.lock().unwrap();
        match request.path.as_str() {
            "/health" => health_of(platform),
            "/capabilities" => capabilities_of(platform, capability_names),
            "/hierarchy" => Response::json(200, &app.tree()),
            "/screenshot" => Response::bytes("image/png", PNG.to_vec()),
            "/act" => {
                let ok = app.act(&request.body["action"]);
                let mut answer = json!({ "ok": ok, "elapsedMs": 1 });
                if request.body["returnHierarchy"] == json!(true) {
                    answer["hierarchy"] = app.tree();
                }
                Response::json(200, &answer)
            }
            "/waitForSelector" => Response::json(200, &app.wait(&request.body)),
            _ => Response::error(404, "invalid_argument", "no such endpoint"),
        }
    }
}
