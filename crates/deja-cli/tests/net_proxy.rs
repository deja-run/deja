//! `deja net` and `deja checkpoints` through the real binary. Everything stays on loopback.
#![cfg(unix)]

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::Value;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("deja-net-{name}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        Self(path.canonicalize().unwrap())
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A backend that stops listening when it is dropped.
struct Backend {
    origin: String,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Backend {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let thread = std::thread::spawn({
            let (hits, stop) = (Arc::clone(&hits), Arc::clone(&stop));
            move || {
                while !stop.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            stream.set_nonblocking(false).unwrap();
                            answer(stream, hits.fetch_add(1, Ordering::SeqCst) + 1);
                        }
                        Err(_) => std::thread::sleep(Duration::from_millis(2)),
                    }
                }
            }
        });
        Self {
            origin,
            hits,
            stop,
            thread: Some(thread),
        }
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

impl Drop for Backend {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = self.thread.take().unwrap().join();
    }
}

/// `{"password":"body-secret","again":"body-secret body-secret"}`, compressed.
const GZIPPED: &[u8] = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\xff\xab\x56\x2a\x48\x2c\x2e\x2e\xcf\x2f\x4a\x51\xb2\x52\x4a\xca\x4f\xa9\xd4\x2d\x4e\x4d\x2e\x4a\x2d\x51\xd2\x51\x4a\x4c\x4f\xcc\xcc\x43\x15\x55\x40\x56\x51\x0b\x00\x46\xea\x93\x33\x3c\x00\x00\x00";

fn answer(mut stream: TcpStream, hit: usize) {
    let request = read_message(&mut stream);
    let path = request.head.split(' ').nth(1).unwrap_or_default();
    let mut headers = "Content-Type: application/json\r\n".to_string();
    let mut status = "200 OK";
    let body = if path.starts_with("/feed") {
        format!("{{\"page\":{hit}}}").into_bytes()
    } else if path.starts_with("/login") {
        headers += "Set-Cookie: sid=cookie-secret\r\nX-Two: a\r\nX-Two: b\r\n";
        status = "201 Created";
        [b"got ", &request.body[..]].concat()
    } else if let Some(encoding) = path.strip_prefix("/encoded/") {
        // Ignores `Accept-Encoding`. `+` starts another header.
        assert_eq!(request.headers("accept-encoding"), ["identity"]);
        for value in encoding.split('+') {
            headers += &format!("Content-Encoding: {value}\r\n");
        }
        if encoding.eq_ignore_ascii_case("identity") {
            b"plain body-secret".to_vec()
        } else {
            GZIPPED.to_vec()
        }
    } else if path.starts_with("/large") {
        vec![b'x'; 3 * 1024 * 1024]
    } else {
        status = "404 Not Found";
        b"nothing".to_vec()
    };
    if let Some(code) = path.strip_prefix("/bodyless/") {
        let head =
            format!("HTTP/1.1 {code} X\r\nContent-Encoding: gzip\r\nConnection: close\r\n\r\n");
        let _ = stream.write_all(head.as_bytes());
        return;
    }
    let head = format!(
        "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    if !request.head.starts_with("HEAD ") {
        let _ = stream.write_all(&body);
    }
}

#[derive(Debug, PartialEq)]
struct Message {
    head: String,
    body: Vec<u8>,
}

impl Message {
    fn status(&self) -> u16 {
        self.head.split(' ').nth(1).unwrap().parse().unwrap()
    }

    fn headers(&self, name: &str) -> Vec<&str> {
        self.head
            .lines()
            .skip(1)
            .filter_map(|line| line.split_once(": "))
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, value)| value)
            .collect()
    }

    fn diagnostic(&self) -> &str {
        self.headers("x-deja-net")
            .first()
            .copied()
            .unwrap_or_default()
    }
}

/// Reads one request or response that has a `Content-Length` or no body.
fn read_message(stream: &mut TcpStream) -> Message {
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut reader = BufReader::new(stream);
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        if reader.read_line(&mut head).unwrap_or(0) == 0 {
            break;
        }
    }
    let mut message = Message {
        head,
        body: Vec::new(),
    };
    let length = message
        .headers("content-length")
        .first()
        .map_or(0, |length| length.parse().unwrap());
    message.body = vec![0; length];
    if reader.read_exact(&mut message.body).is_err() {
        message.body.clear();
    }
    message
}

struct Proxy {
    child: Child,
    stdout: BufReader<ChildStdout>,
    addr: String,
}

impl Proxy {
    fn start(dir: &Path, args: &[&str]) -> Self {
        let mut child = deja(dir)
            .args(["net", "proxy", "--json"])
            .args(args)
            .env("SHOP_PASSWORD", "body-secret")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        let started: Value = serde_json::from_str(&line).unwrap_or_else(|_| {
            let mut stderr = String::new();
            let _ = child.stderr.take().unwrap().read_to_string(&mut stderr);
            panic!("no proxy: {line}{stderr}")
        });
        let url = started["proxyUrl"].as_str().unwrap();
        let addr = url.strip_prefix("http://").unwrap().to_string();
        assert!(addr.starts_with("127.0.0.1:"), "{addr}");
        Self {
            child,
            stdout,
            addr,
        }
    }

    fn raw(&self, request: &str) -> Message {
        let mut stream = TcpStream::connect(&self.addr).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        read_message(&mut stream)
    }

    fn send(&self, method: &str, url: &str, headers: &str, body: &str) -> Message {
        let length = if body.is_empty() {
            String::new()
        } else {
            format!("Content-Length: {}\r\n", body.len())
        };
        self.raw(&format!(
            "{method} {url} HTTP/1.1\r\nHost: ignored\r\n{headers}{length}Connection: close\r\n\r\n{body}"
        ))
    }

    fn get(&self, url: &str) -> Message {
        self.send("GET", url, "", "")
    }

    /// Stops the proxy like a CI script would, and returns its stats and stderr.
    fn stop(mut self) -> (Value, String) {
        let pid = self.child.id().to_string();
        assert!(
            Command::new("/bin/kill")
                .arg(pid)
                .status()
                .unwrap()
                .success()
        );
        let mut rest = String::new();
        self.stdout.read_to_string(&mut rest).unwrap();
        let mut stderr = String::new();
        self.child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut stderr)
            .unwrap();
        assert_eq!(self.child.wait().unwrap().code(), Some(143), "{stderr}");
        let stopped: Value = serde_json::from_str(&rest).unwrap();
        assert_eq!(stopped["saved"], true, "{stderr}");
        (stopped["stats"].clone(), stderr)
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn deja(dir: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_deja"));
    command.current_dir(dir).env("DEJA_HOME", dir.join("home"));
    command
}

fn run(dir: &Path, args: &[&str]) -> Output {
    deja(dir).args(args).output().unwrap()
}

const LOGIN_HEADERS: &str =
    "Authorization: Bearer header-secret\r\nCookie: sid=cookie-secret\r\nAccept: */*\r\n";

/// The requests that the tests record and then replay.
fn browse(proxy: &Proxy, origin: &str) -> Vec<Message> {
    vec![
        proxy.get(&format!("{origin}/feed")),
        proxy.send(
            "POST",
            &format!("{origin}/login?access_token=url-secret&step=1"),
            LOGIN_HEADERS,
            "user=me",
        ),
        proxy.get(&format!("{origin}/feed")),
        proxy.send("HEAD", &format!("{origin}/feed"), "", ""),
        proxy.get(&format!("{origin}/missing")),
    ]
}

/// A response without the headers that only say how it got here.
fn essence(message: &Message) -> (u16, Vec<String>, Vec<u8>) {
    let mut headers: Vec<String> = message
        .head
        .lines()
        .skip(1)
        .map(str::to_ascii_lowercase)
        .filter(|line| !line.starts_with("x-deja-net:") && !line.starts_with("set-cookie:"))
        .collect();
    headers.sort();
    (message.status(), headers, message.body.clone())
}

#[test]
fn a_recording_replays_identically_after_the_server_is_gone() {
    let dir = TempDir::new("round-trip");
    let backend = Backend::start();
    let origin = backend.origin.clone();

    let proxy = Proxy::start(&dir.0, &["--record", "net/shop.json"]);
    let live = browse(&proxy, &origin);
    assert_eq!(live[0].body, b"{\"page\":1}");
    assert_eq!(live[1].status(), 201);
    assert_eq!(live[1].body, b"got user=me");
    assert_eq!(live[1].headers("set-cookie"), ["sid=cookie-secret"]);
    assert_eq!(live[1].headers("x-two"), ["a", "b"]);
    assert_eq!(live[2].body, b"{\"page\":3}");
    assert_eq!(live[4].status(), 404);
    assert_eq!(backend.hits(), 5);
    let (stats, _) = proxy.stop();
    assert_eq!(stats["recorded"], 5);
    drop(backend);

    let cassette = dir.0.join("net/shop.json");
    let mode = fs::metadata(&cassette).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let text = fs::read_to_string(&cassette).unwrap();
    for secret in ["header-secret", "cookie-secret", "url-secret"] {
        assert!(!text.contains(secret), "{secret} leaked: {text}");
    }

    let proxy = Proxy::start(&dir.0, &["--replay", "net/shop.json"]);
    let replayed = browse(&proxy, &origin);
    for (live, replayed) in live.iter().zip(&replayed) {
        assert_eq!(essence(live), essence(replayed));
        assert_eq!(replayed.diagnostic(), "replay");
        assert!(replayed.headers("set-cookie").is_empty());
    }
    // Another token is the same request, but another body or page is not.
    let login = format!("{origin}/login?access_token=other&step=1");
    assert_eq!(proxy.send("POST", &login, "", "user=me").status(), 201);
    for miss in [
        proxy.send("POST", &login, "", "user=you"),
        proxy.get(&format!("{origin}/feed?page=2")),
        proxy.raw("CONNECT 127.0.0.1:443 HTTP/1.1\r\n\r\n"),
    ] {
        assert_eq!(miss.status(), 502);
        assert_eq!(miss.diagnostic(), "cassette-miss");
    }
    // A request sent to the proxy itself matches by path. Another name for it is refused.
    let own = format!("GET /feed HTTP/1.1\r\nHost: {}\r\n\r\n", proxy.addr);
    assert_eq!(proxy.raw(&own).status(), 200);
    let rebound = proxy.raw("GET /feed HTTP/1.1\r\nHost: evil.example\r\n\r\n");
    assert_eq!(rebound.status(), 400);
    let (stats, stderr) = proxy.stop();
    assert_eq!(
        (&stats["replayed"], &stats["missed"]),
        (&7.into(), &3.into())
    );
    assert!(stderr.contains("/feed?page=2"), "{stderr}");
    assert!(!stderr.contains("access_token=other"), "{stderr}");

    let out = run(&dir.0, &["net", "inspect", "net/shop.json", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    let shown: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(shown["entries"].as_array().unwrap().len(), 5);
    assert_eq!(shown["orderDependent"], true);
    assert_eq!(shown["entries"][1]["responseBytes"], 11);
    let out = run(&dir.0, &["net", "inspect", "net/shop.json"]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("201 POST"), "{text}");
}

#[test]
fn encoded_answers_reach_the_client_but_not_the_cassette() {
    let dir = TempDir::new("encoded");
    let backend = Backend::start();
    let proxy = Proxy::start(&dir.0, &["--record", "a.json"]);
    let encodings = ["gzip", "BR", "identity,zstd", "identity+deflate"];
    for encoding in encodings {
        let url = format!("{}/encoded/{encoding}", backend.origin);
        let live = proxy.send("GET", &url, "Accept-Encoding: gzip\r\n", "");
        assert_eq!((live.status(), &live.body[..]), (200, GZIPPED));
        assert_eq!(live.headers("content-encoding").join("+"), encoding);
    }
    let plain = proxy.get(&format!("{}/encoded/Identity", backend.origin));
    assert_eq!(plain.body, b"plain body-secret");
    // These have no body in which a secret could hide.
    let head = proxy.send("HEAD", &format!("{}/encoded/gzip", backend.origin), "", "");
    assert_eq!(head.headers("content-encoding"), ["gzip"]);
    for status in [204, 304] {
        let bodyless = proxy.get(&format!("{}/bodyless/{status}", backend.origin));
        assert_eq!(bodyless.status(), status);
    }
    let (stats, stderr) = proxy.stop();
    assert_eq!(
        (&stats["recorded"], &stats["unrecorded"], &stats["encoded"]),
        (&4.into(), &4.into(), &4.into())
    );
    assert!(stderr.contains("4 answer(s) had a Content-Encoding"));
    assert!(!stderr.contains("too large"), "{stderr}");
    assert!(!stderr.contains("body-secret"), "{stderr}");

    let text = fs::read_to_string(dir.0.join("a.json")).unwrap();
    let cassette: Value = serde_json::from_str(&text).unwrap();
    let entries = cassette["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 4, "{text}");
    assert!(entries[0].to_string().contains("/encoded/Identity"));
    // `H4sI` is how every gzip body starts in Base64.
    for leaked in ["body-secret", "H4sI"] {
        assert!(!text.contains(leaked), "{leaked}: {text}");
    }
}

#[test]
fn faults_apply_before_the_cassette_and_the_server() {
    let dir = TempDir::new("faults");
    let backend = Backend::start();
    let origin = backend.origin.clone();
    let proxy = Proxy::start(&dir.0, &["--record", "a.json"]);
    proxy.get(&format!("{origin}/feed"));
    proxy.get(&format!("{origin}/missing"));
    proxy.stop();
    assert_eq!(backend.hits(), 2);

    let faults = [
        "--fault",
        "GET:/feed=503",
        "--fault",
        "GET:/miss*=delay:300",
        "--fault",
        "*:/down=offline",
    ];
    let proxy = Proxy::start(&dir.0, &[&["--replay", "a.json"], &faults[..]].concat());
    let origin_header = "Origin: http://shop.example\r\n";
    let fault = proxy.send("GET", &format!("{origin}/feed"), origin_header, "");
    assert_eq!((fault.status(), fault.diagnostic()), (503, "fault"));
    assert_eq!(
        fault.headers("access-control-allow-origin"),
        ["http://shop.example"]
    );
    let started = Instant::now();
    assert_eq!(proxy.get(&format!("{origin}/missing")).body, b"nothing");
    assert!(started.elapsed() >= Duration::from_millis(300));
    assert_eq!(proxy.get(&format!("{origin}/down")).diagnostic(), "offline");
    let (stats, _) = proxy.stop();
    assert_eq!(
        (&stats["faulted"], &stats["replayed"]),
        (&3.into(), &1.into())
    );

    // `--offline` wins over every other rule, and over a server that would answer.
    let proxy = Proxy::start(&dir.0, &["--offline", "--fault", "GET:/feed=200"]);
    let connect = format!(
        "CONNECT {} HTTP/1.1\r\n\r\n",
        origin.strip_prefix("http://").unwrap()
    );
    for answer in [proxy.get(&format!("{origin}/feed")), proxy.raw(&connect)] {
        assert_eq!((answer.status(), answer.diagnostic()), (503, "offline"));
    }
    proxy.stop();
    assert_eq!(backend.hits(), 2, "no fault may reach the server");
}

#[test]
fn unusual_requests_are_handled_or_refused() {
    let dir = TempDir::new("requests");
    let backend = Backend::start();
    let origin = backend.origin.clone();
    let proxy = Proxy::start(&dir.0, &["--record", "a.json"]);

    // Too large to record, but the client still gets all of it.
    let large = proxy.get(&format!("{origin}/large"));
    assert_eq!(large.body.len(), 3 * 1024 * 1024);

    // Two requests on one connection, the first one in chunks and with a known secret.
    let mut stream = TcpStream::connect(&proxy.addr).unwrap();
    let chunked = format!(
        "POST {origin}/login HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nbody-\r\n6;x=y\r\nsecret\r\n0\r\n\r\n"
    );
    stream.write_all(chunked.as_bytes()).unwrap();
    assert_eq!(read_message(&mut stream).body, b"got body-secret");
    let again = format!("GET {origin}/feed HTTP/1.1\r\n\r\n");
    stream.write_all(again.as_bytes()).unwrap();
    assert_eq!(read_message(&mut stream).status(), 200);

    // A tunnel carries bytes both ways.
    let addr = origin.strip_prefix("http://").unwrap();
    let mut tunnel = TcpStream::connect(&proxy.addr).unwrap();
    write!(tunnel, "CONNECT {addr} HTTP/1.1\r\n\r\n").unwrap();
    assert_eq!(read_message(&mut tunnel).status(), 200);
    write!(tunnel, "GET /feed HTTP/1.1\r\n\r\n").unwrap();
    assert_eq!(read_message(&mut tunnel).status(), 200);
    drop(tunnel);

    let long = format!(
        "GET {origin}/ HTTP/1.1\r\nX: {}\r\n\r\n",
        "x".repeat(70_000)
    );
    for (request, status) in [
        ("nonsense\r\n\r\n", 400),
        ("GET /feed HTTP/1.1\r\n\r\n", 400),
        ("GET ftp://127.0.0.1/ HTTP/1.1\r\n\r\n", 400),
        ("GET http://127.0.0.1/ HTTP/1.1\r\nBad Name: x\r\n\r\n", 400),
        (
            "POST http://127.0.0.1/ HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
            400,
        ),
        (
            "POST http://127.0.0.1/ HTTP/1.1\r\nContent-Length: 99999999\r\n\r\n",
            413,
        ),
        (long.as_str(), 431),
        // Cloud credentials live here.
        ("GET http://169.254.169.254/latest HTTP/1.1\r\n\r\n", 502),
        ("GET http://[fe80::1]/ HTTP/1.1\r\n\r\n", 502),
        ("CONNECT 169.254.169.254:80 HTTP/1.1\r\n\r\n", 502),
    ] {
        let started = Instant::now();
        assert_eq!(proxy.raw(request).status(), status, "{request:.60}");
        assert!(started.elapsed() < Duration::from_secs(5), "{request:.60}");
    }

    let (stats, stderr) = proxy.stop();
    assert_eq!(stats["recorded"], 2);
    assert_eq!(
        (&stats["unrecorded"], &stats["tunnelled"]),
        (&1.into(), &1.into())
    );
    assert!(stderr.contains("encrypted connection"), "{stderr}");
    let out = run(&dir.0, &["net", "inspect", "a.json", "--json"]);
    let shown: Value = serde_json::from_slice(&out.stdout).unwrap();
    // `got <redacted-secret>`: the value of `SHOP_PASSWORD` is not in the body.
    assert_eq!(shown["entries"][0]["responseBytes"], 21);
}

#[test]
fn unsafe_paths_and_bad_rules_are_refused_before_anything_runs() {
    let dir = TempDir::new("refused");
    fs::write(dir.0.join("package.json"), "{\"name\":\"shop\"}").unwrap();
    fs::create_dir(dir.0.join("work")).unwrap();
    std::os::unix::fs::symlink(dir.0.join("package.json"), dir.0.join("work/link.json")).unwrap();
    std::os::unix::fs::symlink(&dir.0, dir.0.join("work/up")).unwrap();
    let work = dir.0.join("work");
    fs::copy(dir.0.join("package.json"), work.join("package.json")).unwrap();
    for (args, reason) in [
        (&["--record", "../out.json"][..], "must be inside"),
        (&["--record", "up/out.json"], "must be inside"),
        (&["--record", "link.json"], "link or directory"),
        (&["--record", "package.json"], "not a cassette"),
        (&["--record", "flow.yaml"], ".json"),
        (&["--replay", "gone.json"], "cannot read cassette"),
        (&["--replay", "package.json"], "cannot use cassette"),
        (&["--fault", "GET=503"], "invalid fault rule"),
    ] {
        let out = run(&work, &[&["net", "proxy"], args].concat());
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?} {stderr}");
        assert!(stderr.contains(reason), "{args:?} {stderr}");
    }
    let package = fs::read_to_string(work.join("package.json")).unwrap();
    assert_eq!(package, "{\"name\":\"shop\"}");
}

#[test]
fn the_ca_is_managed_without_showing_its_key() {
    const UDID: &str = "00000000-0000-0000-0000-000000000001";
    let dir = TempDir::new("ca");
    let text = |out: &Output| {
        let all = [&out.stdout[..], &out.stderr].concat();
        String::from_utf8(all).unwrap()
    };
    for args in [&["path"][..], &["info"], &["trust", "--ios-udid", UDID]] {
        let out = run(&dir.0, &[&["net", "ca"], args].concat());
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(text(&out).contains("deja net ca init"), "{}", text(&out));
    }

    let init = |created: bool| {
        let out = run(&dir.0, &["net", "ca", "init", "--json"]);
        assert_eq!(out.status.code(), Some(0), "{}", text(&out));
        let value: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(value["created"], created);
        value
    };
    let ca = init(true);
    let cert = dir.0.join(".deja/ca/ca.pem");
    assert_eq!(init(false)["sha256"], ca["sha256"]);
    assert_eq!(ca["certificate"], cert.to_str().unwrap());
    assert_eq!(ca["spkiSha256"].as_str().unwrap().len(), 44);
    let key = fs::read_to_string(dir.0.join(".deja/ca/ca-key.pem")).unwrap();
    let secret = key.lines().nth(1).unwrap();
    let path = run(&dir.0, &["net", "ca", "path"]);
    assert_eq!(text(&path).trim_end(), cert.to_str().unwrap());

    // The simulator gets the certificate, and nothing else.
    let bin = dir.0.join("bin");
    fs::create_dir(&bin).unwrap();
    let stub = |body: &str| {
        let xcrun = bin.join("xcrun");
        fs::write(&xcrun, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&xcrun, fs::Permissions::from_mode(0o755)).unwrap();
        deja(&dir.0)
            .args(["net", "ca", "trust", "--ios-udid", UDID])
            .env("PATH", &bin)
            .output()
            .unwrap()
    };
    let out = stub(&format!("echo \"$*\" > {}/log", dir.0.display()));
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert_eq!(
        fs::read_to_string(dir.0.join("log")).unwrap(),
        format!("simctl keychain {UDID} add-root-cert {}\n", cert.display())
    );
    let failed = stub("echo 'Unable to lookup in current state: Shutdown' >&2; exit 149");
    assert_eq!(failed.status.code(), Some(1));
    assert!(text(&failed).contains("booted"), "{}", text(&failed));
    let bad = run(&dir.0, &["net", "ca", "trust", "--ios-udid", "booted"]);
    assert_eq!(bad.status.code(), Some(2));

    let info = run(&dir.0, &["net", "ca", "info"]);
    assert!(text(&info).contains(ca["sha256"].as_str().unwrap()));
    let args = ["net", "ca", "trust", "--android-serial", "emulator-5554"];
    let android = run(&dir.0, &args);
    for part in ["debug-overrides", "adb -s emulator-5554 push"] {
        assert!(text(&android).contains(part), "{}", text(&android));
    }
    for out in [&path, &out, &failed, &info, &android] {
        assert!(!text(out).contains(secret));
    }

    // The proxy uses the same CA, and says which one that is.
    let mut child = deja(&dir.0)
        .args(["net", "proxy", "--offline", "--https", "--json"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    stdout.read_line(&mut line).unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    let started: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(started["ca"]["spkiSha256"], ca["spkiSha256"]);
}

#[test]
fn a_network_setup_failure_replaces_a_stale_junit_file() {
    let dir = TempDir::new("junit");
    let config = r#"{"workspaceRoot":".","platform":"web","appId":"http://127.0.0.1:9","adapter":"maestro-web/v1","browser":"chromium","device":"chromium","buildPath":"app.txt","junit":"config.xml"}"#;
    fs::write(dir.0.join("deja.config.json"), config).unwrap();
    fs::write(dir.0.join("app.txt"), "app").unwrap();
    fs::create_dir(dir.0.join("flows")).unwrap();
    fs::write(
        dir.0.join("flows/a.yaml"),
        "appId: http://127.0.0.1:9\n---\n- launchApp\n",
    )
    .unwrap();
    for command in [
        &["run", "checkout"][..],
        &["run", "--all"],
        &["test", "flows"],
    ] {
        for (junit, flag) in [
            ("config.xml", &[][..]),
            ("cli.xml", &["--junit", "cli.xml"]),
        ] {
            fs::write(dir.0.join(junit), "<testsuite failures=\"0\"/>").unwrap();
            let args = [command, &["--replay-net", "gone.json"], flag].concat();
            let out = run(&dir.0, &args);
            let stderr = String::from_utf8(out.stderr).unwrap();
            assert_eq!(out.status.code(), Some(2), "{args:?} {stderr}");
            assert!(stderr.contains("cannot read cassette"), "{args:?} {stderr}");
            let xml = fs::read_to_string(dir.0.join(junit)).unwrap();
            assert!(xml.contains("cannot read cassette"), "{args:?} {xml}");
        }
    }
    // A command would delete its own output first, so a cassette cannot be one.
    fs::write(dir.0.join("tape.json"), "{}").unwrap();
    for flag in ["--record-net", "--replay-net"] {
        let out = run(
            &dir.0,
            &["test", "flows", flag, "tape.json", "--junit", "tape.json"],
        );
        assert_eq!(out.status.code(), Some(2));
        assert_eq!(fs::read_to_string(dir.0.join("tape.json")).unwrap(), "{}");
    }
}

#[test]
fn checkpoints_can_be_listed_and_pruned() {
    let dir = TempDir::new("checkpoints");
    let store = dir.0.join("home/checkpoints");
    let json = |args: &[&str]| -> Value {
        let out = run(&dir.0, &[&["checkpoints"], args, &["--json"]].concat());
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        serde_json::from_slice(&out.stdout).unwrap()
    };
    assert_eq!(json(&["list"])["checkpoints"], serde_json::json!([]));
    assert!(!store.exists(), "listing must not create anything");

    let publish_for = |platform: &str, digit: &str, days: u64| {
        let entry = store.join(digit.repeat(64));
        fs::create_dir_all(entry.join("state")).unwrap();
        fs::write(entry.join("state/db"), vec![0; 1000]).unwrap();
        let manifest = entry.join("manifest.json");
        let text = r#"{"version":1,"status":"ready",PLATFORM"appId":"com.example.shop","screenHash":"x","createdAtMs":1}"#;
        fs::write(&manifest, text.replace("PLATFORM", platform)).unwrap();
        let used = SystemTime::now() - Duration::from_secs(days * 24 * 60 * 60 + 60);
        let file = fs::File::open(&manifest).unwrap();
        file.set_modified(used).unwrap();
    };
    let publish = |digit: &str, days: u64| publish_for(r#""platform":"web","#, digit, days);
    for (digit, days) in [("a", 0), ("b", 2), ("c", 30)] {
        publish(digit, days);
    }
    let listed = json(&["list"]);
    assert_eq!(listed["ttlDays"], 7);
    let entries = listed["checkpoints"].as_array().unwrap();
    let keys: Vec<_> = entries
        .iter()
        .map(|e| &e["key"].as_str().unwrap()[..1])
        .collect();
    assert_eq!(keys, ["a", "b", "c"]);
    assert_eq!(entries[0]["appId"], "com.example.shop");
    assert_eq!(entries[0]["status"], "ready");
    assert_eq!(entries[0]["platform"], "web");

    let removed = |report: Value| report["removed"].as_array().unwrap().len();
    assert_eq!(removed(json(&["prune"])), 1, "the default TTL is 7 days");
    assert_eq!(removed(json(&["prune", "--max-age-days", "1"])), 1);
    let small = deja(&dir.0)
        .args(["checkpoints", "prune", "--json"])
        .env("DEJA_CHECKPOINTS_MAX_BYTES", "10")
        .output()
        .unwrap();
    assert_eq!(removed(serde_json::from_slice(&small.stdout).unwrap()), 1);
    // Checkpoints of 0.5.0 and older do not name their platform, which was always iOS.
    publish_for("", "d", 0);
    publish_for(r#""platform":"android","#, "e", 0);
    publish("f", 0);
    fs::create_dir_all(store.join("0".repeat(64))).unwrap();
    let text = |args: &[&str]| {
        let out = run(&dir.0, &[&["checkpoints"], args].concat());
        String::from_utf8(out.stdout).unwrap()
    };
    let list = text(&["list"]);
    let removed_all = text(&["prune", "--all"]);
    for (digit, status, platform, size) in [
        ("d", "ready", "ios", "1.1 KiB"),
        ("e", "ready", "android", "1.1 KiB"),
        ("f", "ready", "web", "1.1 KiB"),
        ("0", "corrupt", "-", "0 B"),
    ] {
        let words = |text: &str| -> Vec<String> {
            let line = text.lines().find(|line| line.contains(&digit.repeat(12)));
            let words = line.unwrap().split_whitespace();
            words.map(ToString::to_string).collect()
        };
        let key = digit.repeat(12);
        let shown = format!("{key} {status} {platform} {size} used");
        assert!(words(&list).join(" ").starts_with(&shown), "{list}");
        let shown = format!("removed {key} {platform} {size}");
        let line = words(&removed_all).join(" ");
        assert!(line.starts_with(&shown), "{removed_all}");
    }
    assert!(
        removed_all.contains("Removed 4 checkpoint(s)"),
        "{removed_all}"
    );
    assert_eq!(fs::read_dir(&store).unwrap().count(), 0);

    // The URL of a Web app can have a token. Manifests that have all of it are never shown like that.
    let secret_url = "http://ada:s3cr3t@127.0.0.1:4174/s3cr3t?token=s3cr3t#s3cr3t";
    for args in [
        &["list"][..],
        &["list", "--json"],
        &["prune", "--all"],
        &["prune", "--all", "--json"],
    ] {
        publish("a", 0);
        let manifest = store.join("a".repeat(64)).join("manifest.json");
        let edited = fs::read_to_string(&manifest).unwrap();
        fs::write(&manifest, edited.replace("com.example.shop", secret_url)).unwrap();
        let shown = text(args);
        assert!(shown.contains("http://127.0.0.1:4174"), "{shown}");
        assert!(
            !shown.contains("s3cr3t") && !shown.contains("ada"),
            "{shown}"
        );
        text(&["prune", "--all"]);
    }

    let bad = deja(&dir.0)
        .args(["checkpoints", "prune"])
        .env("DEJA_CHECKPOINTS_TTL_DAYS", "soon")
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));
}
