//! `--https`: reading, recording, replaying and breaking encrypted traffic. Everything stays on loopback.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use deja_cli::net_ca::CertAuthority;
use deja_cli::net_proxy::{
    NetFault, NetLog, NetMode, NetProxy, NetProxyOptions, load_cassette, save_cassette,
};
use deja_cli::output::RedactionContext;
use deja_core::{NetworkCassette, NetworkEventMode as Mode};
use reqwest::{Certificate, Client, Method, Proxy, Response};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::{TlsAcceptor, TlsConnector, client::TlsStream};

struct Lab {
    root: PathBuf,
    /// Signs for the proxy.
    ca: Arc<CertAuthority>,
    /// Signs for the backend, so that nothing works only because both sides share a CA.
    server_ca: Arc<CertAuthority>,
    port: u16,
    hits: Arc<AtomicUsize>,
    backend: JoinHandle<()>,
}

impl Drop for Lab {
    fn drop(&mut self) {
        self.backend.abort();
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl Lab {
    async fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("deja-https-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let ca = |name: &str| {
            let (ca, created) = CertAuthority::load_or_create(&root.join(name)).unwrap();
            assert!(created);
            Arc::new(ca)
        };
        let (ca, server_ca) = (ca("ca"), ca("server-ca"));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let acceptor = TlsAcceptor::from(server_ca.server_config("127.0.0.1").unwrap());
        let backend = tokio::spawn({
            let hits = Arc::clone(&hits);
            async move {
                loop {
                    let (stream, _) = listener.accept().await.unwrap();
                    let (acceptor, hits) = (acceptor.clone(), Arc::clone(&hits));
                    tokio::spawn(async move {
                        if let Ok(stream) = acceptor.accept(stream).await {
                            hits.fetch_add(1, Ordering::SeqCst);
                            answer(stream).await;
                        }
                    });
                }
            }
        });
        Self {
            root,
            ca,
            server_ca,
            port,
            hits,
            backend,
        }
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    fn url(&self, path: &str) -> String {
        format!("https://127.0.0.1:{}{path}", self.port)
    }

    fn options(&self, mode: NetMode, faults: &[&str]) -> NetProxyOptions {
        NetProxyOptions {
            mode,
            faults: faults
                .iter()
                .map(|raw| NetFault::parse(raw).unwrap())
                .collect(),
            port: 0,
            redaction: RedactionContext::new(
                &self.root,
                None,
                &["fixture-pass".to_string()],
                &Default::default(),
            ),
            ca: Some(Arc::clone(&self.ca)),
            server_roots: vec![self.server_ca.cert_der().clone()],
            log: None,
        }
    }

    async fn proxy(&self, mode: NetMode, faults: &[&str]) -> NetProxy {
        NetProxy::start(self.options(mode, faults)).await.unwrap()
    }

    /// Opens a tunnel, and ends it with TLS.
    async fn tunnel(&self, proxy: &NetProxy) -> BufReader<TlsStream<BufReader<TcpStream>>> {
        let tunnel = connect(proxy, &format!("127.0.0.1:{}", self.port)).await;
        let mut roots = RootCertStore::empty();
        roots.add(self.ca.cert_der().clone()).unwrap();
        let config = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let name = ServerName::try_from("127.0.0.1").unwrap();
        let stream = TlsConnector::from(Arc::new(config))
            .connect(name, tunnel)
            .await
            .unwrap();
        BufReader::new(stream)
    }
}

async fn connect(proxy: &NetProxy, target: &str) -> BufReader<TcpStream> {
    let stream = TcpStream::connect(("127.0.0.1", proxy.port())).await;
    let mut stream = BufReader::new(stream.unwrap());
    let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let head = read_head(&mut stream).await;
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
    stream
}

async fn read_head(stream: &mut (impl AsyncBufReadExt + Unpin)) -> String {
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        if stream.read_line(&mut head).await.unwrap_or(0) == 0 {
            break;
        }
    }
    head
}

async fn answer(stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin) {
    let mut stream = BufReader::new(stream);
    let head = read_head(&mut stream).await;
    let path = head.split(' ').nth(1).unwrap_or_default().to_string();
    if path == "/ws" {
        assert!(
            head.to_ascii_lowercase().contains("upgrade: websocket"),
            "{head}"
        );
        let answer = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: x\r\n\r\n";
        stream.write_all(answer.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        let mut message = [0; 4];
        stream.read_exact(&mut message).await.unwrap();
        message.reverse();
        stream.write_all(&message).await.unwrap();
        let _ = stream.shutdown().await;
        return;
    }
    let (status, headers, body) = if path.starts_with("/api/v1/checkout") {
        let headers = "Set-Cookie: sid=cookie-secret\r\nX-Session-Token: header-secret\r\n";
        ("201 Created", headers, r#"{"echo":"fixture-pass"}"#)
    } else {
        ("200 OK", "", r#"{"ok":true}"#)
    };
    // Without a length, only a clean end of the connection says that the answer is complete.
    let length = if path == "/endless" {
        String::new()
    } else {
        format!("Content-Length: {}\r\n", body.len())
    };
    let answer = format!("HTTP/1.1 {status}\r\n{headers}{length}Connection: close\r\n\r\n{body}");
    let _ = stream.write_all(answer.as_bytes()).await;
    let _ = stream.shutdown().await;
}

fn client(proxy: &NetProxy, trusted: &CertificateDer<'static>) -> Client {
    Client::builder()
        .proxy(Proxy::all(proxy.url()).unwrap())
        .tls_certs_only([Certificate::from_der(trusted).unwrap()])
        .timeout(Duration::from_secs(20))
        .build()
        .unwrap()
}

fn diagnostic(response: &Response) -> &str {
    response
        .headers()
        .get("x-deja-net")
        .map_or("", |value| value.to_str().unwrap())
}

async fn checkout(client: &Client, lab: &Lab) -> Response {
    client
        .request(
            Method::POST,
            lab.url("/api/v1/checkout?access_token=url-secret&step=1"),
        )
        .header("Authorization", "Bearer auth-secret")
        .header("Cookie", "sid=cookie-secret")
        .body("password=fixture-pass")
        .send()
        .await
        .unwrap()
}

#[tokio::test]
async fn https_is_recorded_without_secrets_and_replayed_without_a_server() {
    let lab = Lab::new("round-trip").await;
    let proxy = lab.proxy(NetMode::Record, &[]).await;
    let app = client(&proxy, lab.ca.cert_der());
    let health = app.get(lab.url("/api/v1/health")).send().await.unwrap();
    assert_eq!(health.text().await.unwrap(), r#"{"ok":true}"#);
    let live = checkout(&app, &lab).await;
    assert_eq!(live.status(), 201);
    assert_eq!(live.headers()["set-cookie"], "sid=cookie-secret");
    assert_eq!(live.text().await.unwrap(), r#"{"echo":"fixture-pass"}"#);
    drop(app);
    let outcome = proxy.stop().await;
    let stats = outcome.stats;
    assert_eq!((stats.requests, stats.recorded), (2, 2), "{stats:?}");
    assert_eq!((stats.tunnelled, stats.tls_failed), (0, 0), "{stats:?}");

    let path = lab.root.join("shop.json");
    save_cassette(&lab.root, &path, &outcome.cassette.unwrap(), None).unwrap();
    let (cassette, text) = load_cassette(&path).unwrap();
    assert_eq!(
        cassette.entries[1].url,
        lab.url("/api/v1/checkout?access_token=REDACTED&step=1")
    );
    for secret in [
        "auth-secret",
        "cookie-secret",
        "url-secret",
        "header-secret",
        "fixture-pass",
        "PRIVATE KEY",
    ] {
        assert!(!text.contains(secret), "{secret} in {text}");
    }
    let body = String::from_utf8(cassette.entries[1].response_body().unwrap()).unwrap();
    assert!(!body.contains("fixture-pass"), "{body}");
    assert!(text.contains(r#""name": "authorization""#), "{text}");

    // Gone, so only the cassette can answer. Another token is still the same request.
    lab.backend.abort();
    let hits = lab.hits();
    let faults = ["POST:/api/v1/checkout=503"];
    for faults in [&[][..], &faults] {
        let proxy = lab.proxy(NetMode::Replay(cassette.clone()), faults).await;
        let app = client(&proxy, lab.ca.cert_der());
        let health = app.get(lab.url("/api/v1/health")).send().await.unwrap();
        assert_eq!(diagnostic(&health), "replay");
        assert_eq!(health.text().await.unwrap(), r#"{"ok":true}"#);
        let bought = checkout(&app, &lab).await;
        if faults.is_empty() {
            assert_eq!(
                (bought.status().as_u16(), diagnostic(&bought)),
                (201, "replay")
            );
            assert!(!bought.headers().contains_key("set-cookie"));
        } else {
            assert_eq!(
                (bought.status().as_u16(), diagnostic(&bought)),
                (503, "fault")
            );
        }
        let missing = app.get(lab.url("/other")).send().await.unwrap();
        assert_eq!(diagnostic(&missing), "cassette-miss");
        let outcome = proxy.stop().await;
        assert_eq!(outcome.misses, [format!("GET {}", lab.url("/other"))]);
    }
    assert_eq!(lab.hits(), hits);
}

#[tokio::test]
async fn requests_are_logged_for_traces_with_their_time_and_without_secrets() {
    let lab = Lab::new("log").await;
    let started = Instant::now();
    let mut cassette = None;
    let fault = ["GET:/broken=503"];
    for (mode, expected) in [
        (NetMode::Passthrough, Mode::Passthrough),
        (NetMode::Record, Mode::Record),
        (
            NetMode::Replay(NetworkCassette::new(String::new(), Vec::new())),
            Mode::Replay,
        ),
    ] {
        let mode = match (mode, cassette.take()) {
            (NetMode::Replay(_), Some(recorded)) => NetMode::Replay(recorded),
            (mode, _) => mode,
        };
        let log = Arc::new(NetLog::new(
            false,
            lab.options(NetMode::Passthrough, &[]).redaction,
        ));
        let mut options = lab.options(mode, &fault);
        options.log = Some(Arc::clone(&log));
        let proxy = NetProxy::start(options).await.unwrap();
        let app = client(&proxy, lab.ca.cert_der());
        checkout(&app, &lab).await.text().await.unwrap();
        let broken = app.get(lab.url("/broken")).send().await.unwrap();
        broken.text().await.unwrap();
        drop(app);
        let outcome = proxy.stop().await;

        let redaction = RedactionContext::new(
            &lab.root,
            None,
            &["checkout".to_string()],
            &Default::default(),
        );
        let network = log.since(started, &redaction);
        let seen: Vec<_> = network
            .events
            .iter()
            .map(|event| (event.seq, event.method.as_str(), event.status, event.mode))
            .collect();
        assert_eq!(
            seen,
            [
                (1, "POST", Some(201), expected),
                (2, "GET", Some(503), Mode::Fault)
            ]
        );
        let json = serde_json::to_string(&network).unwrap();
        // What the trace knows is redacted too.
        for secret in ["url-secret", "auth-secret", "fixture-pass", "checkout"] {
            assert!(!json.contains(secret), "{secret} in {json}");
        }
        assert!(json.contains("access_token=REDACTED&step=1"), "{json}");
        let [first, second] = &network.events[..] else {
            unreachable!()
        };
        assert!(second.started_at_ms >= first.started_at_ms + first.duration_ms.saturating_sub(1));
        assert!(log.since(Instant::now(), &redaction).events.is_empty());

        if expected == Mode::Record {
            let recorded = outcome.cassette.unwrap();
            assert!(recorded.entries[0].started_at_ms.is_some());
            cassette = Some(recorded);
        }
    }
}

#[tokio::test]
async fn faults_break_single_paths_and_servers_of_https() {
    let lab = Lab::new("faults").await;
    let here = format!("GET:{}=418", lab.url("/api/v1/health"));
    let elsewhere = format!("*:https://127.0.0.1:{}/*=offline", lab.port ^ 1);
    let cases: [(&[&str], u16, u16); 5] = [
        (&["*:/api/v1/checkout=503"], 200, 503),
        (&["GET:/api/v1/checkout=503"], 200, 201),
        (&[&here], 418, 201),
        (&[&elsewhere, "POST:*=500"], 200, 500),
        (&["*=offline"], 503, 503),
    ];
    for (faults, health, bought) in cases {
        let proxy = lab.proxy(NetMode::Passthrough, faults).await;
        let app = client(&proxy, lab.ca.cert_der());
        let got = app.get(lab.url("/api/v1/health")).send().await.unwrap();
        assert_eq!(got.status().as_u16(), health, "{faults:?}");
        let got = checkout(&app, &lab).await;
        assert_eq!(got.status().as_u16(), bought, "{faults:?}");
        proxy.stop().await;
    }
}

#[tokio::test]
async fn without_a_ca_a_tunnel_stays_closed() {
    let lab = Lab::new("opaque").await;
    let start = |mode, faults: &[&str]| {
        let mut options = lab.options(mode, faults);
        options.ca = None;
        NetProxy::start(options)
    };
    let proxy = start(NetMode::Record, &["GET:/api/v1/health=503"])
        .await
        .unwrap();
    // The app sees the certificate of the server, not one of the proxy.
    let health = lab.url("/api/v1/health");
    let blind = client(&proxy, lab.ca.cert_der());
    assert!(blind.get(&health).send().await.is_err());
    let app = client(&proxy, lab.server_ca.cert_der());
    assert_eq!(app.get(&health).send().await.unwrap().status(), 200);
    drop((app, blind));
    let outcome = proxy.stop().await;
    assert_eq!((outcome.stats.tunnelled, outcome.stats.recorded), (2, 0));
    let empty = outcome.cassette.unwrap();
    assert!(empty.entries.is_empty());

    // A rule for the whole server needs no look inside.
    let rule = format!("*:https://127.0.0.1:{}/*=offline", lab.port);
    for (mode, rule) in [
        (NetMode::Replay(empty), "GET:/x=503"),
        (NetMode::Passthrough, rule.as_str()),
    ] {
        let proxy = start(mode, &[rule]).await.unwrap();
        let app = client(&proxy, lab.server_ca.cert_der());
        assert!(app.get(&health).send().await.is_err());
        let stats = proxy.stop().await.stats;
        assert_eq!((stats.tunnelled, stats.missed + stats.faulted), (0, 1));
    }
}

#[tokio::test]
async fn missing_trust_is_reported_on_both_sides() {
    let lab = Lab::new("trust").await;
    // The app does not trust the proxy.
    let proxy = lab.proxy(NetMode::Record, &[]).await;
    let app = client(&proxy, lab.server_ca.cert_der());
    assert!(app.get(lab.url("/")).send().await.is_err());
    let outcome = proxy.stop().await;
    assert_eq!((outcome.stats.requests, outcome.stats.tls_failed), (1, 1));
    assert_eq!(outcome.untrusted_hosts, ["127.0.0.1"]);

    // The proxy does not trust the server, and never hides that from the app.
    let mut options = lab.options(NetMode::Record, &[]);
    options.server_roots.clear();
    let proxy = NetProxy::start(options).await.unwrap();
    let app = client(&proxy, lab.ca.cert_der());
    let refused = app.get(lab.url("/")).send().await.unwrap();
    assert_eq!(
        (refused.status().as_u16(), diagnostic(&refused)),
        (502, "upstream-error")
    );
    assert!(refused.text().await.unwrap().contains("does not trust"));
    // Cloud credentials stay out of reach.
    let metadata = app.get("https://169.254.169.254/").send().await.unwrap();
    assert!(metadata.text().await.unwrap().contains("not allowed"));
    assert_eq!(proxy.stop().await.stats.upstream_errors, 2);
    assert_eq!(lab.hits(), 0);
}

#[tokio::test]
async fn requests_in_a_tunnel_cannot_leave_their_server() {
    let lab = Lab::new("confined").await;
    let proxy = lab.proxy(NetMode::Passthrough, &[]).await;
    let host = format!("127.0.0.1:{}", lab.port);
    for (target, host, status) in [
        ("/api/v1/health", host.as_str(), 200),
        ("//other.example.com/", &host, 200),
        ("/", "other.example.com", 400),
        ("/", "127.0.0.1", 400),
        ("https://other.example.com/", &host, 400),
        ("*", &host, 400),
    ] {
        let mut tunnel = lab.tunnel(&proxy).await;
        let request = format!("GET {target} HTTP/1.1\r\nHost: {host}\r\n\r\n");
        tunnel.write_all(request.as_bytes()).await.unwrap();
        let head = read_head(&mut tunnel).await;
        assert!(
            head.starts_with(&format!("HTTP/1.1 {status} ")),
            "{target} {host} {head}"
        );
    }
    let mut tunnel = lab.tunnel(&proxy).await;
    tunnel
        .write_all(b"CONNECT other.example.com:443 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    assert!(read_head(&mut tunnel).await.starts_with("HTTP/1.1 400 "));
    drop(tunnel);

    // An answer without a length arrives in full, with a proper end.
    let mut tunnel = lab.tunnel(&proxy).await;
    let request = format!("GET /endless HTTP/1.1\r\nHost: {host}\r\n\r\n");
    tunnel.write_all(request.as_bytes()).await.unwrap();
    let mut answer = String::new();
    tunnel.read_to_string(&mut answer).await.unwrap();
    assert!(answer.ends_with(r#"{"ok":true}"#), "{answer}");
    proxy.stop().await;
}

#[tokio::test]
async fn websockets_pass_in_both_kinds_of_tunnels() {
    let lab = Lab::new("websocket").await;
    let handshake = format!(
        "GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: x\r\n\r\n",
        lab.port
    );
    let proxy = lab.proxy(NetMode::Record, &[]).await;
    let mut tunnel = lab.tunnel(&proxy).await;
    tunnel.write_all(handshake.as_bytes()).await.unwrap();
    let head = read_head(&mut tunnel).await.to_ascii_lowercase();
    assert!(head.starts_with("http/1.1 101 "), "{head}");
    assert!(head.contains("upgrade: websocket"), "{head}");
    assert!(head.contains("sec-websocket-accept: x"), "{head}");
    tunnel.write_all(b"ping").await.unwrap();
    let mut message = [0; 4];
    tunnel.read_exact(&mut message).await.unwrap();
    assert_eq!(&message, b"gnip");
    drop(tunnel);

    // `ws://` is not encrypted, but browsers use a tunnel for it too.
    let plain = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = plain.local_addr().unwrap().to_string();
    let server = tokio::spawn(async move { answer(plain.accept().await.unwrap().0).await });
    let mut tunnel = connect(&proxy, &target).await;
    tunnel.write_all(handshake.as_bytes()).await.unwrap();
    assert!(read_head(&mut tunnel).await.starts_with("HTTP/1.1 101 "));
    tunnel.write_all(b"ping").await.unwrap();
    tunnel.read_exact(&mut message).await.unwrap();
    assert_eq!(&message, b"gnip");
    drop(tunnel);
    server.await.unwrap();

    let stats = proxy.stop().await.stats;
    assert_eq!((stats.requests, stats.tunnelled), (2, 1), "{stats:?}");
    assert_eq!((stats.recorded, stats.unrecorded), (0, 1), "{stats:?}");
}

#[test]
fn rules_for_one_server_are_checked() {
    for (raw, shown) in [
        ("*:/a=503", "*:/a=503"),
        (
            "post:https://api.example.com/a?b=c=offline",
            "[https://api.example.com/] POST:/a?b=c=offline",
        ),
        (
            "GET:http://localhost:8080/*=delay:5",
            "[http://localhost:8080/] GET:*=delay:5",
        ),
        ("GET:/go?to=https://x/=503", "GET:/go?to=https://x/=503"),
    ] {
        assert_eq!(NetFault::parse(raw).unwrap().to_string(), shown);
    }
    for raw in [
        "GET:https://api.example.com=503",
        "GET:https://*.example.com/a=503",
        "GET:https://user@example.com/a=503",
        "GET:https:///a=503",
        "GET:ftp://example.com/a=503",
        "GET:https://example.com/a",
    ] {
        let err = NetFault::parse(raw).unwrap_err();
        assert!(err.contains("invalid fault rule"), "{raw} {err}");
    }
}

/// `DEJA_ANDROID_TEST_SERIAL=emulator-5554 cargo test --locked --offline -p deja-cli --test net_https -- --ignored --nocapture`
#[tokio::test]
#[ignore = "needs an Android device"]
async fn an_android_device_reaches_the_proxy_and_gets_its_setting_back() {
    use deja_cli::android_proxy::{AdbDevice, AndroidProxy, AttachError};
    use deja_cli::driver_factory::{DriverContext, DriverFactory, ProxyWiring, RealDriverFactory};
    use tokio_util::sync::CancellationToken;

    let serial = std::env::var("DEJA_ANDROID_TEST_SERIAL").expect("DEJA_ANDROID_TEST_SERIAL");
    let env: std::collections::BTreeMap<String, String> = std::env::vars().collect();
    let cancel = CancellationToken::new();
    let adb = deja_driver_android::Adb::discover(env.clone()).unwrap();
    let shell = async |command: &str| {
        let out = adb.shell(&serial, &[command], &cancel).await.unwrap();
        out.trim().to_string()
    };
    let lab = Lab::new("android").await;
    let proxy = lab
        .proxy(NetMode::Passthrough, &["GET:/api/v1/checkout=418"])
        .await;
    let wiring = ProxyWiring {
        platform: "android".to_string(),
        device: serial.clone(),
        env,
        port: proxy.port(),
        system_proxy: true,
        trusted_ca: None,
    };
    let apk = lab.root.join("agent.apk");
    fs::write(&apk, deja_driver_android::embed::PREBUILT_AGENT_APK).unwrap();
    let ctx = DriverContext {
        platform: "android".to_string(),
        device: serial.clone(),
        app_id: "dev.deja.agent".to_string(),
        build_path: apk,
        installed_app: false,
        expected_build_fingerprint: None,
        workspace_root: lab.root.clone(),
        disable_animations: false,
        crash_report_grace_ms: 0,
        crash_report_dir: None,
        deja_home: None,
        headless: None,
        screen_size: None,
        timeout_ms: 60_000,
        env: wiring.env.clone(),
        staged_build: None,
        resolved_runtime: None,
        remote: None,
    };
    const SETTING: &str = "settings get global http_proxy";
    let before = shell(SETTING).await;

    // A mapping of another program stays, and nothing else is changed.
    let device = AdbDevice {
        adb: adb.path().to_path_buf(),
        env: wiring.env.clone(),
        serial: serial.clone(),
    };
    let other = AndroidProxy::attach(device.clone(), proxy.port(), false).unwrap();
    let taken = AndroidProxy::attach(device, proxy.port(), true).unwrap_err();
    assert!(matches!(taken, AttachError::PortInUse(_)), "{taken}");
    assert_eq!(shell(SETTING).await, before);
    let connect = format!("nc -w 2 127.0.0.1 {} </dev/null && echo open", proxy.port());
    assert_eq!(shell(&connect).await, "open");
    drop(other);
    for previous in [None, Some("127.0.0.1:9")] {
        match previous {
            Some(previous) => shell(&format!("settings put global http_proxy {previous}")).await,
            None => shell("settings delete global http_proxy").await,
        };
        let guard = RealDriverFactory.attach_proxy(&wiring, &cancel).await;
        let mut guard = guard.unwrap().unwrap();
        let address = format!("127.0.0.1:{}", proxy.port());
        assert_eq!(shell(SETTING).await, address);
        // The run has the device for itself, but its own driver works.
        let other = RealDriverFactory.attach_proxy(&wiring, &cancel).await;
        let busy = other.err().expect("the device is in use").to_string();
        assert!(busy.contains("is in use by another"), "{busy}");
        let driver = RealDriverFactory.create(&ctx, &cancel).await.unwrap();
        driver.ensure_session(&cancel).await.unwrap();
        drop(driver);
        // `nc` ends with its input.
        let request = format!(
            "(printf 'GET http://shop.invalid/api/v1/checkout HTTP/1.0\\r\\n\\r\\n'; sleep 1) | nc -w 5 127.0.0.1 {}",
            proxy.port()
        );
        let answer = shell(&request).await;
        assert!(answer.starts_with("HTTP/1.1 418"), "{answer}");
        guard.detach().unwrap();
        let after = shell(SETTING).await;
        // A slow device keeps `:0`, which is no proxy either.
        let is_restored = match previous {
            Some(previous) => after == previous,
            None => matches!(after.as_str(), "null" | ":0"),
        };
        assert!(is_restored, "{previous:?} {after}");
        assert_eq!(
            shell("settings get global deja_http_proxy_backup").await,
            "null"
        );
        // What apps get follows the setting a moment later.
        let expected = previous.map_or("", |_| "127.0.0.1");
        let mut host = String::new();
        for _ in 0..100 {
            host = shell("settings get global global_http_proxy_host").await;
            host = host.replace("null", "");
            if host == expected {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(host, expected);
    }
    shell("settings put global http_proxy :0").await;
    if before == "null" {
        tokio::time::sleep(Duration::from_secs(2)).await;
        shell("settings delete global http_proxy").await;
    } else {
        shell(&format!("settings put global http_proxy {before}")).await;
    }
    assert_eq!(proxy.stop().await.stats.faulted, 2);
}
