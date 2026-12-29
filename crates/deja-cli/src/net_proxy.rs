//! Loopback HTTP proxy that records, replays, and breaks an app's network traffic.
//!
//! It only listens on `127.0.0.1`. Plain HTTP requests, and `https` URLs that a client sends in
//! absolute form, can be recorded, replayed and faulted. A `CONNECT` tunnel carries encrypted traffic
//! that the proxy cannot read, so a recording passes it on without storing it, and a replay refuses it.
//!
//! With a [`CertAuthority`], the proxy ends the encryption of such a tunnel itself, with a certificate
//! that only clients accept that trust this CA. The requests inside are then handled like all others.
//! The connection to the server is a new one, and its certificate is checked as usual.
//!
//! A replay never opens a connection to a server: what is not in the cassette gets a `502`.

use std::collections::{BTreeSet, VecDeque};
use std::fmt;
use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use deja_core::network::{is_token, path_and_query};
use deja_core::{
    CassetteEntry, CassetteRedactor, CassetteRequest, Exchange, FaultAction, FaultRule,
    MAX_CASSETTE_BODY_BYTES, MAX_CASSETTE_ENTRIES, NetworkCassette, NetworkEvent, NetworkEventMode,
    NetworkTimeline, match_cassette_entry,
};
use deja_store::now_iso8601;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::{Client, Method, StatusCode, Url};
use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::pki_types::CertificateDer;
use tokio_util::sync::CancellationToken;

use crate::fs_safe::{
    FileIdentity, ensure_confined_parent_dir, read_to_string_nofollow_bounded,
    write_atomic_nofollow_excl_with_mode, write_new_confined_with_mode,
};
use crate::net_ca::CertAuthority;
use crate::output::RedactionContext;
use crate::trace::shorten;

/// Tells flows and apps the address of the proxy.
pub const NET_PROXY_ENV: &str = "DEJA_NET_PROXY";
/// The same address, under the name that says what it is.
pub const NET_PROXY_URL_ENV: &str = "DEJA_NET_PROXY_URL";
/// Tells the browser driver which CA to trust, as the base64 SHA-256 of its public key.
pub const NET_CA_SPKI_ENV: &str = "DEJA_NET_CA_SPKI";
/// Response header that says what the proxy did when an answer is not simply the server's.
pub const DIAGNOSTIC_HEADER: &str = "X-Deja-Net";

const MAX_HEAD_BYTES: usize = 64 * 1024;
const MAX_REQUEST_BODY_BYTES: usize = deja_flow::MAX_HTTP_REQUEST_BODY_BYTES;
/// All response bodies of one recording together.
const MAX_RECORDED_BYTES: usize = 64 * 1024 * 1024;
/// Base64 of [`MAX_RECORDED_BYTES`], with room for the headers.
const MAX_CASSETTE_FILE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_CONNECTIONS: usize = 512;
/// How many missed requests, and how many hosts, are remembered for the report.
const MAX_LISTED_MISSES: usize = 10;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(30);
/// For the client's part of the TLS handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long open requests may take to finish when the proxy stops.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

/// How many requests a [`NetLog`] remembers. The oldest go first.
const MAX_LOGGED_REQUESTS: usize = 10_000;
/// How many requests go into the timeline of one trace.
const MAX_TIMELINE_EVENTS: usize = 2_000;
/// A longer URL is not kept at all: a part of it could hold a part of a secret, which nobody would recognize.
const MAX_LOGGED_URL_BYTES: usize = 8 * 1024;
const LONG_URL: &str = "[URL left out: too long]";
/// Of a redacted URL in a timeline.
const MAX_TIMELINE_URL_CHARS: usize = 2_048;

/// Headers that belong to one connection and are never passed on.
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// The first byte of every TLS connection.
const TLS_HANDSHAKE_RECORD: u8 = 0x16;
const ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";

/// A fault rule that can be limited to one server: `POST:https://api.example.com/checkout=503`.
/// Without a server it is a plain [`FaultRule`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetFault {
    /// Scheme, host and port, without a path.
    server: Option<Url>,
    rule: FaultRule,
}

impl NetFault {
    /// The rule behind `--offline`.
    #[must_use]
    pub fn offline() -> Self {
        FaultRule::offline().into()
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        let parse = |rule: &str| FaultRule::parse(rule).map_err(|err| err.to_string());
        // A path always starts with `/` or `*`, so a scheme there cannot mean anything else.
        let target = raw.split_once(':').and_then(|(method, target)| {
            let (scheme, rest) = target.split_once("://")?;
            matches!(scheme, "http" | "https").then_some((method, scheme, rest))
        });
        let Some((method, scheme, rest)) = target else {
            return parse(raw).map(Into::into);
        };
        let invalid =
            || format!("invalid fault rule {raw:?}: use METHOD:https://HOST/PATH_GLOB=ACTION");
        let (host, path) = rest.split_at(rest.find('/').ok_or_else(invalid)?);
        let server = Url::parse(&format!("{scheme}://{host}/"))
            .ok()
            .filter(|url| {
                let has_glob = url.host_str().is_none_or(|host| host.contains('*'));
                !has_glob && !host.contains(['@', '?', '#', '\\'])
            })
            .ok_or_else(invalid)?;
        // `/*` is everything on that server. As `*`, it also covers tunnels.
        let path = match path.strip_prefix("/*=") {
            Some(action) => format!("*={action}"),
            None => path.to_string(),
        };
        Ok(Self {
            server: Some(server),
            rule: parse(&format!("{method}:{path}"))?,
        })
    }

    fn is_for(&self, url: Option<&Url>) -> bool {
        self.server
            .as_ref()
            .is_none_or(|server| url.is_some_and(|url| url.origin() == server.origin()))
    }

    fn matches(&self, method: &str, url: Option<&Url>, path_and_query: &str) -> bool {
        self.is_for(url) && self.rule.matches(method, path_and_query)
    }

    /// Whether the rule applies to a tunnel to `server`, whose requests nobody can see.
    fn matches_tunnel(&self, server: Option<&Url>) -> bool {
        self.is_for(server) && self.rule.matches_everything()
    }
}

impl From<FaultRule> for NetFault {
    fn from(rule: FaultRule) -> Self {
        Self { server: None, rule }
    }
}

impl fmt::Display for NetFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(server) = &self.server {
            write!(f, "[{server}] ")?;
        }
        self.rule.fmt(f)
    }
}

/// The latest requests of a proxy: when each arrived and what became of it. The URLs in here are not redacted yet, since a run
/// can know more secrets than the proxy; [`NetLog::since`] does that.
pub struct NetLog {
    /// Whether several devices use the proxy at the same time.
    shared: bool,
    /// What the proxy hides, besides what the run hides.
    redaction: RedactionContext,
    requests: Mutex<LoggedRequests>,
}

#[derive(Default)]
struct LoggedRequests {
    /// Of the first one in `list`.
    first_id: u64,
    list: VecDeque<LoggedRequest>,
}

#[derive(Clone)]
struct LoggedRequest {
    started: Instant,
    /// `None` while the request is open.
    ended: Option<Instant>,
    method: String,
    /// As it was requested. `None` if it was too long.
    url: Option<String>,
    status: Option<u16>,
    mode: NetworkEventMode,
}

impl fmt::Debug for NetLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetLog").finish_non_exhaustive()
    }
}

impl NetLog {
    #[must_use]
    pub fn new(shared: bool, redaction: RedactionContext) -> Self {
        Self {
            shared,
            redaction,
            requests: Mutex::default(),
        }
    }

    fn requests(&self) -> MutexGuard<'_, LoggedRequests> {
        self.requests
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// `url` is not redacted yet. The request counts as open until the result is dropped.
    fn begin(
        self: &Arc<Self>,
        started: Instant,
        method: &str,
        url: &str,
        mode: NetworkEventMode,
    ) -> OpenRequest {
        let mut requests = self.requests();
        if requests.list.len() == MAX_LOGGED_REQUESTS {
            requests.list.pop_front();
            requests.first_id += 1;
        }
        let id = requests.first_id + requests.list.len() as u64;
        requests.list.push_back(LoggedRequest {
            started,
            ended: None,
            method: method.to_string(),
            url: (url.len() <= MAX_LOGGED_URL_BYTES).then(|| url.to_string()),
            status: None,
            mode,
        });
        OpenRequest {
            log: Arc::clone(self),
            id,
        }
    }

    /// The requests that arrived after `start`, from which their times count. Text is redacted
    /// before it is cut.
    #[must_use]
    pub fn since(&self, start: Instant, redaction: &RedactionContext) -> NetworkTimeline {
        let now = Instant::now();
        let millis = |duration: Duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
        // The run goes first: it sees the whole text, without gaps from what the proxy knows.
        let redact_url = |url: &str| {
            [redaction, &self.redaction]
                .into_iter()
                .fold(url.to_string(), |url, context| {
                    let redactor = CassetteRedactor {
                        redactor: &context.redactor,
                        provider: &context.provider,
                    };
                    redactor.url(&url)
                })
        };
        let logged: Vec<LoggedRequest> = {
            let requests = self.requests();
            let arrived = requests.list.iter().filter(|one| one.started >= start);
            arrived.cloned().collect()
        };
        let dropped = logged.len().saturating_sub(MAX_TIMELINE_EVENTS);
        let events = (1..)
            .zip(logged)
            .take(MAX_TIMELINE_EVENTS)
            .map(|(seq, one)| NetworkEvent {
                seq,
                started_at_ms: millis(one.started - start),
                duration_ms: millis(one.ended.unwrap_or(now).duration_since(one.started)),
                method: redaction.redact_str(&one.method),
                url: one.url.map_or_else(
                    || LONG_URL.to_string(),
                    |url| shorten(&redact_url(&url), MAX_TIMELINE_URL_CHARS),
                ),
                status: one.status,
                mode: one.mode,
            })
            .collect();
        NetworkTimeline::new(events, dropped as u64, self.shared)
    }
}

/// A request in a [`NetLog`] that has no complete answer yet.
#[derive(Debug)]
struct OpenRequest {
    log: Arc<NetLog>,
    id: u64,
}

impl OpenRequest {
    fn update(&self, change: impl FnOnce(&mut LoggedRequest)) {
        let mut requests = self.log.requests();
        let at = self.id.checked_sub(requests.first_id);
        if let Some(request) = at.and_then(|at| requests.list.get_mut(at as usize)) {
            change(request);
        }
    }

    fn status(&self, status: u16) {
        self.update(|request| request.status = Some(status));
    }

    fn mode(&self, mode: NetworkEventMode) {
        self.update(|request| request.mode = mode);
    }
}

impl Drop for OpenRequest {
    fn drop(&mut self) {
        self.update(|request| request.ended = Some(Instant::now()));
    }
}

/// Where answers come from when no fault rule gives one.
#[derive(Debug, Clone)]
pub enum NetMode {
    /// The server.
    Passthrough,
    /// The server, and the exchange is recorded.
    Record,
    /// Only the cassette.
    Replay(NetworkCassette),
}

#[derive(Debug, Clone)]
pub struct NetProxyOptions {
    pub mode: NetMode,
    /// The first rule that matches a request wins.
    pub faults: Vec<NetFault>,
    /// `0` picks a free port.
    pub port: u16,
    pub redaction: RedactionContext,
    /// Reads HTTPS with certificates of this CA. `None` passes tunnels on unread.
    pub ca: Option<Arc<CertAuthority>>,
    /// Certificates that servers may use besides the ones that this computer trusts.
    pub server_roots: Vec<CertificateDer<'static>>,
    /// Gets every request, for the traces of a run.
    pub log: Option<Arc<NetLog>>,
}

/// What the proxy did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetStats {
    /// All requests, including tunnels.
    pub requests: u64,
    pub recorded: u64,
    pub replayed: u64,
    /// Requests that a fault rule answered or delayed.
    pub faulted: u64,
    /// Requests that are not in the cassette.
    pub missed: u64,
    /// Encrypted connections that were passed on unread.
    pub tunnelled: u64,
    /// Answers that were passed on but not recorded: too large, endless, or encoded.
    pub unrecorded: u64,
    /// The part of `unrecorded` that had a `Content-Encoding`, so secrets could not be found in it.
    pub encoded: u64,
    /// Requests that the server did not answer.
    pub upstream_errors: u64,
    /// HTTPS connections that the client gave up, mostly because it does not trust the CA.
    pub tls_failed: u64,
}

/// Everything a stopped proxy leaves behind.
#[derive(Debug)]
pub struct NetOutcome {
    pub stats: NetStats,
    /// The first requests that were not in the cassette, redacted.
    pub misses: Vec<String>,
    /// The first hosts for which a client gave up an HTTPS connection.
    pub untrusted_hosts: Vec<String>,
    /// Whether the proxy had a CA to read HTTPS with.
    pub reads_https: bool,
    /// The recording, in [`NetMode::Record`].
    pub cassette: Option<NetworkCassette>,
}

/// A running proxy. [`NetProxy::stop`] ends it properly. Dropping it closes the port too, a moment later.
#[derive(Debug)]
pub struct NetProxy {
    addr: SocketAddr,
    shared: Arc<Shared>,
    stop: CancellationToken,
    accepting: JoinHandle<()>,
}

#[derive(Debug)]
struct Shared {
    mode: NetMode,
    faults: Vec<NetFault>,
    port: u16,
    redaction: RedactionContext,
    ca: Option<Arc<CertAuthority>>,
    client: Client,
    log: Option<Arc<NetLog>>,
    started: Instant,
    /// How long a server may pause in the middle of an answer to a recording.
    idle_timeout: Duration,
    state: Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    stats: NetStats,
    misses: Vec<String>,
    untrusted_hosts: Vec<String>,
    /// Recorded entries with the position in which their request arrived.
    recorded: Vec<(u64, CassetteEntry)>,
    recorded_bytes: usize,
    /// Cassette entries that were already replayed.
    used: BTreeSet<usize>,
}

impl NetProxy {
    pub async fn start(options: NetProxyOptions) -> io::Result<Self> {
        Self::start_with(options, UPSTREAM_TIMEOUT).await
    }

    async fn start_with(options: NetProxyOptions, idle_timeout: Duration) -> io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, options.port)).await?;
        let addr = listener.local_addr()?;
        let mut server_roots = Vec::with_capacity(options.server_roots.len());
        for root in &options.server_roots {
            server_roots.push(reqwest::Certificate::from_der(root).map_err(io::Error::other)?);
        }
        let client = Client::builder()
            .tls_certs_merge(server_roots)
            // This is the proxy. One from the environment could even be this one.
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .dns_resolver(Arc::new(SafeResolver))
            .build()
            .map_err(|_| io::Error::other("could not start the HTTP client"))?;
        let shared = Arc::new(Shared {
            mode: options.mode,
            faults: options.faults,
            port: addr.port(),
            redaction: options.redaction,
            ca: options.ca,
            client,
            log: options.log,
            started: Instant::now(),
            idle_timeout,
            state: Mutex::default(),
        });
        let stop = CancellationToken::new();
        let accepting = tokio::spawn(accept(listener, Arc::clone(&shared), stop.clone()));
        Ok(Self {
            addr,
            shared,
            stop,
            accepting,
        })
    }

    #[must_use]
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    #[must_use]
    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    /// Finishes open requests, for a short time, and returns what happened.
    pub async fn stop(mut self) -> NetOutcome {
        self.stop.cancel();
        let _ = (&mut self.accepting).await;
        let mut state = self.shared.state();
        let mut recorded = std::mem::take(&mut state.recorded);
        recorded.sort_by_key(|(position, _)| *position);
        let entries = recorded.into_iter().map(|(_, entry)| entry).collect();
        NetOutcome {
            stats: state.stats,
            misses: std::mem::take(&mut state.misses),
            untrusted_hosts: std::mem::take(&mut state.untrusted_hosts),
            reads_https: self.shared.ca.is_some(),
            cassette: matches!(self.shared.mode, NetMode::Record)
                .then(|| NetworkCassette::new(now_iso8601(), entries)),
        }
    }
}

/// A task goes on when its handle is dropped, so it has to be told.
impl Drop for NetProxy {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

/// Reads a cassette file, and also returns its text.
pub fn load_cassette(path: &Path) -> Result<(NetworkCassette, String), String> {
    let text = read_to_string_nofollow_bounded(path, MAX_CASSETTE_FILE_BYTES)
        .map_err(|err| format!("cannot read cassette {}: {err}", path.display()))?;
    let cassette = NetworkCassette::parse(&text)
        .map_err(|err| format!("cannot use cassette {}: {err}", path.display()))?;
    Ok((cassette, text))
}

/// The cassette that a recording is going to replace, as it was when the recording began.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OriginalCassette {
    identity: FileIdentity,
    sha256: String,
}

impl OriginalCassette {
    /// Fails for anything that is not a cassette.
    pub fn read(path: &Path) -> Result<Self, String> {
        let identity = || {
            path.symlink_metadata()
                .map(|meta| FileIdentity::from_metadata(&meta))
                .map_err(|err| format!("cannot read cassette {}: {err}", path.display()))
        };
        let before = identity()?;
        let (_, text) = load_cassette(path)?;
        if identity()? != before {
            return Err(format!("{} is being replaced", path.display()));
        }
        Ok(Self {
            identity: before,
            sha256: hex::encode(Sha256::digest(text)),
        })
    }
}

/// Atomically writes a cassette inside `root`, readable only by the current user: response bodies can
/// hold data that no redactor knows about. A cassette that [`load_cassette`] would refuse as too large is
/// not written, and an existing file stays as it is.
///
/// Without `original`, there was nothing at `path` when the recording began, so a file that appeared
/// since is somebody else's and stays. With it, only that same file with the same contents is replaced.
pub fn save_cassette(
    root: &Path,
    path: &Path,
    cassette: &NetworkCassette,
    original: Option<&OriginalCassette>,
) -> io::Result<()> {
    save_cassette_within(root, path, cassette, original, MAX_CASSETTE_FILE_BYTES)
}

fn save_cassette_within(
    root: &Path,
    path: &Path,
    cassette: &NetworkCassette,
    original: Option<&OriginalCassette>,
    max_bytes: u64,
) -> io::Result<()> {
    let json = cassette.to_json().map_err(io::Error::other)?;
    if json.len() as u64 > max_bytes {
        return Err(io::Error::new(
            ErrorKind::FileTooLarge,
            format!(
                "the cassette has {} bytes, but at most {max_bytes} can be replayed; record fewer flows at once",
                json.len()
            ),
        ));
    }
    let parent = ensure_confined_parent_dir(root, path)?;
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "the path has no file name"))?;
    let path = parent.join(name);
    let mode = Some(0o600);
    let original = original.filter(|_| path.symlink_metadata().is_ok());
    let Some(original) = original else {
        return write_new_confined_with_mode(root, &path, json.as_bytes(), mode).map_err(|err| {
            if err.kind() == ErrorKind::AlreadyExists {
                io::Error::new(
                    err.kind(),
                    "another file appeared there during the recording",
                )
            } else {
                err
            }
        });
    };
    if OriginalCassette::read(&path).as_ref() != Ok(original) {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "the file there changed during the recording",
        ));
    }
    write_atomic_nofollow_excl_with_mode(&path, json.as_bytes(), mode)
}

async fn accept(listener: TcpListener, shared: Arc<Shared>, stop: CancellationToken) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            () = stop.cancelled() => break,
            Some(_) = connections.join_next() => {}
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) if connections.len() < MAX_CONNECTIONS => {
                    connections.spawn(serve(stream, Arc::clone(&shared), stop.clone()));
                }
                Ok(_) => {}
                // For example, too many open files. Do not spin until some are closed.
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
    }
    drop(listener);
    let finish = async { while connections.join_next().await.is_some() {} };
    let _ = tokio::time::timeout(SHUTDOWN_GRACE, finish).await;
    connections.shutdown().await;
}

/// A TCP connection, or the decrypted inside of one.
trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

type Connection = BufReader<Box<dyn Stream>>;

/// Whether the connection can take another request.
type KeepAlive = bool;

async fn serve(stream: TcpStream, shared: Arc<Shared>, stop: CancellationToken) {
    let _ = stream.set_nodelay(true);
    let mut connection: Connection = BufReader::new(Box::new(stream));
    let connect = serve_requests(&mut connection, None, &shared, &stop).await;
    if let (Some(connect), Some(ca)) = (connect, &shared.ca) {
        // The client is gone, or gets no answer it could read.
        let _ = intercept(connection, &connect, ca, &shared, &stop).await;
    }
}

/// Answers requests until the connection ends. `server` is set inside a decrypted tunnel. Returns a
/// `CONNECT` that is to be decrypted.
async fn serve_requests(
    connection: &mut Connection,
    server: Option<&Url>,
    shared: &Shared,
    stop: &CancellationToken,
) -> Option<Request> {
    loop {
        let request = tokio::select! {
            biased;
            () = stop.cancelled() => return None,
            request = read_request(connection) => request,
        };
        let request = match request {
            Ok(Some(request)) => request,
            Ok(None) | Err(RequestError::Io) => return None,
            Err(RequestError::Refused(status, reason)) => {
                let _ = Answer::diagnostic(status, "bad-request", reason)
                    .send(connection, false, false)
                    .await;
                // Unread data would make the system reset the connection and drop the answer.
                let _ = connection.get_mut().shutdown().await;
                let mut sink = tokio::io::sink();
                let drain = tokio::io::copy(connection, &mut sink);
                let _ = tokio::time::timeout(Duration::from_millis(500), drain).await;
                return None;
            }
        };
        if request.method == "CONNECT" && server.is_none() && shared.ca.is_some() {
            return Some(request);
        }
        match shared.handle(connection, &request, server).await {
            Ok(true) if request.keep_alive => {}
            Ok(_) => {
                // TLS clients take an end without a goodbye for an answer that was cut off.
                let _ = connection.get_mut().shutdown().await;
                return None;
            }
            Err(_) => return None,
        }
    }
}

/// Ends the encryption of a tunnel and answers the requests in it.
async fn intercept(
    mut connection: Connection,
    connect: &Request,
    ca: &Arc<CertAuthority>,
    shared: &Shared,
    stop: &CancellationToken,
) -> io::Result<()> {
    let Some(server) = tunnel_server(&connect.target) else {
        shared.count_request();
        return Answer::diagnostic(
            StatusCode::BAD_REQUEST,
            "bad-request",
            "`CONNECT` needs a host and a port",
        )
        .send(&mut connection, false, false)
        .await
        .map(drop);
    };
    connection.write_all(ESTABLISHED).await?;
    connection.flush().await?;
    let first = tokio::select! {
        biased;
        () = stop.cancelled() => return Ok(()),
        first = tokio::time::timeout(HANDSHAKE_TIMEOUT, connection.fill_buf()) => {
            first??.first().copied()
        }
    };
    match first {
        // Browsers open connections that they then never use.
        None => return Ok(()),
        Some(TLS_HANDSHAKE_RECORD) => {}
        // For example `ws://`, which browsers also send through a tunnel.
        Some(_) => {
            shared.count_request();
            return shared
                .tunnel(&mut connection, connect, true)
                .await
                .map(drop);
        }
    }
    let host = server.host_str().unwrap_or_default();
    let config = ca.server_config(host).map_err(io::Error::other)?;
    // Goes on when the proxy stops, because a client that gives up is worth a warning.
    let handshake = TlsAcceptor::from(config).accept(connection);
    let Ok(Ok(stream)) = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake).await else {
        shared.count_request();
        shared.state().tls_failed(host);
        return Ok(());
    };
    let mut connection: Connection = BufReader::new(Box::new(stream));
    serve_requests(&mut connection, Some(&server), shared, stop).await;
    Ok(())
}

/// The server that a `CONNECT` asks for, as an `https` URL without a path.
fn tunnel_server(target: &str) -> Option<Url> {
    let (host, port) = target.rsplit_once(':')?;
    let is_plain = !host.contains(['/', '\\', '?', '#', '@']);
    let has_port = !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
    if !is_plain || !has_port {
        return None;
    }
    Url::parse(&format!("https://{target}/")).ok()
}

#[derive(Debug)]
struct Request {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    keep_alive: bool,
}

#[derive(Debug)]
enum RequestError {
    Io,
    Refused(StatusCode, &'static str),
}

impl From<io::Error> for RequestError {
    fn from(_: io::Error) -> Self {
        Self::Io
    }
}

const fn bad(reason: &'static str) -> RequestError {
    RequestError::Refused(StatusCode::BAD_REQUEST, reason)
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

/// One line without its line break. `budget` limits all lines that share it.
async fn read_line(
    connection: &mut Connection,
    budget: &mut usize,
) -> Result<Option<String>, RequestError> {
    let mut line = Vec::new();
    let read = (&mut *connection)
        .take(*budget as u64)
        .read_until(b'\n', &mut line)
        .await?;
    *budget -= read;
    if read == 0 && *budget > 0 {
        return Ok(None);
    }
    if line.pop() != Some(b'\n') {
        return Err(if *budget == 0 {
            RequestError::Refused(
                StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                "the request header is too large",
            )
        } else {
            RequestError::Io
        });
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    if line.iter().any(|b| matches!(b, b'\r' | 0)) {
        return Err(bad("the request header is malformed"));
    }
    Ok(Some(String::from_utf8_lossy(&line).into_owned()))
}

/// Reads one request. `None` means that the client closed the connection.
async fn read_request(connection: &mut Connection) -> Result<Option<Request>, RequestError> {
    let mut budget = MAX_HEAD_BYTES;
    let start = loop {
        match read_line(connection, &mut budget).await? {
            None => return Ok(None),
            Some(line) if line.is_empty() => {}
            Some(line) => break line,
        }
    };
    let mut parts = start.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(bad("the request line is malformed"));
    };
    if !is_token(method) || !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return Err(bad("the request line is malformed"));
    }

    let mut headers = Vec::new();
    loop {
        let line = read_line(connection, &mut budget)
            .await?
            .ok_or(RequestError::Io)?;
        if line.is_empty() {
            break;
        }
        let (name, value) = line
            .split_once(':')
            .filter(|(name, _)| is_token(name))
            .ok_or_else(|| bad("a header is malformed"))?;
        headers.push((name.to_string(), value.trim().to_string()));
    }

    let connection_options = header(&headers, "connection")
        .or_else(|| header(&headers, "proxy-connection"))
        .unwrap_or_default()
        .to_ascii_lowercase();
    let keep_alive = version == "HTTP/1.1" && !connection_options.contains("close");
    let mut request = Request {
        method: method.to_string(),
        target: target.to_string(),
        headers,
        body: Vec::new(),
        keep_alive,
    };
    if request.method != "CONNECT" {
        request.body = read_body(connection, &request.headers).await?;
    }
    Ok(Some(request))
}

async fn read_body(
    connection: &mut Connection,
    headers: &[(String, String)],
) -> Result<Vec<u8>, RequestError> {
    let values = |name: &str| -> Vec<&str> {
        headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
            .collect()
    };
    let too_large = || {
        RequestError::Refused(
            StatusCode::PAYLOAD_TOO_LARGE,
            "the request body is too large",
        )
    };
    let lengths = values("content-length");
    let encodings = values("transfer-encoding");
    // Two ways to read the length would mean that two programs can disagree where the request ends.
    if lengths.len() + encodings.len() > 1 {
        return Err(bad("the length of the request body is ambiguous"));
    }
    let length = match (lengths.first(), encodings.first()) {
        (None, None) => return Ok(Vec::new()),
        (Some(length), _) => {
            if length.is_empty() || !length.bytes().all(|b| b.is_ascii_digit()) {
                return Err(bad("`Content-Length` is malformed"));
            }
            let length: usize = length.parse().map_err(|_| too_large())?;
            if length > MAX_REQUEST_BODY_BYTES {
                return Err(too_large());
            }
            Some(length)
        }
        (None, Some(encoding)) if encoding.eq_ignore_ascii_case("chunked") => None,
        _ => return Err(bad("this `Transfer-Encoding` is not supported")),
    };
    if header(headers, "expect").is_some_and(|value| value.eq_ignore_ascii_case("100-continue")) {
        connection
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await?;
        connection.flush().await?;
    }
    let mut body = Vec::new();
    if let Some(length) = length {
        read_exactly(connection, length, &mut body).await?;
        return Ok(body);
    }
    loop {
        let mut budget = 1024;
        let line = read_line(connection, &mut budget)
            .await?
            .ok_or(RequestError::Io)?;
        let digits = line.split(';').next().unwrap_or_default().trim();
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(bad("a chunk is malformed"));
        }
        let size = usize::from_str_radix(digits, 16).map_err(|_| too_large())?;
        if size > MAX_REQUEST_BODY_BYTES - body.len() {
            return Err(too_large());
        }
        if size == 0 {
            break;
        }
        read_exactly(connection, size, &mut body).await?;
        let end = read_line(connection, &mut budget).await?;
        if end.is_none_or(|end| !end.is_empty()) {
            return Err(bad("a chunk is malformed"));
        }
    }
    let mut budget = MAX_HEAD_BYTES;
    while !read_line(connection, &mut budget)
        .await?
        .ok_or(RequestError::Io)?
        .is_empty()
    {}
    Ok(body)
}

async fn read_exactly(
    connection: &mut Connection,
    length: usize,
    body: &mut Vec<u8>,
) -> Result<(), RequestError> {
    let read = connection.take(length as u64).read_to_end(body).await?;
    if read == length {
        Ok(())
    } else {
        Err(RequestError::Io)
    }
}

/// A complete answer to a client.
struct Answer {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Answer {
    fn diagnostic(status: StatusCode, diagnostic: &str, message: &str) -> Self {
        Self {
            status: status.as_u16(),
            headers: vec![
                (DIAGNOSTIC_HEADER.to_string(), diagnostic.to_string()),
                (
                    "Content-Type".to_string(),
                    "text/plain; charset=utf-8".to_string(),
                ),
            ],
            body: format!("deja net: {message}\n").into_bytes(),
        }
    }

    /// Lets scripts of web pages see an answer that did not come from the server. Without this, a
    /// browser reports a made-up `503` for another origin as a failed connection.
    fn readable_by(mut self, request: &Request) -> Self {
        if let Some(origin) = header(&request.headers, "origin") {
            self.headers.extend([
                (
                    "Access-Control-Allow-Origin".to_string(),
                    origin.to_string(),
                ),
                (
                    "Access-Control-Allow-Credentials".to_string(),
                    "true".to_string(),
                ),
            ]);
        }
        self
    }

    async fn send(
        &self,
        connection: &mut Connection,
        is_head: bool,
        keep_alive: bool,
    ) -> io::Result<KeepAlive> {
        // An answer to HEAD keeps the length that the server gave.
        let length = (!is_head && !matches!(self.status, 204 | 304)).then_some(self.body.len());
        let mut out = head(self.status, &self.headers, length, keep_alive);
        if length.is_some() {
            out.extend_from_slice(&self.body);
        }
        connection.write_all(&out).await?;
        connection.flush().await?;
        Ok(keep_alive)
    }
}

fn head(
    status: u16,
    headers: &[(String, String)],
    length: Option<usize>,
    keep_alive: bool,
) -> Vec<u8> {
    let reason = StatusCode::from_u16(status)
        .ok()
        .and_then(|status| status.canonical_reason())
        .unwrap_or("Unknown");
    let mut out = format!("HTTP/1.1 {status} {reason}\r\n");
    for (name, value) in headers {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    if let Some(length) = length {
        out.push_str(&format!("Content-Length: {length}\r\n"));
    }
    if !keep_alive {
        out.push_str("Connection: close\r\n");
    }
    out.push_str("\r\n");
    out.into_bytes()
}

/// The headers that may be passed on.
fn end_to_end_headers(headers: &[(String, String)]) -> impl Iterator<Item = &(String, String)> {
    // `Connection` can name more headers that belong only to this connection.
    let named: Vec<String> = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("connection"))
        .flat_map(|(_, value)| value.split(','))
        .map(|name| name.trim().to_ascii_lowercase())
        .collect();
    headers.iter().filter(move |(name, _)| {
        let name = name.to_ascii_lowercase();
        !HOP_BY_HOP.contains(&name.as_str()) && !named.contains(&name)
    })
}

/// The `Upgrade` header of a request that opens a WebSocket.
fn websocket_upgrade(request: &Request) -> Option<&str> {
    let is_upgrade = header(&request.headers, "connection")?
        .split(',')
        .any(|option| option.trim().eq_ignore_ascii_case("upgrade"));
    header(&request.headers, "upgrade")
        .filter(|value| is_upgrade && value.eq_ignore_ascii_case("websocket"))
}

/// Whether a `Content-Encoding` says that the body is compressed or otherwise encoded.
fn is_encoded(headers: &[(String, String)]) -> bool {
    headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("content-encoding"))
        .flat_map(|(_, value)| value.split(','))
        .map(str::trim)
        .any(|coding| !coding.is_empty() && !coding.eq_ignore_ascii_case("identity"))
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn redactor(&self) -> CassetteRedactor<'_> {
        CassetteRedactor {
            redactor: &self.redaction.redactor,
            provider: &self.redaction.provider,
        }
    }

    /// Returns the position of the request among all others.
    fn count_request(&self) -> u64 {
        let stats = &mut self.state().stats;
        stats.requests += 1;
        stats.requests
    }

    /// Adds a request to the log, if there is one. `target` is not redacted yet.
    fn log_request(&self, method: &str, target: &str) -> Option<OpenRequest> {
        let log = self.log.as_ref()?;
        let mode = match self.mode {
            NetMode::Passthrough => NetworkEventMode::Passthrough,
            NetMode::Record => NetworkEventMode::Record,
            NetMode::Replay(_) => NetworkEventMode::Replay,
        };
        Some(log.begin(Instant::now(), method, target, mode))
    }

    /// Answers one request. `server` is set inside a decrypted tunnel.
    async fn handle(
        &self,
        connection: &mut Connection,
        request: &Request,
        server: Option<&Url>,
    ) -> io::Result<KeepAlive> {
        let position = self.count_request();
        if request.method == "CONNECT" && server.is_none() {
            return self.tunnel(connection, request, false).await;
        }
        let arrived = Instant::now();
        let is_head = request.method == "HEAD";
        let url = match server {
            Some(server) => tunnelled_url(request, server).map(Some),
            None => self.target_url(request),
        };
        let url = match url {
            Ok(url) => url,
            Err(reason) => {
                return Answer::diagnostic(StatusCode::BAD_REQUEST, "bad-request", reason)
                    .send(connection, is_head, request.keep_alive)
                    .await;
            }
        };
        let path = url
            .as_ref()
            .map_or(request.target.as_str(), |url| path_and_query(url.as_str()));

        let logged = self.log_request(&request.method, url.as_ref().map_or(path, Url::as_str));
        let log_status = |status: u16| {
            if let Some(logged) = &logged {
                logged.status(status);
            }
        };

        let rule = self
            .faults
            .iter()
            .find(|fault| fault.matches(&request.method, url.as_ref(), path))
            .map(|fault| &fault.rule);
        if let Some(logged) = logged.as_ref().filter(|_| rule.is_some()) {
            logged.mode(NetworkEventMode::Fault);
        }
        if let Some(answer) = self.fault(rule).await {
            log_status(answer.status);
            let keep_alive = request.keep_alive && !is_offline(rule);
            return answer
                .readable_by(request)
                .send(connection, is_head, keep_alive)
                .await;
        }

        if let NetMode::Replay(cassette) = &self.mode {
            let answer = self.replay(cassette, request, url.as_ref(), path);
            log_status(answer.status);
            return answer.send(connection, is_head, request.keep_alive).await;
        }
        let Some(url) = url else {
            log_status(StatusCode::BAD_REQUEST.as_u16());
            return Answer::diagnostic(
                StatusCode::BAD_REQUEST,
                "bad-request",
                "this is an HTTP proxy; the request names no server",
            )
            .send(connection, is_head, request.keep_alive)
            .await;
        };
        self.forward(connection, request, url, position, arrived, &log_status)
            .await
    }

    /// The absolute URL that a request asks for, or `None` when it was sent to the proxy itself.
    fn target_url(&self, request: &Request) -> Result<Option<Url>, &'static str> {
        if request.target.starts_with('/') {
            // Any other name could be a web page that points its own domain at this address.
            let host = header(&request.headers, "host").unwrap_or_default();
            let own = ["127.0.0.1", "localhost"].map(|name| format!("{name}:{}", self.port));
            return if own.iter().any(|own| own.eq_ignore_ascii_case(host)) {
                Ok(None)
            } else {
                Err("this is an HTTP proxy; send the absolute URL")
            };
        }
        let mut url = Url::parse(&request.target).map_err(|_| "the URL is invalid")?;
        if !matches!(url.scheme(), "http" | "https") || url.host().is_none() {
            return Err("only http:// and https:// URLs are supported");
        }
        url.set_fragment(None);
        Ok(Some(url))
    }

    /// Applies a fault rule. `None` means to go on as usual, maybe after a delay.
    async fn fault(&self, rule: Option<&FaultRule>) -> Option<Answer> {
        let rule = rule?;
        self.state().stats.faulted += 1;
        match rule.action() {
            FaultAction::Delay(ms) => {
                tokio::time::sleep(Duration::from_millis(ms)).await;
                None
            }
            FaultAction::Status(status) => Some(Answer {
                status,
                headers: vec![(DIAGNOSTIC_HEADER.to_string(), "fault".to_string())],
                body: Vec::new(),
            }),
            FaultAction::Offline => Some(Answer::diagnostic(
                StatusCode::SERVICE_UNAVAILABLE,
                "offline",
                "the network is offline",
            )),
        }
    }

    fn replay(
        &self,
        cassette: &NetworkCassette,
        request: &Request,
        url: Option<&Url>,
        path: &str,
    ) -> Answer {
        let redactor = self.redactor();
        let url = url.map(|url| redactor.url(url.as_str()));
        let path = redactor.url(path);
        let body_sha256 = redactor.request_body_sha256(&request.body);
        let legacy_body_sha256 = redactor.legacy_request_body_sha256(&request.body);
        let mut state = self.state();
        let found = match_cassette_entry(
            &cassette.entries,
            &mut state.used,
            &CassetteRequest {
                method: &request.method,
                url: url.as_deref(),
                path_and_query: &path,
                body_sha256: &body_sha256,
                legacy_body_sha256: legacy_body_sha256.as_deref(),
            },
        );
        let recorded = found.and_then(|index| {
            let entry = &cassette.entries[index];
            entry.response_body().ok().map(|body| (entry, body))
        });
        let Some((entry, body)) = recorded else {
            let target = url.as_deref().unwrap_or(&path);
            state.miss(format!("{} {target}", request.method));
            return Self::miss_answer().readable_by(request);
        };
        state.stats.replayed += 1;
        let headers = entry
            .response_headers
            .iter()
            .filter(|header| !header.is_redacted())
            .map(|header| (header.name.clone(), header.value.clone()))
            .collect::<Vec<_>>();
        let is_head = request.method == "HEAD";
        let mut headers: Vec<_> = end_to_end_headers(&headers)
            .filter(|(name, _)| is_head || !name.eq_ignore_ascii_case("content-length"))
            .cloned()
            .collect();
        headers.push((DIAGNOSTIC_HEADER.to_string(), "replay".to_string()));
        Answer {
            status: entry.status,
            headers,
            body,
        }
    }

    fn miss_answer() -> Answer {
        Answer::diagnostic(
            StatusCode::BAD_GATEWAY,
            "cassette-miss",
            "this request is not in the cassette",
        )
    }

    async fn upstream_failed(
        &self,
        connection: &mut Connection,
        request: &Request,
        reason: &str,
        log_status: &(dyn Fn(u16) + Sync),
    ) -> io::Result<KeepAlive> {
        self.state().stats.upstream_errors += 1;
        log_status(StatusCode::BAD_GATEWAY.as_u16());
        Answer::diagnostic(StatusCode::BAD_GATEWAY, "upstream-error", reason)
            .send(connection, request.method == "HEAD", request.keep_alive)
            .await
    }

    async fn forward(
        &self,
        connection: &mut Connection,
        request: &Request,
        url: Url,
        position: u64,
        arrived: Instant,
        log_status: &(dyn Fn(u16) + Sync),
    ) -> io::Result<KeepAlive> {
        let started = Instant::now();
        let is_recording = matches!(self.mode, NetMode::Record);
        // The resolver is not asked about addresses.
        let address = url
            .host_str()
            .and_then(|host| host.trim_matches(['[', ']']).parse::<IpAddr>().ok());
        if address.is_some_and(is_blocked) {
            return self
                .upstream_failed(
                    connection,
                    request,
                    "this address is not allowed",
                    log_status,
                )
                .await;
        }
        let Ok(method) = Method::from_bytes(request.method.as_bytes()) else {
            return self
                .upstream_failed(connection, request, "the method is invalid", log_status)
                .await;
        };
        let upgrade = websocket_upgrade(request);
        let mut upstream = self.client.request(method, url.clone());
        if let Some(upgrade) = upgrade {
            upstream = upstream
                .header("connection", "Upgrade")
                .header("upgrade", upgrade);
        }
        for (name, value) in end_to_end_headers(&request.headers) {
            let name = name.to_ascii_lowercase();
            let is_replaced = matches!(name.as_str(), "host" | "content-length" | "expect")
                || is_recording && name == "accept-encoding";
            if !is_replaced {
                upstream = upstream.header(name, value);
            }
        }
        if is_recording {
            // Secrets cannot be found in a compressed body. A server can ignore this, see `is_encoded`.
            upstream = upstream.header("accept-encoding", "identity");
        }
        if !request.body.is_empty() || header(&request.headers, "content-length").is_some() {
            upstream = upstream.body(request.body.clone());
        }
        let mut response = match tokio::time::timeout(UPSTREAM_TIMEOUT, upstream.send()).await {
            Ok(Ok(response)) => response,
            Ok(Err(_)) => {
                let reason = if url.scheme() == "https" {
                    "the server could not be reached, or this computer does not trust its certificate"
                } else {
                    "the server could not be reached"
                };
                return self
                    .upstream_failed(connection, request, reason, log_status)
                    .await;
            }
            Err(_) => {
                return self
                    .upstream_failed(
                        connection,
                        request,
                        "the server did not answer in time",
                        log_status,
                    )
                    .await;
            }
        };

        let status = response.status().as_u16();
        log_status(status);
        let headers: Vec<(String, String)> = response
            .headers()
            .iter()
            .map(|(name, value)| {
                let value = String::from_utf8_lossy(value.as_bytes()).into_owned();
                (name.to_string(), value)
            })
            .collect();
        // Before `end_to_end_headers`, because `Connection` can name any header.
        let is_encoded = is_encoded(&headers);
        let headers: Vec<_> = end_to_end_headers(&headers).cloned().collect();
        if let Some(upgrade) = upgrade.filter(|_| status == 101) {
            let mut upgraded = response.upgrade().await.map_err(io::Error::other)?;
            // Messages have no place in a cassette.
            self.state().stats.unrecorded += u64::from(is_recording);
            let mut headers = headers;
            headers.push(("Connection".to_string(), "Upgrade".to_string()));
            headers.push(("Upgrade".to_string(), upgrade.to_string()));
            connection
                .write_all(&head(status, &headers, None, true))
                .await?;
            connection.flush().await?;
            tokio::io::copy_bidirectional(connection, &mut upgraded).await?;
            return Ok(false);
        }
        let is_head = request.method == "HEAD";
        let has_no_body = is_head || matches!(status, 204 | 304);
        // Without a body, `Content-Encoding` only describes what another request would get.
        let is_encoded = is_encoded && !has_no_body;
        let is_endless = header(&headers, "content-type")
            .is_some_and(|value| value.to_ascii_lowercase().starts_with("text/event-stream"));
        let too_large = !has_no_body
            && response
                .content_length()
                .is_some_and(|length| length > MAX_CASSETTE_BODY_BYTES as u64);

        let mut body = Vec::new();
        let mut is_complete = false;
        if is_recording && !is_encoded && !is_endless && !too_large {
            while body.len() <= MAX_CASSETTE_BODY_BYTES {
                match tokio::time::timeout(self.idle_timeout, response.chunk()).await {
                    Ok(Ok(Some(chunk))) => body.extend_from_slice(&chunk),
                    Ok(Ok(None)) => {
                        is_complete = body.len() <= MAX_CASSETTE_BODY_BYTES;
                        break;
                    }
                    _ => {
                        return self
                            .upstream_failed(
                                connection,
                                request,
                                "the server broke off its answer",
                                log_status,
                            )
                            .await;
                    }
                }
            }
        }
        if is_complete {
            let headers: Vec<_> = headers
                .into_iter()
                .filter(|(name, _)| is_head || !name.eq_ignore_ascii_case("content-length"))
                .collect();
            let duration = started.elapsed();
            self.record(
                position, request, &url, status, &headers, &body, arrived, duration,
            );
            return Answer {
                status,
                headers,
                body,
            }
            .send(connection, is_head, request.keep_alive)
            .await;
        }

        if is_recording {
            let stats = &mut self.state().stats;
            stats.unrecorded += 1;
            stats.encoded += u64::from(is_encoded);
        }
        // Without a length, only the end of the connection tells the client that the body is complete.
        let has_length = has_no_body || header(&headers, "content-length").is_some();
        let keep_alive = request.keep_alive && has_length;
        connection
            .write_all(&head(status, &headers, None, keep_alive))
            .await?;
        connection.write_all(&body).await?;
        connection.flush().await?;
        loop {
            let chunk = if is_endless || !is_recording {
                // Events can be hours apart, and a proxy that only passes on answers must not judge.
                response.chunk().await
            } else {
                match tokio::time::timeout(self.idle_timeout, response.chunk()).await {
                    Ok(chunk) => chunk,
                    Err(_) => {
                        // The headers are sent, so only cutting the connection can tell the client.
                        self.state().stats.upstream_errors += 1;
                        return Err(ErrorKind::TimedOut.into());
                    }
                }
            };
            let Some(chunk) = chunk.map_err(io::Error::other)? else {
                break;
            };
            connection.write_all(&chunk).await?;
            connection.flush().await?;
        }
        Ok(keep_alive)
    }

    #[allow(clippy::too_many_arguments)]
    fn record(
        &self,
        position: u64,
        request: &Request,
        url: &Url,
        status: u16,
        headers: &[(String, String)],
        body: &[u8],
        arrived: Instant,
        duration: Duration,
    ) {
        fn borrowed<'a>(
            headers: impl Iterator<Item = &'a (String, String)>,
        ) -> Vec<(&'a str, &'a str)> {
            headers.map(|(n, v)| (n.as_str(), v.as_str())).collect()
        }
        let entry = self.redactor().entry(&Exchange {
            method: &request.method,
            url: url.as_str(),
            request_headers: &borrowed(end_to_end_headers(&request.headers)),
            request_body: &request.body,
            status,
            response_headers: &borrowed(headers.iter()),
            response_body: body,
            duration_ms: u64::try_from(duration.as_millis()).unwrap_or(u64::MAX),
            started_at_ms: u64::try_from(arrived.duration_since(self.started).as_millis()).ok(),
        });
        let mut state = self.state();
        // A placeholder can be longer than what it hides, so ask the entry itself.
        let fits = entry.response_body().is_ok()
            && state.recorded.len() < MAX_CASSETTE_ENTRIES
            && state.recorded_bytes + body.len() <= MAX_RECORDED_BYTES;
        if fits {
            state.stats.recorded += 1;
            state.recorded_bytes += body.len();
            state.recorded.push((position, entry));
        } else {
            state.stats.unrecorded += 1;
        }
    }

    /// Passes a tunnel on unread. The proxy cannot see which paths are requested inside, so only fault
    /// rules for all requests apply. After the client was told that the tunnel is `established`, only
    /// closing the connection can refuse it.
    async fn tunnel(
        &self,
        connection: &mut Connection,
        request: &Request,
        established: bool,
    ) -> io::Result<KeepAlive> {
        let logged = self.log_request("CONNECT", &request.target);
        let log_status = |status: u16| {
            if let Some(logged) = &logged {
                logged.status(status);
            }
        };
        let server = tunnel_server(&request.target);
        let rule = self
            .faults
            .iter()
            .find(|fault| fault.matches_tunnel(server.as_ref()))
            .map(|fault| &fault.rule);
        if let Some(logged) = logged.as_ref().filter(|_| rule.is_some()) {
            logged.mode(NetworkEventMode::Fault);
        }
        let mut refusal = self.fault(rule).await;
        if refusal.is_none() && matches!(self.mode, NetMode::Replay(_)) {
            let target = self.redactor().url(&request.target);
            self.state().miss(format!("CONNECT {target}"));
            refusal = Some(Self::miss_answer());
        }
        if let Some(refusal) = refusal {
            log_status(refusal.status);
            if !established {
                refusal.send(connection, false, false).await?;
            }
            return Ok(false);
        }
        let opened = tokio::time::timeout(CONNECT_TIMEOUT, async {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host(&request.target)
                .await?
                .filter(|addr| !is_blocked(addr.ip()))
                .collect();
            TcpStream::connect(addrs.as_slice()).await
        });
        let Ok(Ok(mut upstream)) = opened.await else {
            if established {
                log_status(StatusCode::BAD_GATEWAY.as_u16());
                self.state().stats.upstream_errors += 1;
                return Ok(false);
            }
            return self
                .upstream_failed(
                    connection,
                    request,
                    "the server could not be reached",
                    &log_status,
                )
                .await
                .map(|_| false);
        };
        log_status(StatusCode::OK.as_u16());
        self.state().stats.tunnelled += 1;
        if !established {
            connection.write_all(ESTABLISHED).await?;
            connection.flush().await?;
        }
        tokio::io::copy_bidirectional(connection, &mut upstream).await?;
        Ok(false)
    }
}

/// The URL that a request inside a tunnel to `server` asks for.
fn tunnelled_url(request: &Request, server: &Url) -> Result<Url, &'static str> {
    if !request.target.starts_with('/') {
        return Err("a request in a tunnel must start with a path");
    }
    let is_same_server = header(&request.headers, "host").is_none_or(|host| {
        Url::parse(&format!("https://{host}/")).is_ok_and(|url| url.origin() == server.origin())
    });
    if !is_same_server {
        return Err("the `Host` header names another server than `CONNECT`");
    }
    // Not `Url::join`: a target like `//other.example.com/` would leave the server.
    let base = server.as_str().trim_end_matches('/');
    let mut url =
        Url::parse(&format!("{base}{}", request.target)).map_err(|_| "the URL is invalid")?;
    url.set_fragment(None);
    Ok(url)
}

impl State {
    fn miss(&mut self, request: String) {
        self.stats.missed += 1;
        if self.misses.len() < MAX_LISTED_MISSES && !self.misses.contains(&request) {
            self.misses.push(request);
        }
    }

    fn tls_failed(&mut self, host: &str) {
        self.stats.tls_failed += 1;
        let hosts = &mut self.untrusted_hosts;
        if hosts.len() < MAX_LISTED_MISSES && !hosts.iter().any(|known| known == host) {
            hosts.push(host.to_string());
        }
    }
}

fn is_offline(rule: Option<&FaultRule>) -> bool {
    rule.is_some_and(|rule| rule.action() == FaultAction::Offline)
}

/// Whether the proxy must not connect to `ip`. Cloud machines, such as CI runners, hand out credentials
/// at link-local addresses, and a recording would store them.
fn is_blocked(ip: IpAddr) -> bool {
    const ALIBABA_METADATA: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 200);
    const AWS_METADATA: Ipv6Addr = Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254);
    match ip.to_canonical() {
        IpAddr::V4(ip) => ip.is_link_local() || ip == ALIBABA_METADATA,
        IpAddr::V6(ip) => ip.is_unicast_link_local() || ip == AWS_METADATA,
    }
}

/// Resolves names like the system does, without the addresses that [`is_blocked`] refuses. Checking the
/// very addresses that are then used leaves no gap for a name that changes in between.
struct SafeResolver;

impl Resolve for SafeResolver {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((name.as_str(), 0))
                .await?
                .filter(|addr| !is_blocked(addr.ip()))
                .collect();
            if addrs.is_empty() {
                return Err("the name has no allowed address".into());
            }
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn a_cassette_too_large_to_read_never_replaces_a_file() {
        let root = std::env::temp_dir().join(format!("deja-net-save-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let path = root.join("shop.json");
        let old = NetworkCassette::new("old".to_string(), Vec::new());
        save_cassette(&root, &path, &old, None).unwrap();

        let new = NetworkCassette::new("new".to_string(), Vec::new());
        let size = new.to_json().unwrap().len() as u64;
        let original = OriginalCassette::read(&path).unwrap();
        let original = Some(&original);
        let err = save_cassette_within(&root, &path, &new, original, size - 1).unwrap_err();
        assert!(err.to_string().contains("can be replayed"), "{err}");
        assert_eq!(load_cassette(&path).unwrap().0, old);
        let missing = root.join("sub/new.json");
        assert!(save_cassette_within(&root, &missing, &new, None, size - 1).is_err());
        assert_eq!(
            fs::read_dir(&root).unwrap().count(),
            1,
            "nothing is left behind"
        );

        // The limit itself is fine, for the writer and for the reader.
        save_cassette_within(&root, &path, &new, original, size).unwrap();
        assert_eq!(
            read_to_string_nofollow_bounded(&path, size).unwrap().len() as u64,
            size
        );
        assert_eq!(load_cassette(&path).unwrap().0, new);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_file_that_changed_during_the_recording_is_not_replaced() {
        let root = std::env::temp_dir().join(format!("deja-net-raced-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let path = root.join("shop.json");
        let cassette = NetworkCassette::new("new".to_string(), Vec::new());

        // Replaces an existing cassette, but nothing that appeared later, not even a cassette.
        save_cassette(&root, &path, &cassette, None).unwrap();
        let original = OriginalCassette::read(&path).unwrap();
        save_cassette(&root, &path, &cassette, Some(&original)).unwrap();
        assert!(save_cassette(&root, &path, &cassette, None).is_err());

        let original = OriginalCassette::read(&path).unwrap();
        let own = fs::read_to_string(&path).unwrap();
        let other = NetworkCassette::new("other".to_string(), Vec::new());
        for text in [other.to_json().unwrap(), "{\"name\":\"shop\"}".to_string()] {
            // The same file with other contents, also if they are a cassette.
            fs::write(&path, &text).unwrap();
            for original in [Some(&original), None] {
                assert!(save_cassette(&root, &path, &cassette, original).is_err());
            }
            assert_eq!(fs::read_to_string(&path).unwrap(), text);
        }
        fs::write(&path, &own).unwrap();
        #[cfg(unix)]
        {
            // Another file with the same contents.
            let copy = root.join("copy.json");
            fs::write(&copy, &own).unwrap();
            let moved = root.join("moved.json");
            fs::rename(&path, &moved).unwrap();
            fs::rename(&copy, &path).unwrap();
            let err = save_cassette(&root, &path, &cassette, Some(&original)).unwrap_err();
            assert!(err.to_string().contains("changed during"), "{err}");
            fs::rename(&moved, &path).unwrap();
        }
        save_cassette(&root, &path, &cassette, Some(&original)).unwrap();

        fs::remove_file(&path).unwrap();
        save_cassette(&root, &path, &cassette, Some(&original)).unwrap();
        assert_eq!(load_cassette(&path).unwrap().0, cassette);
        assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn a_stalled_encoded_answer_ends_the_connection() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = server.local_addr().unwrap();
        let stalled = tokio::spawn(async move {
            let (mut stream, _) = server.accept().await.unwrap();
            let mut request = [0; 1024];
            let _ = stream.read(&mut request).await.unwrap();
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 9\r\n\r\nabc",
                )
                .await
                .unwrap();
            // Keeps the connection open without sending the rest.
            std::future::pending::<()>().await;
        });
        let options = NetProxyOptions {
            mode: NetMode::Record,
            faults: Vec::new(),
            port: 0,
            redaction: RedactionContext::new(Path::new("/work"), None, &[], &Default::default()),
            ca: None,
            server_roots: Vec::new(),
            log: None,
        };
        let proxy = NetProxy::start_with(options, Duration::from_millis(100))
            .await
            .unwrap();
        let mut client = TcpStream::connect(proxy.addr).await.unwrap();
        client
            .write_all(format!("GET http://{origin}/ HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut answer = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut answer))
            .await
            .expect("the proxy closes the connection")
            .unwrap();
        assert!(answer.ends_with(b"\r\n\r\nabc"));
        let outcome = proxy.stop().await;
        assert_eq!(outcome.stats.upstream_errors, 1);
        assert!(outcome.cassette.unwrap().entries.is_empty());
        stalled.abort();
    }

    #[tokio::test]
    async fn a_dropped_proxy_closes_its_port() {
        let proxy = NetProxy::start(NetProxyOptions {
            mode: NetMode::Passthrough,
            faults: Vec::new(),
            port: 0,
            redaction: RedactionContext::new(Path::new("/work"), None, &[], &Default::default()),
            ca: None,
            server_roots: Vec::new(),
            log: None,
        })
        .await
        .unwrap();
        let port = proxy.port();
        let shared = Arc::downgrade(&proxy.shared);
        let mut open = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        drop(proxy);
        let closed = async {
            // An open connection ends too.
            let _ = open.read(&mut [0]).await;
            while shared.strong_count() > 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), closed)
            .await
            .expect("the task has to end");
        assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err());
    }
}
