//! `deja serve` — a read-only web dashboard over the local store and the files in `.deja/`.
//!
//! It listens on loopback. Any other address needs a token, and so does every API call once there is
//! one. The page itself holds no data, so it is always served; that is where the token is entered.

mod api;
mod files;
mod http;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use self::api::Api;
use self::http::{Request, Response, is_loopback_host, read_request, send};
use crate::CliDeps;
use crate::cli::ServeArgs;
use crate::config::{CommandCapability, LoadConfigOptions, load_config};
use crate::exit_codes::{EXIT_OK, EXIT_USAGE_OR_CONFIG};
use crate::output::RedactionContext;

/// Used if there is no `--token`.
pub const TOKEN_ENV: &str = "DEJA_SERVE_TOKEN";
const MAX_CONNECTIONS: usize = 64;
/// How long open requests may take to finish when the server stops.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);
/// Shorter tokens are not redacted from answers, since they could be part of ordinary words.
const MIN_REDACTED_TOKEN_CHARS: usize = 8;

/// The page, without data.
#[must_use]
pub fn dashboard_page() -> &'static str {
    static PAGE: LazyLock<String> =
        LazyLock::new(|| crate::page::compose(include_str!("serve/dashboard.html")));
    &PAGE
}

/// Error code and message.
type Failure = (&'static str, String);

/// The digest of the token, so that comparing takes the same time for every wrong guess.
struct Token([u8; 32]);

impl Token {
    fn new(token: &str) -> Self {
        Self(Sha256::digest(token).into())
    }

    fn accepts(&self, authorization: Option<&str>) -> bool {
        let Some((scheme, given)) = authorization.and_then(|value| value.split_once(' ')) else {
            return false;
        };
        let given = Self::new(given.trim_start());
        let difference = self
            .0
            .iter()
            .zip(given.0)
            .fold(0, |sum, (a, b)| std::hint::black_box(sum | (a ^ b)));
        scheme.eq_ignore_ascii_case("bearer") && difference == 0
    }
}

struct Server {
    token: Option<Token>,
    api: Api,
}

pub async fn run(
    args: &ServeArgs,
    explicit_config: Option<&Path>,
    json_mode: bool,
    deps: &CliDeps,
) -> u8 {
    let mut redaction = RedactionContext::new(&deps.cwd, deps.home_dir.as_deref(), &[], &deps.env);
    let Err((code, message)) = start(args, explicit_config, json_mode, deps, &mut redaction).await
    else {
        return EXIT_OK;
    };
    let message = redaction.redact_str(&message);
    if json_mode {
        let error = json!({"error": {"code": code, "message": message}});
        deps.output.writeln_stdout(&error.to_string());
    } else {
        deps.output
            .writeln_stderr(&format!("deja serve error: {message}"));
    }
    EXIT_USAGE_OR_CONFIG
}

/// The token to require. An unusable one is an error, never the same as none.
fn configured_token<'a>(
    args: &'a ServeArgs,
    deps: &'a CliDeps,
) -> Result<Option<&'a str>, Failure> {
    let token = args
        .token
        .as_deref()
        .or_else(|| deps.env.get(TOKEN_ENV).map(String::as_str));
    match token {
        Some(token) if token.is_empty() || !token.bytes().all(|byte| byte.is_ascii_graphic()) => {
            Err((
                "INVALID_TOKEN",
                format!(
                    "the token (`--token` or {TOKEN_ENV}) must be visible ASCII characters without spaces, and not empty"
                ),
            ))
        }
        token => Ok(token),
    }
}

async fn start(
    args: &ServeArgs,
    explicit_config: Option<&Path>,
    json_mode: bool,
    deps: &CliDeps,
    redaction: &mut RedactionContext,
) -> Result<(), Failure> {
    let token = configured_token(args, deps)?;
    let is_loopback = args.bind.ip().is_loopback();
    if !is_loopback && token.is_none() {
        return Err((
            "TOKEN_REQUIRED",
            format!(
                "refusing to listen on {}, which other computers can reach, without a token; set {TOKEN_ENV} or `--token`",
                args.bind
            ),
        ));
    }
    let config = load_config(&LoadConfigOptions {
        cwd: &deps.cwd,
        explicit_config,
        capability: CommandCapability::Static,
        device_override: None,
        build_override: None,
        env: &deps.env,
    })
    .map_err(|err| ("CONFIG_ERROR", err.to_string()))?;
    for warning in &config.warnings {
        deps.output.writeln_stderr(warning);
    }
    let mut hidden = config.forbidden_values.clone();
    hidden.extend(
        token
            .filter(|token| token.len() >= MIN_REDACTED_TOKEN_CHARS)
            .map(str::to_string),
    );
    *redaction = RedactionContext::with_flow_env(
        &config.workspace_root,
        deps.home_dir.as_deref(),
        &hidden,
        &deps.env,
        &config.env,
    );

    let listen_error = |err: std::io::Error| {
        let address = args.bind;
        ("LISTEN_ERROR", format!("cannot listen on {address}: {err}"))
    };
    let listener = TcpListener::bind(args.bind).await.map_err(listen_error)?;
    let address = listener.local_addr().map_err(listen_error)?;
    let url = format!("http://{address}/");
    deps.output.writeln_stdout(&if json_mode {
        json!({"event": "listening", "url": url, "authRequired": token.is_some()}).to_string()
    } else {
        format!("Déjà dashboard on {url} (stop with Ctrl-C)")
    });
    if !is_loopback {
        deps.output.writeln_stderr(
            "deja warning: this server is reachable from other computers, and plain HTTP does not encrypt the token or the screenshots; put a TLS proxy in front of it",
        );
    }
    if args.open && !open_browser(&browser_url(address)) {
        deps.output
            .writeln_stderr("deja warning: could not open a browser; open the address yourself");
    }

    let server = Arc::new(Server {
        token: token.map(Token::new),
        api: Api::new(config, redaction.clone()),
    });
    accept(listener, server, &deps.cancel).await;
    if json_mode {
        deps.output
            .writeln_stdout(&json!({"event": "stopped"}).to_string());
    }
    Ok(())
}

/// Where a browser on this computer finds the server.
fn browser_url(address: SocketAddr) -> String {
    let ip = match address.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => Ipv4Addr::LOCALHOST.into(),
        IpAddr::V6(ip) if ip.is_unspecified() => Ipv6Addr::LOCALHOST.into(),
        ip => ip,
    };
    format!("http://{}/", SocketAddr::new(ip, address.port()))
}

/// The address never holds the token, since other users can see the arguments of a process.
fn open_browser(url: &str) -> bool {
    let (program, args): (&str, &[&str]) = if cfg!(target_os = "macos") {
        ("open", &[])
    } else if cfg!(windows) {
        ("explorer", &[])
    } else {
        ("xdg-open", &[])
    };
    tokio::process::Command::new(program)
        .args(args)
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .is_ok()
}

async fn accept(listener: TcpListener, server: Arc<Server>, stop: &CancellationToken) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            () = stop.cancelled() => break,
            Some(_) = connections.join_next() => {}
            accepted = listener.accept(), if connections.len() < MAX_CONNECTIONS => match accepted {
                Ok((stream, _)) => {
                    connections.spawn(serve(stream, Arc::clone(&server), stop.clone()));
                }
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

async fn serve(mut stream: TcpStream, server: Arc<Server>, stop: CancellationToken) {
    let request = tokio::select! {
        biased;
        () = stop.cancelled() => return,
        request = read_request(&mut stream) => request,
    };
    let (response, head_only) = match request {
        Err(_) => return,
        Ok(None) => (
            Response::error(400, "BAD_REQUEST", "the request is malformed or too large"),
            false,
        ),
        Ok(Some(request)) => {
            let head_only = request.method == "HEAD";
            // SQLite and files block.
            let answer = tokio::task::spawn_blocking(move || server.answer(&request)).await;
            let response = answer.unwrap_or_else(|_| {
                Response::error(500, "INTERNAL_ERROR", "the request could not be handled")
            });
            (response, head_only)
        }
    };
    send(&mut stream, &response, head_only).await;
}

impl Server {
    fn answer(&self, request: &Request) -> Response {
        // Without a token, only the `Host` header tells a rebound domain from this computer.
        if self.token.is_none() && !request.host.as_deref().is_some_and(is_loopback_host) {
            return Response::error(
                403,
                "HOST_REFUSED",
                "open the dashboard as localhost or a loopback address",
            );
        }
        if !matches!(request.method.as_str(), "GET" | "HEAD") {
            return Response::error(405, "METHOD_NOT_ALLOWED", "this server is read-only");
        }
        if matches!(request.path.as_str(), "/" | "/index.html") {
            return Response::html(dashboard_page());
        }
        // Everything but the page, so that no spelling of an API path gets around it.
        if let Some(ref token) = self.token
            && !token.accepts(request.authorization.as_deref())
        {
            return Response::error(
                401,
                "UNAUTHORIZED",
                "send the token as `Authorization: Bearer <token>`",
            );
        }
        self.api.answer(&request.path, &request.query)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_exact_bearer_token_is_accepted() {
        let token = Token::new("s3cret-token");
        for value in ["Bearer s3cret-token", "bearer  s3cret-token"] {
            assert!(token.accepts(Some(value)), "{value}");
        }
        for value in [
            "",
            "s3cret-token",
            "Bearer",
            "Bearer ",
            "Bearer s3cret-toke",
            "Bearer s3cret-token2",
            "Bearer S3cret-token",
            "Basic s3cret-token",
        ] {
            assert!(!token.accepts(Some(value)), "{value}");
        }
        assert!(!token.accepts(None));
    }

    #[test]
    fn browser_gets_an_address_it_can_reach() {
        for (bound, url) in [
            ("127.0.0.1:7788", "http://127.0.0.1:7788/"),
            ("0.0.0.0:80", "http://127.0.0.1:80/"),
            ("[::]:80", "http://[::1]:80/"),
        ] {
            assert_eq!(browser_url(bound.parse().unwrap()), url);
        }
    }

    #[test]
    fn page_loads_nothing_and_never_parses_data_as_markup() {
        for forbidden in [
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
            "new Function",
            "https://",
            "__DEJA_INSPECTOR",
            "<link rel=\"stylesheet\"",
            "<script src",
        ] {
            assert!(!dashboard_page().contains(forbidden), "{forbidden}");
        }
    }
}
