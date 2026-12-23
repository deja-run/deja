//! The small part of HTTP/1.1 that `deja serve` needs: one `GET` or `HEAD` per connection.

use std::io;
use std::net::IpAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const MAX_HEAD_BYTES: usize = 16 * 1024;
const READ_TIMEOUT: Duration = Duration::from_secs(10);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// How long to wait for the client to close, so that unread data does not reset the connection.
const LINGER: Duration = Duration::from_millis(300);

/// On every answer. Scripts and styles are part of the page itself, which contains no data.
const SECURITY_HEADERS: &str = "Content-Security-Policy: default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n\
X-Content-Type-Options: nosniff\r\n\
X-Frame-Options: DENY\r\n\
Referrer-Policy: no-referrer\r\n\
Cross-Origin-Resource-Policy: same-origin\r\n\
Cross-Origin-Opener-Policy: same-origin\r\n\
Cache-Control: no-store\r\n\
Connection: close\r\n";

/// The head of a request.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Request {
    pub method: String,
    /// Percent-decoded once.
    pub path: String,
    /// Decoded names and values.
    pub query: Vec<(String, String)>,
    pub host: Option<String>,
    pub authorization: Option<String>,
}

#[derive(Debug)]
pub(super) struct Response {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

impl Response {
    pub fn html(page: &str) -> Self {
        Self {
            status: 200,
            content_type: "text/html; charset=utf-8",
            body: page.as_bytes().to_vec(),
        }
    }

    pub fn png(body: Vec<u8>) -> Self {
        Self {
            status: 200,
            content_type: "image/png",
            body,
        }
    }

    pub fn json(status: u16, value: &serde_json::Value) -> Self {
        // In JSON, these characters only occur inside strings. Escaped, the text is harmless even
        // where something takes it for HTML or a script.
        let mut body = String::new();
        for ch in value.to_string().chars() {
            match ch {
                '<' | '>' | '&' | '\u{2028}' | '\u{2029}' => {
                    body.push_str(&format!("\\u{:04x}", u32::from(ch)));
                }
                ch => body.push(ch),
            }
        }
        Self {
            status,
            content_type: "application/json; charset=utf-8",
            body: body.into_bytes(),
        }
    }

    pub fn error(status: u16, code: &str, message: &str) -> Self {
        let error = serde_json::json!({"error": {"code": code, "message": message}});
        Self::json(status, &error)
    }
}

const fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Internal Server Error",
    }
}

/// `None` for malformed escapes and text that is not UTF-8.
fn percent_decode(text: &str, plus_is_space: bool) -> Option<String> {
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        out.push(match byte {
            b'%' => {
                let mut digit = || char::from(bytes.next()?).to_digit(16);
                u8::try_from(digit()? * 16 + digit()?).ok()?
            }
            b'+' if plus_is_space => b' ',
            byte => byte,
        });
    }
    String::from_utf8(out).ok()
}

/// Parses everything before the empty line. `None` if anything is unclear.
fn parse_head(head: &str) -> Option<Request> {
    let mut lines = head.split("\r\n");
    let mut parts = lines.next()?.split(' ');
    let (method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some()
        || !matches!(version, "HTTP/1.1" | "HTTP/1.0")
        || !target.starts_with('/')
    {
        return None;
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let query = query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            Some((percent_decode(name, true)?, percent_decode(value, true)?))
        })
        .collect::<Option<_>>()?;
    let mut request = Request {
        method: method.to_string(),
        path: percent_decode(path, false)?,
        query,
        host: None,
        authorization: None,
    };
    for line in lines {
        // Also refuses continuation lines, which start with a space.
        let (name, value) = line.split_once(':')?;
        if name.is_empty() || name.contains(|ch: char| ch.is_ascii_whitespace()) {
            return None;
        }
        let slot = match name.to_ascii_lowercase().as_str() {
            "host" => &mut request.host,
            "authorization" => &mut request.authorization,
            _ => continue,
        };
        // Two of them could mean different things to different readers.
        if slot.replace(value.trim().to_string()).is_some() {
            return None;
        }
    }
    Some(request)
}

/// Length of the head in `buffer`, with the empty line that ends it. `new_from` is where the bytes start
/// that were not searched before.
#[derive(Debug, PartialEq, Eq)]
enum HeadEnd {
    At(usize),
    Incomplete,
    TooLong,
}

fn find_head_end(buffer: &[u8], new_from: usize) -> HeadEnd {
    let from = new_from.saturating_sub(3);
    let end = buffer[from..]
        .windows(4)
        .position(|end| end == b"\r\n\r\n")
        .map(|at| from + at + 4);
    // One read can bring the end of the head and go past the limit at once.
    match end {
        Some(end) if end <= MAX_HEAD_BYTES => HeadEnd::At(end),
        None if buffer.len() < MAX_HEAD_BYTES => HeadEnd::Incomplete,
        _ => HeadEnd::TooLong,
    }
}

/// Reads one request. The inner `None` is a request that cannot be understood.
pub(super) async fn read_request(stream: &mut TcpStream) -> io::Result<Option<Request>> {
    let read = async {
        let mut buffer = Vec::with_capacity(1024);
        loop {
            let seen = buffer.len();
            if stream.read_buf(&mut buffer).await? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            match find_head_end(&buffer, seen) {
                HeadEnd::At(end) => {
                    let head = std::str::from_utf8(&buffer[..end - 4]).ok();
                    return Ok(head.and_then(parse_head));
                }
                HeadEnd::TooLong => return Ok(None),
                HeadEnd::Incomplete => {}
            }
        }
    };
    tokio::time::timeout(READ_TIMEOUT, read).await?
}

/// Sends `response` and closes the connection.
pub(super) async fn send(stream: &mut TcpStream, response: &Response, head_only: bool) {
    let extra = match response.status {
        401 => "WWW-Authenticate: Bearer realm=\"deja\"\r\n",
        405 => "Allow: GET, HEAD\r\n",
        _ => "",
    };
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n{SECURITY_HEADERS}{extra}\r\n",
        response.status,
        reason(response.status),
        response.content_type,
        response.body.len(),
    );
    let write = async {
        stream.write_all(head.as_bytes()).await?;
        if !head_only {
            stream.write_all(&response.body).await?;
        }
        stream.shutdown().await
    };
    if matches!(tokio::time::timeout(WRITE_TIMEOUT, write).await, Ok(Ok(()))) {
        let mut sink = tokio::io::sink();
        let _ = tokio::time::timeout(LINGER, tokio::io::copy(stream, &mut sink)).await;
    }
}

/// Whether a `Host` header names this computer. A web page that points its own domain at a loopback
/// address (DNS rebinding) sends that domain.
pub(super) fn is_loopback_host(host: &str) -> bool {
    let name = match host.strip_prefix('[') {
        Some(rest) => match rest.split_once(']') {
            Some((name, port)) if port.is_empty() || port.starts_with(':') => name,
            _ => return false,
        },
        None => host.split_once(':').map_or(host, |(name, _)| name),
    };
    name.eq_ignore_ascii_case("localhost")
        || name.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heads_are_parsed_strictly() {
        let request = parse_head(
            "GET /api/a%20b/%2e%2E?limit=5&goal=log+in%26out&x HTTP/1.1\r\nHOST: localhost:1\r\nAuthorization:  Bearer t ",
        )
        .unwrap();
        assert_eq!(request.path, "/api/a b/..");
        let query = [("limit", "5"), ("goal", "log in&out"), ("x", "")];
        assert_eq!(
            request.query,
            query.map(|(k, v)| (k.to_string(), v.to_string()))
        );
        assert_eq!(request.host.as_deref(), Some("localhost:1"));
        assert_eq!(request.authorization.as_deref(), Some("Bearer t"));

        for head in [
            "",
            "GET /",
            "GET / HTTP/2",
            "GET  / HTTP/1.1",
            "GET http://localhost/ HTTP/1.1",
            "GET /%2 HTTP/1.1",
            "GET /%+1 HTTP/1.1",
            "GET /%ff HTTP/1.1",
            "GET / HTTP/1.1\r\nHost: a\r\nHost: b",
            "GET / HTTP/1.1\r\nHost : a",
            "GET / HTTP/1.1\r\nHost: a\r\n folded",
        ] {
            assert_eq!(parse_head(head), None, "{head:?}");
        }
    }

    #[test]
    fn head_limit_also_holds_when_the_end_arrives_with_the_excess() {
        let head = |len: usize| [vec![b'a'; len - 4], b"\r\n\r\n".to_vec()].concat();
        let max = MAX_HEAD_BYTES;
        assert_eq!(find_head_end(&head(max), 0), HeadEnd::At(max));
        // All in one read, and with only the last byte in a read of its own.
        assert_eq!(find_head_end(&head(max + 1), 0), HeadEnd::TooLong);
        assert_eq!(find_head_end(&head(max + 1), max), HeadEnd::TooLong);
        assert_eq!(find_head_end(&vec![b'a'; max], 0), HeadEnd::TooLong);
        assert_eq!(find_head_end(&vec![b'a'; max - 1], 0), HeadEnd::Incomplete);
        // What follows the head does not count.
        let with_body = [head(20), vec![b'b'; max]].concat();
        assert_eq!(find_head_end(&with_body, 0), HeadEnd::At(20));
        assert_eq!(find_head_end(&head(20), 19), HeadEnd::At(20), "split end");
    }

    #[test]
    fn only_loopback_names_pass_the_host_check() {
        for host in [
            "localhost",
            "LOCALHOST:7788",
            "127.0.0.1:7788",
            "127.1.2.3",
            "[::1]:7788",
            "[::1]",
        ] {
            assert!(is_loopback_host(host), "{host}");
        }
        for host in [
            "",
            "evil.example",
            "localhost.evil.example",
            "127.0.0.1.evil.example:7788",
            "192.168.0.2",
            "0.0.0.0:7788",
            "[::1]evil",
            "[::1",
        ] {
            assert!(!is_loopback_host(host), "{host}");
        }
    }

    #[test]
    fn json_cannot_be_read_as_markup() {
        let value = serde_json::json!({"goal": "</script><img src=x onerror=1>&\u{2028}"});
        let body = String::from_utf8(Response::json(200, &value).body).unwrap();
        assert!(!body.contains(['<', '>', '&', '\u{2028}']), "{body}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).unwrap(),
            value
        );
    }
}
