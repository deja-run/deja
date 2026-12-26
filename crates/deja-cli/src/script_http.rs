//! HTTP client behind `http.*` calls in flow scripts.

use std::fmt;
use std::sync::OnceLock;
use std::time::Duration;

use deja_flow::{
    MAX_HTTP_REQUEST_BODY_BYTES, ScriptFormField, ScriptFormValue, ScriptHttpClient,
    ScriptHttpRequest, ScriptHttpResponse,
};
use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue, LOCATION};
use reqwest::{Client, Method, StatusCode, Url};
use tokio_util::sync::CancellationToken;

/// Time for one `http.*` call, including redirects and reading the body.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const MAX_REDIRECTS: usize = 10;

/// Sends the requests of flow scripts to any `http` or `https` address, including local ones, where
/// test backends often run. Flows are trusted code, but the servers they talk to are not, so:
///
/// - responses are limited in size and time;
/// - a redirect to another origin does not get the script's headers, is refused if it would get the
///   body, and never moves from `https` to `http`;
/// - errors name only the method, the scheme, and the host, because the rest can hold secrets.
#[derive(Debug, Default)]
pub struct ReqwestScriptHttpClient {
    client: OnceLock<Client>,
    /// Sends everything through this proxy, so that a replayed run is offline in its scripts too.
    proxy: Option<String>,
    /// The CA of that proxy, if it reads HTTPS.
    proxy_ca: Option<Vec<u8>>,
}

impl ScriptHttpClient for ReqwestScriptHttpClient {
    fn send(
        &self,
        request: &ScriptHttpRequest,
        cancel: &CancellationToken,
    ) -> Result<ScriptHttpResponse, String> {
        let url = Url::parse(&request.url).map_err(|_| "the URL is invalid".to_string())?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err("only http:// and https:// URLs are allowed".to_string());
        }
        let label = format!("{} {}", request.method, url.origin().ascii_serialization());
        let fail = |reason: &dyn fmt::Display| format!("{label}: {reason}");

        let method = Method::from_bytes(request.method.as_bytes())
            .map_err(|_| "the method is invalid".to_string())?;
        let mut headers = header_map(&request.headers).map_err(|err| fail(&err))?;
        let body = if request.form.is_empty() {
            request.body.clone().map(String::into_bytes)
        } else {
            let (content_type, body) = encode_form(&request.form).map_err(|err| fail(&err))?;
            // Only this one has the right boundary.
            headers.insert(CONTENT_TYPE, content_type);
            Some(body)
        };
        let client = self.client().map_err(|err| fail(&err))?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| fail(&"could not start the HTTP client"))?;
        runtime
            .block_on(async {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => Err("cancelled".to_string()),
                    result = tokio::time::timeout(
                        REQUEST_TIMEOUT,
                        send_following_redirects(client, method, url, headers, body),
                    ) => result.unwrap_or_else(|_| {
                        Err(format!("no complete response within {} s", REQUEST_TIMEOUT.as_secs()))
                    }),
                }
            })
            .map_err(|err| fail(&err))
    }
}

impl ReqwestScriptHttpClient {
    #[must_use]
    pub fn new(proxy: Option<String>, proxy_ca: Option<Vec<u8>>) -> Self {
        Self {
            client: OnceLock::new(),
            proxy,
            proxy_ca,
        }
    }

    fn client(&self) -> Result<&Client, String> {
        if let Some(client) = self.client.get() {
            return Ok(client);
        }
        let mut builder = Client::builder();
        if let Some(proxy) = &self.proxy {
            let proxy = reqwest::Proxy::all(proxy.as_str())
                .map_err(|_| "the proxy address is invalid".to_string())?;
            builder = builder.proxy(proxy);
        }
        if let Some(ca) = &self.proxy_ca {
            let ca = reqwest::Certificate::from_der(ca)
                .map_err(|_| "the CA of the proxy is invalid".to_string())?;
            builder = builder.tls_certs_merge([ca]);
        }
        let client = builder
            .redirect(reqwest::redirect::Policy::none())
            // Every call has its own runtime, and a connection cannot outlive the one it is from.
            .pool_max_idle_per_host(0)
            .user_agent(concat!("deja/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|_| "could not start the HTTP client".to_string())?;
        Ok(self.client.get_or_init(|| client))
    }
}

fn header_map(headers: &[(String, String)]) -> Result<HeaderMap, String> {
    let mut map = HeaderMap::new();
    for (name, value) in headers {
        let name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| "a header name is invalid".to_string())?;
        let mut value = HeaderValue::from_str(value)
            .map_err(|_| format!("the value of the `{name}` header is invalid"))?;
        value.set_sensitive(true);
        map.append(name, value);
    }
    Ok(map)
}

/// The `Content-Type` and the bytes of a `multipart/form-data` body.
fn encode_form(form: &[ScriptFormField]) -> Result<(HeaderValue, Vec<u8>), String> {
    // The same form has to give the same body, or a replayed run does not find its recorded response. The
    // recording hashes the body without its secrets, so the boundary must not depend on the values either.
    // It only changes if it occurs in one of them: a file could even hold an old request.
    let boundary = (0_u64..)
        .map(|number| format!("deja-form-boundary-{number:016x}"))
        .find(|boundary| {
            !form.iter().any(|field| {
                let bytes = match &field.value {
                    ScriptFormValue::Text(text) => text.as_bytes(),
                    ScriptFormValue::File { bytes, .. } => bytes,
                };
                bytes
                    .windows(boundary.len())
                    .any(|part| part == boundary.as_bytes())
            })
        })
        .ok_or("the form is invalid")?;

    // As browsers do it.
    let quoted = |name: &str| {
        name.replace('\r', "%0D")
            .replace('\n', "%0A")
            .replace('"', "%22")
    };
    let mut body = Vec::new();
    for field in form {
        let name = quoted(&field.name);
        body.extend_from_slice(
            format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"").as_bytes(),
        );
        match &field.value {
            ScriptFormValue::Text(text) => {
                body.extend_from_slice(b"\r\n\r\n");
                body.extend_from_slice(text.as_bytes());
            }
            ScriptFormValue::File {
                file_name,
                media_type,
                bytes,
            } => {
                let media_type = media_type
                    .as_deref()
                    .unwrap_or_else(|| media_type_of(file_name));
                if !is_media_type(media_type) {
                    return Err("a mediaType in multipartForm is invalid".to_string());
                }
                let file_name = quoted(file_name);
                body.extend_from_slice(
                    format!("; filename=\"{file_name}\"\r\nContent-Type: {media_type}\r\n\r\n")
                        .as_bytes(),
                );
                body.extend_from_slice(bytes);
            }
        }
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    if body.len() > MAX_HTTP_REQUEST_BODY_BYTES {
        return Err(format!(
            "multipartForm is larger than {} MiB",
            MAX_HTTP_REQUEST_BODY_BYTES / (1024 * 1024)
        ));
    }
    let content_type = HeaderValue::from_str(&format!("multipart/form-data; boundary={boundary}"))
        .map_err(|_| "the form is invalid".to_string())?;
    Ok((content_type, body))
}

/// `type/subtype`, maybe with parameters. No control characters, which could start another header.
fn is_media_type(media_type: &str) -> bool {
    let is_token = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$&-^_.+".contains(&b))
    };
    media_type.bytes().all(|b| matches!(b, b' '..=b'~'))
        && media_type
            .split(';')
            .next()
            .and_then(|kind| kind.trim().split_once('/'))
            .is_some_and(|(kind, subtype)| is_token(kind) && is_token(subtype))
}

fn media_type_of(file_name: &str) -> &'static str {
    let extension = file_name.rsplit_once('.').map(|(_, extension)| extension);
    match extension.unwrap_or("").to_ascii_lowercase().as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "heic" => "image/heic",
        "mp4" => "video/mp4",
        "mov" => "video/quicktime",
        "pdf" => "application/pdf",
        "json" => "application/json",
        "csv" => "text/csv",
        "txt" => "text/plain",
        "zip" => "application/zip",
        _ => "application/octet-stream",
    }
}

async fn send_following_redirects(
    client: &Client,
    mut method: Method,
    mut url: Url,
    mut headers: HeaderMap,
    mut body: Option<Vec<u8>>,
) -> Result<ScriptHttpResponse, String> {
    for _ in 0..=MAX_REDIRECTS {
        let mut request = client
            .request(method.clone(), url.clone())
            .headers(headers.clone());
        if let Some(ref body) = body {
            request = request.body(body.clone());
        }
        let response = request.send().await.map_err(|err| describe(&err))?;
        let status = response.status();
        let Some(location) = redirect_target(&response) else {
            return read_response(response).await;
        };

        // Like browsers: only 307 and 308 keep the method and the body.
        let becomes_get = status == StatusCode::SEE_OTHER && method != Method::HEAD
            || matches!(status, StatusCode::MOVED_PERMANENTLY | StatusCode::FOUND)
                && method == Method::POST;
        if becomes_get {
            method = Method::GET;
            body = None;
            headers.remove(CONTENT_TYPE);
        }
        let mut next = url
            .join(&location)
            .map_err(|_| "the server redirected to an invalid URL".to_string())?;
        if !matches!(next.scheme(), "http" | "https")
            || url.scheme() == "https" && next.scheme() == "http"
        {
            return Err("the server redirected to an insecure or unsupported URL".to_string());
        }
        if next.origin() != url.origin() {
            // The script chose who gets the body, not the server.
            if body.is_some() {
                return Err(
                    "the server redirected the request to another origin, which must not get its body"
                        .to_string(),
                );
            }
            let kept = [ACCEPT, CONTENT_TYPE];
            headers = headers
                .iter()
                .filter(|(name, _)| kept.contains(name))
                .map(|(name, value)| (name.clone(), value.clone()))
                .collect();
        } else if next.username().is_empty() && next.password().is_none() {
            // Same origin: keep the credentials that the script put into the URL.
            let _ = next.set_username(url.username());
            let _ = next.set_password(url.password());
        }
        url = next;
    }
    Err(format!("more than {MAX_REDIRECTS} redirects"))
}

fn redirect_target(response: &reqwest::Response) -> Option<String> {
    let redirects = matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308);
    let location = response.headers().get(LOCATION).filter(|_| redirects)?;
    Some(String::from_utf8_lossy(location.as_bytes()).into_owned())
}

async fn read_response(mut response: reqwest::Response) -> Result<ScriptHttpResponse, String> {
    let status = response.status().as_u16();
    let headers = response
        .headers()
        .iter()
        .map(|(name, value)| {
            let value = String::from_utf8_lossy(value.as_bytes()).into_owned();
            (name.to_string(), value)
        })
        .collect();
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|err| describe(&err))? {
        if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
            return Err(format!(
                "the response is larger than {} MiB",
                MAX_RESPONSE_BYTES / (1024 * 1024)
            ));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(ScriptHttpResponse {
        status,
        headers,
        body: String::from_utf8_lossy(&body).into_owned(),
    })
}

/// The text of a `reqwest` error can contain the whole URL, so use only its kind.
fn describe(err: &reqwest::Error) -> String {
    if err.is_connect() {
        "could not connect"
    } else if err.is_timeout() {
        "timed out"
    } else if err.is_body() || err.is_decode() {
        "the connection broke while reading the response"
    } else {
        "the request failed"
    }
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::mpsc;
    use std::time::Instant;

    /// Answers one connection per reply. Returns the origin and the raw requests.
    fn serve(replies: Vec<String>) -> (String, mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let (sender, requests) = mpsc::channel();
        std::thread::spawn(move || {
            for reply in replies {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = sender.send(read_request(&mut stream));
                let _ = stream.write_all(reply.as_bytes());
            }
        });
        (origin, requests)
    }

    fn read_request(stream: &mut TcpStream) -> String {
        let mut raw = Vec::new();
        let mut buffer = [0; 4096];
        loop {
            let text = String::from_utf8_lossy(&raw).to_ascii_lowercase();
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let length = head
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length: "))
                    .map_or(0, |length| length.trim().parse().unwrap());
                if body.len() >= length {
                    return String::from_utf8(raw).unwrap();
                }
            }
            let read = stream.read(&mut buffer).unwrap();
            assert!(read > 0, "connection closed early");
            raw.extend_from_slice(&buffer[..read]);
        }
    }

    fn reply(status: &str, headers: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n{headers}\r\n{body}",
            body.len()
        )
    }

    fn request(method: &str, url: String, body: Option<&str>) -> ScriptHttpRequest {
        ScriptHttpRequest {
            method: method.to_string(),
            url,
            headers: vec![
                ("Accept".to_string(), "text/plain".to_string()),
                ("X-Api-Key".to_string(), "header-secret".to_string()),
            ],
            body: body.map(str::to_string),
            form: Vec::new(),
        }
    }

    fn send(request: &ScriptHttpRequest) -> Result<ScriptHttpResponse, String> {
        ReqwestScriptHttpClient::default().send(request, &CancellationToken::new())
    }

    #[test]
    fn sends_the_request_and_returns_error_statuses_too() {
        let (origin, requests) = serve(vec![reply("404 Not Found", "x-a: 1\r\n", "caf\u{e9}")]);
        let response = send(&request("PUT", format!("{origin}/a?b=c"), Some("{}"))).unwrap();
        assert_eq!(
            (response.status, response.body.as_str()),
            (404, "caf\u{e9}")
        );
        assert!(
            response
                .headers
                .contains(&("x-a".to_string(), "1".to_string()))
        );
        let sent = requests.recv().unwrap();
        assert!(sent.starts_with("PUT /a?b=c HTTP/1.1\r\n"), "{sent}");
        assert!(sent.contains("x-api-key: header-secret\r\n"), "{sent}");
        assert!(sent.ends_with("\r\n\r\n{}"), "{sent}");
    }

    #[test]
    fn the_same_form_always_gives_the_same_body() {
        let form = |text: &str, bytes: &[u8]| {
            vec![
                ScriptFormField {
                    name: "token".to_string(),
                    value: ScriptFormValue::Text(text.to_string()),
                },
                ScriptFormField {
                    name: "file".to_string(),
                    value: ScriptFormValue::File {
                        file_name: "a.bin".to_string(),
                        media_type: None,
                        bytes: bytes.to_vec(),
                    },
                },
            ]
        };
        let first = encode_form(&form("one", b"x")).unwrap();
        assert_eq!(encode_form(&form("one", b"x")).unwrap(), first);
        // Another secret, which a recording leaves out, does not change the rest.
        let other = encode_form(&form("two", b"x")).unwrap();
        assert_eq!(other.0, first.0);

        // The texts and what is around the files count for the limit, too.
        let limit = MAX_HTTP_REQUEST_BODY_BYTES;
        let around = first.1.len() - 1;
        let largest = encode_form(&form("one", &vec![b'x'; limit - around])).unwrap();
        assert_eq!(largest.1.len(), limit);
        let err = encode_form(&form("one", &vec![b'x'; limit - around + 1])).unwrap_err();
        assert!(err.contains("larger than 32 MiB"), "{err}");

        // An old request in a file does not end the part.
        let nested = encode_form(&form("one", &first.1)).unwrap();
        assert_ne!(nested.0, first.0);
        assert_eq!(encode_form(&form("one", &first.1)).unwrap(), nested);
    }

    #[test]
    fn a_form_is_sent_as_multipart() {
        let (origin, requests) = serve(vec![reply("200 OK", "", "")]);
        let mut upload = request("POST", format!("{origin}/upload"), None);
        upload
            .headers
            .push(("Content-Type".to_string(), "text/plain".to_string()));
        upload.form = vec![
            ScriptFormField {
                name: "a\"\r\nX: 1".to_string(),
                value: ScriptFormValue::Text("caf\u{e9}\r\n".to_string()),
            },
            ScriptFormField {
                name: "file".to_string(),
                value: ScriptFormValue::File {
                    file_name: "notes.TXT".to_string(),
                    media_type: None,
                    bytes: b"hello".to_vec(),
                },
            },
        ];
        assert_eq!(send(&upload).unwrap().status, 200);
        let sent = requests.recv().unwrap();
        let (head, body) = sent.split_once("\r\n\r\n").unwrap();
        let types: Vec<&str> = head
            .lines()
            .filter_map(|line| line.strip_prefix("content-type: "))
            .collect();
        let [content_type] = types[..] else {
            panic!("{head}");
        };
        let boundary = content_type
            .strip_prefix("multipart/form-data; boundary=")
            .unwrap();
        assert_eq!(
            body,
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"a%22%0D%0AX: 1\"\r\n\r\n\
                 caf\u{e9}\r\n\r\n\
                 --{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"notes.TXT\"\r\n\
                 Content-Type: text/plain\r\n\r\nhello\r\n--{boundary}--\r\n"
            )
        );

        for wrong in ["png", "image/", "image/png\r\nX: 1", "caf\u{e9}/x"] {
            let ScriptFormValue::File { media_type, .. } = &mut upload.form[1].value else {
                unreachable!();
            };
            *media_type = Some(wrong.to_string());
            let err = send(&upload).unwrap_err();
            assert!(err.contains("mediaType"), "{err}");
        }
    }

    #[test]
    fn redirects_keep_headers_only_on_the_same_origin() {
        let (other, other_requests) = serve(vec![reply("200 OK", "", "done")]);
        let (origin, requests) = serve(vec![
            reply("302 Found", "location: /next\r\n", ""),
            reply(
                "307 Temporary Redirect",
                &format!("location: {other}/end\r\n"),
                "",
            ),
        ]);
        let response = send(&request("POST", format!("{origin}/start"), Some("body"))).unwrap();
        assert_eq!(response.body, "done");
        assert!(requests.recv().unwrap().starts_with("POST /start"));
        let second = requests.recv().unwrap();
        assert!(second.starts_with("GET /next"), "{second}");
        assert!(second.contains("header-secret"), "{second}");
        let last = other_requests.recv().unwrap();
        assert!(last.starts_with("GET /end"), "{last}");
        assert!(last.contains("accept: text/plain"), "{last}");
        assert!(!last.contains("header-secret"), "{last}");
    }

    #[test]
    fn a_body_is_resent_only_to_the_same_origin() {
        for (status, method) in [
            ("307 Temporary Redirect", "POST"),
            ("308 Permanent Redirect", "POST"),
            // Only POST turns into GET here, so PUT would keep its body.
            ("302 Found", "PUT"),
        ] {
            let (other, other_requests) = serve(vec![reply("200 OK", "", "leaked")]);
            let (origin, _requests) = serve(vec![reply(
                status,
                &format!("location: {other}/end\r\n"),
                "",
            )]);
            let err = send(&request(
                method,
                format!("{origin}/start"),
                Some("body-secret"),
            ))
            .unwrap_err();
            assert!(err.contains("another origin"), "{status}: {err}");
            assert!(!err.contains("body-secret"), "{status}: {err}");
            assert!(other_requests.try_recv().is_err(), "{status}");
        }

        for status in ["307 Temporary Redirect", "308 Permanent Redirect"] {
            let (origin, requests) = serve(vec![
                reply(status, "location: /next\r\n", ""),
                reply("200 OK", "", "done"),
            ]);
            let response = send(&request("POST", format!("{origin}/start"), Some("body"))).unwrap();
            assert_eq!(response.body, "done");
            assert!(requests.recv().unwrap().starts_with("POST /start"));
            let second = requests.recv().unwrap();
            assert!(second.starts_with("POST /next"), "{second}");
            assert!(second.ends_with("\r\n\r\nbody"), "{second}");
        }

        // Without a body there is nothing to protect.
        let (other, _other_requests) = serve(vec![reply("200 OK", "", "done")]);
        let location = format!("location: {other}/end\r\n");
        let (origin, _requests) = serve(vec![reply("307 Temporary Redirect", &location, "")]);
        assert_eq!(send(&request("GET", origin, None)).unwrap().body, "done");
    }

    #[test]
    fn endless_redirects_and_unsafe_targets_fail() {
        let (origin, _requests) = serve(vec![reply("302 Found", "location: /\r\n", ""); 11]);
        let err = send(&request("GET", origin, None)).unwrap_err();
        assert!(err.ends_with("more than 10 redirects"), "{err}");
        let (origin, _requests) = serve(vec![reply(
            "302 Found",
            "location: file:///etc/hosts\r\n",
            "",
        )]);
        let err = send(&request("GET", origin, None)).unwrap_err();
        assert!(err.contains("unsupported URL"), "{err}");
    }

    #[test]
    fn large_responses_fail() {
        let body = "x".repeat(MAX_RESPONSE_BYTES + 1);
        let (origin, _requests) = serve(vec![reply("200 OK", "", &body)]);
        let err = send(&request("GET", origin, None)).unwrap_err();
        assert!(err.contains("larger than 2 MiB"), "{err}");
    }

    #[test]
    fn errors_show_only_the_method_and_the_origin() {
        // A port that nothing listens on.
        let port = {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let url = format!("http://user:url-secret@127.0.0.1:{port}/path-secret?q=query-secret");
        let err = send(&request("POST", url, Some("body-secret"))).unwrap_err();
        assert_eq!(
            err,
            format!("POST http://127.0.0.1:{port}: could not connect")
        );

        let mut bad_header = request("GET", "http://127.0.0.1/".to_string(), None);
        bad_header.headers[1].1 = "line\nsecret".to_string();
        let err = send(&bad_header).unwrap_err();
        assert!(!err.contains("secret"), "{err}");

        for url in ["file:///etc/hosts", "ftp://example.com/secret", "secret"] {
            let err = send(&request("GET", url.to_string(), None)).unwrap_err();
            assert!(!err.contains("secret"), "{err}");
        }
    }

    #[test]
    fn cancelling_stops_a_waiting_request() {
        // Accepts connections (through the backlog) but never answers.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let cancel = CancellationToken::new();
        let canceller = cancel.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            canceller.cancel();
        });
        let started = Instant::now();
        let err = ReqwestScriptHttpClient::default()
            .send(&request("GET", url, None), &cancel)
            .unwrap_err();
        assert!(err.ends_with("cancelled"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(10));
    }
}
