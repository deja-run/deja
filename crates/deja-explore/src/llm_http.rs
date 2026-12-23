//! The one way Déjà talks to a model: an OpenAI-compatible `chat/completions` endpoint of the user's
//! choice, with the user's own key.
//!
//! No error of this module holds the URL, the key, the prompt, or anything the server said.

use std::collections::BTreeMap;
use std::time::Duration;

use reqwest::{Client, Url};
use serde::Deserialize;
use serde_json::{Value, json};
use thiserror::Error;

pub const ENV_BASE_URL: &str = "DEJA_MODEL_BASE_URL";
pub const ENV_API_KEY: &str = "DEJA_MODEL_API_KEY";
pub const ENV_MODEL: &str = "DEJA_MODEL_NAME";

/// For the whole request, including reading the answer.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
pub(crate) const MAX_RESPONSE_BYTES: usize = 256 * 1024;

/// The value of a variable, or `None` if it is missing or blank.
pub(crate) fn env_value<'a>(env: &'a BTreeMap<String, String>, name: &str) -> Option<&'a str> {
    env.get(name)
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
}

/// Why there is no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub(crate) enum ModelHttpError {
    #[error("timed out")]
    TimedOut,
    #[error("could not connect")]
    NotConnected,
    #[error("the connection failed")]
    Failed,
    #[error("HTTP status {0}")]
    Status(u16),
    #[error("the answer is larger than {} KiB", MAX_RESPONSE_BYTES / 1024)]
    TooLarge,
    #[error("the answer is not a chat completion")]
    NotACompletion,
}

impl From<reqwest::Error> for ModelHttpError {
    /// The text of a `reqwest` error can contain the whole URL, so use only its kind.
    fn from(err: reqwest::Error) -> Self {
        if err.is_timeout() {
            Self::TimedOut
        } else if err.is_connect() {
            Self::NotConnected
        } else {
            Self::Failed
        }
    }
}

#[derive(Deserialize)]
struct Completion {
    /// Only the first one is used, so the others may look like anything.
    choices: Vec<Value>,
}

#[derive(Deserialize)]
struct CompletionChoice {
    message: CompletionMessage,
}

#[derive(Deserialize)]
struct CompletionMessage {
    content: Option<String>,
}

/// A model behind a `chat/completions` endpoint. Not `Debug`, because it holds the key.
pub(crate) struct ModelClient {
    client: Client,
    endpoint: Url,
    api_key: Option<String>,
    model: String,
}

impl ModelClient {
    /// `base_url` is what comes before `/chat/completions`, such as `https://api.example.com/v1`.
    pub(crate) fn new(base_url: &str, model: &str, api_key: Option<&str>) -> Result<Self, String> {
        let endpoint = completions_url(base_url)?;
        let client = Client::builder()
            // A redirect could take the key and the prompt to another host.
            .redirect(reqwest::redirect::Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .user_agent(concat!("deja/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|_| "could not start the HTTP client".to_string())?;
        Ok(Self {
            client,
            endpoint,
            api_key: api_key.map(str::to_string),
            model: model.to_string(),
        })
    }

    pub(crate) fn model(&self) -> &str {
        &self.model
    }

    /// The text of the first choice, which is empty if the model sent none.
    pub(crate) async fn complete(
        &self,
        system: &str,
        user: &str,
    ) -> Result<String, ModelHttpError> {
        let mut request = self.client.post(self.endpoint.clone()).json(&json!({
            "model": self.model,
            "messages": [
                { "role": "system", "content": system },
                { "role": "user", "content": user },
            ],
        }));
        if let Some(key) = &self.api_key {
            request = request.bearer_auth(key);
        }
        let mut response = request.send().await?;
        if !response.status().is_success() {
            // Without the body, which can repeat the key or the prompt.
            return Err(ModelHttpError::Status(response.status().as_u16()));
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err(ModelHttpError::TooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        let completion: Completion =
            serde_json::from_slice(&body).map_err(|_| ModelHttpError::NotACompletion)?;
        let Some(first) = completion.choices.into_iter().next() else {
            return Ok(String::new());
        };
        let choice: CompletionChoice =
            serde_json::from_value(first).map_err(|_| ModelHttpError::NotACompletion)?;
        Ok(choice.message.content.unwrap_or_default())
    }
}

/// Only `https`, or `http` to this computer.
fn completions_url(base_url: &str) -> Result<Url, String> {
    let mut url = Url::parse(base_url).map_err(|_| format!("{ENV_BASE_URL} is not a valid URL"))?;
    let is_loopback = match url.host_str() {
        Some("localhost" | "[::1]") => true,
        Some(host) => host
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|ip| ip.is_loopback()),
        None => false,
    };
    if url.scheme() != "https" && !(url.scheme() == "http" && is_loopback) {
        return Err(format!(
            "{ENV_BASE_URL} must use https, except for a model on this machine"
        ));
    }
    // On the path only, so that a query such as `?api-version=1` stays at the end.
    let path = format!("{}/chat/completions", url.path().trim_end_matches('/'));
    url.set_path(&path);
    Ok(url)
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;

    use serde_json::json;

    /// Answers one request and returns the base URL and what it got.
    pub(crate) fn serve(status: &str, body: String) -> (String, mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}/v1", listener.local_addr().unwrap());
        let head = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nLocation: https://example.com/\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let (send, receive) = mpsc::channel();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut buffer = [0; 4096];
            loop {
                let read = stream.read(&mut buffer).unwrap();
                assert_ne!(read, 0, "the request ended early");
                request.extend_from_slice(&buffer[..read]);
                let text = String::from_utf8_lossy(&request).to_string();
                let length = text.lines().find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().unwrap())
                });
                if let Some((head, body)) = text.split_once("\r\n\r\n")
                    && !head.is_empty()
                    && body.len() >= length.unwrap_or(0)
                {
                    send.send(text).unwrap();
                    break;
                }
            }
            // The client hangs up early on answers that are too large.
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(body.as_bytes());
        });
        (base, receive)
    }

    pub(crate) fn completion(content: &str) -> String {
        json!({ "choices": [{ "message": { "content": content } }] }).to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{completion, serve};
    use super::*;

    #[test]
    fn only_https_or_this_computer() {
        for (base, endpoint) in [
            (
                "https://x.example/v1",
                "https://x.example/v1/chat/completions",
            ),
            (
                "https://x.example/v1//",
                "https://x.example/v1/chat/completions",
            ),
            ("https://x.example", "https://x.example/chat/completions"),
            (
                "https://x.example/v1?api-version=1",
                "https://x.example/v1/chat/completions?api-version=1",
            ),
            (
                "http://localhost:11434/v1",
                "http://localhost:11434/v1/chat/completions",
            ),
            (
                "http://127.0.0.2:1/v1",
                "http://127.0.0.2:1/v1/chat/completions",
            ),
            ("http://[::1]:1/v1", "http://[::1]:1/v1/chat/completions"),
        ] {
            assert_eq!(completions_url(base).unwrap().as_str(), endpoint);
        }
        for refused in [
            "http://x.example/v1",
            "http://localhost.x.example/v1",
            "http://127.0.0.1.example.com",
            "http://192.168.0.1/v1",
            "file:///v1",
            "mailto:secret@x.example",
            "nonsense",
        ] {
            let err = completions_url(refused).unwrap_err();
            assert!(!err.contains(refused), "{err}");
        }
    }

    #[tokio::test]
    async fn errors_say_nothing_about_the_request_or_the_answer() {
        for (status, body, expected) in [
            (
                "401 Unauthorized",
                "bad key test-key".to_string(),
                ModelHttpError::Status(401),
            ),
            (
                "307 Temporary Redirect",
                String::new(),
                ModelHttpError::Status(307),
            ),
            (
                "200 OK",
                "x".repeat(MAX_RESPONSE_BYTES + 1),
                ModelHttpError::TooLarge,
            ),
            (
                "200 OK",
                "test-key".to_string(),
                ModelHttpError::NotACompletion,
            ),
        ] {
            let (base, _requests) = serve(status, body);
            let client = ModelClient::new(&base, "m", Some("test-key")).unwrap();
            let err = client.complete("system", "user").await.unwrap_err();
            assert_eq!(err, expected);
            assert!(!err.to_string().contains("test-key"));
        }
        // Nothing listens on the port of a listener that is gone.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let base = format!("http://127.0.0.1:{port}/v1?key=test-key");
        let client = ModelClient::new(&base, "m", None).unwrap();
        let err = client.complete("system", "user").await.unwrap_err();
        assert_eq!(err, ModelHttpError::NotConnected);
    }

    #[tokio::test]
    async fn only_the_first_choice_has_to_be_valid() {
        let ask = async |body: &str| {
            let (base, _requests) = serve("200 OK", body.to_string());
            let client = ModelClient::new(&base, "m", None).unwrap();
            client.complete("s", "u").await
        };
        let valid = r#"{"choices":[{"message":{"content":"hello"}},{"index":1}]}"#;
        assert_eq!(ask(valid).await.unwrap(), "hello");
        for malformed in [
            r#"{"choices":[{"index":0},{"message":{"content":"hello"}}]}"#,
            r#"{"choices":[null]}"#,
            r#"{"choices":{}}"#,
            r#"{}"#,
        ] {
            let answer = ask(malformed).await;
            assert_eq!(answer, Err(ModelHttpError::NotACompletion), "{malformed}");
        }
    }

    #[tokio::test]
    async fn an_answer_without_text_is_empty() {
        for body in [
            r#"{"choices":[]}"#,
            r#"{"choices":[{"message":{"content":null}}]}"#,
            r#"{"choices":[{"message":{}}]}"#,
        ] {
            let (base, _requests) = serve("200 OK", body.to_string());
            let client = ModelClient::new(&base, "m", None).unwrap();
            assert_eq!(client.complete("s", "u").await.unwrap(), "");
        }
        let (base, _requests) = serve("200 OK", completion("hello"));
        let client = ModelClient::new(&base, "m", None).unwrap();
        assert_eq!(client.complete("s", "u").await.unwrap(), "hello");
    }
}
