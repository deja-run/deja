//! App-state checkpoints for Web: the URL, cookies, `localStorage` and `sessionStorage` of a browser
//! context, saved as one JSON file.
//!
//! The file and everything here hold session cookies and tokens. The types have no `Debug`, and errors
//! name an origin or a kind of data at most, never a value, a cookie, or the rest of a URL.
//!
//! Storage can only be read and written by a page of its origin. For all origins but the current one, and
//! for all of them on a restore, that page is an empty one: Chromium asks the driver for its content
//! ([`BLANK_PATH`]), so neither the app nor its server notice anything.
//!
//! What this format cannot hold, such as IndexedDB, makes the snapshot fail as unsupported while the page
//! of the app is still untouched.

use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use deja_flow::{DriverCapability, DriverError, UnsupportedCapability};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use super::{ActiveHandle, WebDriver};
use crate::error::{Result, WebDriverError, map_web_err};
use crate::input::validate_loopback_http_url;

const STATE_FILE: &str = "storage-state.json";
const STATE_VERSION: u32 = 1;
/// Chromium keeps at most about 10 MiB per origin, so anything larger is not a file of ours.
const MAX_STATE_BYTES: u64 = 256 * 1024 * 1024;

/// Path of the empty pages. It must differ from every page of the app, because going from
/// `/` to `/#home` would not load the app.
const BLANK_PATH: &str = "/__deja_checkpoint_storage__";
/// `<!doctype html><link rel="icon" href="data:,">`, which keeps Chromium from asking for a favicon.
const BLANK_PAGE_BASE64: &str = "PCFkb2N0eXBlIGh0bWw+PGxpbmsgcmVsPSJpY29uIiBocmVmPSJkYXRhOiwiPg==";

/// Reads the storage of a page. It changes nothing, and does not see what the app did to the built-ins,
/// because it runs in a world of its own.
const READ_STORAGE: &str = r#"(async () => {
  const read = (storage) => {
    const items = [];
    for (let i = 0; i < storage.length; i++) {
      const name = storage.key(i);
      const value = storage.getItem(name);
      // Throws for text that JSON would not carry unchanged.
      encodeURIComponent(name);
      encodeURIComponent(value);
      items.push({ name, value });
    }
    return items;
  };
  const hasFiles = async () => {
    let root;
    try {
      root = await navigator.storage.getDirectory();
    } catch {
      return false;
    }
    for await (const _ of root.keys()) return true;
    return false;
  };
  try {
    const unsaved = [];
    if ((await indexedDB.databases()).length > 0) unsaved.push("IndexedDB");
    if (self.caches && (await caches.keys()).length > 0) unsaved.push("Cache Storage");
    if (navigator.serviceWorker && (await navigator.serviceWorker.getRegistrations()).length > 0) {
      unsaved.push("a service worker");
    }
    if (await hasFiles()) unsaved.push("private files");
    return {
      url: location.href,
      origin: location.origin,
      localStorage: read(localStorage),
      sessionStorage: read(sessionStorage),
      unsaved,
    };
  } catch (error) {
    return { error: String(error && error.name) };
  }
})()"#;

/// Fills the storage of an empty page from its argument, and checks it.
const WRITE_STORAGE: &str = r#"(({ origin, localStorage: local, sessionStorage: session }) => {
  const write = (storage, items) => {
    storage.clear();
    for (const { name, value } of items) storage.setItem(name, value);
    return (
      storage.length === items.length &&
      items.every(({ name, value }) => storage.getItem(name) === value)
    );
  };
  try {
    if (location.origin !== origin) return "another origin was loaded";
    return write(localStorage, local) && write(sessionStorage, session)
      ? "ok"
      : "a value was not kept";
  } catch (error) {
    return String(error && error.name);
  }
})"#;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StorageItem {
    name: String,
    value: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OriginStorage {
    origin: String,
    local_storage: Vec<StorageItem>,
    session_storage: Vec<StorageItem>,
}

/// A CDP `Network.CookieParam`, which is also what is read of a `Network.Cookie`.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Cookie {
    name: String,
    value: String,
    domain: String,
    path: String,
    /// In seconds since the epoch. Negative or absent for a session cookie.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires: Option<f64>,
    http_only: bool,
    secure: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    same_site: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    priority: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source_scheme: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source_port: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    partition_key: Option<Value>,
}

impl Cookie {
    /// What tells two cookies apart, and the value.
    fn identity(&self) -> (&str, &str, &str, &str, Option<String>) {
        (
            &self.name,
            &self.domain,
            &self.path,
            &self.value,
            self.partition_key.as_ref().map(Value::to_string),
        )
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct StorageState {
    version: u32,
    /// The page that the app showed.
    url: String,
    cookies: Vec<Cookie>,
    origins: Vec<OriginStorage>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PageStorage {
    url: String,
    unsaved: Vec<String>,
    #[serde(flatten)]
    storage: OriginStorage,
}

/// Where the next launch of `app_url` continues after a restore.
pub(super) struct Resume {
    app_url: String,
    url: String,
}

impl std::fmt::Debug for Resume {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Resume").finish_non_exhaustive()
    }
}

/// The origin of an `http` or `https` URL as Chromium writes it.
pub(crate) fn http_origin(url: &str) -> Option<&str> {
    let scheme = ["http://", "https://"]
        .into_iter()
        .find(|scheme| url.starts_with(scheme))?;
    let rest = &url[scheme.len()..];
    let authority = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    (authority > 0).then(|| &url[..scheme.len() + authority])
}

fn invalid(detail: &str) -> WebDriverError {
    WebDriverError::InvalidArgument(format!("the saved browser state {detail}"))
}

fn unsupported(reason: impl Into<String>) -> DriverError {
    DriverError::Unsupported(UnsupportedCapability {
        platform: "web".to_string(),
        capability: DriverCapability::StateCheckpoints,
        reason: reason.into(),
    })
}

/// Whether a cookie belongs to a server on this computer. The domain can start with a dot. A partitioned
/// cookie was set inside of a page of its top-level site, which has to be from this computer too.
fn is_local_cookie(cookie: &Cookie) -> bool {
    let host = cookie.domain.strip_prefix('.').unwrap_or(&cookie.domain);
    let is_local_partition = cookie.partition_key.as_ref().is_none_or(|key| {
        // Older browsers only name the site.
        let site = key.get("topLevelSite").unwrap_or(key);
        site.as_str()
            .is_some_and(|site| validate_loopback_http_url(site).is_ok())
    });
    is_local_partition && ["127.0.0.1", "localhost", "[::1]", "::1"].contains(&host)
}

impl StorageState {
    /// Whether everything is from this computer. Sessions of real sites do not belong in a file.
    fn is_local(&self) -> bool {
        let is_local = |entry: &OriginStorage| validate_loopback_http_url(&entry.origin).is_ok();
        self.origins.iter().all(is_local) && self.cookies.iter().all(is_local_cookie)
    }

    /// Writes the state into the new directory `dir`. Only the owner can read either of them.
    fn save(&self, dir: &Path) -> Result<()> {
        let io = |source| WebDriverError::Io {
            context: "save the browser state".to_string(),
            source,
        };
        let bytes = serde_json::to_vec(self).map_err(|_| invalid("cannot be encoded"))?;
        let mut builder = fs::DirBuilder::new();
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
            builder.mode(0o700);
            options.mode(0o600);
        }
        builder.create(dir).map_err(io)?;
        options
            .open(dir.join(STATE_FILE))
            .and_then(|mut file| file.write_all(&bytes))
            .map_err(io)
    }

    /// Reads and checks a saved state. Errors never quote it.
    pub(super) fn load(dir: &Path) -> Result<Self> {
        let io = |source| WebDriverError::Io {
            context: "read the saved browser state".to_string(),
            source,
        };
        let path = dir.join(STATE_FILE);
        if !fs::symlink_metadata(&path).map_err(io)?.is_file() {
            return Err(invalid("is not a regular file"));
        }
        let mut bytes = Vec::new();
        let file = fs::File::open(&path).map_err(io)?;
        file.take(MAX_STATE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(io)?;
        if bytes.len() as u64 > MAX_STATE_BYTES {
            return Err(invalid("is too large"));
        }
        // The error of serde_json can quote the text.
        let state: Self = serde_json::from_slice(&bytes).map_err(|_| invalid("is damaged"))?;
        if state.version != STATE_VERSION {
            return Err(invalid("has an unknown version"));
        }
        if validate_loopback_http_url(&state.url).is_err()
            || state
                .origins
                .iter()
                .any(|entry| http_origin(&entry.origin) != Some(&entry.origin))
        {
            return Err(invalid("has an invalid URL"));
        }
        if !state.is_local() {
            return Err(invalid("has data of a site that is not on this computer"));
        }
        Ok(state)
    }
}

impl WebDriver {
    /// Checkpoints are off while flows may open remote sites. Redirects and sign-in pages would make it
    /// too easy to save a real session by accident.
    pub(super) fn refuse_remote_checkpoints(&self) -> std::result::Result<(), DriverError> {
        if self.config.allow_remote_url {
            return Err(unsupported(
                "the run may open sites that are not on this computer, whose sessions checkpoints never save",
            ));
        }
        Ok(())
    }

    fn set_resume(&self, resume: Option<Resume>) {
        *self.resume.lock().unwrap_or_else(|p| p.into_inner()) = resume;
    }

    pub(super) fn clear_resume(&self) {
        self.set_resume(None);
    }

    /// The page to continue on, if a restore for `app_url` was the last thing that happened.
    pub(super) fn take_resume(&self, app_url: &str) -> Option<String> {
        let resume = self
            .resume
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()?;
        (resume.app_url == app_url).then_some(resume.url)
    }

    /// Opens the restored page `url`. The empty pages of the restore are then gone from the history, so
    /// `back` cannot end up on one.
    pub(super) async fn resume_page(
        &self,
        handle: &ActiveHandle,
        app_url: &str,
        url: &str,
        cancel: &CancellationToken,
    ) -> Result<()> {
        self.navigate_and_settle(handle, url, cancel)
            .await
            .map_err(|err| match err {
                WebDriverError::NavigationFailed { detail, .. } => {
                    // The restored URL can hold a token.
                    WebDriverError::NavigationFailed {
                        target: http_origin(url).unwrap_or(app_url).to_string(),
                        detail,
                    }
                }
                other => other,
            })?;
        self.page_call(handle, "Page.resetNavigationHistory", json!({}), cancel)
            .await?;
        Ok(())
    }

    /// Identity of the browser for checkpoints.
    pub(super) async fn browser_scope(
        &self,
        handle: &ActiveHandle,
        cancel: &CancellationToken,
    ) -> Result<String> {
        let version = handle
            .cdp
            .call_browser(
                "Browser.getVersion",
                json!({}),
                self.config.request_timeout,
                cancel,
            )
            .await?;
        let field = |name: &str| version.get(name).and_then(Value::as_str).unwrap_or("");
        let product = field("product");
        if product.is_empty() {
            return Err(WebDriverError::CdpProtocol {
                method: "Browser.getVersion".to_string(),
                code: -32603,
                message: "missing product in response".to_string(),
            });
        }
        Ok(format!("web:{product}:{}", field("revision")))
    }

    async fn page_call(
        &self,
        handle: &ActiveHandle,
        method: &str,
        params: Value,
        cancel: &CancellationToken,
    ) -> Result<Value> {
        handle
            .cdp
            .call_session(
                &handle.ids.session_id,
                method,
                params,
                self.config.request_timeout,
                cancel,
            )
            .await
    }

    /// Saves the state of `app_url` in `dir`, and puts it in place like a restore does.
    pub(super) async fn save_storage_state(
        &self,
        handle: &ActiveHandle,
        app_url: &str,
        dir: &Path,
        cancel: &CancellationToken,
    ) -> std::result::Result<(), DriverError> {
        let op = |err| self.map_active_err(handle, "snapshot_app_state", err);

        // 1. Look, without touching anything.
        let page = self.read_storage(handle, cancel).await.map_err(op)?;
        let page = page.map_err(unsupported)?;
        // After an answer, because Chromium reports what happened earlier before it.
        if handle.cdp.has_opened_pages(&handle.ids) {
            return Err(unsupported(
                "the app opened another tab or window, which checkpoints do not save",
            ));
        }
        let documents = handle.cdp.documents();
        if documents.has_foreign_frames {
            return Err(unsupported(
                "the app shows a frame of another site, whose storage checkpoints do not save",
            ));
        }
        if validate_loopback_http_url(&page.url).is_err() {
            return Err(unsupported(
                "the shared steps end on a page that is not on this computer",
            ));
        }
        let mut others: BTreeSet<String> = documents.origins;
        // A page can also lead to a remote site by itself.
        if others
            .iter()
            .any(|origin| validate_loopback_http_url(origin).is_err())
        {
            return Err(unsupported(
                "the app visited a site that is not on this computer",
            ));
        }
        others.remove(&page.storage.origin);
        for origin in &others {
            if self
                .has_unsaved_storage(handle, origin, cancel)
                .await
                .map_err(op)?
            {
                return Err(unsupported(format!(
                    "{origin} keeps data that checkpoints do not save, such as IndexedDB"
                )));
            }
        }
        let cookies = self.read_cookies(handle, cancel).await.map_err(op)?;
        if !cookies.iter().all(is_local_cookie) {
            return Err(unsupported(
                "the browser has cookies of a site that is not on this computer",
            ));
        }

        // 2. Leave the app for the storage of the other origins.
        self.mark_context_dirty();
        let mut origins = vec![page.storage];
        if !others.is_empty() {
            self.intercept_blank_pages(handle, cancel)
                .await
                .map_err(op)?;
            for origin in &others {
                self.open_blank_page(handle, origin, cancel)
                    .await
                    .map_err(op)?;
                let read = self.read_storage(handle, cancel).await.map_err(op)?;
                let storage = read.map_err(|reason| op(invalid(&reason)))?.storage;
                if storage.origin != *origin {
                    return Err(op(invalid("belongs to another origin")));
                }
                origins.push(storage);
            }
        }
        origins.retain(|o| !o.local_storage.is_empty() || !o.session_storage.is_empty());
        let state = StorageState {
            version: STATE_VERSION,
            url: page.url,
            cookies,
            origins,
        };
        if !state.is_local() {
            return Err(op(invalid(
                "has data of a site that is not on this computer",
            )));
        }
        state.save(dir).map_err(op)?;

        // 3. The run goes on with what a later one will find.
        self.apply_storage_state(handle, app_url, &state, cancel)
            .await
            .map_err(op)
    }

    /// Replaces the browser context with a new one that has `state`. It then shows an empty page, and
    /// the next launch of `app_url` opens the saved one.
    async fn apply_storage_state(
        &self,
        handle: &ActiveHandle,
        app_url: &str,
        state: &StorageState,
        cancel: &CancellationToken,
    ) -> Result<()> {
        let handle = &self.reset_browser_context_locked(handle, cancel).await?;
        self.mark_context_dirty();
        if !state.cookies.is_empty() {
            let params = json!({ "cookies": state.cookies });
            self.page_call(handle, "Network.setCookies", params, cancel)
                .await?;
            // Chromium leaves out cookies that it does not accept, such as expired ones.
            let kept = self.read_cookies(handle, cancel).await?;
            let kept: BTreeSet<_> = kept.iter().map(Cookie::identity).collect();
            if !state.cookies.iter().all(|c| kept.contains(&c.identity())) {
                return Err(invalid("has a cookie that the browser did not accept"));
            }
        }
        if !state.origins.is_empty() {
            self.intercept_blank_pages(handle, cancel).await?;
            for storage in &state.origins {
                self.open_blank_page(handle, &storage.origin, cancel)
                    .await?;
                self.write_storage(handle, storage, cancel).await?;
            }
            self.page_call(handle, "Fetch.disable", json!({}), cancel)
                .await?;
        }
        self.set_resume(Some(Resume {
            app_url: app_url.to_string(),
            url: state.url.clone(),
        }));
        Ok(())
    }

    /// [`Self::apply_storage_state`] for a run that starts on a checkpoint. After a failure, the browser
    /// is as clean as before.
    pub(super) async fn restore_storage_state(
        &self,
        app_url: &str,
        state: &StorageState,
        cancel: &CancellationToken,
    ) -> std::result::Result<(), DriverError> {
        let handle = self.require_active_handle(cancel).await?;
        let result = {
            let _lifecycle = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(DriverError::Cancelled),
                guard = self.lifecycle.lock() => guard,
            };
            self.apply_storage_state(&handle, app_url, state, cancel)
                .await
                .map_err(|err| map_web_err("restore_app_state", err))
        };
        if result.is_err() {
            // No step of the flow has run yet, so a broken session can be replaced here. A cancelled run
            // leaves that to the next one.
            self.mark_context_dirty();
            if !cancel.is_cancelled() {
                let _ = deja_flow::PlatformDriver::ensure_session(self, cancel).await;
            }
        }
        result
    }

    async fn read_cookies(
        &self,
        handle: &ActiveHandle,
        cancel: &CancellationToken,
    ) -> Result<Vec<Cookie>> {
        let mut answer = self
            .page_call(handle, "Network.getAllCookies", json!({}), cancel)
            .await?;
        let mut cookies: Vec<Cookie> = answer
            .get_mut("cookies")
            .map(Value::take)
            .and_then(|cookies| serde_json::from_value(cookies).ok())
            .ok_or_else(|| invalid("has cookies that cannot be read"))?;
        for cookie in &mut cookies {
            cookie.expires = cookie.expires.filter(|expires| *expires >= 0.0);
        }
        Ok(cookies)
    }

    /// Whether `origin` keeps anything besides cookies and simple storage. Works without a page of it.
    async fn has_unsaved_storage(
        &self,
        handle: &ActiveHandle,
        origin: &str,
        cancel: &CancellationToken,
    ) -> Result<bool> {
        let usage = self
            .page_call(
                handle,
                "Storage.getUsageAndQuota",
                json!({ "origin": origin }),
                cancel,
            )
            .await?;
        // Without an answer, there may be something.
        Ok(usage
            .get("usage")
            .and_then(Value::as_f64)
            .is_none_or(|bytes| bytes > 0.0))
    }

    /// The storage of the current page, or the reason why it cannot be saved.
    async fn read_storage(
        &self,
        handle: &ActiveHandle,
        cancel: &CancellationToken,
    ) -> Result<std::result::Result<PageStorage, String>> {
        let missing = |method: &str| WebDriverError::CdpProtocol {
            method: method.to_string(),
            code: -32603,
            message: "unexpected response".to_string(),
        };
        let tree = self
            .page_call(handle, "Page.getFrameTree", json!({}), cancel)
            .await?;
        let frame = tree
            .pointer("/frameTree/frame/id")
            .ok_or_else(|| missing("Page.getFrameTree"))?;
        let world = self
            .page_call(
                handle,
                "Page.createIsolatedWorld",
                json!({ "frameId": frame, "worldName": "deja" }),
                cancel,
            )
            .await?;
        let context = world
            .get("executionContextId")
            .ok_or_else(|| missing("Page.createIsolatedWorld"))?;
        let mut answer = self
            .page_call(
                handle,
                "Runtime.evaluate",
                json!({
                    "expression": READ_STORAGE,
                    "contextId": context,
                    "returnByValue": true,
                    "awaitPromise": true,
                }),
                cancel,
            )
            .await?;
        let value = answer
            .pointer_mut("/result/value")
            .map(Value::take)
            .unwrap_or_default();
        if let Some(error) = value.get("error").and_then(Value::as_str) {
            return Ok(Err(format!(
                "the storage of the page cannot be read ({error})"
            )));
        }
        let page: PageStorage =
            serde_json::from_value(value).map_err(|_| missing("Runtime.evaluate"))?;
        Ok(if page.unsaved.is_empty() {
            Ok(page)
        } else {
            Err(format!(
                "the app keeps data that checkpoints do not save: {}",
                page.unsaved.join(", ")
            ))
        })
    }

    async fn write_storage(
        &self,
        handle: &ActiveHandle,
        storage: &OriginStorage,
        cancel: &CancellationToken,
    ) -> Result<()> {
        let data = serde_json::to_string(storage).map_err(|_| invalid("cannot be encoded"))?;
        let answer = self
            .page_call(
                handle,
                "Runtime.evaluate",
                json!({ "expression": format!("{WRITE_STORAGE}({data})"), "returnByValue": true }),
                cancel,
            )
            .await?;
        // An exception could quote the expression, so its text is left out.
        match answer.pointer("/result/value").and_then(Value::as_str) {
            Some("ok") => Ok(()),
            reason => Err(invalid(&format!(
                "cannot be put back for {}: {}",
                storage.origin,
                reason.unwrap_or("the script failed")
            ))),
        }
    }

    async fn intercept_blank_pages(
        &self,
        handle: &ActiveHandle,
        cancel: &CancellationToken,
    ) -> Result<()> {
        let pattern = json!({ "urlPattern": format!("*{BLANK_PATH}"), "requestStage": "Request" });
        self.page_call(
            handle,
            "Fetch.enable",
            json!({ "patterns": [pattern] }),
            cancel,
        )
        .await?;
        Ok(())
    }

    /// Shows an empty page of `origin`. [`Self::intercept_blank_pages`] must have been called.
    async fn open_blank_page(
        &self,
        handle: &ActiveHandle,
        origin: &str,
        cancel: &CancellationToken,
    ) -> Result<()> {
        let url = format!("{origin}{BLANK_PATH}");
        let started = Instant::now();
        let deadline = tokio::time::Instant::now() + self.config.navigation_timeout;
        let loads_before = handle.cdp.load_seq();
        // Chromium asks for the content in between. After it got that, its answers to the two calls can
        // come in either order.
        let is_intercepted = AtomicBool::new(false);
        let navigate = self.page_call(handle, "Page.navigate", json!({ "url": url }), cancel);
        let answer = async {
            let request = handle.cdp.next_paused_request(&url).await;
            is_intercepted.store(true, Ordering::Relaxed);
            self.page_call(
                handle,
                "Fetch.fulfillRequest",
                json!({
                    "requestId": request,
                    "responseCode": 200,
                    "responseHeaders": [
                        { "name": "Content-Type", "value": "text/html" },
                        { "name": "Cache-Control", "value": "no-store" },
                    ],
                    "body": BLANK_PAGE_BASE64,
                }),
                cancel,
            )
            .await
        };
        tokio::pin!(navigate, answer);
        let failed = |detail: &str| WebDriverError::NavigationFailed {
            target: origin.to_string(),
            detail: detail.to_string(),
        };
        let (mut has_answered, mut has_navigated) = (false, false);
        while !(has_answered && has_navigated) {
            tokio::select! {
                biased;
                answered = &mut answer, if !has_answered => {
                    answered?;
                    has_answered = true;
                }
                navigated = &mut navigate, if !has_navigated => {
                    let navigated = navigated?;
                    if let Some(error) = navigated
                        .get("errorText")
                        .and_then(Value::as_str)
                        .filter(|error| !error.is_empty())
                    {
                        return Err(failed(error));
                    }
                    // The request comes before this answer, but it may not have been taken yet.
                    if !is_intercepted.load(Ordering::Relaxed)
                        && !handle.cdp.has_paused_request(&url)
                    {
                        return Err(failed("the empty page was not intercepted"));
                    }
                    has_navigated = true;
                }
                () = tokio::time::sleep_until(deadline) => {
                    return Err(WebDriverError::Timeout {
                        operation: "open_blank_page".to_string(),
                        elapsed_ms: started.elapsed().as_millis() as u64,
                        detail: format!("the empty page of {origin} did not open"),
                    });
                }
            }
        }
        self.wait_for_load_event(handle, loads_before, deadline, started, cancel)
            .await
    }
}
