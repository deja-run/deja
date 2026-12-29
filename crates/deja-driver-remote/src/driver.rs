//! [`RemoteDriver`]: [`PlatformDriver`] over the endpoints of [`crate::protocol`].

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use deja_flow::{
    ActOutcome, ActPayload, CompiledSelector, DriverCapabilities, DriverCapability,
    DriverCrashSignal, DriverError, DriverFuture, KeyPress, LaunchOptions, OpenLinkOptions,
    PlatformDriver, SwipeParams, UiHierarchy, UiPoint, UiSize, VisibleContext, WaitSelectorOutcome,
    WaitSelectorRequest, build_visible_context_for_target, wait_local,
};
use reqwest::Method;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::io::AsyncReadExt as _;
use tokio_util::sync::CancellationToken;

use crate::config::{
    RemoteConfigError, RemoteDriverConfig, known_platform, validate_web_destination,
};
use crate::protocol::{
    ActRequest, ActResponse, CapabilitiesResponse, HealthResponse, MediaFile, PROTOCOL_VERSION,
    RemoteAction, ScreenshotResponse, VersionProbe, WaitForSelectorRequest,
    WaitForSelectorResponse, WireHierarchy, millis,
};
use crate::transport::{Answer, Call, Transport};

/// All files of one `addMedia` together.
const MAX_MEDIA_BYTES: usize = 32 * 1024 * 1024;
const MAX_HANDSHAKE_BYTES: usize = 64 * 1024;
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);
const PNG_SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";

/// Something that a [`RemoteDriver`] saw or did. Not redacted.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum RemoteObservation<'a> {
    SessionReady {
        platform: &'static str,
        session_id: Option<&'a str>,
    },
    ActionCompleted {
        operation: &'static str,
        elapsed_ms: u64,
    },
    /// A screen, also one that came with an action or a wait. Has no nodes if it is `unchanged`.
    Hierarchy {
        operation: &'static str,
        hierarchy: &'a UiHierarchy,
    },
    Screenshot {
        png: &'a [u8],
    },
}

/// Receives every observation as it arrives, for example to stream a run. It is called between two
/// requests, so it must return quickly.
pub trait ObservationSink: Send + Sync {
    fn on_observation(&self, observation: RemoteObservation<'_>);
}

struct Session {
    capabilities: DriverCapabilities,
    session_id: Option<String>,
}

/// Drives a device on another machine.
pub struct RemoteDriver {
    config: RemoteDriverConfig,
    platform: &'static str,
    transport: Transport,
    session: OnceLock<Session>,
    no_capabilities: DriverCapabilities,
    attach_count: AtomicU64,
    is_shut_down: AtomicBool,
    last_viewport: Mutex<Option<UiSize>>,
    sink: Option<Arc<dyn ObservationSink>>,
}

impl fmt::Debug for RemoteDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteDriver")
            .field("config", &self.config)
            .field("is_connected", &self.session.get().is_some())
            .finish_non_exhaustive()
    }
}

fn to_json(operation: &str, value: &impl Serialize) -> Result<Vec<u8>, DriverError> {
    serde_json::to_vec(value).map_err(|_| {
        DriverError::InvalidArgument(format!("cannot encode the `{operation}` request"))
    })
}

impl RemoteDriver {
    /// Checks the configuration. The first request is sent by [`PlatformDriver::ensure_session`].
    pub fn new(config: RemoteDriverConfig) -> Result<Self, RemoteConfigError> {
        let platform =
            known_platform(&config.platform).ok_or(RemoteConfigError::UnsupportedPlatform)?;
        let transport = Transport::new(&config, platform)?;
        Ok(Self {
            config,
            platform,
            transport,
            session: OnceLock::new(),
            no_capabilities: DriverCapabilities::default(),
            attach_count: AtomicU64::new(0),
            is_shut_down: AtomicBool::new(false),
            last_viewport: Mutex::new(None),
            sink: None,
        })
    }

    #[must_use]
    pub fn with_observation_sink(mut self, sink: Arc<dyn ObservationSink>) -> Self {
        self.sink = Some(sink);
        self
    }

    /// The ID that the runner gave this session, once connected.
    #[must_use]
    pub fn session_id(&self) -> Option<&str> {
        self.session.get()?.session_id.as_deref()
    }

    fn emit(&self, observation: RemoteObservation<'_>) {
        if let Some(sink) = &self.sink {
            sink.on_observation(observation);
        }
    }

    /// `GET` of one of the two handshake endpoints. The version is checked before anything else.
    async fn handshake<T: DeserializeOwned>(
        &self,
        operation: &'static str,
        path: &'static str,
        cancel: &CancellationToken,
    ) -> Result<T, DriverError> {
        let call = Call {
            operation,
            method: Method::GET,
            path,
            query: Vec::new(),
            body: None,
            timeout: self.config.request_timeout,
            max_bytes: MAX_HANDSHAKE_BYTES,
        };
        let body = self.transport.call(call, cancel).await?.body;
        let probe: VersionProbe = self.transport.decode(operation, &body)?;
        if probe.protocol_version.as_deref() != Some(PROTOCOL_VERSION) {
            let detail = format!(
                "the remote runner speaks protocol {:?}, but this version of Déjà needs {PROTOCOL_VERSION:?}",
                probe.protocol_version.as_deref().unwrap_or("unknown")
            );
            return Err(self.transport.broken(operation, detail));
        }
        self.transport.decode(operation, &body)
    }

    fn check_platform(&self, operation: &str, reported: &str) -> Result<(), DriverError> {
        let detail = match known_platform(reported) {
            Some(platform) if platform == self.platform => return Ok(()),
            Some(platform) => format!(
                "the remote runner drives {platform:?}, but {:?} is configured",
                self.platform
            ),
            None => format!("the remote runner reports the unknown platform {reported:?}"),
        };
        Err(self.transport.broken(operation, detail))
    }

    /// Asks `GET /health` whether the runner can be used: that it answers, accepts the token, is ready,
    /// speaks this protocol and drives this platform. Opens no session, so it does not disturb a run.
    pub async fn probe_health(&self, cancel: &CancellationToken) -> Result<(), DriverError> {
        let health: HealthResponse = self.handshake("remote_health", "health", cancel).await?;
        self.check_platform("remote_health", &health.platform)?;
        if !health.ok {
            return Err(self.transport.broken(
                "remote_health",
                "the remote runner reports that it is not ready",
            ));
        }
        Ok(())
    }

    /// The negotiated session. Connects first if nobody did.
    async fn session(&self, cancel: &CancellationToken) -> Result<&Session, DriverError> {
        if let Some(session) = self.session.get() {
            return Ok(session);
        }
        self.probe_health(cancel).await?;
        let operation = "remote_capabilities";
        let answer: CapabilitiesResponse =
            self.handshake(operation, "capabilities", cancel).await?;
        self.check_platform(operation, &answer.platform)?;
        let session = self.session.get_or_init(|| {
            self.attach_count.fetch_add(1, Ordering::Relaxed);
            Session {
                capabilities: answer.known(),
                session_id: answer.session_id,
            }
        });
        tracing::debug!(platform = self.platform, "connected to the remote runner");
        self.emit(RemoteObservation::SessionReady {
            platform: self.platform,
            session_id: session.session_id.as_deref(),
        });
        Ok(session)
    }

    /// Connects, and fails before any request that needs a `capability` the runner does not have.
    async fn require(
        &self,
        capabilities: &[DriverCapability],
        operation: &str,
        cancel: &CancellationToken,
    ) -> Result<&Session, DriverError> {
        let session = self.session(cancel).await?;
        for capability in capabilities {
            session.capabilities.require(
                *capability,
                self.platform,
                format!("the remote runner does not advertise what `{operation}` needs"),
            )?;
        }
        Ok(session)
    }

    /// Records a screen, unless it lacks its nodes or claims to equal one that the request did not name.
    fn accept_hierarchy(
        &self,
        operation: &'static str,
        hierarchy: WireHierarchy,
        sent_hash: bool,
    ) -> Result<UiHierarchy, DriverError> {
        let Some(hierarchy) = hierarchy.into_hierarchy() else {
            return Err(self
                .transport
                .broken(operation, "the runner sent a hierarchy without `nodes`"));
        };
        if hierarchy.unchanged && !sent_hash {
            // Without nodes, it would look like an empty screen.
            return Err(self.transport.broken(
                operation,
                "the runner answered `unchanged` to a request without `knownHash`",
            ));
        }
        if let Some(viewport) = hierarchy.viewport.filter(|size| size.is_positive()) {
            *self
                .last_viewport
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(viewport);
        }
        self.emit(RemoteObservation::Hierarchy {
            operation,
            hierarchy: &hierarchy,
        });
        Ok(hierarchy)
    }

    async fn get_hierarchy(
        &self,
        query: Vec<(&'static str, String)>,
        sent_hash: bool,
        cancel: &CancellationToken,
    ) -> Result<UiHierarchy, DriverError> {
        let operation = "hierarchy";
        let call = Call {
            operation,
            method: Method::GET,
            path: "hierarchy",
            query,
            body: None,
            timeout: self.config.request_timeout,
            max_bytes: self.config.max_json_bytes,
        };
        let Answer { body, .. } = self.transport.call(call, cancel).await?;
        let hierarchy = self.transport.decode(operation, &body)?;
        self.accept_hierarchy(operation, hierarchy, sent_hash)
    }

    /// One `POST /act`. It is never repeated, because the action may have run even if no answer came.
    async fn send_act(
        &self,
        request: &ActRequest,
        timeout: Duration,
        cancel: &CancellationToken,
    ) -> Result<ActResponse, DriverError> {
        let operation = request.action.operation();
        let call = Call {
            operation,
            method: Method::POST,
            path: "act",
            query: Vec::new(),
            body: Some(to_json(operation, request)?),
            timeout: timeout
                .saturating_add(request.action.own_duration())
                .saturating_add(Duration::from_millis(
                    request.post_action_delay_ms.unwrap_or(0),
                )),
            max_bytes: self.config.max_json_bytes,
        };
        let started = Instant::now();
        let body = self.transport.call(call, cancel).await?.body;
        let mut response: ActResponse = self.transport.decode(operation, &body)?;
        let elapsed_ms = *response
            .elapsed_ms
            .get_or_insert_with(|| millis(started.elapsed()));
        if response.ok {
            self.emit(RemoteObservation::ActionCompleted {
                operation,
                elapsed_ms,
            });
        }
        Ok(response)
    }

    /// Refuses a web page that the flow may not open, before the runner hears of it.
    fn check_destination(
        &self,
        app_id: Option<&str>,
        action: &RemoteAction,
    ) -> Result<(), DriverError> {
        let url = match action {
            RemoteAction::OpenLink { url, .. } => url,
            RemoteAction::LaunchApp { .. } => app_id.unwrap_or_default(),
            _ => return Ok(()),
        };
        if self.platform != "web" {
            return Ok(());
        }
        validate_web_destination(url, self.config.allow_remote_url)
            .map_err(DriverError::InvalidArgument)
    }

    /// The runner answered, but the action did not work.
    fn require_ok(&self, operation: &str, response: &ActResponse) -> Result<(), DriverError> {
        if response.ok {
            return Ok(());
        }
        Err(self.transport.broken(
            operation,
            "the remote runner reports that the action failed",
        ))
    }

    /// Runs `action` alone, and fails unless the runner says that it worked.
    async fn act(
        &self,
        app_id: Option<&str>,
        action: RemoteAction,
        cancel: &CancellationToken,
    ) -> Result<ActResponse, DriverError> {
        self.check_destination(app_id, &action)?;
        let operation = action.operation();
        self.require(&action.required_capabilities(), operation, cancel)
            .await?;
        let request = ActRequest {
            app_id: app_id.map(str::to_string),
            action,
            post_action_delay_ms: None,
            return_hierarchy: false,
            include_system_ui: false,
            known_hash: None,
        };
        let response = self
            .send_act(&request, self.config.request_timeout, cancel)
            .await?;
        self.require_ok(operation, &response)?;
        Ok(response)
    }

    fn run<'a>(
        &'a self,
        app_id: Option<&'a str>,
        action: RemoteAction,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move { self.act(app_id, action, cancel).await.map(drop) })
    }

    async fn server_wait(
        &self,
        req: &WaitSelectorRequest,
        cancel: &CancellationToken,
    ) -> Result<WaitSelectorOutcome, DriverError> {
        let operation = "wait_for_selector";
        let call = Call {
            operation,
            method: Method::POST,
            path: "waitForSelector",
            query: Vec::new(),
            body: Some(to_json(operation, &WaitForSelectorRequest::from(req))?),
            timeout: self.config.request_timeout.saturating_add(req.timeout),
            max_bytes: self.config.max_json_bytes,
        };
        let body = self.transport.call(call, cancel).await?.body;
        let answer: WaitForSelectorResponse = self.transport.decode(operation, &body)?;
        let Some(hierarchy) = answer.hierarchy else {
            return Err(DriverError::Transport {
                operation: operation.to_string(),
                detail: "the remote runner could not read the screen".to_string(),
                transient: true,
            });
        };
        let hierarchy = self.accept_hierarchy(operation, hierarchy, false)?;

        let mut matched = answer.matched;
        let mut node = answer.node.filter(|_| matched && !req.not_visible);
        if matched && req.not_visible {
            // An incomplete screen never proves that something is gone.
            matched = !hierarchy.truncated && !hierarchy.has_pixel_nodes();
        } else if matched && node.is_none() {
            node = CompiledSelector::compile_for(&req.selector, self.platform)
                .map_err(|err| DriverError::InvalidArgument(err.to_string()))?
                .match_one(&hierarchy.nodes)
                .cloned();
            if node.is_none() {
                return Err(self.transport.broken(
                    operation,
                    "the runner reports a match, but its hierarchy does not have the element",
                ));
            }
        }
        // The redactors stay on this side, so the description of the screen is made here.
        let visible_context = if matched {
            VisibleContext::default()
        } else {
            build_visible_context_for_target(
                &hierarchy.nodes,
                &req.selector,
                req.redactor.as_ref(),
                req.provider_redactor.as_ref(),
                VisibleContext::DEFAULT_LIMIT,
            )
        };
        let is_early = matched
            && !req.timeout.is_zero()
            && Duration::from_millis(answer.elapsed_ms) < req.timeout;
        Ok(WaitSelectorOutcome {
            matched,
            elapsed_ms: answer.elapsed_ms,
            polls: answer.polls.max(1),
            settled_early: answer.settled_early || is_early,
            obtained_fresh_observation: true,
            hierarchy_hash: if hierarchy.hierarchy_hash.is_empty() {
                hierarchy.hierarchy_hash_hex()
            } else {
                hierarchy.hierarchy_hash.clone()
            },
            matched_node: node,
            visible_context,
            hierarchy: req.return_hierarchy.then_some(hierarchy),
        })
    }
}

/// Reads the files to send, up to [`MAX_MEDIA_BYTES`]. Only their names leave this machine, not their
/// directories.
async fn read_media(paths: &[PathBuf]) -> Result<Vec<MediaFile>, DriverError> {
    let mut files = Vec::with_capacity(paths.len());
    let mut left = MAX_MEDIA_BYTES;
    for path in paths {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| {
                DriverError::InvalidArgument("a media file needs a UTF-8 file name".to_string())
            })?;
        let content = read_up_to(path, left).await?.ok_or_else(|| {
            DriverError::InvalidArgument(format!(
                "the files of `addMedia` are larger than {MAX_MEDIA_BYTES} bytes together"
            ))
        })?;
        left -= content.len();
        files.push(MediaFile {
            name: name.to_string(),
            content_base64: BASE64.encode(content),
        });
    }
    Ok(files)
}

/// `None` if the file is larger than `limit`.
async fn read_up_to(path: &Path, limit: usize) -> Result<Option<Vec<u8>>, DriverError> {
    let mut content = Vec::new();
    tokio::fs::File::open(path)
        .await?
        .take(limit as u64 + 1)
        .read_to_end(&mut content)
        .await?;
    Ok((content.len() <= limit).then_some(content))
}

impl PlatformDriver for RemoteDriver {
    /// The platform of the device, not `remote`.
    fn platform(&self) -> &'static str {
        self.platform
    }

    /// Empty until the session exists.
    fn capabilities(&self) -> &DriverCapabilities {
        self.session
            .get()
            .map_or(&self.no_capabilities, |session| &session.capabilities)
    }

    fn session_attach_count(&self) -> Option<u64> {
        Some(self.attach_count.load(Ordering::Relaxed))
    }

    fn last_viewport<'a>(
        &'a self,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, Option<UiSize>> {
        let viewport = *self
            .last_viewport
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Box::pin(async move { Ok(viewport) })
    }

    /// Negotiates once. Later calls, at the start of every flow, check that the runner is still there.
    fn ensure_session<'a>(&'a self, cancel: &'a CancellationToken) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            self.is_shut_down.store(false, Ordering::Release);
            if self.session.get().is_some() {
                self.probe_health(cancel).await
            } else {
                self.session(cancel).await.map(drop)
            }
        })
    }

    fn launch_app<'a>(
        &'a self,
        app_id: &'a str,
        opts: &'a LaunchOptions,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        let mut options = opts.clone();
        // The executor puts every flow variable here, also passwords. Only iOS can pass them to an app.
        if self.platform != "ios" {
            options.env.clear();
        }
        self.run(Some(app_id), RemoteAction::LaunchApp { options }, cancel)
    }

    fn stop_app<'a>(
        &'a self,
        app_id: &'a str,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        self.run(Some(app_id), RemoteAction::StopApp, cancel)
    }

    fn kill_app<'a>(
        &'a self,
        app_id: &'a str,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        self.run(Some(app_id), RemoteAction::KillApp, cancel)
    }

    fn clear_state<'a>(
        &'a self,
        app_id: &'a str,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        self.run(Some(app_id), RemoteAction::ClearState, cancel)
    }

    fn clear_keychain<'a>(&'a self, cancel: &'a CancellationToken) -> DriverFuture<'a, ()> {
        self.run(None, RemoteAction::ClearKeychain, cancel)
    }

    fn open_link<'a>(
        &'a self,
        app_id: Option<&'a str>,
        url: &'a str,
        opts: &'a OpenLinkOptions,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        let action = RemoteAction::OpenLink {
            url: url.to_string(),
            auto_verify: opts.auto_verify,
            browser: opts.browser,
        };
        self.run(app_id, action, cancel)
    }

    fn add_media<'a>(
        &'a self,
        paths: &'a [PathBuf],
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            let files = tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(DriverError::Cancelled),
                files = read_media(paths) => files?,
            };
            self.act(None, RemoteAction::AddMedia { files }, cancel)
                .await
                .map(drop)
        })
    }

    fn hierarchy<'a>(
        &'a self,
        app_id: &'a str,
        include_system_ui: bool,
        known_hash: Option<&'a str>,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, UiHierarchy> {
        Box::pin(async move {
            let session = self
                .require(&[DriverCapability::AccessibilityTree], "hierarchy", cancel)
                .await?;
            let known_hash = known_hash.filter(|_| {
                session
                    .capabilities
                    .supports(DriverCapability::HierarchyHashShortCircuit)
            });
            let mut query = vec![
                ("appId", app_id.to_string()),
                ("includeSystemUi", include_system_ui.to_string()),
            ];
            query.extend(known_hash.map(|hash| ("knownHash", hash.to_string())));
            self.get_hierarchy(query, known_hash.is_some(), cancel)
                .await
        })
    }

    fn hierarchy_with_css<'a>(
        &'a self,
        app_id: &'a str,
        css: &'a [String],
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, UiHierarchy> {
        Box::pin(async move {
            let needed = [
                DriverCapability::AccessibilityTree,
                DriverCapability::CssSelectors,
            ];
            self.require(&needed, "hierarchy", cancel).await?;
            let mut query = vec![
                ("appId", app_id.to_string()),
                ("includeSystemUi", false.to_string()),
            ];
            query.extend(css.iter().map(|css| ("css", css.clone())));
            self.get_hierarchy(query, false, cancel).await
        })
    }

    fn tap_point<'a>(
        &'a self,
        app_id: &'a str,
        point: UiPoint,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        let UiPoint { x, y } = point;
        self.run(Some(app_id), RemoteAction::Tap { x, y }, cancel)
    }

    fn long_press_point<'a>(
        &'a self,
        app_id: &'a str,
        point: UiPoint,
        duration_ms: Option<u64>,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        let UiPoint { x, y } = point;
        let action = RemoteAction::LongPress { x, y, duration_ms };
        self.run(Some(app_id), action, cancel)
    }

    fn double_tap_point<'a>(
        &'a self,
        app_id: &'a str,
        point: UiPoint,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        let UiPoint { x, y } = point;
        self.run(Some(app_id), RemoteAction::DoubleTap { x, y }, cancel)
    }

    fn swipe<'a>(
        &'a self,
        params: &'a SwipeParams,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        let action = RemoteAction::Swipe {
            start: params.start,
            end: params.end,
            duration_ms: params.duration_ms,
            hold_duration_ms: params.hold_duration_ms,
        };
        self.run(Some(&params.app_id), action, cancel)
    }

    fn input_text<'a>(
        &'a self,
        app_id: &'a str,
        text: &'a str,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        let text = text.to_string();
        self.run(Some(app_id), RemoteAction::InputText { text }, cancel)
    }

    fn erase_text<'a>(
        &'a self,
        app_id: &'a str,
        count: u32,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        self.run(Some(app_id), RemoteAction::EraseText { count }, cancel)
    }

    fn press_key<'a>(
        &'a self,
        app_id: &'a str,
        key: &'a KeyPress,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        let action = RemoteAction::PressKey {
            key: key.key.clone(),
            modifiers: key.modifiers.clone(),
            count: key.count,
        };
        self.run(Some(app_id), action, cancel)
    }

    fn hide_keyboard<'a>(
        &'a self,
        app_id: &'a str,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        self.run(Some(app_id), RemoteAction::HideKeyboard, cancel)
    }

    fn back<'a>(&'a self, app_id: &'a str, cancel: &'a CancellationToken) -> DriverFuture<'a, ()> {
        self.run(Some(app_id), RemoteAction::Back, cancel)
    }

    fn take_screenshot<'a>(
        &'a self,
        app_id: &'a str,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let operation = "take_screenshot";
            self.session(cancel).await?;
            let limit = self.config.max_screenshot_bytes;
            let call = Call {
                operation,
                method: Method::GET,
                path: "screenshot",
                query: vec![("appId", app_id.to_string())],
                body: None,
                timeout: self.config.request_timeout,
                // Base64 takes four bytes for three, and the JSON around it a few more.
                max_bytes: (limit / 3 + 1).saturating_mul(4).saturating_add(1024),
            };
            let answer = self.transport.call(call, cancel).await?;
            let png = if answer.is_json {
                let wrapped: ScreenshotResponse = self.transport.decode(operation, &answer.body)?;
                BASE64.decode(wrapped.png_base64).map_err(|_| {
                    self.transport
                        .broken(operation, "the runner sent a screenshot that is not base64")
                })?
            } else {
                answer.body
            };
            if png.len() > limit {
                let detail = format!("the screenshot is larger than {limit} bytes");
                return Err(self.transport.broken(operation, detail));
            }
            if !png.starts_with(PNG_SIGNATURE) {
                return Err(self
                    .transport
                    .broken(operation, "the runner sent a screenshot that is not a PNG"));
            }
            self.emit(RemoteObservation::Screenshot { png: &png });
            Ok(png)
        })
    }

    fn check_app_crash<'a>(
        &'a self,
        app_id: &'a str,
        since_epoch_ms: u64,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, Option<DriverCrashSignal>> {
        Box::pin(async move {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            let action = RemoteAction::CheckAppCrash {
                since_epoch_ms,
                client_epoch_ms: millis(now),
            };
            let crash = self.act(Some(app_id), action, cancel).await?.crash;
            let clean = |text: Option<String>| text.map(|text| self.transport.clean(&text));
            Ok(crash.map(|crash| DriverCrashSignal {
                source: crash.source,
                report_file: clean(crash.report_file),
                process: clean(crash.process),
                detail: clean(crash.detail),
            }))
        })
    }

    /// Lets the runner free the device. Does nothing if there is no session, or a second time.
    fn shutdown<'a>(&'a self) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            if self.session.get().is_none() || self.is_shut_down.swap(true, Ordering::AcqRel) {
                return Ok(());
            }
            let request = ActRequest {
                app_id: None,
                action: RemoteAction::Shutdown,
                post_action_delay_ms: None,
                return_hierarchy: false,
                include_system_ui: false,
                known_hash: None,
            };
            let timeout = self.config.request_timeout.min(SHUTDOWN_TIMEOUT);
            let response = self
                .send_act(&request, timeout, &CancellationToken::new())
                .await?;
            self.require_ok(request.action.operation(), &response)
        })
    }

    fn act_and_observe<'a>(
        &'a self,
        req: &'a ActPayload,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ActOutcome> {
        Box::pin(async move {
            let started = Instant::now();
            let action = RemoteAction::from(req.action.clone());
            let operation = action.operation();
            let mut needed = action.required_capabilities();
            if req.return_hierarchy {
                needed.push(DriverCapability::AccessibilityTree);
            }
            let capabilities = &self.require(&needed, operation, cancel).await?.capabilities;

            if !capabilities.supports(DriverCapability::CompoundAct) {
                self.act(Some(&req.app_id), action, cancel).await?;
                let delay = Duration::from_millis(req.post_action_delay_ms.unwrap_or(0));
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => return Err(DriverError::Cancelled),
                    () = tokio::time::sleep(delay) => {}
                }
                let known_hash = req.known_hash.as_deref();
                let looked = if req.return_hierarchy {
                    let look =
                        self.hierarchy(&req.app_id, req.include_system_ui, known_hash, cancel);
                    Some(look.await)
                } else {
                    None
                };
                let (hierarchy, hierarchy_error) = match looked {
                    None => (None, None),
                    Some(Ok(hierarchy)) => (Some(hierarchy), None),
                    Some(Err(DriverError::Cancelled)) => return Err(DriverError::Cancelled),
                    Some(Err(err)) => (None, Some(err.to_string())),
                };
                return Ok(ActOutcome {
                    action_ok: true,
                    elapsed_ms: millis(started.elapsed()),
                    hierarchy,
                    hierarchy_error,
                });
            }

            let known_hash = req.known_hash.clone().filter(|_| {
                req.return_hierarchy
                    && capabilities.supports(DriverCapability::HierarchyHashShortCircuit)
            });
            let request = ActRequest {
                app_id: Some(req.app_id.clone()),
                action,
                post_action_delay_ms: req.post_action_delay_ms,
                return_hierarchy: req.return_hierarchy,
                include_system_ui: req.include_system_ui,
                known_hash,
            };
            let response = self
                .send_act(&request, self.config.request_timeout, cancel)
                .await?;
            let mut hierarchy_error = response
                .hierarchy_error
                .map(|error| self.transport.clean(&error));
            // The action has run, so a bad screen must not look like a failed action.
            let hierarchy = match response.hierarchy.filter(|_| req.return_hierarchy) {
                None => None,
                Some(hierarchy) => {
                    // The message of serde can quote the screen, so it is left out.
                    let accepted = serde_json::from_str(hierarchy.get())
                        .map_err(|_| {
                            self.transport.broken(
                                operation,
                                "the runner sent a hierarchy that does not fit the protocol",
                            )
                        })
                        .and_then(|hierarchy| {
                            let sent_hash = request.known_hash.is_some();
                            self.accept_hierarchy(operation, hierarchy, sent_hash)
                        });
                    match accepted {
                        Ok(hierarchy) => Some(hierarchy),
                        Err(err) => {
                            hierarchy_error = Some(err.to_string());
                            None
                        }
                    }
                }
            };
            if req.return_hierarchy && hierarchy.is_none() && hierarchy_error.is_none() {
                hierarchy_error = Some("the remote runner sent no hierarchy".to_string());
            }
            Ok(ActOutcome {
                action_ok: response.ok,
                elapsed_ms: response
                    .elapsed_ms
                    .unwrap_or_else(|| millis(started.elapsed())),
                hierarchy,
                hierarchy_error,
            })
        })
    }

    /// The runner waits only for plain texts and IDs, as with the local drivers. All other selectors are
    /// matched here.
    fn wait_for_selector<'a>(
        &'a self,
        req: &'a WaitSelectorRequest,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, WaitSelectorOutcome> {
        Box::pin(async move {
            let session = self
                .require(
                    &[DriverCapability::AccessibilityTree],
                    "wait_for_selector",
                    cancel,
                )
                .await?;
            if session
                .capabilities
                .supports(DriverCapability::ServerSideWait)
                && req.selector.is_simple_literal_for_server_wait()
            {
                self.server_wait(req, cancel).await
            } else {
                wait_local(self, req, cancel).await
            }
        })
    }
}
