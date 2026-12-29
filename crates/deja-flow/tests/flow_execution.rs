use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use deja_core::{
    CrashSignalSource, FailureCategory, RunAttempt, WalkFailure, collect_flow_closure,
    create_redactor, provider_key_redactor,
};
use deja_flow::{
    ActAction, ActOutcome, ActPayload, BatchJunitAttemptSummary, BatchJunitCase,
    BatchJunitCaseStatus, ClassificationInput, CompiledSelector, DEFAULT_ACTION_FAIL_FAST_MIN_WAIT,
    DEFAULT_HOLD_SCROLL_MS, DriverCapabilities, DriverCapability, DriverCrashSignal, DriverError,
    DriverFuture, EnvStack, FailedStepContext, FailureClassifier, FlowExecutionConfig,
    FlowExecutor, FlowParseError, FlowStep, KeyPress, LaunchOptions, MAX_INTERPOLATED_BYTES,
    ObservationSource, OpenLinkOptions, Pixels, PlatformDriver, PointSpec, Selector, SelectorError,
    StepFailureKind, SwipeParams, SynthesizedAttemptsJunitInput, SynthesizedJunitInput,
    UiHierarchy, UiNode, UiPoint, UiRect, UiSize, VisibleContext, WaitSelectorOutcome,
    WaitSelectorRequest, build_visible_context, count_assertions_in_closure,
    count_assertions_in_flow_yaml, hash_hierarchy_nodes, merge_junit_suites, parse_flow,
    prepare_junit, redact_junit, redact_junit_with_redactors, reports_failure,
    synthesized_attempts_junit, synthesized_batch_junit, synthesized_junit, wait_local,
    write_errored_junit,
};
use tokio_util::sync::CancellationToken;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "deja-flow-test-{label}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp test workspace");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn node(index: usize, parent: Option<usize>, id: &str, label: &str, frame: UiRect) -> UiNode {
    UiNode {
        index,
        parent_index: parent,
        depth: usize::from(parent.is_some()),
        source: "app".to_string(),
        observation_source: ObservationSource::Tree,
        element_type: "Button".to_string(),
        identifier: id.to_string(),
        label: label.to_string(),
        title: String::new(),
        value: None,
        placeholder_value: None,
        enabled: true,
        checked: false,
        selected: false,
        has_focus: false,
        hittable: true,
        is_on_screen: true,
        frame,
        visible_frame: None,
        css_matches: Vec::new(),
        css_only: false,
    }
}

fn hierarchy_of(nodes: Vec<UiNode>) -> UiHierarchy {
    let mut h = UiHierarchy {
        app_id: "dev.deja.checkout".to_string(),
        state: "running_foreground".to_string(),
        viewport: Some(UiSize::new(390.0, 844.0)),
        density: None,
        truncated: false,
        hierarchy_hash: String::new(),
        unchanged: false,
        nodes,
    };
    h.hierarchy_hash = h.hierarchy_hash_hex();
    h
}

#[derive(Debug, Clone, PartialEq)]
enum DriverEvent {
    EnsureSession,
    LaunchApp {
        app_id: String,
        clear_state: bool,
        clear_keychain: bool,
    },
    StopApp(String),
    KillApp(String),
    ClearState(String),
    ClearKeychain,
    OpenLink {
        url: String,
        auto_verify: Option<bool>,
        browser: Option<bool>,
    },
    AddMedia(Vec<PathBuf>),
    CheckAppCrash(String),
    Hierarchy {
        known_hash: Option<String>,
    },
    Tap(f64, f64),
    LongPress(f64, f64, Option<u64>),
    DoubleTap(f64, f64),
    Swipe {
        start: UiPoint,
        end: UiPoint,
        duration_ms: u64,
        hold_duration_ms: Option<u64>,
    },
    InputText(String),
    EraseText(u32),
    PressKey(String),
    HideKeyboard,
    Back,
    TakeScreenshot,
    ServerWaitCalled,
}

#[derive(Default)]
struct MockState {
    events: Vec<DriverEvent>,
    hierarchies: VecDeque<Result<UiHierarchy, String>>,
    fallback_hierarchy: UiHierarchy,
    /// When true, `hierarchy()` returns `unchanged: true, nodes: []` whenever `known_hash`
    /// matches the current hierarchy's hash.
    honour_known_hash: bool,
    /// Optional per-tap/swipe screen transitions: pops next hierarchy into `fallback_hierarchy`.
    on_swipe_screens: VecDeque<UiHierarchy>,
    on_tap_screens: VecDeque<UiHierarchy>,
    launch_error: Option<String>,
    open_link_error: Option<String>,
    crash_signal: Option<DriverCrashSignal>,
    crash_signals_by_app: BTreeMap<String, DriverCrashSignal>,
    crash_check_delay: Option<Duration>,
    /// The next crash check fails.
    crash_check_fails_once: bool,
    /// `ensure_session` fails.
    no_session: bool,
    /// `inputText` fails with `NoKeyboardFocus`.
    no_keyboard_focus: bool,
    hierarchy_delay: Option<Duration>,
    hierarchy_delays: VecDeque<Duration>,
    fail_hierarchy_once: bool,
    fail_all_hierarchies_transient: bool,
    /// Fails the first N taps with Selector-invisible screen before switching.
    fail_tap_count: usize,
    tap_calls: usize,
    /// Optional scripted outcomes returned by overridden `act_and_observe`.
    scripted_act_outcomes: VecDeque<ActOutcome>,
    /// `return_hierarchy` of every compound action.
    asked_for_tree: Vec<bool>,
    /// What the screen looks like, instead of a few bytes that are no picture.
    screenshot: Option<Vec<u8>>,
}

struct MockDriver {
    platform: &'static str,
    caps: DriverCapabilities,
    state: Mutex<MockState>,
    server_wait_hits: AtomicUsize,
    can_drop_captures: bool,
}

impl MockDriver {
    fn full() -> Self {
        Self::with_caps(
            "ios",
            DriverCapabilities::with([
                DriverCapability::AccessibilityTree,
                DriverCapability::SystemBack,
                DriverCapability::ClearState,
                DriverCapability::ClearKeychain,
                DriverCapability::HierarchyHashShortCircuit,
                DriverCapability::AppCrashReports,
            ]),
        )
    }

    fn with_caps(platform: &'static str, caps: DriverCapabilities) -> Self {
        Self {
            platform,
            caps,
            state: Mutex::new(MockState::default()),
            server_wait_hits: AtomicUsize::new(0),
            can_drop_captures: true,
        }
    }

    fn set_screen(&self, h: UiHierarchy) {
        self.state.lock().unwrap().fallback_hierarchy = h;
    }

    fn push_hierarchy(&self, h: UiHierarchy) {
        self.state.lock().unwrap().hierarchies.push_back(Ok(h));
    }

    fn push_hierarchy_err(&self, msg: &str) {
        self.state
            .lock()
            .unwrap()
            .hierarchies
            .push_back(Err(msg.to_string()));
    }

    fn push_swipe_screen(&self, h: UiHierarchy) {
        self.state.lock().unwrap().on_swipe_screens.push_back(h);
    }

    fn push_tap_screen(&self, h: UiHierarchy) {
        self.state.lock().unwrap().on_tap_screens.push_back(h);
    }

    fn events(&self) -> Vec<DriverEvent> {
        self.state.lock().unwrap().events.clone()
    }
}

impl PlatformDriver for MockDriver {
    fn platform(&self) -> &'static str {
        self.platform
    }

    fn capabilities(&self) -> &DriverCapabilities {
        &self.caps
    }

    fn can_drop_hierarchy_capture(&self) -> bool {
        self.can_drop_captures
    }

    fn ensure_session<'a>(&'a self, cancel: &'a CancellationToken) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(DriverError::Cancelled);
            }
            let mut st = self.state.lock().unwrap();
            st.events.push(DriverEvent::EnsureSession);
            if st.no_session {
                return Err(DriverError::SessionClosed("gone".to_string()));
            }
            Ok(())
        })
    }

    fn launch_app<'a>(
        &'a self,
        app_id: &'a str,
        opts: &'a LaunchOptions,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(DriverError::Cancelled);
            }
            let mut st = self.state.lock().unwrap();
            st.events.push(DriverEvent::LaunchApp {
                app_id: app_id.to_string(),
                clear_state: opts.clear_state,
                clear_keychain: opts.clear_keychain,
            });
            if let Some(ref err) = st.launch_error {
                return Err(DriverError::LaunchFailed {
                    app_id: app_id.to_string(),
                    detail: err.clone(),
                });
            }
            Ok(())
        })
    }

    fn stop_app<'a>(
        &'a self,
        app_id: &'a str,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            self.state
                .lock()
                .unwrap()
                .events
                .push(DriverEvent::StopApp(app_id.to_string()));
            Ok(())
        })
    }

    fn kill_app<'a>(
        &'a self,
        app_id: &'a str,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            self.state
                .lock()
                .unwrap()
                .events
                .push(DriverEvent::KillApp(app_id.to_string()));
            Ok(())
        })
    }

    fn clear_state<'a>(
        &'a self,
        app_id: &'a str,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            self.state
                .lock()
                .unwrap()
                .events
                .push(DriverEvent::ClearState(app_id.to_string()));
            Ok(())
        })
    }

    fn clear_keychain<'a>(&'a self, _cancel: &'a CancellationToken) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            self.state
                .lock()
                .unwrap()
                .events
                .push(DriverEvent::ClearKeychain);
            Ok(())
        })
    }

    fn open_link<'a>(
        &'a self,
        _app_id: Option<&'a str>,
        url: &'a str,
        opts: &'a OpenLinkOptions,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            let mut st = self.state.lock().unwrap();
            st.events.push(DriverEvent::OpenLink {
                url: url.to_string(),
                auto_verify: opts.auto_verify,
                browser: opts.browser,
            });
            if let Some(ref err) = st.open_link_error {
                return Err(DriverError::NavigationFailed {
                    target: url.to_string(),
                    detail: err.clone(),
                });
            }
            Ok(())
        })
    }

    fn add_media<'a>(
        &'a self,
        paths: &'a [PathBuf],
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            self.state
                .lock()
                .unwrap()
                .events
                .push(DriverEvent::AddMedia(paths.to_vec()));
            Ok(())
        })
    }

    fn hierarchy<'a>(
        &'a self,
        _app_id: &'a str,
        _include_system_ui: bool,
        known_hash: Option<&'a str>,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, UiHierarchy> {
        Box::pin(async move {
            let delay = {
                let mut st = self.state.lock().unwrap();
                st.hierarchy_delays.pop_front().or(st.hierarchy_delay)
            };
            if let Some(d) = delay
                && !d.is_zero()
            {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Err(DriverError::Cancelled),
                    _ = tokio::time::sleep(d) => {}
                }
            }
            if cancel.is_cancelled() {
                return Err(DriverError::Cancelled);
            }
            let mut st = self.state.lock().unwrap();
            st.events.push(DriverEvent::Hierarchy {
                known_hash: known_hash.map(str::to_string),
            });
            if st.fail_hierarchy_once {
                st.fail_hierarchy_once = false;
                return Err(DriverError::Transport {
                    operation: "hierarchy".to_string(),
                    detail: "simulated transient hierarchy error".to_string(),
                    transient: true,
                });
            }
            if let Some(next) = st.hierarchies.pop_front() {
                return next.map_err(|detail| DriverError::Transport {
                    operation: "hierarchy".to_string(),
                    detail,
                    transient: false,
                });
            }
            if st.fail_all_hierarchies_transient {
                return Err(DriverError::Transport {
                    operation: "hierarchy".to_string(),
                    detail: "simulated persistent transient hierarchy error".to_string(),
                    transient: true,
                });
            }
            let current = st.fallback_hierarchy.clone();
            if st.honour_known_hash
                && let Some(kh) = known_hash
                && !current.hierarchy_hash.is_empty()
                && kh.eq_ignore_ascii_case(&current.hierarchy_hash)
            {
                return Ok(UiHierarchy {
                    app_id: current.app_id,
                    state: current.state,
                    viewport: current.viewport,
                    density: None,
                    truncated: false,
                    hierarchy_hash: current.hierarchy_hash,
                    unchanged: true,
                    nodes: Vec::new(),
                });
            }
            Ok(current)
        })
    }

    /// The screen in a container that only CSS finds.
    fn hierarchy_with_css<'a>(
        &'a self,
        app_id: &'a str,
        css: &'a [String],
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, UiHierarchy> {
        Box::pin(async move {
            let mut tree = self.hierarchy(app_id, false, None, cancel).await?;
            for node in &mut tree.nodes {
                node.index += 1;
                node.depth += 1;
                node.parent_index = Some(node.parent_index.map_or(0, |parent| parent + 1));
            }
            let mut card = node(0, None, "", "", UiRect::new(0.0, 0.0, 390.0, 844.0));
            card.css_only = true;
            card.css_matches = css.to_vec();
            tree.nodes.insert(0, card);
            tree.hierarchy_hash = tree.hierarchy_hash_hex();
            Ok(tree)
        })
    }

    fn tap_point<'a>(
        &'a self,
        _app_id: &'a str,
        point: UiPoint,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            let mut st = self.state.lock().unwrap();
            st.tap_calls += 1;
            st.events.push(DriverEvent::Tap(point.x, point.y));
            if st.tap_calls <= st.fail_tap_count {
                return Err(DriverError::Transport {
                    operation: "tap".to_string(),
                    detail: "transient tap failure".to_string(),
                    transient: true,
                });
            }
            if let Some(next_screen) = st.on_tap_screens.pop_front() {
                st.fallback_hierarchy = next_screen;
            }
            Ok(())
        })
    }

    fn long_press_point<'a>(
        &'a self,
        _app_id: &'a str,
        point: UiPoint,
        duration_ms: Option<u64>,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            self.state
                .lock()
                .unwrap()
                .events
                .push(DriverEvent::LongPress(point.x, point.y, duration_ms));
            Ok(())
        })
    }

    fn double_tap_point<'a>(
        &'a self,
        _app_id: &'a str,
        point: UiPoint,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            self.state
                .lock()
                .unwrap()
                .events
                .push(DriverEvent::DoubleTap(point.x, point.y));
            Ok(())
        })
    }

    fn swipe<'a>(
        &'a self,
        params: &'a SwipeParams,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            let mut st = self.state.lock().unwrap();
            st.events.push(DriverEvent::Swipe {
                start: params.start,
                end: params.end,
                duration_ms: params.duration_ms,
                hold_duration_ms: params.hold_duration_ms,
            });
            if let Some(next_screen) = st.on_swipe_screens.pop_front() {
                st.fallback_hierarchy = next_screen;
            }
            Ok(())
        })
    }

    fn input_text<'a>(
        &'a self,
        _app_id: &'a str,
        text: &'a str,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            let mut st = self.state.lock().unwrap();
            st.events.push(DriverEvent::InputText(text.to_string()));
            if st.no_keyboard_focus {
                return Err(DriverError::NoKeyboardFocus {
                    detail: "no focused text field".to_string(),
                });
            }
            Ok(())
        })
    }

    fn erase_text<'a>(
        &'a self,
        _app_id: &'a str,
        count: u32,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            self.state
                .lock()
                .unwrap()
                .events
                .push(DriverEvent::EraseText(count));
            Ok(())
        })
    }

    fn press_key<'a>(
        &'a self,
        _app_id: &'a str,
        key: &'a KeyPress,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            self.state
                .lock()
                .unwrap()
                .events
                .push(DriverEvent::PressKey(
                    [key.modifiers.as_slice(), std::slice::from_ref(&key.key)]
                        .concat()
                        .join("+"),
                ));
            Ok(())
        })
    }

    fn hide_keyboard<'a>(
        &'a self,
        _app_id: &'a str,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            self.state
                .lock()
                .unwrap()
                .events
                .push(DriverEvent::HideKeyboard);
            Ok(())
        })
    }

    fn back<'a>(
        &'a self,
        _app_id: &'a str,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            self.state.lock().unwrap().events.push(DriverEvent::Back);
            Ok(())
        })
    }

    fn take_screenshot<'a>(
        &'a self,
        _app_id: &'a str,
        _cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let mut state = self.state.lock().unwrap();
            state.events.push(DriverEvent::TakeScreenshot);
            let png = state.screenshot.clone();
            Ok(png.unwrap_or_else(|| vec![0x89, b'P', b'N', b'G']))
        })
    }

    fn check_app_crash<'a>(
        &'a self,
        app_id: &'a str,
        _since_epoch_ms: u64,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, Option<DriverCrashSignal>> {
        Box::pin(async move {
            let delay = self.state.lock().unwrap().crash_check_delay;
            if let Some(d) = delay {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Err(DriverError::Cancelled),
                    _ = tokio::time::sleep(d) => {}
                }
            }
            if cancel.is_cancelled() {
                return Err(DriverError::Cancelled);
            }
            let mut st = self.state.lock().unwrap();
            st.events
                .push(DriverEvent::CheckAppCrash(app_id.to_string()));
            if std::mem::take(&mut st.crash_check_fails_once) {
                return Err(DriverError::Transport {
                    operation: "crash check".to_string(),
                    detail: "busy".to_string(),
                    transient: true,
                });
            }
            Ok(st
                .crash_signals_by_app
                .get(app_id)
                .cloned()
                .or_else(|| st.crash_signal.clone()))
        })
    }

    fn shutdown<'a>(&'a self) -> DriverFuture<'a, ()> {
        Box::pin(async move { Ok(()) })
    }

    fn act_and_observe<'a>(
        &'a self,
        req: &'a ActPayload,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, ActOutcome> {
        let mut state = self.state.lock().unwrap();
        state.asked_for_tree.push(req.return_hierarchy);
        let scripted = state.scripted_act_outcomes.pop_front();
        drop(state);
        if let Some(scripted) = scripted {
            return Box::pin(async move { Ok(scripted) });
        }
        Box::pin(async move {
            // Delegate to standard primitive behavior + post-action observation when unscripted.
            let started = Instant::now();
            match &req.action {
                ActAction::Tap { x, y } => {
                    self.tap_point(&req.app_id, UiPoint::new(*x, *y), cancel)
                        .await?;
                }
                ActAction::LongPress { x, y, duration_ms } => {
                    self.long_press_point(&req.app_id, UiPoint::new(*x, *y), *duration_ms, cancel)
                        .await?;
                }
                ActAction::DoubleTap { x, y } => {
                    self.double_tap_point(&req.app_id, UiPoint::new(*x, *y), cancel)
                        .await?;
                }
                ActAction::Swipe {
                    start,
                    end,
                    duration_ms,
                    hold_duration_ms,
                } => {
                    self.swipe(
                        &SwipeParams {
                            app_id: req.app_id.clone(),
                            start: *start,
                            end: *end,
                            duration_ms: *duration_ms,
                            hold_duration_ms: *hold_duration_ms,
                        },
                        cancel,
                    )
                    .await?;
                }
                ActAction::InputText { text } => {
                    self.input_text(&req.app_id, text, cancel).await?;
                }
                ActAction::EraseText { count } => {
                    self.erase_text(&req.app_id, *count, cancel).await?;
                }
                ActAction::PressKey {
                    key,
                    modifiers,
                    count,
                } => {
                    self.press_key(
                        &req.app_id,
                        &KeyPress {
                            key: key.clone(),
                            modifiers: modifiers.clone(),
                            count: *count,
                        },
                        cancel,
                    )
                    .await?;
                }
                ActAction::HideKeyboard => self.hide_keyboard(&req.app_id, cancel).await?,
                ActAction::Back => self.back(&req.app_id, cancel).await?,
            }
            let (hierarchy, hierarchy_error) = if req.return_hierarchy {
                match self
                    .hierarchy(
                        &req.app_id,
                        req.include_system_ui,
                        req.known_hash.as_deref(),
                        cancel,
                    )
                    .await
                {
                    Ok(h) => (Some(h), None),
                    Err(DriverError::Cancelled) => return Err(DriverError::Cancelled),
                    Err(err) => (None, Some(err.to_string())),
                }
            } else {
                (None, None)
            };
            Ok(ActOutcome {
                action_ok: true,
                elapsed_ms: started.elapsed().as_millis() as u64,
                hierarchy,
                hierarchy_error,
            })
        })
    }

    fn wait_for_selector<'a>(
        &'a self,
        req: &'a WaitSelectorRequest,
        cancel: &'a CancellationToken,
    ) -> DriverFuture<'a, WaitSelectorOutcome> {
        Box::pin(async move {
            self.server_wait_hits.fetch_add(1, Ordering::SeqCst);
            self.state
                .lock()
                .unwrap()
                .events
                .push(DriverEvent::ServerWaitCalled);
            wait_local(self, req, cancel).await
        })
    }
}

// ============================================================================
// Category 1: Checkout E2E + hooks + timing + dyn-compatibility + act_and_observe
// ============================================================================

#[tokio::test]
async fn checkout_e2e_hooks_timing_and_act_and_observe_fallback() {
    let ws = TempDir::new("checkout-e2e");
    fs::write(ws.path().join("receipt.jpg"), b"fake-jpeg").unwrap();

    let driver = MockDriver::full();
    // Compile-time dyn-compatibility check for PlatformDriver.
    let dyn_driver: &dyn PlatformDriver = &driver;

    // Screen 1: login/cart screen -> tap checkout -> Screen 2: order confirmation.
    let screen1 = hierarchy_of(vec![
        node(0, None, "", "App", UiRect::new(0.0, 0.0, 390.0, 844.0)),
        node(
            1,
            Some(0),
            "email_input",
            "Email",
            UiRect::new(20.0, 120.0, 350.0, 44.0),
        ),
        node(
            2,
            Some(0),
            "checkout_btn",
            "Checkout",
            UiRect::new(20.0, 400.0, 350.0, 48.0),
        ),
    ]);
    let screen2 = hierarchy_of(vec![
        node(0, None, "", "App", UiRect::new(0.0, 0.0, 390.0, 844.0)),
        node(
            1,
            Some(0),
            "confirmation_title",
            "Order confirmed",
            UiRect::new(20.0, 200.0, 350.0, 40.0),
        ),
    ]);
    driver.set_screen(screen1.clone());
    // First tap selects email_input (stays on screen1), second tap hits checkout_btn -> screen2.
    driver.push_tap_screen(screen1);
    driver.push_tap_screen(screen2);

    let flow_yaml = r#"
appId: dev.deja.checkout
name: Checkout flow
tags: [smoke, checkout]
env:
  BUYER_EMAIL: alice@example.com
onFlowStart:
  - clearState
onFlowComplete:
  - stopApp
---
- launchApp:
    clearState: true
- addMedia:
    - receipt.jpg
- tapOn:
    id: email_input
- eraseText: 10
- inputText: ${BUYER_EMAIL}
- hideKeyboard
- pressKey: Enter
- tapOn:
    id: checkout_btn
- extendedWaitUntil:
    visible: "Order confirmed"
    timeout: 1000
- assertVisible: "Order confirmed"
- assertNotVisible: "Checkout"
- waitForAnimationToEnd:
    timeout: 500
- takeScreenshot: shots/final
"#;

    let mut cfg = FlowExecutionConfig::new(ws.path().to_path_buf());
    cfg.default_step_timeout = Duration::from_millis(500);
    let executor = FlowExecutor::new(cfg);
    let cancel = CancellationToken::new();

    let outcome = executor.execute_yaml(dyn_driver, flow_yaml, &cancel).await;
    assert!(
        outcome.passed,
        "expected pass, got: {:#?}",
        outcome.failed_step
    );
    assert!(outcome.failure.is_none());
    assert_eq!(outcome.app_id.as_deref(), Some("dev.deja.checkout"));
    assert_eq!(outcome.assertions_executed, 2);
    assert_eq!(outcome.screenshots.len(), 1);
    assert!(ws.path().join("shots/final.png").exists());
    assert!(outcome.timing.steps.len() >= 14);
    assert!(outcome.timing.step_latency_stats().is_some());

    let events = driver.events();
    // Verify onFlowStart ran before launchApp and onFlowComplete ran last.
    let clear_pos = events
        .iter()
        .position(|e| matches!(e, DriverEvent::ClearState(_)))
        .expect("onFlowStart clearState");
    let launch_pos = events
        .iter()
        .position(|e| {
            matches!(
                e,
                DriverEvent::LaunchApp {
                    clear_state: true,
                    ..
                }
            )
        })
        .expect("launchApp");
    let stop_pos = events
        .iter()
        .position(|e| matches!(e, DriverEvent::StopApp(_)))
        .expect("onFlowComplete stopApp");
    assert!(clear_pos < launch_pos);
    assert!(launch_pos < stop_pos);
    assert!(events.contains(&DriverEvent::InputText("alice@example.com".to_string())));

    // Verify default act_and_observe preserves `action_ok: true` when follow-up hierarchy fails.
    driver.state.lock().unwrap().fail_hierarchy_once = true;
    let act_outcome = dyn_driver
        .act_and_observe(
            &ActPayload {
                app_id: "dev.deja.checkout".to_string(),
                action: ActAction::Tap { x: 10.0, y: 20.0 },
                post_action_delay_ms: None,
                return_hierarchy: true,
                include_system_ui: false,
                known_hash: None,
            },
            &cancel,
        )
        .await
        .expect("act_and_observe must succeed even when follow-up hierarchy fails");
    assert!(act_outcome.action_ok);
    assert!(act_outcome.hierarchy.is_none());
    assert!(
        act_outcome
            .hierarchy_error
            .as_deref()
            .is_some_and(|m| m.contains("simulated transient hierarchy error"))
    );
}

#[tokio::test]
async fn on_flow_complete_runs_as_finally_and_preserves_primary_error() {
    let ws = TempDir::new("hooks-finally");
    let driver = MockDriver::full();
    driver.set_screen(hierarchy_of(vec![node(
        0,
        None,
        "home",
        "Home",
        UiRect::new(0.0, 0.0, 390.0, 844.0),
    )]));

    let flow_yaml = r#"
appId: dev.deja.checkout
onFlowComplete:
  - stopApp
  - assertVisible: "HookAlsoMissing"
---
- launchApp
- assertVisible: "PrimaryMissing"
"#;

    let mut cfg = FlowExecutionConfig::new(ws.path().to_path_buf());
    cfg.default_step_timeout = Duration::from_millis(60);
    let outcome = FlowExecutor::new(cfg)
        .execute_yaml(&driver, flow_yaml, &CancellationToken::new())
        .await;

    assert!(!outcome.passed);
    let failed = outcome.failed_step.expect("primary failed step");
    assert!(failed.label.contains("PrimaryMissing"));
    assert_eq!(
        outcome.failure.as_ref().map(|f| f.category),
        Some(FailureCategory::ProductAssertion)
    );
    // onFlowComplete still executed `stopApp` and recorded its own failure in `hook_errors`.
    assert!(
        driver
            .events()
            .iter()
            .any(|e| matches!(e, DriverEvent::StopApp(_)))
    );
    assert_eq!(outcome.hook_errors.len(), 1);
    assert!(outcome.hook_errors[0].contains("HookAlsoMissing"));
}

#[tokio::test]
async fn env_overrides_win_over_every_env_block() {
    let ws = TempDir::new("env-overrides");
    let driver = MockDriver::full();
    driver.set_screen(hierarchy_of(vec![node(
        0,
        None,
        "home",
        "Home",
        UiRect::new(0.0, 0.0, 390.0, 844.0),
    )]));
    fs::write(
        ws.path().join("child.yaml"),
        "appId: dev.deja.checkout\nenv:\n  WHO: child\n---\n- inputText: ${WHO} ${OTHER}\n",
    )
    .unwrap();
    let main = ws.path().join("main.yaml");
    fs::write(
        &main,
        "appId: dev.deja.checkout\nenv:\n  WHO: header\n  OTHER: header\n---\n- inputText: ${WHO} ${OTHER}\n- runFlow:\n    file: child.yaml\n    env:\n      WHO: step\n",
    )
    .unwrap();

    let mut cfg = FlowExecutionConfig::new(ws.path().to_path_buf());
    cfg.env.insert("WHO".to_string(), "config".to_string());
    cfg.env_overrides
        .insert("WHO".to_string(), "cli".to_string());
    let outcome = FlowExecutor::new(cfg)
        .execute_file(&driver, &main, &CancellationToken::new())
        .await;
    assert!(outcome.passed, "{:?}", outcome.failed_step);
    let typed: Vec<String> = driver
        .events()
        .into_iter()
        .filter_map(|event| match event {
            DriverEvent::InputText(text) => Some(text),
            _ => None,
        })
        .collect();
    assert_eq!(typed, ["cli header", "cli header"]);
}

/// Redaction relies on `closure_env` listing exactly what the executor makes of each `env` block.
#[tokio::test]
async fn closure_env_lists_the_values_the_executor_uses() {
    let ws = TempDir::new("closure-env");
    let root = fs::canonicalize(ws.path()).unwrap();
    let write = |name: &str, text: &str| fs::write(root.join(name), text).unwrap();
    write(
        "main.yaml",
        "appId: dev.deja.checkout\nenv:\n  A: main-${BASE}\n  BASE: shadow\nonFlowStart:\n  - runFlow:\n      file: child.yaml\n      env:\n        A: start\n---\n- inputText: A=${A}\n- repeat:\n    times: 1\n    commands:\n      - retry:\n          maxRetries: 1\n          env:\n            A: retry-${A}\n            B: ${A}\n          commands:\n            - inputText: A=${A}\n            - inputText: B=${B}\n            - runFlow: child.yaml\n- runFlow: child.yaml\n",
    );
    write(
        "child.yaml",
        "appId: dev.deja.checkout\nenv:\n  C: ${A}/${CLI}\n  A: child\n  CLI: ignored\n---\n- inputText: C=${C}\n- inputText: A=${A}\n",
    );
    let driver = MockDriver::full();
    driver.set_screen(hierarchy_of(vec![node(
        0,
        None,
        "home",
        "Home",
        UiRect::new(0.0, 0.0, 390.0, 844.0),
    )]));
    let mut cfg = FlowExecutionConfig::new(root.clone());
    cfg.env.insert("BASE".to_string(), "base".to_string());
    cfg.env_overrides
        .insert("CLI".to_string(), "cli".to_string());
    let closure = deja_core::collect_flow_closure(&root, &root.join("main.yaml")).unwrap();
    let found = deja_flow::closure_env(&closure, &cfg.env, &cfg.env_overrides);
    let outcome = FlowExecutor::new(cfg)
        .execute_file(&driver, &root.join("main.yaml"), &CancellationToken::new())
        .await;
    assert!(outcome.passed, "{:?}", outcome.failed_step);

    let typed: Vec<String> = driver
        .events()
        .into_iter()
        .filter_map(|event| match event {
            DriverEvent::InputText(text) => Some(text),
            _ => None,
        })
        .collect();
    assert_eq!(
        typed,
        [
            "C=start/cli",
            "A=child",
            "A=main-base",
            "A=retry-main-base",
            "B=main-base",
            "C=retry-main-base/cli",
            "A=child",
            "C=main-base/cli",
            "A=child",
        ]
    );
    for text in typed {
        let (name, value) = text.split_once('=').unwrap();
        let pair = (name.to_string(), value.to_string());
        assert!(found.contains(&pair), "{pair:?} not in {found:?}");
    }
    // As written, too.
    assert!(found.contains(&("C".to_string(), "${A}/${CLI}".to_string())));
}

#[tokio::test]
async fn a_failing_workspace_hook_points_at_the_workspace_config() {
    let ws = TempDir::new("workspace-hooks");
    let root = fs::canonicalize(ws.path()).unwrap();
    let driver = MockDriver::full();
    driver.set_screen(hierarchy_of(vec![node(
        0,
        None,
        "home",
        "Home",
        UiRect::new(0.0, 0.0, 390.0, 844.0),
    )]));
    fs::write(
        root.join("config.yaml"),
        "onFlowStart:\n  - assertVisible: Missing\nonFlowComplete:\n  - inputText: cleanup\n",
    )
    .unwrap();
    let main = root.join("main.yaml");
    fs::write(
        &main,
        "appId: dev.deja.checkout\n---\n- inputText: never typed\n",
    )
    .unwrap();
    let suite = deja_flow::Suite::plan(
        &deja_flow::SuiteOptions {
            workspace_root: &root,
            path: &root,
            config_file: None,
        },
        &deja_flow::TagFilter::default(),
    )
    .unwrap();

    let mut cfg = FlowExecutionConfig::new(root.clone())
        .with_workspace_hooks(std::sync::Arc::new(suite.hooks.unwrap()));
    cfg.app_id_override = Some("dev.deja.checkout".to_string());
    cfg.default_step_timeout = Duration::from_millis(60);
    let outcome = FlowExecutor::new(cfg)
        .execute_file(&driver, &main, &CancellationToken::new())
        .await;
    assert!(!outcome.passed);
    let failed = outcome.failed_step.expect("failed step").to_report();
    assert_eq!(failed.flow_line, Some(2), "{failed:?}");
    assert!(
        failed
            .flow_file
            .as_deref()
            .is_some_and(|file| file.ends_with("config.yaml")),
        "{failed:?}"
    );
    // The flow is not run, but the workspace still cleans up.
    let events = driver.events();
    assert!(!events.contains(&DriverEvent::InputText("never typed".to_string())));
    assert!(events.contains(&DriverEvent::InputText("cleanup".to_string())));
}

// ============================================================================
// Category 2: knownHash cached-node reuse & Swift<->Rust FNV-1a parity
// ============================================================================

#[tokio::test]
async fn known_hash_reuses_cached_nodes_and_preserves_fnv1a_parity() {
    let driver = MockDriver::full();
    driver.state.lock().unwrap().honour_known_hash = true;

    let mut status_bar = node(1, Some(0), "", "", UiRect::new(0.0, 0.0, 390.0, 44.0));
    status_bar.element_type = "StatusBar".to_string();
    let mut clock = node(2, Some(1), "", "9:41", UiRect::new(10.0, 5.0, 40.0, 14.0));
    clock.element_type = "StaticText".to_string();
    clock.depth = 2;
    let checkout = node(
        3,
        Some(0),
        "checkout_btn",
        "Checkout",
        UiRect::new(20.0, 400.0, 350.0, 48.0),
    );
    let root = node(0, None, "", "App", UiRect::new(0.0, 0.0, 390.0, 844.0));

    let screen = hierarchy_of(vec![root.clone(), status_bar, clock, checkout.clone()]);
    let expected_hash = hash_hierarchy_nodes(screen.as_hashable());
    assert_eq!(screen.hierarchy_hash_u64(), expected_hash);

    // Changing status-bar clock does not alter hierarchy_hash_u64.
    let screen_without_clock = hierarchy_of(vec![root, checkout]);
    assert_eq!(
        screen.hierarchy_hash_u64(),
        screen_without_clock.hierarchy_hash_u64()
    );

    driver.set_screen(screen);

    // 1. wait_stable with explicit `enabled: true`: poll 1 fetches full tree; poll 2 gets
    // `unchanged: true, nodes: []` via knownHash and still matches `checkout_btn` via cached nodes!
    let mut checkout_sel = Selector::by_id("checkout_btn");
    checkout_sel.enabled = Some(true);
    let mut req = WaitSelectorRequest::visible(
        "dev.deja.checkout",
        checkout_sel,
        Duration::from_millis(500),
    );
    req.wait_stable = true;
    req.stable_polls = 2;

    let cancel = CancellationToken::new();
    let outcome = wait_local(&driver, &req, &cancel).await.unwrap();
    assert!(outcome.matched);
    assert!(outcome.polls >= 2);
    assert_eq!(
        outcome.matched_node.as_ref().map(|n| n.identifier.as_str()),
        Some("checkout_btn")
    );
    // Verify poll 2 sent the exact `known_hash` computed from poll 1.
    let hashes: Vec<Option<String>> = driver
        .events()
        .into_iter()
        .filter_map(|e| match e {
            DriverEvent::Hierarchy { known_hash } => Some(known_hash),
            _ => None,
        })
        .collect();
    assert_eq!(hashes[0], None);
    assert!(hashes[1].is_some());

    // 2. `not_visible: true` on an element that IS present must NEVER falsely pass when poll 2
    // returns `unchanged: true, nodes: []`!
    let nv_req = WaitSelectorRequest::not_visible(
        "dev.deja.checkout",
        Selector::by_id("checkout_btn"),
        Duration::from_millis(80),
    );
    let nv_outcome = wait_local(&driver, &nv_req, &cancel).await.unwrap();
    assert!(
        !nv_outcome.matched,
        "unchanged: true with empty nodes must reuse cached nodes and NOT falsely pass not_visible"
    );

    // 3. Buggy driver returning `unchanged: true, nodes: []` with NO cache must also NEVER falsely pass.
    let uncached_driver = MockDriver::full();
    uncached_driver.set_screen(UiHierarchy {
        app_id: "dev.deja.checkout".to_string(),
        unchanged: true,
        nodes: Vec::new(),
        ..UiHierarchy::default()
    });
    let uncached_nv = wait_local(&uncached_driver, &nv_req, &cancel)
        .await
        .unwrap();
    assert!(!uncached_nv.matched);
}

// ============================================================================
// Category 3: truncated guards & scrubbed VisibleContext
// ============================================================================

#[tokio::test]
async fn truncated_guards_and_scrubbed_visible_context() {
    let driver = MockDriver::full();
    let mut trunc = hierarchy_of(vec![node(
        0,
        None,
        "home",
        "Home",
        UiRect::new(0.0, 0.0, 390.0, 844.0),
    )]);
    trunc.truncated = true;
    let complete = hierarchy_of(vec![node(
        0,
        None,
        "home",
        "Home",
        UiRect::new(0.0, 0.0, 390.0, 844.0),
    )]);

    // Always-truncated must NEVER falsely pass `not_visible`.
    driver.set_screen(trunc.clone());
    let cancel = CancellationToken::new();
    let nv_req = WaitSelectorRequest::not_visible(
        "dev.deja.checkout",
        Selector::by_id("missing_spinner"),
        Duration::from_millis(80),
    );
    let res = wait_local(&driver, &nv_req, &cancel).await.unwrap();
    assert!(
        !res.matched,
        "not_visible must be inconclusive while hierarchy is truncated"
    );

    // Once a non-truncated capture arrives, `not_visible` passes.
    driver.push_hierarchy(trunc.clone());
    driver.push_hierarchy(complete.clone());
    let res2 = wait_local(&driver, &nv_req, &cancel).await.unwrap();
    assert!(res2.matched);
    assert_eq!(res2.polls, 2);

    // `wait_stable` resets SettleTracker on a truncated capture.
    let stable_driver = MockDriver::full();
    stable_driver.push_hierarchy(complete.clone()); // consecutive = 1
    stable_driver.push_hierarchy(trunc.clone()); // truncated -> reset to 0!
    stable_driver.push_hierarchy(complete.clone()); // consecutive = 1
    stable_driver.push_hierarchy(complete.clone()); // consecutive = 2 -> settled!
    stable_driver.set_screen(complete);
    let mut stable_req = WaitSelectorRequest::visible(
        "dev.deja.checkout",
        Selector::by_id("home"),
        Duration::from_millis(500),
    );
    stable_req.wait_stable = true;
    stable_req.stable_polls = 2;
    let settled = wait_local(&stable_driver, &stable_req, &cancel)
        .await
        .unwrap();
    assert!(settled.matched);
    assert_eq!(
        settled.polls, 4,
        "truncated capture between two matching hashes must reset SettleTracker"
    );

    // VisibleContext excludes StatusBar descendants & off-screen nodes, caps at 30, and scrubs secrets.
    let mut nodes = Vec::new();
    let mut sb = node(0, None, "", "", UiRect::new(0.0, 0.0, 390.0, 44.0));
    sb.element_type = "StatusBar".to_string();
    nodes.push(sb);
    let mut clock = node(1, Some(0), "", "9:41", UiRect::new(10.0, 5.0, 40.0, 14.0));
    clock.element_type = "StaticText".to_string();
    nodes.push(clock);

    let mut offscreen = node(
        2,
        None,
        "offscreen_id",
        "OffscreenLabel",
        UiRect::new(0.0, 1200.0, 200.0, 40.0),
    );
    offscreen.is_on_screen = false;
    nodes.push(offscreen);

    // Construct sensitive test values dynamically so repo secret-leak scanners stay happy.
    let fake_key = format!("{}test_0123456789abcdef0123", "sk-");
    nodes.push(node(
        3,
        None,
        "secret_field",
        &format!("Token {fake_key} at /tmp/my-ws/app.yaml fixture=superSecretFixture"),
        UiRect::new(10.0, 100.0, 300.0, 40.0),
    ));
    for i in 0..40 {
        nodes.push(node(
            10 + i,
            None,
            &format!("item_{i}"),
            &format!("Item {i}"),
            UiRect::new(10.0, 150.0 + (i as f64) * 10.0, 200.0, 20.0),
        ));
    }

    let redactor = create_redactor("/tmp/my-ws", None, &["superSecretFixture".to_string()]);
    let provider = provider_key_redactor([("API_TOKEN", "mySecretEnvToken123456")]);
    let ctx = build_visible_context(
        &nodes,
        Some(&redactor),
        Some(&provider),
        VisibleContext::DEFAULT_LIMIT,
    );
    assert_eq!(ctx.items().len(), 30);
    assert!(ctx.is_truncated());
    let summary = ctx.format_summary();
    assert!(!summary.contains("9:41"), "StatusBar descendant leaked");
    assert!(
        !summary.contains("OffscreenLabel"),
        "off-screen node leaked"
    );
    assert!(!summary.contains(&fake_key), "provider key leaked");
    assert!(!summary.contains("/tmp/my-ws"), "workspace path leaked");
    assert!(
        !summary.contains("superSecretFixture"),
        "fixture secret leaked"
    );
    assert!(summary.contains("<redacted-secret>"));
    assert!(summary.contains("<workspace>"));
    assert!(summary.contains("<redacted-fixture-value>"));
}

// ============================================================================
// Category 4: Anchored regex, ReDoS cap, relational predicates, index, % point
// ============================================================================

#[tokio::test]
async fn anchored_regex_redos_cap_relational_predicates_index_and_percent_points() {
    // 1. Anchored regex + ReDoS cap.
    let order_sel = Selector::by_text(r"Order #[0-9]+");
    assert!(!order_sel.is_simple_literal_for_server_wait());
    let compiled = CompiledSelector::compile(&order_sel).unwrap();
    let n_exact = node(
        1,
        None,
        "o1",
        "Order #42",
        UiRect::new(0.0, 100.0, 100.0, 30.0),
    );
    let n_prefix = node(
        2,
        None,
        "o2",
        "Prefix Order #42",
        UiRect::new(0.0, 140.0, 100.0, 30.0),
    );
    let mut n_placeholder = node(3, None, "o3", "", UiRect::new(0.0, 180.0, 100.0, 30.0));
    n_placeholder.placeholder_value = Some("Order #99".to_string());
    let regex_nodes = [n_exact, n_prefix, n_placeholder];
    let matched = compiled.match_all(&regex_nodes);
    let matched_ids: Vec<&str> = matched.iter().map(|n| n.identifier.as_str()).collect();
    assert_eq!(matched_ids, vec!["o1", "o3"]);

    // Giant regex must trip the 64 KiB size_limit cleanly without hanging/OOM.
    let huge_pattern = "a{10000}".repeat(20);
    let err = CompiledSelector::compile(&Selector::by_text(huge_pattern))
        .expect_err("oversized regex must fail size_limit");
    assert!(matches!(
        err,
        SelectorError::InvalidRegex { field: "text", .. }
    ));

    // 2. Simple literal vs non-simple server-wait gating.
    assert!(Selector::by_id("checkout_btn").is_simple_literal_for_server_wait());
    assert!(Selector::by_text("Checkout").is_simple_literal_for_server_wait());
    assert!(!Selector::by_text("Order.*").is_simple_literal_for_server_wait());
    let mut indexed = Selector::by_text("Delete");
    indexed.index = Some(1);
    assert!(!indexed.is_simple_literal_for_server_wait());
    let mut stateful = Selector::by_id("submit");
    stateful.enabled = Some(true);
    assert!(!stateful.is_simple_literal_for_server_wait());

    // Even when driver supports ServerSideWait, regex/relational/state selectors run locally!
    let ws = TempDir::new("local-wait-gating");
    let srv_driver = MockDriver::with_caps(
        "ios",
        DriverCapabilities::with([
            DriverCapability::AccessibilityTree,
            DriverCapability::ServerSideWait,
        ]),
    );
    srv_driver.set_screen(hierarchy_of(vec![node(
        0,
        None,
        "order_42",
        "Order #42",
        UiRect::new(20.0, 200.0, 200.0, 44.0),
    )]));
    let yaml = r#"
appId: dev.deja.checkout
---
- assertVisible: "Order #[0-9]+"
- assertVisible:
    id: order_42
"#;
    let out = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_yaml(&srv_driver, yaml, &CancellationToken::new())
        .await;
    assert!(out.passed, "{:#?}", out.failed_step);
    // Only the plain literal `id: order_42` hit server wait (1 hit, NOT 2).
    assert_eq!(srv_driver.server_wait_hits.load(Ordering::SeqCst), 1);

    // 3. Spatial ranking (`below`, `above`, `leftOf`, `rightOf`) + `childOf` (with cycle guard)
    // + `containsChild` + `containsDescendants` + tie-breaking + `index`.
    let container = node(10, None, "card", "", UiRect::new(0.0, 0.0, 390.0, 500.0));
    let anchor = node(
        11,
        Some(10),
        "email_label",
        "Email",
        UiRect::new(150.0, 200.0, 80.0, 30.0),
    );
    let below_near = node(
        12,
        Some(10),
        "input_near",
        "Field",
        UiRect::new(150.0, 250.0, 80.0, 30.0),
    );
    let below_far = node(
        13,
        Some(10),
        "input_far",
        "Field",
        UiRect::new(150.0, 420.0, 80.0, 30.0),
    );
    let above_node = node(
        14,
        Some(10),
        "header_above",
        "Header",
        UiRect::new(150.0, 100.0, 80.0, 30.0),
    );
    let left_node = node(
        15,
        Some(10),
        "icon_left",
        "Left",
        UiRect::new(40.0, 200.0, 80.0, 30.0),
    );
    let right_node = node(
        16,
        Some(10),
        "badge_right",
        "Right",
        UiRect::new(260.0, 200.0, 80.0, 30.0),
    );
    let deep_child = node(
        17,
        Some(12),
        "deep_leaf",
        "Leaf",
        UiRect::new(155.0, 255.0, 30.0, 20.0),
    );

    let all_nodes = vec![
        container, anchor, below_far, below_near, above_node, left_node, right_node, deep_child,
    ];

    // `below` ranks `input_near` ahead of `input_far` even though `input_far` appeared earlier in tree!
    let below_sel = Selector {
        text: Some("Field".to_string()),
        below: Some(Box::new(Selector::by_text("Email"))),
        ..Selector::default()
    };
    let below_hit = CompiledSelector::compile(&below_sel)
        .unwrap()
        .match_one(&all_nodes)
        .unwrap();
    assert_eq!(below_hit.identifier, "input_near");

    let above_sel = Selector {
        above: Some(Box::new(Selector::by_text("Email"))),
        ..Selector::default()
    };
    assert_eq!(
        CompiledSelector::compile(&above_sel)
            .unwrap()
            .match_one(&all_nodes)
            .unwrap()
            .identifier,
        "header_above"
    );

    let left_sel = Selector {
        left_of: Some(Box::new(Selector::by_text("Email"))),
        ..Selector::default()
    };
    assert_eq!(
        CompiledSelector::compile(&left_sel)
            .unwrap()
            .match_one(&all_nodes)
            .unwrap()
            .identifier,
        "icon_left"
    );

    let right_sel = Selector {
        right_of: Some(Box::new(Selector::by_text("Email"))),
        ..Selector::default()
    };
    assert_eq!(
        CompiledSelector::compile(&right_sel)
            .unwrap()
            .match_one(&all_nodes)
            .unwrap()
            .identifier,
        "badge_right"
    );

    let child_of_sel = Selector {
        text: Some("Leaf".to_string()),
        child_of: Some(Box::new(Selector::by_id("card"))),
        ..Selector::default()
    };
    assert_eq!(
        CompiledSelector::compile(&child_of_sel)
            .unwrap()
            .match_one(&all_nodes)
            .unwrap()
            .identifier,
        "deep_leaf"
    );

    // Ancestor cycle guard on `child_of`: cyclic parent_index pointers must terminate cleanly.
    let cyclic_nodes = vec![
        node(0, Some(1), "cyc_a", "A", UiRect::new(0.0, 0.0, 50.0, 50.0)),
        node(1, Some(0), "cyc_b", "B", UiRect::new(0.0, 0.0, 50.0, 50.0)),
    ];
    let cyc_sel = Selector {
        id: Some("cyc_a".to_string()),
        child_of: Some(Box::new(Selector::by_id("nonexistent"))),
        ..Selector::default()
    };
    assert!(
        CompiledSelector::compile(&cyc_sel)
            .unwrap()
            .match_one(&cyclic_nodes)
            .is_none()
    );

    // `containsChild` (direct child) & `containsDescendants` (multiple deep descendants).
    let cc_sel = Selector {
        contains_child: Some(Box::new(Selector::by_id("email_label"))),
        ..Selector::default()
    };
    assert_eq!(
        CompiledSelector::compile(&cc_sel)
            .unwrap()
            .match_one(&all_nodes)
            .unwrap()
            .identifier,
        "card"
    );

    let cd_sel = Selector {
        contains_descendants: vec![Selector::by_id("email_label"), Selector::by_id("deep_leaf")],
        ..Selector::default()
    };
    assert_eq!(
        CompiledSelector::compile(&cd_sel)
            .unwrap()
            .match_one(&all_nodes)
            .unwrap()
            .identifier,
        "card"
    );

    // Tie-breaking: hittable && is_on_screen > is_on_screen > off-screen; index picks Nth.
    let mut off = node(1, None, "dup_off", "Buy", UiRect::new(0.0, 0.0, 50.0, 30.0));
    off.is_on_screen = false;
    off.hittable = false;
    let mut vis_nonhit = node(
        2,
        None,
        "dup_vis",
        "Buy",
        UiRect::new(0.0, 50.0, 50.0, 30.0),
    );
    vis_nonhit.is_on_screen = true;
    vis_nonhit.hittable = false;
    let hit_a = node(
        3,
        None,
        "dup_hit_a",
        "Buy",
        UiRect::new(0.0, 100.0, 50.0, 30.0),
    );
    let hit_b = node(
        4,
        None,
        "dup_hit_b",
        "Buy",
        UiRect::new(0.0, 150.0, 50.0, 30.0),
    );

    let tie_nodes = vec![off, vis_nonhit, hit_a, hit_b];
    let buy_visible = CompiledSelector::compile(&Selector::by_text("Buy"))
        .unwrap()
        .match_all(&tie_nodes);
    let visible_ordered: Vec<&str> = buy_visible.iter().map(|n| n.identifier.as_str()).collect();
    assert_eq!(visible_ordered, vec!["dup_hit_a", "dup_hit_b", "dup_vis"]);

    let buy_all_raw = CompiledSelector::compile(&Selector::by_text("Buy"))
        .unwrap()
        .match_all_including_offscreen(&tie_nodes);
    let raw_ordered: Vec<&str> = buy_all_raw.iter().map(|n| n.identifier.as_str()).collect();
    assert_eq!(
        raw_ordered,
        vec!["dup_hit_a", "dup_hit_b", "dup_vis", "dup_off"]
    );

    let mut buy_second = Selector::by_text("Buy");
    buy_second.index = Some(1);
    assert_eq!(
        CompiledSelector::compile(&buy_second)
            .unwrap()
            .match_one(&tie_nodes)
            .unwrap()
            .identifier,
        "dup_hit_b"
    );

    // `%` point & pixel point resolution.
    let pct = PointSpec::parse("50%, 75%").unwrap();
    let resolved_pct = pct.resolve(UiSize::new(400.0, 800.0));
    assert!((resolved_pct.x - 200.0).abs() < 1e-6);
    assert!((resolved_pct.y - 600.0).abs() < 1e-6);
    let px = PointSpec::parse("120, 340").unwrap();
    let resolved_px = px.resolve(UiSize::new(400.0, 800.0));
    assert!((resolved_px.x - 120.0).abs() < 1e-6);
    assert!((resolved_px.y - 340.0).abs() < 1e-6);
}

// ============================================================================
// Category 5: scrollUntilVisible settle bailout + centerElement nudge
// ============================================================================

#[tokio::test]
async fn scroll_until_visible_center_nudge_and_settle_bailout() {
    let ws = TempDir::new("scroll-until-visible");

    // 1. Target appears after 1 scroll near the bottom edge (y=790..830, center=810 > 80% of 844)
    // -> `centerElement: true` issues a nudge swipe toward 50%!
    let driver = MockDriver::full();
    driver.set_screen(hierarchy_of(vec![node(
        0,
        None,
        "row_1",
        "Row 1",
        UiRect::new(0.0, 100.0, 390.0, 40.0),
    )]));
    driver.push_swipe_screen(hierarchy_of(vec![
        node(
            0,
            None,
            "row_2",
            "Row 2",
            UiRect::new(0.0, 100.0, 390.0, 40.0),
        ),
        node(
            1,
            None,
            "terms_btn",
            "Terms",
            UiRect::new(20.0, 790.0, 350.0, 40.0),
        ),
    ]));

    let yaml = r#"
appId: dev.deja.checkout
---
- scrollUntilVisible:
    element:
      id: terms_btn
    direction: DOWN
    timeout: 5000
    speed: 60
    visibilityPercentage: 100
    centerElement: true
"#;
    let out = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_yaml(&driver, yaml, &CancellationToken::new())
        .await;
    assert!(out.passed, "{:#?}", out.failed_step);
    let swipes: Vec<_> = driver
        .events()
        .into_iter()
        .filter(|e| matches!(e, DriverEvent::Swipe { .. }))
        .collect();
    assert_eq!(
        swipes.len(),
        2,
        "expected 1 discovery scroll swipe + 1 centerElement nudge swipe"
    );

    // 2. End-of-scroll bailout via SettleTracker::new(2): static screen bails out in <500ms
    // instead of burning the 20s timeout!
    let static_driver = MockDriver::full();
    static_driver.set_screen(hierarchy_of(vec![node(
        0,
        None,
        "end_row",
        "End of list",
        UiRect::new(0.0, 200.0, 390.0, 40.0),
    )]));

    let bail_yaml = r#"
appId: dev.deja.checkout
---
- scrollUntilVisible:
    element: "NeverAppears"
    direction: DOWN
    timeout: 20000
"#;
    let started = Instant::now();
    let bail_out = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_yaml(&static_driver, bail_yaml, &CancellationToken::new())
        .await;
    assert!(!bail_out.passed);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "end-of-scroll settle bailout should terminate immediately, took {:?}",
        started.elapsed()
    );
    assert!(
        bail_out
            .failed_step
            .as_ref()
            .unwrap()
            .message
            .contains("reached end of scroll")
    );
    assert_eq!(
        bail_out.failure.as_ref().map(|f| f.category),
        Some(FailureCategory::Selector)
    );
}

// ============================================================================
// Category 6: runFlow confinement/depth/cycle + ${VAR} scoping + when/repeat/retry
// ============================================================================

#[tokio::test]
async fn run_flow_confinement_cycles_env_scoping_when_repeat_and_retry() {
    let ws = TempDir::new("control-flow");

    // 1. EnvStack: single-pass non-recursive, ident regex, 64 KiB cap, child isolation.
    let mut base = BTreeMap::new();
    base.insert("A".to_string(), "${B}".to_string());
    base.insert("B".to_string(), "SECRET_NEVER_EXPAND".to_string());
    base.insert("OK_1".to_string(), "hello".to_string());
    let mut stack = EnvStack::new(base);
    assert_eq!(stack.interpolate("${A}").unwrap(), "${B}");
    assert_eq!(
        stack.interpolate("${OK_1} ${123} ${a-b}").unwrap(),
        "hello ${123} ${a-b}"
    );

    // Child frame does not leak to parent after pop.
    let mut child = BTreeMap::new();
    child.insert("OK_1".to_string(), "shadowed".to_string());
    child.insert("CHILD_ONLY".to_string(), "inside".to_string());
    stack.push(child);
    assert_eq!(
        stack.interpolate("${OK_1}-${CHILD_ONLY}").unwrap(),
        "shadowed-inside"
    );
    stack.pop();
    assert_eq!(
        stack.interpolate("${OK_1}-${CHILD_ONLY}").unwrap(),
        "hello-${CHILD_ONLY}"
    );

    // 64 KiB cap enforced.
    let mut big = BTreeMap::new();
    big.insert("BIG".to_string(), "x".repeat(MAX_INTERPOLATED_BYTES + 1));
    let big_stack = EnvStack::new(big);
    assert!(big_stack.interpolate("${BIG}").is_err());

    // 2. Child subflow env isolation + `when` + `repeat` + `retry`.
    fs::create_dir_all(ws.path().join("sub")).unwrap();
    fs::write(
        ws.path().join("sub/child.yaml"),
        r#"
- inputText: ${WHO}
"#,
    )
    .unwrap();

    let driver = MockDriver::full();
    driver.set_screen(hierarchy_of(vec![node(
        0,
        None,
        "ready",
        "Ready",
        UiRect::new(0.0, 0.0, 390.0, 844.0),
    )]));
    // Make first 2 taps fail transiently so `retry` with `maxRetries: 2` succeeds on attempt 3!
    driver.state.lock().unwrap().fail_tap_count = 2;

    let main_yaml = r#"
appId: dev.deja.checkout
env:
  WHO: parent
---
- runFlow:
    file: sub/child.yaml
    env:
      WHO: child
- inputText: ${WHO}
- runFlow:
    when:
      platform: android
    commands:
      - inputText: should-not-run
- runFlow:
    when:
      platform: ios
      visible: "Ready"
    commands:
      - inputText: ios-ran
- repeat:
    times: 2
    commands:
      - pressKey: Tab
- retry:
    maxRetries: 2
    commands:
      - tapOn:
          id: ready
"#;
    let out = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_yaml(&driver, main_yaml, &CancellationToken::new())
        .await;
    assert!(out.passed, "{:#?}", out.failed_step);

    let typed: Vec<String> = driver
        .events()
        .into_iter()
        .filter_map(|e| match e {
            DriverEvent::InputText(s) => Some(s),
            _ => None,
        })
        .collect();
    assert_eq!(typed, vec!["child", "parent", "ios-ran"]);
    let tabs = driver
        .events()
        .into_iter()
        .filter(|e| matches!(e, DriverEvent::PressKey(k) if k == "Tab"))
        .count();
    assert_eq!(tabs, 2);

    // 3. Confinement: escape via `../outside.yaml` must fail closed.
    let escape_out = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_yaml(
            &driver,
            "appId: dev.deja.checkout\n---\n- runFlow: ../outside.yaml\n",
            &CancellationToken::new(),
        )
        .await;
    assert!(!escape_out.passed);
    assert_eq!(
        escape_out.failed_step.as_ref().unwrap().kind,
        StepFailureKind::ParseOrConfinement
    );

    // 4. Cycle detection (`a.yaml -> b.yaml -> a.yaml`).
    fs::write(ws.path().join("a.yaml"), "- runFlow: b.yaml\n").unwrap();
    fs::write(ws.path().join("b.yaml"), "- runFlow: a.yaml\n").unwrap();
    let cyc_out = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_file(&driver, Path::new("a.yaml"), &CancellationToken::new())
        .await;
    assert!(!cyc_out.passed);
    assert!(
        cyc_out
            .failed_step
            .as_ref()
            .unwrap()
            .message
            .contains("cycle")
    );

    // 5. Max depth > 16 fails closed.
    for i in 0..=17 {
        let content = if i <= 16 {
            format!("- runFlow: d{}.yaml\n", i + 1)
        } else {
            "- hideKeyboard\n".to_string()
        };
        fs::write(ws.path().join(format!("d{i}.yaml")), content).unwrap();
    }
    let depth_out = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_file(&driver, Path::new("d0.yaml"), &CancellationToken::new())
        .await;
    assert!(!depth_out.passed);
    assert!(
        depth_out
            .failed_step
            .as_ref()
            .unwrap()
            .message
            .contains("maximum depth")
    );

    // 6. Repeat/retry cap enforcement.
    let repeat_cap = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_yaml(
            &driver,
            "appId: dev.deja.checkout\n---\n- repeat:\n    times: 1001\n    commands:\n      - hideKeyboard\n",
            &CancellationToken::new(),
        )
        .await;
    assert!(!repeat_cap.passed);
    assert_eq!(
        repeat_cap.failed_step.as_ref().unwrap().kind,
        StepFailureKind::LimitExceeded
    );

    let retry_cap = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_yaml(
            &driver,
            "appId: dev.deja.checkout\n---\n- retry:\n    maxRetries: 21\n    commands:\n      - hideKeyboard\n",
            &CancellationToken::new(),
        )
        .await;
    assert!(!retry_cap.passed);
    assert_eq!(
        retry_cap.failed_step.as_ref().unwrap().kind,
        StepFailureKind::LimitExceeded
    );
}

// ============================================================================
// Category 7: UnsupportedCapability & UnsupportedCommand fail-closed
// ============================================================================

#[tokio::test]
async fn unsupported_capabilities_and_commands_fail_closed() {
    // 1. Parser fail-closed checks.
    let unsupported_flows = [
        ("assertNoDefectsWithAi", "- assertNoDefectsWithAi: {}\n"),
        ("assertWithAI", "- assertWithAI: looks right\n"),
        ("startRecording", "- startRecording: out.mp4\n"),
        ("stopRecording", "- stopRecording: out.mp4\n"),
        ("magicTap", "- magicTap: \"Submit\"\n"),
    ];
    for (expected_cmd, yaml) in unsupported_flows {
        let err = parse_flow(yaml).expect_err(&format!("`{expected_cmd}` must fail closed"));
        assert!(
            matches!(err, FlowParseError::UnsupportedCommand { ref command, .. } if command == expected_cmd),
            "expected UnsupportedCommand({expected_cmd}), got {err:?}"
        );
    }

    // >2 YAML documents rejected.
    let three_docs = "appId: a\n---\n- launchApp\n---\n- stopApp\n";
    assert!(matches!(
        parse_flow(three_docs),
        Err(FlowParseError::TooManyDocuments(3))
    ));

    // 2. Driver without SystemBack or ClearKeychain fails closed with UnsupportedCapability.
    let ws = TempDir::new("unsupported-caps");
    let ios_like = MockDriver::with_caps(
        "ios",
        DriverCapabilities::with([DriverCapability::AccessibilityTree]),
    );
    let back_out = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_yaml(
            &ios_like,
            "appId: dev.deja.checkout\n---\n- back\n",
            &CancellationToken::new(),
        )
        .await;
    assert!(!back_out.passed);
    assert_eq!(
        back_out.failed_step.as_ref().unwrap().kind,
        StepFailureKind::UnsupportedCapability
    );
    assert_eq!(
        back_out.failure.as_ref().map(|f| f.category),
        Some(FailureCategory::Runner)
    );
    assert!(!back_out.failure.as_ref().unwrap().repair_eligible);

    let kc_out = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_yaml(
            &ios_like,
            "appId: dev.deja.checkout\n---\n- clearKeychain\n",
            &CancellationToken::new(),
        )
        .await;
    assert!(!kc_out.passed);
    assert_eq!(
        kc_out.failed_step.as_ref().unwrap().kind,
        StepFailureKind::UnsupportedCapability
    );
}

// ============================================================================
// Category 8: CancellationToken abort & flow timeout distinction
// ============================================================================

#[tokio::test]
async fn cancellation_token_aborts_promptly_and_skips_complete_hook() {
    let ws = TempDir::new("cancel-abort");
    let driver = Arc::new(MockDriver::full());
    driver.set_screen(hierarchy_of(vec![node(
        0,
        None,
        "loading",
        "Loading...",
        UiRect::new(0.0, 0.0, 390.0, 844.0),
    )]));

    let yaml = r#"
appId: dev.deja.checkout
onFlowComplete:
  - stopApp
---
- extendedWaitUntil:
    visible: "NeverAppears"
    timeout: 10000
"#;

    let cancel = CancellationToken::new();
    let cancel_trigger = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        cancel_trigger.cancel();
    });

    let started = Instant::now();
    let out = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_yaml(driver.as_ref(), yaml, &cancel)
        .await;
    assert!(!out.passed);
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(
        out.failed_step.as_ref().unwrap().kind,
        StepFailureKind::Cancelled
    );
    assert_eq!(
        out.failure.as_ref().map(|f| f.category),
        Some(FailureCategory::Runner)
    );
    // onFlowComplete must be skipped on cancellation.
    assert!(
        !driver
            .events()
            .iter()
            .any(|e| matches!(e, DriverEvent::StopApp(_)))
    );

    // Distinct from overall flow_timeout -> FailureCategory::Timeout!
    let mut cfg = FlowExecutionConfig::new(ws.path().to_path_buf());
    cfg.flow_timeout = Some(Duration::from_millis(70));
    let timed_out = FlowExecutor::new(cfg)
        .execute_yaml(driver.as_ref(), yaml, &CancellationToken::new())
        .await;
    assert!(!timed_out.passed);
    assert_eq!(
        timed_out.failure.as_ref().map(|f| f.category),
        Some(FailureCategory::Timeout)
    );
}

// ============================================================================
// Category 9: DEJA-52 FailureClassifier precedence & assertion counts
// ============================================================================

#[tokio::test]
async fn deja52_failure_classifier_precedence_and_assertion_counts() {
    // 1. Passed -> None.
    assert!(
        FailureClassifier::classify(&ClassificationInput {
            passed: true,
            timed_out: false,
            failed_step: None,
            crash_signal: None,
            raw_artifact_path: None,
        })
        .is_none()
    );

    let crash = DriverCrashSignal {
        source: CrashSignalSource::CrashReport,
        report_file: Some("Checkout-2026-11-28.ips".to_string()),
        process: Some("Checkout".to_string()),
        detail: None,
    };

    // 2. ID-only assertVisible AND assertNotVisible -> ProductAssertion (repair_eligible: false).
    for (cmd, label) in [
        (
            "assertVisible",
            "Assert that id: order_confirmation is visible",
        ),
        (
            "assertVisible",
            "Assert that \"Order confirmed\" is visible",
        ),
        (
            "assertNotVisible",
            "Assert that id: error_banner is not visible",
        ),
    ] {
        let step = FailedStepContext {
            step_index: 3,
            command: cmd.to_string(),
            label: label.to_string(),
            kind: StepFailureKind::AssertionFailed,
            message: "assertion failed".to_string(),
            failed_app_id: None,
            visible_context: None,
            crash_signal: None,
            source: None,
        };
        let f = FailureClassifier::classify(&ClassificationInput {
            passed: false,
            timed_out: false,
            failed_step: Some(&step),
            crash_signal: None,
            raw_artifact_path: Some("output.log".to_string()),
        })
        .unwrap();
        assert_eq!(f.category, FailureCategory::ProductAssertion);
        assert!(f.advisory);
        assert!(!f.repair_eligible);
    }

    // 3. Crash signal overrides selector/assertion/navigation symptoms.
    let sel_miss = FailedStepContext {
        step_index: 2,
        command: "tapOn".to_string(),
        label: "Tap on id: checkout_btn".to_string(),
        kind: StepFailureKind::SelectorNotFound,
        message: "not found".to_string(),
        failed_app_id: None,
        visible_context: None,
        crash_signal: None,
        source: None,
    };
    let crash_classified = FailureClassifier::classify(&ClassificationInput {
        passed: false,
        timed_out: false,
        failed_step: Some(&sel_miss),
        crash_signal: Some(&crash),
        raw_artifact_path: None,
    })
    .unwrap();
    assert_eq!(crash_classified.category, FailureCategory::AppCrash);
    assert!(crash_classified.advisory);
    assert!(!crash_classified.repair_eligible);
    assert_eq!(
        crash_classified
            .crash
            .as_ref()
            .and_then(|c| c.report_file.as_deref()),
        Some("Checkout-2026-11-28.ips")
    );

    // 4. Without crash signal, tapOn selector miss -> Selector (repair_eligible: true).
    let sel_classified = FailureClassifier::classify(&ClassificationInput {
        passed: false,
        timed_out: false,
        failed_step: Some(&sel_miss),
        crash_signal: None,
        raw_artifact_path: None,
    })
    .unwrap();
    assert_eq!(sel_classified.category, FailureCategory::Selector);
    assert!(sel_classified.advisory);
    assert!(sel_classified.repair_eligible);

    // 5. LaunchApp / OpenLink navigation failure -> Navigation (repair_eligible: true).
    let nav_step = FailedStepContext {
        step_index: 0,
        command: "launchApp".to_string(),
        label: "Launch app \"dev.deja.checkout\"".to_string(),
        kind: StepFailureKind::NavigationFailed,
        message: "unable to launch".to_string(),
        failed_app_id: None,
        visible_context: None,
        crash_signal: None,
        source: None,
    };
    let nav_classified = FailureClassifier::classify(&ClassificationInput {
        passed: false,
        timed_out: false,
        failed_step: Some(&nav_step),
        crash_signal: None,
        raw_artifact_path: None,
    })
    .unwrap();
    assert_eq!(nav_classified.category, FailureCategory::Navigation);
    assert!(nav_classified.advisory);
    assert!(nav_classified.repair_eligible);

    // 6. ExtendedWaitUntil -> Timeout (repair_eligible: false).
    let wait_step = FailedStepContext {
        step_index: 1,
        command: "extendedWaitUntil".to_string(),
        label: "Extended wait until \"Ready\" is visible".to_string(),
        kind: StepFailureKind::AssertionFailed,
        message: "timed out".to_string(),
        failed_app_id: None,
        visible_context: None,
        crash_signal: None,
        source: None,
    };
    let wait_classified = FailureClassifier::classify(&ClassificationInput {
        passed: false,
        timed_out: false,
        failed_step: Some(&wait_step),
        crash_signal: None,
        raw_artifact_path: None,
    })
    .unwrap();
    assert_eq!(wait_classified.category, FailureCategory::Timeout);
    assert!(!wait_classified.repair_eligible);

    // 7. End-to-end crash check inside executor when launchApp fails + driver reports crash.
    let ws = TempDir::new("crash-e2e");
    let crash_driver = MockDriver::full();
    crash_driver.state.lock().unwrap().launch_error = Some("app died".to_string());
    crash_driver.state.lock().unwrap().crash_signal = Some(crash);
    let crash_out = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_yaml(
            &crash_driver,
            "appId: dev.deja.checkout\n---\n- launchApp\n",
            &CancellationToken::new(),
        )
        .await;
    assert!(!crash_out.passed);
    assert_eq!(
        crash_out.failure.as_ref().map(|f| f.category),
        Some(FailureCategory::AppCrash)
    );

    // 7b. Non-transient hierarchy transport error -> Runner (repair_eligible: false).
    let transport_driver = MockDriver::full();
    transport_driver.push_hierarchy_err("socket reset by peer");
    let transport_out = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_yaml(
            &transport_driver,
            "appId: dev.deja.checkout\n---\n- assertVisible: \"Checkout\"\n",
            &CancellationToken::new(),
        )
        .await;
    assert!(!transport_out.passed);
    assert_eq!(
        transport_out.failure.as_ref().map(|f| f.category),
        Some(FailureCategory::Runner)
    );
    assert!(!transport_out.failure.as_ref().unwrap().repair_eligible);

    // 7c. OpenLink navigation failure -> Navigation (repair_eligible: true).
    let nav_driver = MockDriver::full();
    nav_driver.state.lock().unwrap().open_link_error = Some("invalid scheme".to_string());
    let link_out = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_yaml(
            &nav_driver,
            "appId: dev.deja.checkout\n---\n- openLink: \"bad://link\"\n",
            &CancellationToken::new(),
        )
        .await;
    assert!(!link_out.passed);
    assert_eq!(
        link_out.failure.as_ref().map(|f| f.category),
        Some(FailureCategory::Navigation)
    );
    assert!(link_out.failure.as_ref().unwrap().repair_eligible);

    // 8. Assertion counts on YAML and multi-file FlowClosure.
    let single_yaml = r#"
appId: dev.deja.checkout
---
- launchApp
- extendedWaitUntil:
    visible: "Cart"
    timeout: 3000
- assertVisible:
    id: cart_total
- assertNotVisible: "Empty"
"#;
    assert_eq!(count_assertions_in_flow_yaml(single_yaml).unwrap(), 2);

    fs::write(
        ws.path().join("main.yaml"),
        "appId: dev.deja.checkout\n---\n- runFlow: sub.yaml\n- assertVisible: \"Done\"\n",
    )
    .unwrap();
    fs::write(
        ws.path().join("sub.yaml"),
        "- assertVisible:\n    id: step1\n- assertNotVisible: \"Err\"\n",
    )
    .unwrap();
    let closure = collect_flow_closure(ws.path(), Path::new("main.yaml")).unwrap();
    assert_eq!(count_assertions_in_closure(&closure).unwrap(), 3);
}

// ============================================================================
// Category 10: Single, attempt, and merged JUnit redaction & errored fallback
// ============================================================================

#[test]
fn junit_single_attempts_merged_redaction_and_errored_fallback() {
    let ws = TempDir::new("junit");
    let junit_path = ws.path().join("reports/junit.xml");

    // 1. prepare_junit clears stale report.
    fs::create_dir_all(junit_path.parent().unwrap()).unwrap();
    fs::write(&junit_path, "<stale/>").unwrap();
    prepare_junit(&junit_path).unwrap();
    assert!(!junit_path.exists());

    // 2. write_errored_junit writes atomic failure fallback.
    write_errored_junit(&junit_path, "checkout flow", "boom\x00\x07\nline2").unwrap();
    let errored_xml = fs::read_to_string(&junit_path).unwrap();
    assert!(reports_failure(&errored_xml));
    assert!(errored_xml.contains("status=\"ERROR\""));
    assert!(errored_xml.contains("value=\"deja-synthesized\""));
    assert!(!errored_xml.contains('\0'));
    assert!(!errored_xml.contains('\x07'));

    // 3. Entity-decoded pre-redaction, quoted `>`, structural attribute preservation, CDATA `]]>` split.
    let raw_secret = format!("{}live_1234567890abcdefghij", "sk-");
    let entity_secret = "&#x73;k-live_1234567890abcdefghij";
    let dirty_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<testsuites>
  <testsuite name="Suite > /tmp/ws-secret" tests="1" failures="1" errors="0" skipped="0" time="1.250">
    <testcase id="case1" name="a > b {entity_secret}" classname="cls" time="1.250" status="ERROR">
      <failure message="leaked {entity_secret} &amp; /tmp/ws-secret">
        body {entity_secret}
      </failure>
      <system-out><![CDATA[log {raw_secret}]]></system-out>
      <!-- comment {raw_secret} -- ok -->
    </testcase>
  </testsuite>
</testsuites>
"#
    );

    let redactor = create_redactor("/tmp/ws-secret", None, &["1".to_string()]);
    let provider = provider_key_redactor(std::iter::empty::<(&str, &str)>());
    let cleaned = redact_junit_with_redactors(&dirty_xml, &redactor, &provider);

    assert!(!cleaned.contains(&raw_secret));
    assert!(!cleaned.contains(entity_secret));
    assert!(!cleaned.contains("/tmp/ws-secret"));
    // Structural attributes preserved even though fixture value "1" was in redactor!
    assert!(cleaned.contains("tests=\"1\""));
    assert!(cleaned.contains("failures=\"1\""));
    assert!(cleaned.contains("time=\"1.250\""));
    assert!(cleaned.contains("status=\"ERROR\""));
    // CDATA `]]>` split guard prevents redacted content from breaking out of CDATA.
    let cdata_guarded = redact_junit("<system-out><![CDATA[TOKEN]]></system-out>", |s| {
        s.replace("TOKEN", "break]]>escape")
    });
    assert_eq!(
        cdata_guarded,
        "<system-out><![CDATA[break]]]]><![CDATA[>escape]]></system-out>"
    );
    // Custom redact closure smoke test preserving XML declaration.
    let via_fn = redact_junit(&cleaned, |s| s.to_string());
    assert!(via_fn.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));

    // 4. synthesized_junit pass vs fail + synthesized_attempts_junit.
    let pass_xml = synthesized_junit(&SynthesizedJunitInput {
        goal: "complete checkout",
        passed: true,
        reason: "",
        duration_ms: 1500,
    });
    assert!(!reports_failure(&pass_xml));
    assert!(pass_xml.contains("status=\"SUCCESS\""));

    let attempts = vec![
        RunAttempt {
            attempt: 1,
            passed: false,
            started_at: "2026-11-28T00:00:00Z".to_string(),
            ended_at: "2026-11-28T00:00:01Z".to_string(),
            duration_ms: 1000,
            failure: Some(WalkFailure {
                category: FailureCategory::AppCrash,
                advisory: true,
                repair_eligible: false,
                failing_step: Some("Tap on \"Checkout\"".to_string()),
                raw_artifact_path: Some(".deja/attempts/1/output.log".to_string()),
                crash: Some(deja_core::CrashSignal {
                    source: CrashSignalSource::CrashReport,
                    report_file: Some("Checkout.ips".to_string()),
                    process: Some("Checkout".to_string()),
                }),
            }),
            artifacts: Vec::new(),
            checkpoint: None,
        },
        RunAttempt {
            attempt: 2,
            passed: true,
            started_at: "2026-11-28T00:00:02Z".to_string(),
            ended_at: "2026-11-28T00:00:03Z".to_string(),
            duration_ms: 800,
            failure: None,
            artifacts: Vec::new(),
            checkpoint: None,
        },
    ];
    let attempts_xml = synthesized_attempts_junit(&SynthesizedAttemptsJunitInput {
        goal: "complete checkout",
        outcome: "flaky",
        attempts: &attempts,
        duration_ms: 1800,
    });
    assert!(reports_failure(&attempts_xml));
    assert!(attempts_xml.contains("tests=\"2\" failures=\"1\""));
    assert!(attempts_xml.contains("outcome\" value=\"flaky\""));
    assert!(attempts_xml.contains("crash signal: crash-report Checkout.ips"));

    // 5. merge_junit_suites aggregates counts & times across suites without CDATA confusion.
    let merged = merge_junit_suites(&[pass_xml.as_str(), attempts_xml.as_str()]);
    assert!(
        merged.contains("tests=\"3\" failures=\"1\" errors=\"0\" skipped=\"0\" time=\"3.300\"")
    );
    assert_eq!(merged.matches("<testsuite ").count(), 2);
}

// ============================================================================
// Codex Cross-Review Round 1 Regression Tests (Findings 1-14)
// ============================================================================

#[tokio::test]
async fn round1_redacts_failure_labels_in_outcomes_and_classifier() {
    let ws = TempDir::new("round1-redact-labels");
    let driver = MockDriver::full();
    driver.set_screen(hierarchy_of(vec![node(
        0,
        None,
        "home",
        "Home",
        UiRect::new(0.0, 0.0, 390.0, 844.0),
    )]));

    let fake_key = format!("{}live_0123456789abcdefghijkl", "sk-");
    let secret_url = "https://alice:superSecretPass99@example.com/pay";
    let ws_str = ws.path().to_string_lossy().into_owned();

    let redactor = create_redactor(&ws_str, None, &["fixtureSecretVal".to_string()]);
    let provider = provider_key_redactor([("API_TOKEN", "envSecretToken987654")]);

    // 1. Generated assertVisible label containing secrets + workspace path + fixture value.
    let yaml_generated = format!(
        r#"
appId: dev.deja.checkout
onFlowComplete:
  - assertVisible:
      text: "Hook {fake_key}"
      label: "Hook label {secret_url}"
---
- assertVisible: "Expected {fake_key} fixtureSecretVal at {ws_str}"
"#
    );
    let mut cfg = FlowExecutionConfig::new(ws.path().to_path_buf());
    cfg.default_step_timeout = Duration::from_millis(40);
    cfg.redactor = redactor.clone();
    cfg.provider_redactor = provider.clone();
    let out = FlowExecutor::new(cfg)
        .execute_yaml(&driver, &yaml_generated, &CancellationToken::new())
        .await;
    assert!(!out.passed);
    let serialized = serde_json::to_string(&out).unwrap();
    assert!(
        !serialized.contains(&fake_key),
        "provider key leaked: {serialized}"
    );
    assert!(
        !serialized.contains("fixtureSecretVal"),
        "fixture secret leaked: {serialized}"
    );
    assert!(
        !serialized.contains(&ws_str),
        "workspace path leaked: {serialized}"
    );
    assert!(
        !serialized.contains("superSecretPass99"),
        "URL password in hook label leaked: {serialized}"
    );
    assert!(
        out.failure
            .as_ref()
            .and_then(|f| f.failing_step.as_deref())
            .is_some_and(
                |s| s.contains("<redacted-secret>") && s.contains("<redacted-fixture-value>")
            )
    );

    // 2. User-provided `label:` on tapOn containing URL password + fixture value.
    let yaml_custom_label = format!(
        r#"
appId: dev.deja.checkout
---
- tapOn:
    id: missing_btn
    label: "Tap {secret_url} with fixtureSecretVal"
"#
    );
    let mut cfg2 = FlowExecutionConfig::new(ws.path().to_path_buf());
    cfg2.default_step_timeout = Duration::from_millis(40);
    cfg2.redactor = redactor;
    cfg2.provider_redactor = provider;
    let out2 = FlowExecutor::new(cfg2)
        .execute_yaml(&driver, &yaml_custom_label, &CancellationToken::new())
        .await;
    assert!(!out2.passed);
    let serialized2 = serde_json::to_string(&out2).unwrap();
    assert!(!serialized2.contains("superSecretPass99"));
    assert!(!serialized2.contains("fixtureSecretVal"));
    assert!(
        out2.failed_step
            .as_ref()
            .is_some_and(|s| s.label.contains("<redacted-secret>")
                && s.label.contains("<redacted-fixture-value>"))
    );
}

#[tokio::test]
async fn round1_offscreen_nodes_excluded_before_index_across_visibility_checks() {
    let ws = TempDir::new("round1-offscreen");
    let driver = MockDriver::full();

    let mut off_row = node(
        1,
        None,
        "row_btn",
        "Row",
        UiRect::new(0.0, -200.0, 100.0, 40.0),
    );
    off_row.is_on_screen = false;
    let on_row_first = node(
        2,
        None,
        "row_btn",
        "Row",
        UiRect::new(20.0, 100.0, 100.0, 40.0),
    );
    let on_row_second = node(
        3,
        None,
        "row_btn",
        "Row",
        UiRect::new(20.0, 200.0, 100.0, 40.0),
    );
    let mut off_only = node(
        4,
        None,
        "only_offscreen",
        "Offscreen Only",
        UiRect::new(0.0, 1500.0, 100.0, 40.0),
    );
    off_only.is_on_screen = false;

    driver.set_screen(hierarchy_of(vec![
        off_row,
        on_row_first,
        on_row_second,
        off_only,
    ]));

    // 1. tapOn with index: 0 skips off-screen node at tree pos 0 and taps on_row_first (center 70, 120).
    // 2. assertNotVisible on off-screen-only element passes.
    // 3. when.visible on off-screen element is skipped; when.notVisible runs.
    let yaml_ok = r#"
appId: dev.deja.checkout
---
- tapOn:
    id: row_btn
    index: 0
- assertNotVisible:
    id: only_offscreen
- runFlow:
    when:
      visible:
        id: only_offscreen
    commands:
      - inputText: should-not-run
- runFlow:
    when:
      notVisible:
        id: only_offscreen
    commands:
      - inputText: offscreen-is-not-visible
"#;
    let mut cfg = FlowExecutionConfig::new(ws.path().to_path_buf());
    cfg.default_step_timeout = Duration::from_millis(80);
    let out = FlowExecutor::new(cfg.clone())
        .execute_yaml(&driver, yaml_ok, &CancellationToken::new())
        .await;
    assert!(out.passed, "{:#?}", out.failed_step);
    let events = driver.events();
    assert!(events.contains(&DriverEvent::Tap(70.0, 120.0)));
    assert!(events.contains(&DriverEvent::InputText(
        "offscreen-is-not-visible".to_string()
    )));
    assert!(!events.contains(&DriverEvent::InputText("should-not-run".to_string())));

    // 4. assertVisible on off-screen-only element MUST fail!
    let out_fail = FlowExecutor::new(cfg)
        .execute_yaml(
            &driver,
            "appId: dev.deja.checkout\n---\n- assertVisible:\n    id: only_offscreen\n",
            &CancellationToken::new(),
        )
        .await;
    assert!(!out_fail.passed);
    assert_eq!(
        out_fail.failure.as_ref().map(|f| f.category),
        Some(FailureCategory::ProductAssertion)
    );
}

#[tokio::test]
async fn round1_literal_regex_syntax_and_url_only_web_checkout() {
    let ws = TempDir::new("round1-web-checkout");
    let driver = MockDriver::with_caps(
        "web",
        DriverCapabilities::with([DriverCapability::AccessibilityTree]),
    );

    // Exact copy of the checked-in `spikes/002-web-deja/flows/checkout.yaml` shape:
    // URL-only header (no `appId:`), multi-byte UTF-8, and `$5.00 · 6 stickers` / `Total: $5.00`!
    let login_screen = hierarchy_of(vec![
        node(
            0,
            None,
            "screen_login",
            "Déjà Web Shop",
            UiRect::new(0.0, 0.0, 1280.0, 720.0),
        ),
        node(
            1,
            Some(0),
            "username",
            "qa@example.com",
            UiRect::new(100.0, 100.0, 200.0, 40.0),
        ),
        node(
            2,
            Some(0),
            "password",
            "Password",
            UiRect::new(100.0, 160.0, 200.0, 40.0),
        ),
        node(
            3,
            Some(0),
            "login_button",
            "Sign in",
            UiRect::new(100.0, 220.0, 120.0, 40.0),
        ),
    ]);
    let catalog_screen = hierarchy_of(vec![
        node(
            0,
            None,
            "screen_catalog",
            "Mochi sticker pack",
            UiRect::new(0.0, 0.0, 1280.0, 720.0),
        ),
        node(
            1,
            Some(0),
            "price_line",
            "$5.00 · 6 stickers",
            UiRect::new(100.0, 120.0, 220.0, 30.0),
        ),
        node(
            2,
            Some(0),
            "usd_note",
            "$5.00 (USD) [promo",
            UiRect::new(100.0, 160.0, 220.0, 30.0),
        ),
        node(
            3,
            Some(0),
            "add_to_cart",
            "Add to cart",
            UiRect::new(100.0, 220.0, 150.0, 40.0),
        ),
    ]);
    let cart_screen = hierarchy_of(vec![
        node(
            0,
            None,
            "screen_cart",
            "1 × Mochi sticker pack",
            UiRect::new(0.0, 0.0, 1280.0, 720.0),
        ),
        node(
            1,
            Some(0),
            "cart_total",
            "Total: $5.00",
            UiRect::new(100.0, 160.0, 200.0, 30.0),
        ),
        node(
            2,
            Some(0),
            "checkout_button",
            "Checkout",
            UiRect::new(100.0, 220.0, 150.0, 40.0),
        ),
    ]);
    let done_screen = hierarchy_of(vec![
        node(
            0,
            None,
            "order_confirmation",
            "Order confirmed",
            UiRect::new(0.0, 0.0, 1280.0, 720.0),
        ),
        node(
            1,
            Some(0),
            "order_summary",
            "Order WC-1001 · Mochi sticker pack",
            UiRect::new(100.0, 140.0, 320.0, 30.0),
        ),
    ]);

    driver.set_screen(login_screen.clone());
    driver.push_tap_screen(login_screen.clone());
    driver.push_tap_screen(login_screen);
    driver.push_tap_screen(catalog_screen);
    driver.push_tap_screen(cart_screen);
    driver.push_tap_screen(done_screen);

    let web_checkout_yaml = r#"
url: http://127.0.0.1:4174
---
- openLink: http://127.0.0.1:4174
- assertVisible:
    id: screen_login
- assertVisible: Déjà Web Shop
- tapOn:
    id: username
- inputText: qa@example.com
- assertVisible: qa@example.com
- tapOn:
    id: password
- inputText: testing123
- tapOn:
    id: login_button
- assertVisible:
    id: screen_catalog
- assertVisible: Mochi sticker pack
- assertVisible: $5.00 · 6 stickers
- assertVisible: "$5.00 (USD) [promo"
- tapOn:
    id: add_to_cart
- assertVisible:
    id: screen_cart
- assertVisible: 1 × Mochi sticker pack
- assertVisible: "Total: $5.00"
- tapOn:
    id: checkout_button
- assertVisible:
    id: order_confirmation
- assertVisible: Order confirmed
- assertVisible: "Order WC-1001 · Mochi sticker pack"
"#;

    let mut cfg = FlowExecutionConfig::new(ws.path().to_path_buf());
    cfg.default_step_timeout = Duration::from_millis(300);
    let out = FlowExecutor::new(cfg.clone())
        .execute_yaml(&driver, web_checkout_yaml, &CancellationToken::new())
        .await;
    assert!(
        out.passed,
        "URL-only web checkout failed: {:#?}",
        out.failed_step
    );
    assert_eq!(out.app_id.as_deref(), Some("http://127.0.0.1:4174"));

    // Bare 1-doc web flow (no `appId:` and no `url:`) also works on `platform == "web"`.
    let bare_web = FlowExecutor::new(cfg)
        .execute_yaml(
            &driver,
            "- assertVisible: Order confirmed\n",
            &CancellationToken::new(),
        )
        .await;
    assert!(bare_web.passed, "{:#?}", bare_web.failed_step);
}

#[tokio::test]
async fn round1_unchanged_cache_hit_preserves_fresh_truncation_metadata() {
    let ws = TempDir::new("round1-unchanged-trunc");
    let driver = MockDriver::full();

    let complete = hierarchy_of(vec![node(
        0,
        None,
        "home",
        "Home",
        UiRect::new(0.0, 0.0, 390.0, 844.0),
    )]);
    let hash = complete.hierarchy_hash.clone();

    let unchanged_truncated = UiHierarchy {
        app_id: "dev.deja.checkout".to_string(),
        state: "running_background".to_string(),
        viewport: Some(UiSize::new(390.0, 844.0)),
        density: None,
        truncated: true,
        hierarchy_hash: hash,
        unchanged: true,
        nodes: Vec::new(),
    };
    driver.set_screen(unchanged_truncated);

    let mut req = WaitSelectorRequest::not_visible(
        "dev.deja.checkout",
        Selector::by_id("missing_banner"),
        Duration::from_millis(70),
    );
    req.initial_hierarchy = Some(complete.clone());

    let outcome = wait_local(&driver, &req, &CancellationToken::new())
        .await
        .unwrap();
    assert!(
        !outcome.matched,
        "unchanged: true with truncated: true MUST NOT falsely pass assertNotVisible"
    );
    let returned = outcome.hierarchy.expect("hierarchy returned");
    assert!(
        returned.truncated,
        "fresh truncated: true must be preserved"
    );
    assert_eq!(returned.state, "running_background");
    assert_eq!(returned.nodes.len(), 1, "cached nodes must still be reused");

    // Also verify `fetch_fresh_hierarchy` (via `when.notVisible`) preserves `truncated: true`.
    let driver2 = MockDriver::full();
    driver2.push_hierarchy(complete.clone());
    driver2.push_hierarchy(UiHierarchy {
        app_id: "dev.deja.checkout".to_string(),
        state: "running_foreground".to_string(),
        viewport: None,
        density: None,
        truncated: true,
        hierarchy_hash: complete.hierarchy_hash,
        unchanged: true,
        nodes: Vec::new(),
    });
    let yaml = r#"
appId: dev.deja.checkout
---
- assertVisible: "Home"
- runFlow:
    when:
      notVisible: "MissingBanner"
    commands:
      - inputText: should-not-run-on-truncated
"#;
    let out = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_yaml(&driver2, yaml, &CancellationToken::new())
        .await;
    assert!(out.passed, "{:#?}", out.failed_step);
    assert!(!driver2.events().contains(&DriverEvent::InputText(
        "should-not-run-on-truncated".to_string()
    )));
}

#[test]
fn round1_junit_multibyte_utf8_scans_without_panicking() {
    let utf8_pass = r#"<?xml version="1.0" encoding="UTF-8"?>
<testsuites>
  <testsuite name="Déjà — café" tests="1" failures="0" errors="0" skipped="0" time="0.500">
    <testcase id="c1" name="Déjà checkout — €5" classname="web" time="0.500" status="SUCCESS">
      <system-out>Déjà — café 🎉</system-out>
      <![CDATA[Déjà — café 🎉]]>
      <!-- Déjà — café -->
    </testcase>
  </testsuite>
</testsuites>
"#;
    let utf8_fail = r#"<?xml version="1.0" encoding="UTF-8"?>
<testsuites>
  <testsuite name="Café suite" tests="1" failures="1" errors="0" skipped="0" time="0.750">
    <testcase id="c2" name="Order €5" classname="web" time="0.750" status="ERROR">
      <failure message="Déjà — café">expected Déjà — café</failure>
      <system-out>Déjà — café</system-out>
    </testcase>
  </testsuite>
</testsuites>
"#;

    assert!(!reports_failure(utf8_pass));
    assert!(reports_failure(utf8_fail));

    let merged = merge_junit_suites(&[utf8_pass, utf8_fail]);
    assert!(
        merged.contains("tests=\"2\" failures=\"1\" errors=\"0\" skipped=\"0\" time=\"1.250\"")
    );
    assert!(merged.contains("Déjà — café 🎉"));
    assert!(reports_failure(&merged));

    let redacted = redact_junit(utf8_pass, |s| s.replace("café", "espresso"));
    assert!(redacted.contains("Déjà — espresso 🎉"));
}

#[tokio::test]
async fn a_key_chord_from_a_variable_works_like_a_literal_one() {
    let ws = TempDir::new("key-chord-variable");
    let pressed = async |step: &str| {
        let driver = MockDriver::full();
        let yaml = format!(
            "appId: dev.deja.app\nenv:\n  CHORD: cmd+a\n  MODIFIER: cmd\n  PLUS: cmd++\n  KEY: Volume Up\n---\n- {step}\n"
        );
        let out = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
            .execute_yaml(&driver, &yaml, &CancellationToken::new())
            .await;
        assert!(out.passed, "{step}: {:#?}", out.failed_step);
        let keys: Vec<String> = driver
            .events()
            .into_iter()
            .filter_map(|event| match event {
                DriverEvent::PressKey(key) => Some(key),
                _ => None,
            })
            .collect();
        keys.join(" ")
    };
    for (variable, literal, expected) in [
        ("pressKey: ${CHORD}", "pressKey: cmd+a", "cmd+a"),
        ("pressKey: ${MODIFIER}+a", "pressKey: cmd+a", "cmd+a"),
        ("pressKey: ${PLUS}", "pressKey: cmd++", "cmd++"),
        ("pressKey: ${KEY}", "pressKey: Volume Up", "Volume Up"),
        (
            "pressKey: {key: '${CHORD}', modifiers: [shift]}",
            "pressKey: {key: cmd+a, modifiers: [shift]}",
            "cmd+shift+a",
        ),
    ] {
        assert_eq!(pressed(variable).await, expected, "{variable}");
        assert_eq!(pressed(literal).await, expected, "{literal}");
    }
}

#[tokio::test]
async fn round1_header_env_interpolates_app_id_and_child_flow_scopes_app_id() {
    let ws = TempDir::new("round1-header-app-scope");
    fs::write(
        ws.path().join("child.yaml"),
        r#"
appId: dev.deja.child
---
- launchApp
"#,
    )
    .unwrap();
    let parent_yaml = r#"
appId: ${TARGET_APP}
env:
  TARGET_APP: dev.deja.parent
---
- launchApp
- runFlow: child.yaml
- stopApp
"#;
    fs::write(ws.path().join("parent.yaml"), parent_yaml).unwrap();

    // 1. Via `execute_yaml`: root `appId` interpolated after header `env`; child scopes & restores parent!
    let driver_yaml = MockDriver::full();
    let out_yaml = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_yaml(&driver_yaml, parent_yaml, &CancellationToken::new())
        .await;
    assert!(out_yaml.passed, "{:#?}", out_yaml.failed_step);
    let events_yaml = driver_yaml.events();
    assert!(events_yaml.contains(&DriverEvent::LaunchApp {
        app_id: "dev.deja.parent".to_string(),
        clear_state: false,
        clear_keychain: false,
    }));
    assert!(events_yaml.contains(&DriverEvent::LaunchApp {
        app_id: "dev.deja.child".to_string(),
        clear_state: false,
        clear_keychain: false,
    }));
    assert!(events_yaml.contains(&DriverEvent::StopApp("dev.deja.parent".to_string())));

    // 2. Via `execute_file`: identical child appId scoping & restoration!
    let driver_file = MockDriver::full();
    let out_file = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_file(
            &driver_file,
            Path::new("parent.yaml"),
            &CancellationToken::new(),
        )
        .await;
    assert!(out_file.passed, "{:#?}", out_file.failed_step);
    assert_eq!(driver_file.events(), events_yaml);

    // 3. Explicit `config.app_id_override` takes precedence over root header `appId`.
    let driver_override = MockDriver::full();
    let mut cfg_override = FlowExecutionConfig::new(ws.path().to_path_buf());
    cfg_override.app_id_override = Some("dev.deja.override".to_string());
    let out_override = FlowExecutor::new(cfg_override)
        .execute_yaml(&driver_override, parent_yaml, &CancellationToken::new())
        .await;
    assert!(out_override.passed, "{:#?}", out_override.failed_step);
    let events_override = driver_override.events();
    assert!(events_override.contains(&DriverEvent::LaunchApp {
        app_id: "dev.deja.override".to_string(),
        clear_state: false,
        clear_keychain: false,
    }));
    assert!(events_override.contains(&DriverEvent::LaunchApp {
        app_id: "dev.deja.child".to_string(),
        clear_state: false,
        clear_keychain: false,
    }));
    assert!(events_override.contains(&DriverEvent::StopApp("dev.deja.override".to_string())));
}

#[tokio::test]
async fn round1_selector_deadline_bounds_slow_hierarchy_and_zero_timeout_single_probe() {
    let slow_driver = MockDriver::full();
    slow_driver.set_screen(hierarchy_of(vec![node(
        0,
        None,
        "target",
        "Target",
        UiRect::new(0.0, 0.0, 100.0, 40.0),
    )]));
    slow_driver.state.lock().unwrap().hierarchy_delay = Some(Duration::from_millis(250));

    // In-flight hierarchy taking 250ms MUST be cut off at the 60ms selector deadline!
    let req = WaitSelectorRequest::visible(
        "dev.deja.checkout",
        Selector::by_id("target"),
        Duration::from_millis(60),
    );
    let started = Instant::now();
    let outcome = wait_local(&slow_driver, &req, &CancellationToken::new())
        .await
        .unwrap();
    assert!(
        !outcome.matched,
        "match completing after deadline must be rejected"
    );
    assert!(
        started.elapsed() < Duration::from_millis(180),
        "wait_local exceeded deadline bound: {:?}",
        started.elapsed()
    );

    // `timeout == 0` preserves a single immediate probe!
    let fast_driver = MockDriver::full();
    fast_driver.set_screen(hierarchy_of(vec![node(
        0,
        None,
        "target",
        "Target",
        UiRect::new(0.0, 0.0, 100.0, 40.0),
    )]));
    let zero_req = WaitSelectorRequest::visible(
        "dev.deja.checkout",
        Selector::by_id("target"),
        Duration::ZERO,
    );
    let single = wait_local(&fast_driver, &zero_req, &CancellationToken::new())
        .await
        .unwrap();
    assert!(single.matched);
    assert_eq!(single.polls, 1);
}

#[test]
fn round1_nested_relational_selector_honors_index() {
    let row0 = node(1, None, "row", "", UiRect::new(0.0, 100.0, 390.0, 60.0));
    let btn0 = node(
        2,
        Some(1),
        "buy_a",
        "Buy",
        UiRect::new(20.0, 110.0, 100.0, 40.0),
    );
    let row1 = node(3, None, "row", "", UiRect::new(0.0, 180.0, 390.0, 60.0));
    let btn1 = node(
        4,
        Some(3),
        "buy_b",
        "Buy",
        UiRect::new(20.0, 190.0, 100.0, 40.0),
    );
    let nodes = [row0, btn0, row1, btn1];

    let sel = Selector {
        text: Some("Buy".to_string()),
        child_of: Some(Box::new(Selector {
            id: Some("row".to_string()),
            index: Some(1),
            ..Selector::default()
        })),
        ..Selector::default()
    };
    let matched = CompiledSelector::compile(&sel)
        .unwrap()
        .match_one(&nodes)
        .expect("should match child of 2nd row");
    assert_eq!(matched.identifier, "buy_b");
}

#[tokio::test]
async fn round1_compound_act_propagates_action_ok_false_and_preserves_partial_success() {
    let ws = TempDir::new("round1-compound-act");
    let driver = MockDriver::with_caps(
        "ios",
        DriverCapabilities::with([
            DriverCapability::AccessibilityTree,
            DriverCapability::CompoundAct,
        ]),
    );
    driver.set_screen(hierarchy_of(vec![node(
        0,
        None,
        "submit_btn",
        "Submit",
        UiRect::new(20.0, 200.0, 100.0, 44.0),
    )]));

    // 1. `action_ok: false` MUST fail execution instead of silently succeeding.
    driver
        .state
        .lock()
        .unwrap()
        .scripted_act_outcomes
        .push_back(ActOutcome {
            action_ok: false,
            elapsed_ms: 5,
            hierarchy: None,
            hierarchy_error: Some("synthesized tap failed".to_string()),
        });
    let out_fail = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_yaml(
            &driver,
            "appId: dev.deja.checkout\n---\n- tapOn:\n    id: submit_btn\n",
            &CancellationToken::new(),
        )
        .await;
    assert!(!out_fail.passed);
    assert_eq!(
        out_fail.failure.as_ref().map(|f| f.category),
        Some(FailureCategory::Runner)
    );
    assert!(
        out_fail
            .failed_step
            .as_ref()
            .is_some_and(|s| s.message.contains("synthesized tap failed"))
    );

    // 2. `action_ok: true` with `hierarchy_error: Some(...)` preserves partial success.
    driver
        .state
        .lock()
        .unwrap()
        .scripted_act_outcomes
        .push_back(ActOutcome {
            action_ok: true,
            elapsed_ms: 5,
            hierarchy: None,
            hierarchy_error: Some("ax snapshot timed out".to_string()),
        });
    let out_ok = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_yaml(
            &driver,
            "appId: dev.deja.checkout\n---\n- tapOn:\n    id: submit_btn\n",
            &CancellationToken::new(),
        )
        .await;
    assert!(out_ok.passed, "{:#?}", out_ok.failed_step);
}

#[tokio::test]
async fn round1_action_settled_fail_fast_vs_explicit_wait_timeout() {
    let ws = TempDir::new("round1-fail-fast");
    let driver = MockDriver::full();
    driver.set_screen(hierarchy_of(vec![node(
        0,
        None,
        "home",
        "Home",
        UiRect::new(0.0, 0.0, 390.0, 844.0),
    )]));

    // 1. Missing `tapOn` target fails fast on settled screen well before 5s timeout!
    let mut cfg = FlowExecutionConfig::new(ws.path().to_path_buf());
    cfg.default_step_timeout = Duration::from_secs(5);
    cfg.action_fail_fast_settle_polls = Some(3);
    cfg.action_fail_fast_min_wait = Duration::ZERO;
    let started_tap = Instant::now();
    let tap_out = FlowExecutor::new(cfg.clone())
        .execute_yaml(
            &driver,
            "appId: dev.deja.checkout\n---\n- tapOn:\n    id: nonexistent_btn\n",
            &CancellationToken::new(),
        )
        .await;
    assert!(!tap_out.passed);
    assert_eq!(
        tap_out.failure.as_ref().map(|f| f.category),
        Some(FailureCategory::Selector)
    );
    assert!(
        started_tap.elapsed() < Duration::from_millis(600),
        "missing tap target should fail fast on settled screen, took {:?}",
        started_tap.elapsed()
    );

    // 2. Explicit `extendedWaitUntil` ignores action fail-fast and waits the full timeout!
    let started_wait = Instant::now();
    let wait_out = FlowExecutor::new(cfg.clone())
        .execute_yaml(
            &driver,
            "appId: dev.deja.checkout\n---\n- extendedWaitUntil:\n    visible: \"Later\"\n    timeout: 180\n",
            &CancellationToken::new(),
        )
        .await;
    assert!(!wait_out.passed);
    assert_eq!(
        wait_out.failure.as_ref().map(|f| f.category),
        Some(FailureCategory::Timeout)
    );
    assert!(
        started_wait.elapsed() >= Duration::from_millis(150),
        "explicit extendedWaitUntil must not fail fast early: {:?}",
        started_wait.elapsed()
    );

    // 3. Truncated screen NEVER triggers settled fail-fast on tapOn!
    let trunc_driver = MockDriver::full();
    let mut trunc = hierarchy_of(vec![node(
        0,
        None,
        "home",
        "Home",
        UiRect::new(0.0, 0.0, 390.0, 844.0),
    )]);
    trunc.truncated = true;
    trunc_driver.set_screen(trunc);
    let mut short_cfg = cfg;
    short_cfg.default_step_timeout = Duration::from_millis(160);
    let started_trunc = Instant::now();
    let trunc_out = FlowExecutor::new(short_cfg)
        .execute_yaml(
            &trunc_driver,
            "appId: dev.deja.checkout\n---\n- tapOn:\n    id: nonexistent_btn\n",
            &CancellationToken::new(),
        )
        .await;
    assert!(!trunc_out.passed);
    assert!(
        started_trunc.elapsed() >= Duration::from_millis(130),
        "truncated screen must not fail fast early: {:?}",
        started_trunc.elapsed()
    );
}

#[tokio::test]
async fn deja88_tap_waits_for_late_element_on_static_screen() {
    // DEJA-88: right after launch the screen can look static (identical hashes) while a late
    // element such as an iOS tab bar has not reached the accessibility tree yet. Settled
    // fail-fast must not end the wait before `action_fail_fast_min_wait`.
    let ws = TempDir::new("deja88-late-element");
    let before = hierarchy_of(vec![node(
        0,
        None,
        "screen.today",
        "Today",
        UiRect::new(0.0, 0.0, 390.0, 700.0),
    )]);
    let after = hierarchy_of(vec![
        node(
            0,
            None,
            "screen.today",
            "Today",
            UiRect::new(0.0, 0.0, 390.0, 700.0),
        ),
        node(
            1,
            None,
            "tab.feed",
            "Feed",
            UiRect::new(130.0, 760.0, 130.0, 50.0),
        ),
    ]);
    let yaml = "appId: dev.deja.checkout\n---\n- tapOn:\n    id: tab.feed\n";

    let late_driver = |static_polls: usize| {
        let driver = MockDriver::full();
        for _ in 0..static_polls {
            driver.push_hierarchy(before.clone());
        }
        driver.set_screen(after.clone());
        driver
    };

    // Default config: six identical target-less polls, then the tab appears -> tap succeeds.
    let driver = late_driver(6);
    let cfg = FlowExecutionConfig::new(ws.path().to_path_buf());
    assert_eq!(
        cfg.action_fail_fast_min_wait,
        DEFAULT_ACTION_FAIL_FAST_MIN_WAIT
    );
    let out = FlowExecutor::new(cfg.clone())
        .execute_yaml(&driver, yaml, &CancellationToken::new())
        .await;
    assert!(out.passed, "{:#?}", out.failed_step);
    assert!(
        driver
            .state
            .lock()
            .unwrap()
            .events
            .iter()
            .any(|e| matches!(e, DriverEvent::Tap(..))),
        "tap must be dispatched once the late element appears"
    );

    // Without the floor the same screen sequence fails fast before the tab appears.
    let mut no_floor = cfg;
    no_floor.action_fail_fast_min_wait = Duration::ZERO;
    let out_fast = FlowExecutor::new(no_floor)
        .execute_yaml(&late_driver(6), yaml, &CancellationToken::new())
        .await;
    assert!(!out_fast.passed);
    assert_eq!(
        out_fast.failure.as_ref().map(|f| f.category),
        Some(FailureCategory::Selector)
    );
}

#[tokio::test]
async fn deja88_tap_waits_full_step_timeout_for_target_appearing_after_three_seconds() {
    // DEJA-88 round 2: a target that first appears between 3 s and the 5 s step timeout must still
    // be tapped by default, even though the screen looked static for several seconds.
    let ws = TempDir::new("deja88-late-4s");
    let before = hierarchy_of(vec![node(
        0,
        None,
        "screen.today",
        "Today",
        UiRect::new(0.0, 0.0, 390.0, 700.0),
    )]);
    let after = hierarchy_of(vec![
        node(
            0,
            None,
            "screen.today",
            "Today",
            UiRect::new(0.0, 0.0, 390.0, 700.0),
        ),
        node(
            1,
            None,
            "tab.feed",
            "Feed",
            UiRect::new(130.0, 760.0, 130.0, 50.0),
        ),
    ]);
    let driver = MockDriver::full();
    {
        let mut st = driver.state.lock().unwrap();
        // Eight static reads of 300 ms each plus poll gaps: the target first shows up about
        // 3.6 s into the 5 s step, after the screen looked static for over 3 s.
        for _ in 0..8 {
            st.hierarchy_delays.push_back(Duration::from_millis(300));
        }
        st.hierarchy_delay = Some(Duration::ZERO);
    }
    for _ in 0..8 {
        driver.push_hierarchy(before.clone());
    }
    driver.set_screen(after);

    let mut cfg = FlowExecutionConfig::new(ws.path().to_path_buf());
    cfg.default_step_timeout = Duration::from_secs(5);
    let started = Instant::now();
    let out = FlowExecutor::new(cfg)
        .execute_yaml(
            &driver,
            "appId: dev.deja.checkout\n---\n- tapOn:\n    id: tab.feed\n",
            &CancellationToken::new(),
        )
        .await;
    assert!(out.passed, "{:#?}", out.failed_step);
    assert!(
        started.elapsed() >= Duration::from_millis(3_000),
        "target appeared late; the run should reflect that: {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn deja88_swipe_from_missing_origin_keeps_settled_fail_fast() {
    // DEJA-88 round 3: the tap grace period must not change `swipe.from` lookups, which keep
    // failing fast with `SelectorNotFound` and visible context on a static screen.
    let ws = TempDir::new("deja88-swipe-fail-fast");
    let driver = MockDriver::full();
    driver.set_screen(hierarchy_of(vec![node(
        0,
        None,
        "home",
        "Home",
        UiRect::new(0.0, 0.0, 390.0, 844.0),
    )]));
    let mut cfg = FlowExecutionConfig::new(ws.path().to_path_buf());
    cfg.default_step_timeout = Duration::from_secs(5);
    let started = Instant::now();
    let out = FlowExecutor::new(cfg)
        .execute_yaml(
            &driver,
            "appId: dev.deja.checkout\n---\n- swipe:\n    from:\n      id: missing_origin\n    direction: UP\n",
            &CancellationToken::new(),
        )
        .await;
    assert!(!out.passed);
    assert_eq!(
        out.failure.as_ref().map(|f| f.category),
        Some(FailureCategory::Selector)
    );
    let failed = out.failed_step.as_ref().expect("failed step");
    assert_eq!(failed.kind, StepFailureKind::SelectorNotFound);
    assert!(failed.visible_context.is_some());
    assert!(
        started.elapsed() < Duration::from_millis(1_500),
        "missing swipe origin should still fail fast, took {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn round1_retry_tap_if_no_change_and_hold_scroll_capability() {
    let ws = TempDir::new("round1-retry-tap-and-hold");

    // 1. `retryTapIfNoChange: true` with unchanged screen after 1st tap -> issues 1 bounded retry tap!
    let driver_no_change = MockDriver::full();
    let screen_a = hierarchy_of(vec![node(
        0,
        None,
        "flaky_btn",
        "Continue",
        UiRect::new(20.0, 300.0, 200.0, 44.0),
    )]);
    let screen_b = hierarchy_of(vec![node(
        0,
        None,
        "next_screen",
        "Done",
        UiRect::new(20.0, 300.0, 200.0, 44.0),
    )]);
    driver_no_change.set_screen(screen_a.clone());
    driver_no_change.push_tap_screen(screen_a.clone());
    driver_no_change.push_tap_screen(screen_b.clone());

    let retry_yaml = r#"
appId: dev.deja.checkout
---
- tapOn:
    id: flaky_btn
    retryTapIfNoChange: true
- assertVisible:
    id: next_screen
"#;
    let out_retry = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_yaml(&driver_no_change, retry_yaml, &CancellationToken::new())
        .await;
    assert!(out_retry.passed, "{:#?}", out_retry.failed_step);
    let taps_no_change = driver_no_change
        .events()
        .into_iter()
        .filter(|e| matches!(e, DriverEvent::Tap(_, _)))
        .count();
    assert_eq!(
        taps_no_change, 2,
        "expected 1 initial tap + 1 bounded retry tap"
    );
    assert_eq!(out_retry.timing.steps[0].retries, 1);

    // When 1st tap immediately changes the screen, NO retry tap is issued.
    let driver_changed = MockDriver::full();
    driver_changed.set_screen(screen_a);
    driver_changed.push_tap_screen(screen_b);
    let out_changed = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_yaml(&driver_changed, retry_yaml, &CancellationToken::new())
        .await;
    assert!(out_changed.passed, "{:#?}", out_changed.failed_step);
    let taps_changed = driver_changed
        .events()
        .into_iter()
        .filter(|e| matches!(e, DriverEvent::Tap(_, _)))
        .count();
    assert_eq!(taps_changed, 1);
    assert_eq!(out_changed.timing.steps[0].retries, 0);

    // 2. `HoldScroll` capability: `scrollUntilVisible` passes `hold_duration_ms: Some(150)`,
    // while fast `swipe` keeps `hold_duration_ms: None`!
    let hold_driver = MockDriver::with_caps(
        "ios",
        DriverCapabilities::with([
            DriverCapability::AccessibilityTree,
            DriverCapability::HoldScroll,
        ]),
    );
    hold_driver.set_screen(hierarchy_of(vec![node(
        0,
        None,
        "top_row",
        "Top",
        UiRect::new(0.0, 100.0, 390.0, 40.0),
    )]));
    hold_driver.push_swipe_screen(hierarchy_of(vec![node(
        1,
        None,
        "found_row",
        "Found",
        UiRect::new(20.0, 400.0, 350.0, 40.0),
    )]));

    let scroll_and_swipe = r#"
appId: dev.deja.checkout
---
- scrollUntilVisible:
    element:
      id: found_row
    direction: DOWN
    timeout: 2000
- swipe:
    direction: UP
"#;
    let out_hold = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_yaml(&hold_driver, scroll_and_swipe, &CancellationToken::new())
        .await;
    assert!(out_hold.passed, "{:#?}", out_hold.failed_step);
    let hold_values: Vec<Option<u64>> = hold_driver
        .events()
        .into_iter()
        .filter_map(|e| match e {
            DriverEvent::Swipe {
                hold_duration_ms, ..
            } => Some(hold_duration_ms),
            _ => None,
        })
        .collect();
    assert_eq!(
        hold_values,
        vec![Some(DEFAULT_HOLD_SCROLL_MS), None],
        "scrollUntilVisible must set hold_duration_ms=Some(150) on HoldScroll drivers while fast swipe stays None"
    );

    // Driver WITHOUT `HoldScroll` keeps `hold_duration_ms: None` even for `scrollUntilVisible`.
    let plain_driver = MockDriver::full();
    plain_driver.set_screen(hierarchy_of(vec![node(
        0,
        None,
        "top_row",
        "Top",
        UiRect::new(0.0, 100.0, 390.0, 40.0),
    )]));
    plain_driver.push_swipe_screen(hierarchy_of(vec![node(
        1,
        None,
        "found_row",
        "Found",
        UiRect::new(20.0, 400.0, 350.0, 40.0),
    )]));
    let out_plain = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_yaml(&plain_driver, scroll_and_swipe, &CancellationToken::new())
        .await;
    assert!(out_plain.passed, "{:#?}", out_plain.failed_step);
    let plain_holds: Vec<Option<u64>> = plain_driver
        .events()
        .into_iter()
        .filter_map(|e| match e {
            DriverEvent::Swipe {
                hold_duration_ms, ..
            } => Some(hold_duration_ms),
            _ => None,
        })
        .collect();
    assert_eq!(plain_holds, vec![None, None]);
}

// ============================================================================
// Codex Cross-Review Round 2 Regression Tests (Findings 1-9)
// ============================================================================

#[cfg(unix)]
#[tokio::test]
async fn round2_lexical_symlink_resolution_matches_flow_closure() {
    use std::os::unix::fs::symlink;

    let ws = TempDir::new("round2-lexical-symlink");
    fs::create_dir_all(ws.path().join("real")).unwrap();
    fs::create_dir_all(ws.path().join("alias")).unwrap();

    fs::write(
        ws.path().join("real/entry.yaml"),
        r#"
appId: dev.deja.checkout
---
- runFlow: helper.yaml
- addMedia:
    - pic.png
"#,
    )
    .unwrap();
    fs::write(
        ws.path().join("real/helper.yaml"),
        "- inputText: from-real-dir\n",
    )
    .unwrap();
    fs::write(ws.path().join("real/pic.png"), b"REAL").unwrap();

    fs::write(
        ws.path().join("alias/helper.yaml"),
        "- inputText: from-alias-dir\n",
    )
    .unwrap();
    fs::write(ws.path().join("alias/pic.png"), b"ALIAS").unwrap();

    symlink("../real/entry.yaml", ws.path().join("alias/entry.yaml")).unwrap();
    fs::write(
        ws.path().join("root.yaml"),
        "appId: dev.deja.checkout\n---\n- runFlow: alias/entry.yaml\n",
    )
    .unwrap();

    // Closure collector resolves relative references from the symlink's own lexical directory.
    let closure = collect_flow_closure(ws.path(), Path::new("alias/entry.yaml"))
        .expect("closure for symlinked entry");
    let rels: Vec<String> = closure.files.iter().map(|f| f.source.clone()).collect();
    assert!(
        rels.iter().any(|r| r == "alias/helper.yaml"),
        "expected alias/helper.yaml in closure, got {rels:?}"
    );
    assert!(
        rels.iter().any(|r| r == "alias/pic.png"),
        "expected alias/pic.png in closure, got {rels:?}"
    );
    assert!(
        !rels.iter().any(|r| r == "real/helper.yaml"),
        "must not resolve helper against symlink target directory: {rels:?}"
    );

    let canonical_alias_pic = fs::canonicalize(ws.path().join("alias/pic.png")).unwrap();

    // 1. Direct root `execute_file` on in-workspace symlink resolves `helper.yaml` & `pic.png`
    // relative to `alias/`, matching `collect_flow_closure`.
    let driver_root = MockDriver::full();
    let out_root = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_file(
            &driver_root,
            Path::new("alias/entry.yaml"),
            &CancellationToken::new(),
        )
        .await;
    assert!(out_root.passed, "{:#?}", out_root.failed_step);
    let typed_root: Vec<String> = driver_root
        .events()
        .into_iter()
        .filter_map(|e| match e {
            DriverEvent::InputText(s) => Some(s),
            _ => None,
        })
        .collect();
    assert_eq!(typed_root, vec!["from-alias-dir"]);
    let media_root: Vec<PathBuf> = driver_root
        .events()
        .into_iter()
        .filter_map(|e| match e {
            DriverEvent::AddMedia(paths) => Some(paths),
            _ => None,
        })
        .flatten()
        .collect();
    assert_eq!(media_root, vec![canonical_alias_pic.clone()]);

    // 2. Nested `runFlow: alias/entry.yaml` from `root.yaml` also resolves `helper.yaml` & `pic.png`
    // relative to `alias/` (NOT `real/`).
    let driver_nested = MockDriver::full();
    let out_nested = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_file(
            &driver_nested,
            Path::new("root.yaml"),
            &CancellationToken::new(),
        )
        .await;
    assert!(out_nested.passed, "{:#?}", out_nested.failed_step);
    let typed_nested: Vec<String> = driver_nested
        .events()
        .into_iter()
        .filter_map(|e| match e {
            DriverEvent::InputText(s) => Some(s),
            _ => None,
        })
        .collect();
    assert_eq!(typed_nested, vec!["from-alias-dir"]);
    let media_nested: Vec<PathBuf> = driver_nested
        .events()
        .into_iter()
        .filter_map(|e| match e {
            DriverEvent::AddMedia(paths) => Some(paths),
            _ => None,
        })
        .flatten()
        .collect();
    assert_eq!(media_nested, vec![canonical_alias_pic]);
}

#[tokio::test]
async fn round2_ios_json_offscreen_state_preserved() {
    let ws = TempDir::new("round2-ios-offscreen");

    // Runner-shaped JSON payload with:
    // - explicit clipped off-screen node (`isOnScreen: false`)
    // - legacy payload node omitting `isOnScreen` with `hittable: false`
    // - disabled on-screen node (`isOnScreen: true, hittable: false, enabled: false`)
    // - normal on-screen hittable node
    let runner_json = r#"{
        "appId": "dev.deja.checkout",
        "state": "running_foreground",
        "viewport": {"width": 390.0, "height": 844.0},
        "truncated": false,
        "hierarchyHash": "",
        "unchanged": false,
        "nodes": [
            {
                "index": 0,
                "depth": 1,
                "source": "app",
                "elementType": "Button",
                "identifier": "clipped_btn",
                "label": "Clipped Offscreen",
                "title": "",
                "enabled": true,
                "selected": false,
                "hasFocus": false,
                "hittable": false,
                "isOnScreen": false,
                "frame": {"x": 20.0, "y": 1400.0, "width": 200.0, "height": 44.0}
            },
            {
                "index": 1,
                "depth": 1,
                "source": "app",
                "elementType": "Button",
                "identifier": "legacy_clipped_btn",
                "label": "Legacy Offscreen",
                "title": "",
                "enabled": true,
                "selected": false,
                "hasFocus": false,
                "hittable": false,
                "frame": {"x": 20.0, "y": 1500.0, "width": 200.0, "height": 44.0}
            },
            {
                "index": 2,
                "depth": 1,
                "source": "app",
                "elementType": "Button",
                "identifier": "disabled_visible_btn",
                "label": "Disabled Visible",
                "title": "",
                "enabled": false,
                "selected": false,
                "hasFocus": false,
                "hittable": false,
                "isOnScreen": true,
                "frame": {"x": 20.0, "y": 240.0, "width": 200.0, "height": 44.0}
            },
            {
                "index": 3,
                "depth": 1,
                "source": "app",
                "elementType": "Button",
                "identifier": "normal_btn",
                "label": "Continue",
                "title": "",
                "enabled": true,
                "selected": false,
                "hasFocus": false,
                "hittable": true,
                "isOnScreen": true,
                "frame": {"x": 20.0, "y": 320.0, "width": 200.0, "height": 44.0}
            }
        ]
    }"#;

    let mut decoded: UiHierarchy =
        serde_json::from_str(runner_json).expect("decode runner-shaped UiHierarchy");
    decoded.hierarchy_hash = decoded.hierarchy_hash_hex();
    assert!(!decoded.nodes[0].is_on_screen);
    assert!(!decoded.nodes[1].is_on_screen);
    assert!(decoded.nodes[2].is_on_screen);
    assert!(decoded.nodes[3].is_on_screen);

    let driver = MockDriver::full();
    driver.set_screen(decoded);

    let mut cfg = FlowExecutionConfig::new(ws.path().to_path_buf());
    cfg.default_step_timeout = Duration::from_millis(60);

    // Clipped off-screen node (`isOnScreen: false`) fails `assertVisible`.
    let vis_fail = FlowExecutor::new(cfg.clone())
        .execute_yaml(
            &driver,
            "appId: dev.deja.checkout\n---\n- assertVisible:\n    id: clipped_btn\n",
            &CancellationToken::new(),
        )
        .await;
    assert!(!vis_fail.passed);
    assert_eq!(
        vis_fail.failure.as_ref().map(|f| f.category),
        Some(FailureCategory::ProductAssertion)
    );

    // Legacy omitted `isOnScreen` with `hittable: false` also fails `assertVisible`.
    let legacy_fail = FlowExecutor::new(cfg.clone())
        .execute_yaml(
            &driver,
            "appId: dev.deja.checkout\n---\n- assertVisible:\n    id: legacy_clipped_btn\n",
            &CancellationToken::new(),
        )
        .await;
    assert!(!legacy_fail.passed);

    // Both off-screen nodes pass `assertNotVisible`, while explicit `isOnScreen: true`
    // disabled node passes `assertVisible: { id: disabled_visible_btn, enabled: false }`.
    let pass_yaml = r#"
appId: dev.deja.checkout
---
- assertNotVisible:
    id: clipped_btn
- assertNotVisible:
    id: legacy_clipped_btn
- assertVisible:
    id: disabled_visible_btn
    enabled: false
- assertVisible:
    id: normal_btn
"#;
    let pass_out = FlowExecutor::new(cfg)
        .execute_yaml(&driver, pass_yaml, &CancellationToken::new())
        .await;
    assert!(pass_out.passed, "{:#?}", pass_out.failed_step);
}

#[tokio::test]
async fn round2_known_hash_bypassed_for_unhashed_checked_and_system_ui() {
    let ws = TempDir::new("round2-known-hash-bypass");
    let driver = MockDriver::full();
    driver.state.lock().unwrap().honour_known_hash = true;

    let unchecked_node = node(
        0,
        None,
        "agree_chk",
        "Accept terms",
        UiRect::new(20.0, 200.0, 240.0, 44.0),
    );
    let mut checked_node = unchecked_node.clone();
    checked_node.checked = true;

    let screen_unchecked = hierarchy_of(vec![unchecked_node]);
    let screen_checked = hierarchy_of(vec![checked_node]);
    assert_ne!(
        screen_unchecked.hierarchy_hash, screen_checked.hierarchy_hash,
        "a checked-only flip must change the hierarchyHash"
    );

    driver.set_screen(screen_unchecked);
    driver.push_tap_screen(screen_checked);

    let yaml = r#"
appId: dev.deja.checkout
---
- assertVisible:
    id: agree_chk
    checked: false
- tapOn:
    id: agree_chk
- assertVisible:
    id: agree_chk
    checked: true
"#;
    let mut cfg = FlowExecutionConfig::new(ws.path().to_path_buf());
    cfg.default_step_timeout = Duration::from_millis(200);
    let out = FlowExecutor::new(cfg)
        .execute_yaml(&driver, yaml, &CancellationToken::new())
        .await;
    assert!(
        out.passed,
        "checked-only flip must bypass knownHash cache and pass: {:#?}",
        out.failed_step
    );

    let known_hashes: Vec<Option<String>> = driver
        .events()
        .into_iter()
        .filter_map(|e| match e {
            DriverEvent::Hierarchy { known_hash } => Some(known_hash),
            _ => None,
        })
        .collect();
    assert!(
        known_hashes.len() >= 3,
        "expected hierarchy calls for both checked assertions + tap"
    );
    assert!(
        known_hashes.last().unwrap().is_none(),
        "selector with `checked: true` must send known_hash = None, got {known_hashes:?}"
    );

    // Nested relational selector with `checked` also flags `uses_unhashed_fields`.
    let nested_checked = Selector {
        text: Some("Label".to_string()),
        child_of: Some(Box::new(Selector {
            id: Some("row".to_string()),
            checked: Some(true),
            ..Selector::default()
        })),
        ..Selector::default()
    };
    assert!(nested_checked.uses_unhashed_fields());

    // `include_system_ui = true` also bypasses `known_hash` on plain selectors.
    let sys_driver = MockDriver::full();
    sys_driver.state.lock().unwrap().honour_known_hash = true;
    sys_driver.set_screen(hierarchy_of(vec![node(
        0,
        None,
        "ready",
        "Ready",
        UiRect::new(20.0, 200.0, 120.0, 44.0),
    )]));
    let mut sys_cfg = FlowExecutionConfig::new(ws.path().to_path_buf());
    sys_cfg.include_system_ui = true;
    let sys_out = FlowExecutor::new(sys_cfg)
        .execute_yaml(
            &sys_driver,
            "appId: dev.deja.checkout\n---\n- assertVisible: \"Ready\"\n- assertVisible: \"Ready\"\n",
            &CancellationToken::new(),
        )
        .await;
    assert!(sys_out.passed, "{:#?}", sys_out.failed_step);
    let sys_hashes: Vec<Option<String>> = sys_driver
        .events()
        .into_iter()
        .filter_map(|e| match e {
            DriverEvent::Hierarchy { known_hash } => Some(known_hash),
            _ => None,
        })
        .collect();
    assert!(
        sys_hashes.iter().all(Option::is_none),
        "include_system_ui must always bypass known_hash: {sys_hashes:?}"
    );
}

/// Before API 30, Android reports a toggled checkbox only in `checked`.
#[tokio::test]
async fn retry_tap_if_no_change_does_not_toggle_a_checkbox_twice() {
    let ws = TempDir::new("retry-tap-checked-only");
    let driver = MockDriver::full();
    driver.state.lock().unwrap().honour_known_hash = true;
    let unchecked = node(
        0,
        None,
        "agree_chk",
        "Accept terms",
        UiRect::new(20.0, 200.0, 240.0, 44.0),
    );
    let mut checked = unchecked.clone();
    checked.checked = true;
    driver.set_screen(hierarchy_of(vec![unchecked]));
    driver.push_tap_screen(hierarchy_of(vec![checked]));

    let yaml = r#"
appId: dev.deja.checkout
---
- tapOn:
    id: agree_chk
    retryTapIfNoChange: true
- assertVisible:
    id: agree_chk
    checked: true
"#;
    let out = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_yaml(&driver, yaml, &CancellationToken::new())
        .await;
    assert!(out.passed, "{:#?}", out.failed_step);
    let taps = driver
        .events()
        .into_iter()
        .filter(|e| matches!(e, DriverEvent::Tap(..)))
        .count();
    assert_eq!(taps, 1, "the first tap changed the checkbox");
}

#[tokio::test]
async fn round2_scroll_until_visible_enforces_deadline_strictly() {
    let ws = TempDir::new("round2-scroll-deadline");
    let driver = MockDriver::full();
    driver.state.lock().unwrap().hierarchy_delay = Some(Duration::from_millis(40));
    driver.set_screen(hierarchy_of(vec![node(
        0,
        None,
        "terms_btn",
        "Terms",
        UiRect::new(20.0, 790.0, 350.0, 40.0),
    )]));

    let yaml = r#"
appId: dev.deja.checkout
---
- scrollUntilVisible:
    element:
      id: terms_btn
    direction: DOWN
    timeout: 1
    centerElement: true
"#;
    let out = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_yaml(&driver, yaml, &CancellationToken::new())
        .await;
    assert!(
        !out.passed,
        "1ms timeout with 40ms hierarchy fetch must fail with timeout instead of accepting late match"
    );
    assert_eq!(
        out.failed_step.as_ref().unwrap().kind,
        StepFailureKind::Timeout
    );
    assert_eq!(
        out.failure.as_ref().map(|f| f.category),
        Some(FailureCategory::Timeout)
    );
    let swipes = driver
        .events()
        .into_iter()
        .filter(|e| matches!(e, DriverEvent::Swipe { .. }))
        .count();
    assert_eq!(
        swipes, 0,
        "timed-out scrollUntilVisible must not issue any discovery or centering swipe"
    );
}

#[tokio::test]
async fn round2_wait_local_returns_transport_error_when_no_fresh_observation() {
    let ws = TempDir::new("round2-wait-transport");
    let screen = hierarchy_of(vec![node(
        0,
        None,
        "home",
        "Home",
        UiRect::new(20.0, 200.0, 200.0, 44.0),
    )]);

    // 1. Direct `wait_local`: seeded with prior-step `initial_hierarchy`, every fetch fails transiently.
    let direct_driver = MockDriver::full();
    direct_driver
        .state
        .lock()
        .unwrap()
        .fail_all_hierarchies_transient = true;
    let mut req = WaitSelectorRequest::visible(
        "dev.deja.checkout",
        Selector::by_id("missing_elem"),
        Duration::from_millis(60),
    );
    req.initial_hierarchy = Some(screen.clone());
    let err = wait_local(&direct_driver, &req, &CancellationToken::new())
        .await
        .expect_err("all-transient fetch failure must return DriverError::Transport, not miss");
    assert!(
        matches!(
            err,
            DriverError::Transport {
                transient: true,
                ..
            }
        ),
        "expected transient DriverError::Transport, got {err:?}"
    );

    // 2. End-to-end via `FlowExecutor`: step 1 populates `last_hierarchy`, step 2 hits
    // transient transport errors on every poll -> classified as Runner (Transport), NOT ProductAssertion.
    let exec_driver = MockDriver::full();
    exec_driver.push_hierarchy(screen);
    exec_driver
        .state
        .lock()
        .unwrap()
        .fail_all_hierarchies_transient = true;
    let mut cfg = FlowExecutionConfig::new(ws.path().to_path_buf());
    cfg.default_step_timeout = Duration::from_millis(60);
    let out = FlowExecutor::new(cfg)
        .execute_yaml(
            &exec_driver,
            "appId: dev.deja.checkout\n---\n- assertVisible:\n    id: home\n- assertVisible:\n    id: missing_elem\n",
            &CancellationToken::new(),
        )
        .await;
    assert!(!out.passed);
    assert_eq!(
        out.failed_step.as_ref().unwrap().kind,
        StepFailureKind::Transport
    );
    assert_eq!(
        out.failure.as_ref().map(|f| f.category),
        Some(FailureCategory::Runner)
    );
}

#[tokio::test]
async fn round2_child_subflow_crash_probed_for_child_app_id() {
    let ws = TempDir::new("round2-child-crash");
    fs::write(
        ws.path().join("child.yaml"),
        r#"
appId: dev.deja.child
---
- tapOn:
    id: missing_in_child
"#,
    )
    .unwrap();
    fs::write(
        ws.path().join("parent.yaml"),
        r#"
appId: dev.deja.parent
---
- runFlow: child.yaml
"#,
    )
    .unwrap();

    let driver = MockDriver::full();
    driver.set_screen(hierarchy_of(vec![node(
        0,
        None,
        "other",
        "Other",
        UiRect::new(20.0, 200.0, 200.0, 44.0),
    )]));
    driver.state.lock().unwrap().crash_signals_by_app.insert(
        "dev.deja.child".to_string(),
        DriverCrashSignal {
            source: CrashSignalSource::CrashReport,
            report_file: Some("ChildApp-2026-11-28.ips".to_string()),
            process: Some("ChildApp".to_string()),
            detail: Some("EXC_BAD_ACCESS".to_string()),
        },
    );

    let mut cfg = FlowExecutionConfig::new(ws.path().to_path_buf());
    cfg.default_step_timeout = Duration::from_millis(80);
    let out = FlowExecutor::new(cfg)
        .execute_file(&driver, Path::new("parent.yaml"), &CancellationToken::new())
        .await;
    assert!(!out.passed);

    let probed_apps: Vec<String> = driver
        .events()
        .into_iter()
        .filter_map(|e| match e {
            DriverEvent::CheckAppCrash(app) => Some(app),
            _ => None,
        })
        .collect();
    assert_eq!(
        probed_apps,
        vec!["dev.deja.child"],
        "crash check must probe child subflow's app_id, not restored parent"
    );
    assert_eq!(
        out.failure.as_ref().map(|f| f.category),
        Some(FailureCategory::AppCrash)
    );
    assert_eq!(
        out.failed_step
            .as_ref()
            .and_then(|s| s.failed_app_id.as_deref()),
        Some("dev.deja.child")
    );
    assert_eq!(
        out.app_id.as_deref(),
        Some("dev.deja.parent"),
        "parent appId scope must still be restored after child subflow exits"
    );
}

#[tokio::test]
async fn round2_retry_tap_if_no_change_refreshes_stale_snapshot_before_point_tap() {
    let ws = TempDir::new("round2-retry-point-tap");
    // MockDriver::full() intentionally does NOT advertise CompoundAct, so tap 1 mutates the
    // screen without returning a fresh hierarchy (leaving `last_hierarchy` stale on screen A).
    let driver = MockDriver::full();
    let screen_a = hierarchy_of(vec![node(
        0,
        None,
        "to_b",
        "Go to B",
        UiRect::new(20.0, 200.0, 200.0, 44.0),
    )]);
    let screen_b = hierarchy_of(vec![node(
        0,
        None,
        "screen_b",
        "Screen B",
        UiRect::new(20.0, 200.0, 200.0, 44.0),
    )]);
    driver.set_screen(screen_a);
    // Tap 1 (id: to_b) transitions screen A -> screen B.
    // Tap 2 (point: 50%, 50%) leaves screen B unchanged, so retryTapIfNoChange MUST fire tap 3!
    driver.push_tap_screen(screen_b);

    let yaml = r#"
appId: dev.deja.checkout
---
- assertVisible:
    id: to_b
- tapOn:
    id: to_b
- tapOn:
    point: 50%, 50%
    retryTapIfNoChange: true
"#;
    let out = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_yaml(&driver, yaml, &CancellationToken::new())
        .await;
    assert!(out.passed, "{:#?}", out.failed_step);

    let taps: Vec<(f64, f64)> = driver
        .events()
        .into_iter()
        .filter_map(|e| match e {
            DriverEvent::Tap(x, y) => Some((x, y)),
            _ => None,
        })
        .collect();
    assert_eq!(
        taps.len(),
        3,
        "expected 1 tap for to_b + 1 initial point tap + 1 retry point tap on unchanged screen B, got {taps:?}"
    );
    assert_eq!(
        out.timing.steps[2].retries, 1,
        "point tap with retryTapIfNoChange must refresh stale pre-tap hierarchy and retry once"
    );
}

#[tokio::test]
async fn round2_open_link_forwards_browser_and_auto_verify_options() {
    let ws = TempDir::new("round2-open-link-opts");
    let driver = MockDriver::full();
    let yaml = r#"
appId: dev.deja.checkout
---
- openLink:
    link: https://example.com/offer
    browser: true
    autoVerify: true
- openLink: https://example.com/simple
"#;
    let out = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_yaml(&driver, yaml, &CancellationToken::new())
        .await;
    assert!(out.passed, "{:#?}", out.failed_step);

    let open_links: Vec<(String, Option<bool>, Option<bool>)> = driver
        .events()
        .into_iter()
        .filter_map(|e| match e {
            DriverEvent::OpenLink {
                url,
                auto_verify,
                browser,
            } => Some((url, auto_verify, browser)),
            _ => None,
        })
        .collect();
    assert_eq!(
        open_links,
        vec![
            (
                "https://example.com/offer".to_string(),
                Some(true),
                Some(true)
            ),
            ("https://example.com/simple".to_string(), None, None),
        ]
    );
}

#[test]
fn round2_junit_redacts_unicode_attribute_names() {
    let redactor = create_redactor("/tmp/ws-junit", None, &["fixture-secret".to_string()]);
    let provider = provider_key_redactor(std::iter::empty::<(&str, &str)>());

    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<testsuites>
  <testsuite name="suite" tests="1" failures="0" time="1.250">
    <testcase id="case1" 名time="fixture-secret" 名status="ERROR" time="1.250" status="SUCCESS"/>
  </testsuite>
</testsuites>"#;

    // Unicode attribute `名status="ERROR"` must not be misread as structural `status="ERROR"`.
    assert!(!reports_failure(xml));

    let redacted = redact_junit_with_redactors(xml, &redactor, &provider);
    assert!(
        !redacted.contains("fixture-secret"),
        "Unicode-named attribute value must be redacted: {redacted}"
    );
    assert!(
        redacted.contains("名time=\"&lt;redacted-fixture-value&gt;\""),
        "Unicode attribute name should be preserved with XML-escaped redacted value: {redacted}"
    );
    assert!(
        redacted.contains("time=\"1.250\"") && redacted.contains("status=\"SUCCESS\""),
        "exact structural attributes must remain untouched: {redacted}"
    );
}

// ============================================================================
// Codex Cross-Review Round 3 Regression Tests (Findings 1-8)
// ============================================================================

#[tokio::test]
async fn round3_disabled_node_visibility_flip_bypasses_known_hash() {
    let ws = TempDir::new("round3-disabled-vis-flip");
    let driver = MockDriver::full();
    driver.state.lock().unwrap().honour_known_hash = true;

    let home = node(
        0,
        None,
        "home",
        "Home",
        UiRect::new(20.0, 100.0, 200.0, 44.0),
    );
    let mut banner_hidden = node(
        1,
        None,
        "disabled_banner",
        "Maintenance",
        UiRect::new(20.0, 300.0, 240.0, 44.0),
    );
    banner_hidden.enabled = false;
    banner_hidden.hittable = false;
    banner_hidden.is_on_screen = false;

    let mut banner_shown = banner_hidden.clone();
    banner_shown.is_on_screen = true;

    let screen_hidden = hierarchy_of(vec![home.clone(), banner_hidden]);
    let screen_shown = hierarchy_of(vec![home, banner_shown]);
    assert_eq!(
        screen_hidden.hierarchy_hash, screen_shown.hierarchy_hash,
        "disabled node flipping is_on_screen leaves FNV-1a hierarchyHash identical"
    );

    // Step 1 observes `screen_hidden` (`disabled_banner` off-screen); then Step 2 sees
    // `screen_shown` (`disabled_banner` on-screen with identical FNV-1a hash).
    driver.push_hierarchy(screen_hidden);
    driver.set_screen(screen_shown);

    let mut cfg = FlowExecutionConfig::new(ws.path().to_path_buf());
    cfg.default_step_timeout = Duration::from_millis(80);
    let yaml = r#"
appId: dev.deja.checkout
---
- assertVisible:
    id: home
- assertNotVisible:
    id: disabled_banner
"#;
    let out = FlowExecutor::new(cfg)
        .execute_yaml(&driver, yaml, &CancellationToken::new())
        .await;
    assert!(
        !out.passed,
        "disabled node flipping is_on_screen=true must fail assertNotVisible (must not hit stale knownHash cache)"
    );
    assert_eq!(
        out.failure.as_ref().map(|f| f.category),
        Some(FailureCategory::ProductAssertion)
    );

    let known_hashes: Vec<Option<String>> = driver
        .events()
        .into_iter()
        .filter_map(|e| match e {
            DriverEvent::Hierarchy { known_hash } => Some(known_hash),
            _ => None,
        })
        .collect();
    assert!(
        known_hashes.iter().all(Option::is_none),
        "selectors without enabled:true at every level must bypass known_hash: {known_hashes:?}"
    );

    // Nested relational selectors require `enabled: true` on every nested selector too.
    let partial_enabled = Selector {
        id: Some("ok".to_string()),
        enabled: Some(true),
        child_of: Some(Box::new(Selector::by_id("row"))),
        ..Selector::default()
    };
    assert!(!partial_enabled.requires_enabled_everywhere());

    let fully_enabled = Selector {
        id: Some("ok".to_string()),
        enabled: Some(true),
        child_of: Some(Box::new(Selector {
            id: Some("row".to_string()),
            enabled: Some(true),
            ..Selector::default()
        })),
        ..Selector::default()
    };
    assert!(fully_enabled.requires_enabled_everywhere());
}

#[tokio::test]
async fn round3_es_whitespace_trimmed_for_add_media_and_subflows() {
    let ws = TempDir::new("round3-es-whitespace");
    fs::write(ws.path().join("pic.png"), b"PNG-BYTES").unwrap();
    fs::write(ws.path().join("sub.yaml"), "- inputText: trimmed-ok\n").unwrap();

    let flow_yaml = concat!(
        "appId: dev.deja.checkout\n",
        "---\n",
        "- addMedia:\n",
        "    - \" \u{FEFF}pic.png \"\n",
        "- runFlow: \" \u{FEFF}sub.yaml\u{00A0}\"\n",
        "- retry:\n",
        "    maxRetries: 1\n",
        "    file: \"\u{FEFF} sub.yaml \"\n",
    );
    fs::write(ws.path().join("main.yaml"), flow_yaml).unwrap();

    let closure = collect_flow_closure(ws.path(), Path::new("main.yaml"))
        .expect("closure trims ES whitespace around media and subflow paths");
    let closure_sources: Vec<String> = closure.files.iter().map(|f| f.source.clone()).collect();
    assert!(closure_sources.iter().any(|p| p == "pic.png"));
    assert!(closure_sources.iter().any(|p| p == "sub.yaml"));

    let driver = MockDriver::full();
    let out = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_file(&driver, Path::new("main.yaml"), &CancellationToken::new())
        .await;
    assert!(out.passed, "{:#?}", out.failed_step);

    let canonical_pic = fs::canonicalize(ws.path().join("pic.png")).unwrap();
    let media_paths: Vec<PathBuf> = driver
        .events()
        .into_iter()
        .filter_map(|e| match e {
            DriverEvent::AddMedia(paths) => Some(paths),
            _ => None,
        })
        .flatten()
        .collect();
    assert_eq!(media_paths, vec![canonical_pic]);

    let typed: Vec<String> = driver
        .events()
        .into_iter()
        .filter_map(|e| match e {
            DriverEvent::InputText(s) => Some(s),
            _ => None,
        })
        .collect();
    assert_eq!(typed, vec!["trimmed-ok", "trimmed-ok"]);
}

/// Counts, times and statuses are left alone, but only if they are what they claim to be.
#[test]
fn junit_attributes_with_unexpected_values_are_redacted_like_any_other() {
    let secrets = ["hunter2", "4111111111111111"].map(ToString::to_string);
    let redactor = create_redactor("/tmp/ws", None, &secrets);
    let provider = provider_key_redactor(std::iter::empty::<(&str, &str)>());
    let clean = |xml: &str| redact_junit_with_redactors(xml, &redactor, &provider);
    for name in ["status", "failures", "errors", "tests", "skipped", "time"] {
        for value in [
            "hunter2",
            "&#104;unter2",
            "hunte&#x72;2",
            "4111111111111111",
            "1.4111111111111111",
        ] {
            for quote in ['"', '\''] {
                let shown = clean(&format!(
                    "<testcase {name}={quote}{value}{quote} id=\"a\"/>"
                ));
                assert!(shown.contains("&lt;redacted"), "{name} {value}: {shown}");
                assert!(!shown.contains("&#"), "{name} {value}: {shown}");
                assert!(shown.ends_with(" id=\"a\"/>"), "{shown}");
                let cut = clean(&format!("<testcase {name}={quote}{value}"));
                assert!(cut.contains("&lt;redacted"), "{name} {value}: {cut}");
            }
        }
    }
    // Other programs use other words. They stay if they hold no secret.
    let other = "<testcase status=\"run\" time=\"3\" tests=\"12\"/>";
    assert_eq!(clean(other), other);
}

#[test]
fn round3_junit_redacts_unterminated_attribute() {
    let redactor = create_redactor("/tmp/ws-trunc", None, &["secret_token_123".to_string()]);
    let provider = provider_key_redactor(std::iter::empty::<(&str, &str)>());

    let truncated_plain = "<testcase name=\"ok\"><failure message=\"secret_token_123";
    let redacted_plain = redact_junit_with_redactors(truncated_plain, &redactor, &provider);
    assert!(
        !redacted_plain.contains("secret_token_123"),
        "unterminated attribute must redact secret: {redacted_plain}"
    );
    assert!(
        redacted_plain.contains("message=\"&lt;redacted-fixture-value&gt;"),
        "unterminated attribute should re-escape redacted value: {redacted_plain}"
    );

    // Entity-encoded secret inside an unterminated single-quoted attribute is also decoded & redacted.
    let truncated_entity = "<failure message='&#x73;ecret_token_123";
    let redacted_entity = redact_junit_with_redactors(truncated_entity, &redactor, &provider);
    assert!(
        !redacted_entity.contains("secret_token_123")
            && !redacted_entity.contains("ecret_token_123"),
        "entity-encoded unterminated attribute must be decoded before redaction: {redacted_entity}"
    );
    assert!(
        redacted_entity.contains("message='&lt;redacted-fixture-value&gt;"),
        "redacted entity-encoded unterminated attribute: {redacted_entity}"
    );
}

#[tokio::test]
async fn round3_timed_out_optional_wait_does_not_mark_stale_snapshot_fresh() {
    let ws = TempDir::new("round3-stale-initial-wait");
    let driver = MockDriver::full();
    let screen_a = hierarchy_of(vec![node(
        0,
        None,
        "to_b",
        "Go to B",
        UiRect::new(20.0, 200.0, 200.0, 44.0),
    )]);
    let screen_b = hierarchy_of(vec![node(
        0,
        None,
        "screen_b",
        "Screen B",
        UiRect::new(20.0, 200.0, 200.0, 44.0),
    )]);
    driver.set_screen(screen_a);
    driver.push_tap_screen(screen_b);
    {
        let mut st = driver.state.lock().unwrap();
        // Step 1 (`assertVisible: to_b`) -> fast
        st.hierarchy_delays.push_back(Duration::ZERO);
        // Step 2 (`tapOn: to_b`) -> fast (transitions A -> B; `last_hierarchy` stays stale A)
        st.hierarchy_delays.push_back(Duration::ZERO);
        // Step 3 (`assertVisible: { id: slow_opt, optional: true, timeout: 1 }`) -> slow so it
        // times out BEFORE its first poll finishes, returning stale `initial_hierarchy` with
        // `obtained_fresh_observation: false`!
        st.hierarchy_delays.push_back(Duration::from_millis(60));
    }

    let yaml = r#"
appId: dev.deja.checkout
---
- assertVisible:
    id: to_b
- tapOn:
    id: to_b
- assertVisible:
    id: slow_opt
    optional: true
    timeout: 1
- tapOn:
    point: 50%, 50%
    retryTapIfNoChange: true
"#;
    let out = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_yaml(&driver, yaml, &CancellationToken::new())
        .await;
    assert!(out.passed, "{:#?}", out.failed_step);

    let taps: Vec<(f64, f64)> = driver
        .events()
        .into_iter()
        .filter_map(|e| match e {
            DriverEvent::Tap(x, y) => Some((x, y)),
            _ => None,
        })
        .collect();
    assert_eq!(
        taps.len(),
        3,
        "point tap after timed-out optional wait must refresh stale screen A -> screen B and retry once, got {taps:?}"
    );
    assert_eq!(out.timing.steps[3].retries, 1);
}

#[tokio::test]
async fn round3_primary_failure_app_id_captured_before_on_flow_complete() {
    let ws = TempDir::new("round3-primary-app-id-before-hook");
    let driver = MockDriver::full();
    driver.set_screen(hierarchy_of(vec![node(
        0,
        None,
        "home",
        "Home",
        UiRect::new(20.0, 200.0, 200.0, 44.0),
    )]));
    driver.state.lock().unwrap().crash_signals_by_app.insert(
        "dev.deja.app_a".to_string(),
        DriverCrashSignal {
            source: CrashSignalSource::CrashReport,
            report_file: Some("AppA-2026-11-28.ips".to_string()),
            process: Some("AppA".to_string()),
            detail: Some("SIGABRT".to_string()),
        },
    );

    let yaml = r#"
appId: dev.deja.app_a
onFlowComplete:
  - launchApp: dev.deja.app_b
---
- tapOn:
    id: missing_in_app_a
"#;
    let mut cfg = FlowExecutionConfig::new(ws.path().to_path_buf());
    cfg.default_step_timeout = Duration::from_millis(60);
    let out = FlowExecutor::new(cfg)
        .execute_yaml(&driver, yaml, &CancellationToken::new())
        .await;
    assert!(!out.passed);

    let probed_apps: Vec<String> = driver
        .events()
        .into_iter()
        .filter_map(|e| match e {
            DriverEvent::CheckAppCrash(app) => Some(app),
            _ => None,
        })
        .collect();
    assert_eq!(
        probed_apps,
        vec!["dev.deja.app_a"],
        "crash probe must query primary failing app A, not hook's app B"
    );
    assert_eq!(
        out.failed_step
            .as_ref()
            .and_then(|s| s.failed_app_id.as_deref()),
        Some("dev.deja.app_a")
    );
    assert_eq!(
        out.failure.as_ref().map(|f| f.category),
        Some(FailureCategory::AppCrash)
    );
}

#[tokio::test]
async fn round3_crash_probe_bounded_by_flow_timeout_and_cancel() {
    let ws = TempDir::new("round3-crash-probe-budget");

    // 1. Slow crash probe (500ms) is bounded by remaining flow_timeout (90ms) and preserves the
    // original Selector failure instead of hanging or mutating into Timeout/AppCrash.
    let driver = MockDriver::full();
    driver.set_screen(hierarchy_of(vec![node(
        0,
        None,
        "home",
        "Home",
        UiRect::new(20.0, 200.0, 200.0, 44.0),
    )]));
    {
        let mut st = driver.state.lock().unwrap();
        st.crash_check_delay = Some(Duration::from_millis(500));
        st.crash_signal = Some(DriverCrashSignal {
            source: CrashSignalSource::CrashReport,
            report_file: Some("LateCrash.ips".to_string()),
            process: Some("Late".to_string()),
            detail: None,
        });
    }

    let mut cfg = FlowExecutionConfig::new(ws.path().to_path_buf());
    cfg.default_step_timeout = Duration::from_millis(20);
    cfg.action_fail_fast_settle_polls = None;
    cfg.flow_timeout = Some(Duration::from_millis(90));

    let started = Instant::now();
    let out = FlowExecutor::new(cfg)
        .execute_yaml(
            &driver,
            "appId: dev.deja.checkout\n---\n- tapOn:\n    id: missing_btn\n",
            &CancellationToken::new(),
        )
        .await;
    let elapsed = started.elapsed();
    assert!(!out.passed);
    assert!(
        elapsed < Duration::from_millis(300),
        "slow crash probe must be bounded by remaining flow timeout, took {elapsed:?}"
    );
    assert_eq!(
        out.failed_step.as_ref().unwrap().kind,
        StepFailureKind::SelectorNotFound
    );
    assert_eq!(
        out.failure.as_ref().map(|f| f.category),
        Some(FailureCategory::Selector),
        "original failure must be preserved when best-effort crash probe times out"
    );

    // 2. Caller cancellation during slow crash probe also aborts promptly and preserves failure.
    let cancel_driver = Arc::new(MockDriver::full());
    cancel_driver.set_screen(hierarchy_of(vec![node(
        0,
        None,
        "home",
        "Home",
        UiRect::new(20.0, 200.0, 200.0, 44.0),
    )]));
    cancel_driver.state.lock().unwrap().crash_check_delay = Some(Duration::from_millis(500));

    let cancel = CancellationToken::new();
    let cancel_trigger = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        cancel_trigger.cancel();
    });

    let mut cancel_cfg = FlowExecutionConfig::new(ws.path().to_path_buf());
    cancel_cfg.default_step_timeout = Duration::from_millis(20);
    cancel_cfg.action_fail_fast_settle_polls = None;
    let started_cancel = Instant::now();
    let out_cancel = FlowExecutor::new(cancel_cfg)
        .execute_yaml(
            cancel_driver.as_ref(),
            "appId: dev.deja.checkout\n---\n- tapOn:\n    id: missing_btn\n",
            &cancel,
        )
        .await;
    assert!(!out_cancel.passed);
    assert!(
        started_cancel.elapsed() < Duration::from_millis(300),
        "caller cancellation must abort slow crash probe promptly, took {:?}",
        started_cancel.elapsed()
    );
    assert_eq!(
        out_cancel.failure.as_ref().map(|f| f.category),
        Some(FailureCategory::Selector)
    );
}

#[tokio::test]
async fn round3_settle_deadline_bounds_slow_hierarchy_requests() {
    let ws = TempDir::new("round3-settle-deadline");
    let driver = MockDriver::full();
    driver.set_screen(hierarchy_of(vec![node(
        0,
        None,
        "home",
        "Home",
        UiRect::new(20.0, 200.0, 200.0, 44.0),
    )]));
    driver.state.lock().unwrap().hierarchy_delay = Some(Duration::from_millis(200));

    // 1. `waitForAnimationToEnd` with 20ms timeout must not wait 200ms for a slow hierarchy call.
    let started_anim = Instant::now();
    let anim_out = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_yaml(
            &driver,
            "appId: dev.deja.checkout\n---\n- waitForAnimationToEnd:\n    timeout: 20\n",
            &CancellationToken::new(),
        )
        .await;
    assert!(anim_out.passed, "{:#?}", anim_out.failed_step);
    assert!(
        started_anim.elapsed() < Duration::from_millis(120),
        "waitForAnimationToEnd must bound slow hierarchy call by settle deadline, took {:?}",
        started_anim.elapsed()
    );
    assert!(!anim_out.timing.steps[0].settled_early);

    // 2. `tapOn.waitToSettleTimeoutMs: 20` on a point tap also bounds slow hierarchy fetch!
    let tap_driver = MockDriver::full();
    tap_driver.set_screen(hierarchy_of(vec![node(
        0,
        None,
        "home",
        "Home",
        UiRect::new(20.0, 200.0, 200.0, 44.0),
    )]));
    tap_driver.state.lock().unwrap().hierarchy_delay = Some(Duration::from_millis(200));
    let started_tap = Instant::now();
    let tap_out = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_yaml(
            &tap_driver,
            "appId: dev.deja.checkout\n---\n- tapOn:\n    point: 100, 200\n    waitToSettleTimeoutMs: 20\n",
            &CancellationToken::new(),
        )
        .await;
    assert!(tap_out.passed, "{:#?}", tap_out.failed_step);
    assert!(
        started_tap.elapsed() < Duration::from_millis(120),
        "waitToSettleTimeoutMs must bound slow hierarchy call by settle deadline, took {:?}",
        started_tap.elapsed()
    );
}

#[tokio::test]
async fn round3_optional_run_flow_propagates_limit_exceeded() {
    let ws = TempDir::new("round3-optional-limit-exceeded");
    let driver = MockDriver::full();
    let yaml = r#"
appId: dev.deja.checkout
---
- runFlow:
    optional: true
    commands:
      - retry:
          maxRetries: 21
          commands:
            - hideKeyboard
"#;
    let out = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_yaml(&driver, yaml, &CancellationToken::new())
        .await;
    assert!(
        !out.passed,
        "optional: true runFlow must NOT suppress LimitExceeded errors"
    );
    assert_eq!(
        out.failed_step.as_ref().unwrap().kind,
        StepFailureKind::LimitExceeded
    );
    assert_eq!(
        out.failure.as_ref().map(|f| f.category),
        Some(FailureCategory::Runner)
    );
}

#[test]
fn synthesized_batch_junit_totals_order_retries_cancellation_and_redaction() {
    let secret = ["sk", "-1234567890abcdefghijklmnop"].concat();

    // 1. All-passed batch -> zero failures/errors/skipped, reports_failure == false.
    let pass_xml = synthesized_batch_junit(
        "Batch Suite",
        "passed",
        &[
            BatchJunitCase {
                goal: "Alpha goal".to_string(),
                status: BatchJunitCaseStatus::Passed,
                outcome: "passed".to_string(),
                duration_ms: 1200,
                detail: None,
                device: Some("d1".to_string()),
                error_type: None,
                attempts: Vec::new(),
                properties: Vec::new(),
            },
            BatchJunitCase {
                goal: "Beta goal".to_string(),
                status: BatchJunitCaseStatus::Passed,
                outcome: "passed".to_string(),
                duration_ms: 800,
                detail: None,
                device: Some("d2".to_string()),
                error_type: None,
                attempts: Vec::new(),
                properties: Vec::new(),
            },
        ],
        2000,
    );
    assert!(!reports_failure(&pass_xml));
    assert!(
        pass_xml
            .contains(r#"<testsuites tests="2" failures="0" errors="0" skipped="0" time="2.000">"#)
    );
    assert!(pass_xml.contains(
        r#"<testsuite name="Batch Suite" tests="2" failures="0" errors="0" skipped="0" time="2.000">"#
    ));
    assert!(pass_xml.contains(r#"<property name="source" value="deja-synthesized"/>"#));
    assert!(pass_xml.contains(r#"<property name="mode" value="batch"/>"#));
    assert!(pass_xml.contains(r#"<property name="outcome" value="passed"/>"#));
    assert!(pass_xml.find("Alpha goal").unwrap() < pass_xml.find("Beta goal").unwrap());

    // 2. Mixed batch: passed + retried flaky failure + cancelled mid-flight + unstarted skipped.
    let mixed_xml = synthesized_batch_junit(
        "Batch Suite",
        "cancelled",
        &[
            BatchJunitCase {
                goal: "01 pass".to_string(),
                status: BatchJunitCaseStatus::Passed,
                outcome: "passed".to_string(),
                duration_ms: 400,
                detail: None,
                device: Some("d1".to_string()),
                error_type: None,
                attempts: Vec::new(),
                properties: Vec::new(),
            },
            BatchJunitCase {
                goal: format!("02 flaky {secret}"),
                status: BatchJunitCaseStatus::Failed,
                outcome: "flaky".to_string(),
                duration_ms: 950,
                detail: Some("label: selector; step: Tap Checkout".to_string()),
                device: Some("d2".to_string()),
                error_type: None,
                attempts: vec![
                    BatchJunitAttemptSummary {
                        attempt: 1,
                        passed: false,
                        duration_ms: 500,
                        label: Some("selector".to_string()),
                        failing_step: Some("Tap Checkout".to_string()),
                        artifact_path: None,
                        crash_summary: None,
                        checkpoint: None,
                    },
                    BatchJunitAttemptSummary {
                        attempt: 2,
                        passed: true,
                        duration_ms: 450,
                        label: None,
                        failing_step: None,
                        artifact_path: None,
                        crash_summary: None,
                        checkpoint: None,
                    },
                ],
                properties: Vec::new(),
            },
            BatchJunitCase {
                goal: "03 inflight".to_string(),
                status: BatchJunitCaseStatus::Errored,
                outcome: "cancelled".to_string(),
                duration_ms: 250,
                detail: Some("cancelled during execution".to_string()),
                device: Some("d1".to_string()),
                error_type: Some("Cancelled".to_string()),
                attempts: Vec::new(),
                properties: Vec::new(),
            },
            BatchJunitCase {
                goal: "04 queued".to_string(),
                status: BatchJunitCaseStatus::Skipped,
                outcome: "skipped".to_string(),
                duration_ms: 0,
                detail: Some("cancelled before execution".to_string()),
                device: None,
                error_type: None,
                attempts: Vec::new(),
                properties: Vec::new(),
            },
        ],
        1600,
    );
    assert!(reports_failure(&mixed_xml));
    assert!(
        mixed_xml
            .contains(r#"<testsuites tests="4" failures="1" errors="1" skipped="1" time="1.600">"#)
    );
    assert!(mixed_xml.contains(
        r#"<testsuite name="Batch Suite" tests="4" failures="1" errors="1" skipped="1" time="1.600">"#
    ));
    // Verify flaky retried case includes BOTH aggregate outcome AND per-attempt breakdown.
    assert!(mixed_xml.contains("outcome: flaky"));
    assert!(mixed_xml.contains("attempt 1: failed"));
    assert!(mixed_xml.contains("attempt 2: passed"));
    // Verify cancelled error and unstarted skipped markers.
    assert!(mixed_xml.contains(r#"<error type="Cancelled""#));
    assert!(mixed_xml.contains(r#"status="SKIPPED""#));
    assert!(mixed_xml.contains(r#"<skipped message="cancelled before execution"/>"#));
    // Verify input order preserved.
    let p1 = mixed_xml.find("01 pass").unwrap();
    let p2 = mixed_xml.find("02 flaky").unwrap();
    let p3 = mixed_xml.find("03 inflight").unwrap();
    let p4 = mixed_xml.find("04 queued").unwrap();
    assert!(p1 < p2 && p2 < p3 && p3 < p4);

    // 3. Skipped-only batch still triggers `reports_failure == true` because `status="SKIPPED"`.
    let skipped_only = synthesized_batch_junit(
        "Batch Suite",
        "cancelled",
        &[BatchJunitCase {
            goal: "unstarted".to_string(),
            status: BatchJunitCaseStatus::Skipped,
            outcome: "skipped".to_string(),
            duration_ms: 0,
            detail: None,
            device: None,
            error_type: None,
            attempts: Vec::new(),
            properties: Vec::new(),
        }],
        10,
    );
    assert!(reports_failure(&skipped_only));
    assert!(skipped_only.contains(r#"skipped="1""#));

    // 4. Properties go before the result of a case, also for one that passed.
    let labelled = |status| {
        let case = BatchJunitCase {
            goal: "g".to_string(),
            status,
            outcome: "failed".to_string(),
            duration_ms: 0,
            detail: None,
            device: None,
            error_type: None,
            attempts: Vec::new(),
            properties: vec![("quarantined".to_string(), "\"yes\" & <no>".to_string())],
        };
        synthesized_batch_junit("Batch Suite", "passed", &[case], 0)
    };
    let property = "<properties>\n        <property name=\"quarantined\" value=\"&quot;yes&quot; &amp; &lt;no&gt;\"/>\n      </properties>\n";
    let failed = labelled(BatchJunitCaseStatus::Failed);
    assert!(
        failed.contains(&format!("{property}      <failure message=")),
        "{failed}"
    );
    let passed = labelled(BatchJunitCaseStatus::Passed);
    assert!(
        passed.contains(&format!("{property}    </testcase>")),
        "{passed}"
    );
    assert!(!reports_failure(&passed));

    // 5. Redaction removes provider secret while preserving structural totals.
    let redactor = create_redactor("/tmp/ws", None, &[]);
    let provider = provider_key_redactor([("OPENAI_API_KEY", secret.as_str())]);
    let redacted = redact_junit_with_redactors(&mixed_xml, &redactor, &provider);
    assert!(!redacted.contains(&secret));
    assert!(
        redacted
            .contains(r#"<testsuites tests="4" failures="1" errors="1" skipped="1" time="1.600">"#)
    );
}

#[tokio::test]
async fn codex_r1_f2_clipped_node_taps_visible_frame_center_and_preserves_full_frame_fraction() {
    let ws = TempDir::new("codex-r1-f2-visible-frame");
    let driver = MockDriver::full();

    // Button extends below the 390x844 viewport: full frame (0, 740, 200, 200) has center (100, 840)
    // and only 104/200 = 52% visible inside the viewport; clipped visible_frame is (0, 740, 200, 104)
    // with center (100, 792).
    let mut clipped = node(
        0,
        None,
        "clipped_btn",
        "Continue",
        UiRect::new(0.0, 740.0, 200.0, 200.0),
    );
    clipped.visible_frame = Some(UiRect::new(0.0, 740.0, 200.0, 104.0));
    let viewport = UiSize::new(390.0, 844.0);
    let vis_frac = clipped.frame.visible_fraction_in(viewport);
    assert!(
        (vis_frac - 0.52).abs() < 1e-6,
        "full frame must preserve true 52% visibility fraction for scrollUntilVisible (got {vis_frac})"
    );
    assert_eq!(clipped.tap_point(), UiPoint::new(100.0, 792.0));

    driver.set_screen(hierarchy_of(vec![clipped]));
    let yaml = r#"
appId: dev.deja.checkout
---
- tapOn:
    id: clipped_btn
- doubleTapOn:
    id: clipped_btn
- longPressOn:
    id: clipped_btn
"#;
    let out = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_yaml(&driver, yaml, &CancellationToken::new())
        .await;
    assert!(
        out.passed,
        "expected clipped taps to succeed: {:#?}",
        out.failed_step
    );

    let events = driver.events();
    assert!(
        events.contains(&DriverEvent::Tap(100.0, 792.0)),
        "tapOn must target visible_frame.center() (100,792), got events: {events:#?}"
    );
    assert!(
        events.contains(&DriverEvent::DoubleTap(100.0, 792.0)),
        "doubleTapOn must target visible_frame.center() (100,792), got events: {events:#?}"
    );
    assert!(
        events.contains(&DriverEvent::LongPress(100.0, 792.0, None)),
        "longPressOn must target visible_frame.center() (100,792), got events: {events:#?}"
    );
}

#[tokio::test]
async fn codex_r2_f2_scroll_until_visible_measures_overflow_clipped_visible_fraction() {
    let ws = TempDir::new("codex-r2-f2-clipped-scroll");
    let viewport = UiSize::new(390.0, 844.0);

    // Element lies wholly inside the 390x844 viewport, but an overflow scroll container clips
    // 90% of it (`visible_frame` height = 10px of 100px -> `visible_fraction == 0.10`).
    let mut clipped_initial = node(
        0,
        None,
        "overflow_item",
        "Deep Row",
        UiRect::new(20.0, 300.0, 200.0, 100.0),
    );
    clipped_initial.visible_frame = Some(UiRect::new(20.0, 300.0, 200.0, 10.0));
    assert!(
        (clipped_initial.frame.visible_fraction_in(viewport) - 1.0).abs() < 1e-6,
        "unclipped frame is 100% inside viewport"
    );
    assert!(
        (clipped_initial.visible_fraction(viewport) - 0.10).abs() < 1e-6,
        "visible_fraction must reflect 10% clipped area, got {}",
        clipped_initial.visible_fraction(viewport)
    );

    // After scrolling once, 90% of the element is visible inside the overflow container.
    let mut revealed_after_scroll = node(
        0,
        None,
        "overflow_item",
        "Deep Row",
        UiRect::new(20.0, 220.0, 200.0, 100.0),
    );
    revealed_after_scroll.visible_frame = Some(UiRect::new(20.0, 220.0, 200.0, 90.0));
    assert!((revealed_after_scroll.visible_fraction(viewport) - 0.90).abs() < 1e-6);

    let driver = MockDriver::full();
    driver.set_screen(hierarchy_of(vec![clipped_initial]));
    driver.push_swipe_screen(hierarchy_of(vec![revealed_after_scroll]));

    let yaml = r#"
appId: dev.deja.checkout
---
- scrollUntilVisible:
    element:
      id: overflow_item
    direction: DOWN
    timeout: 5000
    visibilityPercentage: 80
    centerElement: false
"#;
    let out = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_yaml(&driver, yaml, &CancellationToken::new())
        .await;
    assert!(
        out.passed,
        "expected scrollUntilVisible to succeed: {:#?}",
        out.failed_step
    );
    let swipes: Vec<_> = driver
        .events()
        .into_iter()
        .filter(|e| matches!(e, DriverEvent::Swipe { .. }))
        .collect();
    assert_eq!(
        swipes.len(),
        1,
        "scrollUntilVisible must keep scrolling when overflow clip leaves only 10% visible"
    );
}

#[tokio::test]
async fn codex_r3_f2_web_selector_tap_refuses_occluded_element_while_assert_and_point_tap_succeed()
{
    let ws = TempDir::new("codex-r3-f2-occluded-web-tap");
    let web_caps = DriverCapabilities::with([
        DriverCapability::AccessibilityTree,
        DriverCapability::CompoundAct,
    ]);

    let make_occluded_screen = |hittable: bool| {
        let mut btn = node(
            0,
            None,
            "pay_btn",
            "Pay now",
            UiRect::new(100.0, 200.0, 180.0, 48.0),
        );
        btn.source = "web".to_string();
        btn.is_on_screen = true;
        btn.hittable = hittable;
        hierarchy_of(vec![btn])
    };

    // 1. Occluded button (`hittable: false`) on `"web"`: `tapOn`, `doubleTapOn`, and `longPressOn`
    // MUST fail without dispatching ANY tap event onto the obscuring overlay!
    for tap_yaml in [
        "appId: http://127.0.0.1:4174\n---\n- tapOn:\n    id: pay_btn\n",
        "appId: http://127.0.0.1:4174\n---\n- doubleTapOn:\n    id: pay_btn\n",
        "appId: http://127.0.0.1:4174\n---\n- longPressOn:\n    id: pay_btn\n",
    ] {
        let driver = MockDriver::with_caps("web", web_caps.clone());
        driver.set_screen(make_occluded_screen(false));
        let mut cfg = FlowExecutionConfig::new(ws.path().to_path_buf());
        cfg.default_step_timeout = Duration::from_millis(200);
        let out = FlowExecutor::new(cfg)
            .execute_yaml(&driver, tap_yaml, &CancellationToken::new())
            .await;
        assert!(
            !out.passed,
            "web selector tap on occluded element must fail: {tap_yaml}"
        );
        let failed = out.failed_step.expect("failed_step present");
        assert_eq!(failed.kind, StepFailureKind::SelectorNotFound);
        assert!(
            failed.message.contains("occluded"),
            "failure message should mention occlusion: {}",
            failed.message
        );
        let tap_events: Vec<_> = driver
            .events()
            .into_iter()
            .filter(|e| {
                matches!(
                    e,
                    DriverEvent::Tap(_, _)
                        | DriverEvent::DoubleTap(_, _)
                        | DriverEvent::LongPress(_, _, _)
                )
            })
            .collect();
        assert!(
            tap_events.is_empty(),
            "occluded selector tap must NEVER dispatch pointer events: {tap_events:?}"
        );
    }

    // 2. `assertVisible` AND explicit coordinate `point:` taps STILL succeed on the same screen!
    let driver_ok = MockDriver::with_caps("web", web_caps.clone());
    driver_ok.set_screen(make_occluded_screen(false));
    let ok_yaml = r#"
appId: http://127.0.0.1:4174
---
- assertVisible:
    id: pay_btn
- tapOn:
    point: "50, 50"
"#;
    let ok_out = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_yaml(&driver_ok, ok_yaml, &CancellationToken::new())
        .await;
    assert!(
        ok_out.passed,
        "assertVisible and explicit point tap must still succeed: {:#?}",
        ok_out.failed_step
    );
    assert!(driver_ok.events().contains(&DriverEvent::Tap(50.0, 50.0)));

    // 3. When the overlay clears on poll #2 (`hittable: false` -> `hittable: true`), `tapOn`
    // keeps polling and taps cleanly once unoccluded!
    let driver_poll = MockDriver::with_caps("web", web_caps);
    driver_poll.push_hierarchy(make_occluded_screen(false));
    driver_poll.set_screen(make_occluded_screen(true));
    let poll_yaml = "appId: http://127.0.0.1:4174\n---\n- tapOn:\n    id: pay_btn\n";
    let poll_out = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_yaml(&driver_poll, poll_yaml, &CancellationToken::new())
        .await;
    assert!(
        poll_out.passed,
        "tapOn must wait until overlay clears and succeed: {:#?}",
        poll_out.failed_step
    );
    assert!(
        driver_poll
            .events()
            .contains(&DriverEvent::Tap(190.0, 224.0))
    );
}

#[tokio::test]
async fn regression_deja66_r3_f1_screenshot_dir_override_strictly_confines_attempts() {
    let ws = TempDir::new("deja66-r3-f1-shot-confine");
    let attempt_dir = ws
        .path()
        .join(".deja/reports/batch-screenshots/batch-test/goal-0-attempt-1");
    let driver = MockDriver::full();
    driver.set_screen(hierarchy_of(vec![]));

    // 1. `../shared.png` MUST be rejected even though it stays inside `workspace_root`!
    for escaping_path in ["../shared.png", "nested/../../shared.png", "/tmp/evil.png"] {
        let yaml =
            format!("appId: dev.deja.checkout\n---\n- takeScreenshot: \"{escaping_path}\"\n");
        let mut cfg = FlowExecutionConfig::new(ws.path().to_path_buf());
        cfg.screenshot_dir_override = Some(attempt_dir.clone());
        let out = FlowExecutor::new(cfg)
            .execute_yaml(&driver, &yaml, &CancellationToken::new())
            .await;
        assert!(
            !out.passed,
            "escaping screenshot path {escaping_path:?} must fail closed"
        );
        assert!(
            !ws.path()
                .join(".deja/reports/batch-screenshots/batch-test/shared.png")
                .exists(),
            "escaping screenshot {escaping_path:?} must never be written outside attempt dir"
        );
    }

    // 2. Symlink inside the attempt directory pointing to a sibling attempt dir MUST be rejected!
    #[cfg(unix)]
    {
        let sibling_dir = ws
            .path()
            .join(".deja/reports/batch-screenshots/batch-test/goal-1-attempt-1");
        std::fs::create_dir_all(&attempt_dir).unwrap();
        std::fs::create_dir_all(&sibling_dir).unwrap();
        std::os::unix::fs::symlink(&sibling_dir, attempt_dir.join("escape_link")).unwrap();

        let yaml = "appId: dev.deja.checkout\n---\n- takeScreenshot: \"escape_link/leak.png\"\n";
        let mut cfg = FlowExecutionConfig::new(ws.path().to_path_buf());
        cfg.screenshot_dir_override = Some(attempt_dir.clone());
        let out = FlowExecutor::new(cfg)
            .execute_yaml(&driver, yaml, &CancellationToken::new())
            .await;
        assert!(
            !out.passed,
            "symlink escaping attempt dir to sibling goal dir must fail closed"
        );
        assert!(
            !sibling_dir.join("leak.png").exists(),
            "symlink escape must never write into sibling attempt dir"
        );
    }

    // 3. Relative paths strictly inside the attempt directory succeed!
    let ok_yaml = "appId: dev.deja.checkout\n---\n- takeScreenshot: \"nested/ok_shot\"\n";
    let mut ok_cfg = FlowExecutionConfig::new(ws.path().to_path_buf());
    ok_cfg.screenshot_dir_override = Some(attempt_dir.clone());
    let ok_out = FlowExecutor::new(ok_cfg)
        .execute_yaml(&driver, ok_yaml, &CancellationToken::new())
        .await;
    assert!(
        ok_out.passed,
        "confined screenshot inside attempt dir must succeed: {:#?}",
        ok_out.failed_step
    );
    assert!(attempt_dir.join("nested/ok_shot.png").exists());
}

fn deja98_field(frame: UiRect, extra: Option<UiNode>) -> UiHierarchy {
    let mut nodes = vec![node(0, None, "today.answer", "Answer", frame)];
    nodes.extend(extra);
    hierarchy_of(nodes)
}

fn deja98_taps(driver: &MockDriver) -> Vec<(f64, f64)> {
    driver
        .events()
        .into_iter()
        .filter_map(|e| match e {
            DriverEvent::Tap(x, y) => Some((x, y)),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn deja98_tap_waits_for_settle_and_taps_settled_frame() {
    // DEJA-98: right after `launchApp` the target can be found mid-transition. Maestro waits
    // for the screen to settle before tapping; tapping the first-seen frame let a text field
    // miss keyboard focus (Blankaday reveal). The tap must land on the settled frame.
    let ws = TempDir::new("deja98-settle");
    let moving = deja98_field(UiRect::new(0.0, 900.0, 390.0, 40.0), None);
    let settled = deja98_field(UiRect::new(0.0, 200.0, 390.0, 40.0), None);
    let yaml = "appId: dev.deja.checkout\n---\n- tapOn:\n    id: today.answer\n";

    let driver = MockDriver::full();
    driver.push_hierarchy(moving.clone());
    driver.set_screen(settled.clone());
    let out = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_yaml(&driver, yaml, &CancellationToken::new())
        .await;
    assert!(out.passed, "{:#?}", out.failed_step);
    assert_eq!(deja98_taps(&driver), vec![(195.0, 220.0)]);

    // With the settle turned off the same sequence taps the mid-transition frame, which is
    // what the fix changes.
    let driver = MockDriver::full();
    driver.push_hierarchy(moving);
    driver.set_screen(settled);
    let mut cfg = FlowExecutionConfig::new(ws.path().to_path_buf());
    cfg.tap_settle_timeout = Duration::ZERO;
    let out = FlowExecutor::new(cfg)
        .execute_yaml(&driver, yaml, &CancellationToken::new())
        .await;
    assert!(out.passed, "{:#?}", out.failed_step);
    assert_eq!(deja98_taps(&driver), vec![(195.0, 920.0)]);
}

#[tokio::test]
async fn deja98_tap_on_never_settling_screen_still_taps_within_bound() {
    // A screen that never settles (e.g. a running animation) must not fail or stall the tap:
    // after `tap_settle_timeout` it taps the last seen frame, as before the settle existed.
    let ws = TempDir::new("deja98-never-settles");
    let driver = MockDriver::full();
    for i in 0..400 {
        let ticker = node(
            1,
            None,
            "ticker",
            &format!("tick {i}"),
            UiRect::new(0.0, 0.0, 10.0, 10.0),
        );
        driver.push_hierarchy(deja98_field(
            UiRect::new(0.0, 200.0, 390.0, 40.0),
            Some(ticker),
        ));
    }
    let mut cfg = FlowExecutionConfig::new(ws.path().to_path_buf());
    cfg.tap_settle_timeout = Duration::from_millis(300);
    let started = Instant::now();
    let out = FlowExecutor::new(cfg)
        .execute_yaml(
            &driver,
            "appId: dev.deja.checkout\n---\n- tapOn:\n    id: today.answer\n",
            &CancellationToken::new(),
        )
        .await;
    assert!(out.passed, "{:#?}", out.failed_step);
    assert_eq!(deja98_taps(&driver), vec![(195.0, 220.0)]);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "settle must stay bounded: {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn deja98_tap_settle_failure_does_not_fail_the_tap() {
    // A failed observation during the settle only ends it early; the tap still runs.
    let ws = TempDir::new("deja98-settle-error");
    let driver = MockDriver::full();
    let screen = deja98_field(UiRect::new(0.0, 200.0, 390.0, 40.0), None);
    driver.push_hierarchy(screen.clone());
    driver.push_hierarchy_err("observation blip");
    driver.set_screen(screen);
    let out = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_yaml(
            &driver,
            "appId: dev.deja.checkout\n---\n- tapOn:\n    id: today.answer\n",
            &CancellationToken::new(),
        )
        .await;
    assert!(out.passed, "{:#?}", out.failed_step);
    assert_eq!(deja98_taps(&driver), vec![(195.0, 220.0)]);
}

fn deja98_web_button(hittable: bool) -> UiHierarchy {
    let mut btn = node(
        0,
        None,
        "pay_btn",
        "Pay now",
        UiRect::new(100.0, 200.0, 180.0, 48.0),
    );
    btn.source = "web".to_string();
    btn.hittable = hittable;
    hierarchy_of(vec![btn])
}

#[tokio::test]
async fn deja98_web_target_occluded_during_settle_is_not_tapped_at_stale_point() {
    // Codex R1 F1: a target hittable at lookup but covered by a modal while the screen settles
    // must not get the stale tap. It is looked up again: `optional` skips it, otherwise the
    // step fails as an occluded selector.
    let ws = TempDir::new("deja98-web-occluded");
    let caps = DriverCapabilities::with([
        DriverCapability::AccessibilityTree,
        DriverCapability::CompoundAct,
    ]);
    for (yaml, optional) in [
        (
            "appId: http://127.0.0.1:4174\n---\n- tapOn:\n    id: pay_btn\n    optional: true\n",
            true,
        ),
        (
            "appId: http://127.0.0.1:4174\n---\n- tapOn:\n    id: pay_btn\n",
            false,
        ),
    ] {
        let driver = MockDriver::with_caps("web", caps.clone());
        driver.push_hierarchy(deja98_web_button(true));
        driver.set_screen(deja98_web_button(false));
        let mut cfg = FlowExecutionConfig::new(ws.path().to_path_buf());
        cfg.default_step_timeout = Duration::from_millis(200);
        let out = FlowExecutor::new(cfg)
            .execute_yaml(&driver, yaml, &CancellationToken::new())
            .await;
        assert_eq!(out.passed, optional, "{:#?}", out.failed_step);
        assert!(
            deja98_taps(&driver).is_empty(),
            "no tap onto the covering modal"
        );
        if !optional {
            assert_eq!(
                out.failure.as_ref().map(|f| f.category),
                Some(FailureCategory::Selector)
            );
        }
    }
}

#[tokio::test]
async fn deja98_settle_skips_known_hash_for_selectors_that_can_match_disabled_nodes() {
    // Codex R1 F2: the settle must follow the selector wait's cache rules. A selector that can
    // match disabled nodes needs full captures, so no settle capture may send `knownHash`.
    let ws = TempDir::new("deja98-known-hash");
    let driver = MockDriver::full();
    let mut field = node(
        0,
        None,
        "today.answer",
        "Answer",
        UiRect::new(0.0, 200.0, 390.0, 40.0),
    );
    field.enabled = false;
    driver.set_screen(hierarchy_of(vec![field]));
    let out = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_yaml(
            &driver,
            "appId: dev.deja.checkout\n---\n- tapOn:\n    id: today.answer\n    enabled: false\n",
            &CancellationToken::new(),
        )
        .await;
    assert!(out.passed, "{:#?}", out.failed_step);
    let known: Vec<_> = driver
        .events()
        .into_iter()
        .filter_map(|e| match e {
            DriverEvent::Hierarchy { known_hash } => known_hash,
            _ => None,
        })
        .collect();
    assert!(known.is_empty(), "settle sent knownHash: {known:?}");
}

#[tokio::test]
async fn deja98_settle_waits_for_tap_point_not_only_hash() {
    // Codex R1 F3: `visible_frame` is not hashed, so a clipping animation can move the tap point
    // while the hash stays the same. The tap must wait until the point itself is stable.
    let ws = TempDir::new("deja98-visible-frame");
    let with_visible = |y: f64| {
        let mut n = node(
            0,
            None,
            "today.answer",
            "Answer",
            UiRect::new(0.0, 200.0, 390.0, 400.0),
        );
        n.visible_frame = Some(UiRect::new(0.0, y, 390.0, 40.0));
        hierarchy_of(vec![n])
    };
    let driver = MockDriver::full();
    driver.push_hierarchy(with_visible(500.0));
    driver.push_hierarchy(with_visible(400.0));
    driver.set_screen(with_visible(300.0));
    let out = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_yaml(
            &driver,
            "appId: dev.deja.checkout\n---\n- tapOn:\n    id: today.answer\n",
            &CancellationToken::new(),
        )
        .await;
    assert!(out.passed, "{:#?}", out.failed_step);
    assert_eq!(deja98_taps(&driver), vec![(195.0, 320.0)]);
}

#[tokio::test]
async fn deja98_settle_lets_an_in_flight_capture_finish_at_the_deadline() {
    // Codex R1 F4: dropping an in-flight iOS hierarchy request marks the runner dirty and
    // forces a recycle. A capture still running at the settle deadline must complete.
    let ws = TempDir::new("deja98-in-flight");
    let driver = MockDriver::full();
    let screen = deja98_field(UiRect::new(0.0, 200.0, 390.0, 40.0), None);
    driver.push_hierarchy(screen.clone());
    driver.set_screen(screen);
    {
        let mut st = driver.state.lock().unwrap();
        st.hierarchy_delays.push_back(Duration::ZERO);
        st.hierarchy_delays.push_back(Duration::from_millis(200));
    }
    let mut cfg = FlowExecutionConfig::new(ws.path().to_path_buf());
    cfg.tap_settle_timeout = Duration::from_millis(50);
    let out = FlowExecutor::new(cfg)
        .execute_yaml(
            &driver,
            "appId: dev.deja.checkout\n---\n- tapOn:\n    id: today.answer\n",
            &CancellationToken::new(),
        )
        .await;
    assert!(out.passed, "{:#?}", out.failed_step);
    let events = driver.events();
    let tap_at = events
        .iter()
        .position(|e| matches!(e, DriverEvent::Tap(..)))
        .expect("tap dispatched");
    let captures_before_tap = events[..tap_at]
        .iter()
        .filter(|e| matches!(e, DriverEvent::Hierarchy { .. }))
        .count();
    assert_eq!(
        captures_before_tap, 2,
        "the delayed settle capture completed: {events:?}"
    );
}

#[tokio::test]
async fn deja98_reacquired_target_settles_again_before_the_tap() {
    // Codex R2 F1: when the target briefly leaves the screen during the settle, the target found
    // again must settle too, within the same deadline, before it is tapped.
    let ws = TempDir::new("deja98-reacquire");
    let at = |y: f64| deja98_field(UiRect::new(0.0, y, 390.0, 40.0), None);
    let driver = MockDriver::full();
    driver.push_hierarchy(at(100.0)); // lookup
    driver.push_hierarchy(hierarchy_of(vec![node(
        0,
        None,
        "spinner",
        "Loading",
        UiRect::new(0.0, 0.0, 10.0, 10.0),
    )])); // settle: complete capture without the target
    driver.push_hierarchy(at(600.0)); // second lookup: target back, still moving
    driver.push_hierarchy(at(400.0));
    driver.set_screen(at(300.0));
    let out = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_yaml(
            &driver,
            "appId: dev.deja.checkout\n---\n- tapOn:\n    id: today.answer\n",
            &CancellationToken::new(),
        )
        .await;
    assert!(out.passed, "{:#?}", out.failed_step);
    assert_eq!(deja98_taps(&driver), vec![(195.0, 320.0)]);
}

#[tokio::test]
async fn deja98_hung_settle_capture_cannot_hold_the_tap() {
    // Codex R2 F2: a capture that hangs past the deadline (e.g. a Web CDP request) gets only the
    // short grace, then the tap is dispatched at the last seen position.
    let ws = TempDir::new("deja98-hung-capture");
    let driver = MockDriver::full();
    let screen = deja98_field(UiRect::new(0.0, 200.0, 390.0, 40.0), None);
    driver.push_hierarchy(screen.clone());
    driver.set_screen(screen);
    {
        let mut st = driver.state.lock().unwrap();
        st.hierarchy_delays.push_back(Duration::ZERO);
        st.hierarchy_delays.push_back(Duration::from_secs(30));
    }
    let mut cfg = FlowExecutionConfig::new(ws.path().to_path_buf());
    cfg.tap_settle_timeout = Duration::from_millis(50);
    let started = Instant::now();
    let out = FlowExecutor::new(cfg)
        .execute_yaml(
            &driver,
            "appId: dev.deja.checkout\n---\n- tapOn:\n    id: today.answer\n",
            &CancellationToken::new(),
        )
        .await;
    assert!(out.passed, "{:#?}", out.failed_step);
    assert_eq!(deja98_taps(&driver), vec![(195.0, 220.0)]);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "hung capture held the tap: {:?}",
        started.elapsed()
    );
}

/// Taps a target whose first settle capture outlasts the 2 s grace, and returns the taps and how many
/// captures completed before the first one.
async fn deja101_tap_with_slow_capture(driver: &MockDriver) -> (Vec<(f64, f64)>, usize) {
    let ws = TempDir::new("deja101");
    {
        let mut st = driver.state.lock().unwrap();
        st.hierarchy_delays.push_back(Duration::ZERO);
        st.hierarchy_delays.push_back(Duration::from_millis(2_400));
    }
    let mut cfg = FlowExecutionConfig::new(ws.path().to_path_buf());
    cfg.tap_settle_timeout = Duration::from_millis(50);
    let out = FlowExecutor::new(cfg)
        .execute_yaml(
            driver,
            "appId: dev.deja.checkout\n---\n- tapOn:\n    id: today.answer\n",
            &CancellationToken::new(),
        )
        .await;
    assert!(out.passed, "{:#?}", out.failed_step);
    let captures = driver
        .events()
        .iter()
        .take_while(|e| !matches!(e, DriverEvent::Tap(..)))
        .filter(|e| matches!(e, DriverEvent::Hierarchy { .. }))
        .count();
    (deja98_taps(driver), captures)
}

#[tokio::test]
async fn deja101_only_a_droppable_capture_is_dropped_after_the_grace() {
    let at = |y: f64| deja98_field(UiRect::new(0.0, y, 390.0, 40.0), None);
    for (can_drop, tap, captures) in [(true, (195.0, 220.0), 1), (false, (195.0, 620.0), 2)] {
        let mut driver = MockDriver::full();
        driver.can_drop_captures = can_drop;
        driver.push_hierarchy(at(200.0)); // lookup
        driver.set_screen(at(600.0)); // the slow capture sees where the target moved
        assert_eq!(
            deja101_tap_with_slow_capture(&driver).await,
            (vec![tap], captures),
            "can_drop: {can_drop}"
        );
    }
}

#[tokio::test]
async fn deja101_a_late_capture_without_the_target_looks_it_up_again() {
    let at = |y: f64| deja98_field(UiRect::new(0.0, y, 390.0, 40.0), None);
    let spinner = node(
        0,
        None,
        "spinner",
        "Loading",
        UiRect::new(0.0, 0.0, 10.0, 10.0),
    );
    let complete = hierarchy_of(vec![spinner]);
    let mut truncated = complete.clone();
    truncated.truncated = true;
    // Without the target, and as failed as after the request timeout of the driver.
    for late in [Ok(complete), Ok(truncated), Err("request timed out")] {
        let mut driver = MockDriver::full();
        driver.can_drop_captures = false;
        driver.push_hierarchy(at(200.0));
        match late {
            Ok(screen) => driver.push_hierarchy(screen),
            Err(message) => driver.push_hierarchy_err(message),
        }
        driver.set_screen(at(600.0));
        assert_eq!(
            deja101_tap_with_slow_capture(&driver).await,
            (vec![(195.0, 620.0)], 3)
        );
    }
}

#[tokio::test]
async fn deja98_settle_compares_the_dispatched_relative_point() {
    // Codex R2 F3: with an explicit relative `point`, the tap lands inside the full frame, so an
    // animated clip (`visible_frame`) must not keep the settle waiting.
    let ws = TempDir::new("deja98-relative-point");
    let driver = MockDriver::full();
    for i in 0..200 {
        let mut n = node(
            0,
            None,
            "today.answer",
            "Answer",
            UiRect::new(0.0, 200.0, 400.0, 100.0),
        );
        n.visible_frame = Some(UiRect::new(0.0, 200.0, 400.0, 10.0 + f64::from(i % 50)));
        driver.push_hierarchy(hierarchy_of(vec![n]));
    }
    let started = Instant::now();
    let out = FlowExecutor::new(FlowExecutionConfig::new(ws.path().to_path_buf()))
        .execute_yaml(
            &driver,
            "appId: dev.deja.checkout\n---\n- tapOn:\n    id: today.answer\n    point: \"50%,50%\"\n",
            &CancellationToken::new(),
        )
        .await;
    assert!(out.passed, "{:#?}", out.failed_step);
    assert_eq!(deja98_taps(&driver), vec![(200.0, 250.0)]);
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "settle waited on the clip: {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn deja98_late_target_keeps_its_full_settle() {
    // Codex R3 F1: the settle budget starts at the first match, so a target that appears late in
    // the lookup still settles instead of being tapped on its first, still-moving frame.
    let ws = TempDir::new("deja98-late-settle");
    let at = |y: f64| deja98_field(UiRect::new(0.0, y, 390.0, 40.0), None);
    let empty = hierarchy_of(vec![node(
        0,
        None,
        "screen.today",
        "Today",
        UiRect::new(0.0, 0.0, 390.0, 700.0),
    )]);
    let driver = MockDriver::full();
    for _ in 0..6 {
        driver.push_hierarchy(empty.clone());
    }
    driver.push_hierarchy(at(600.0));
    driver.push_hierarchy(at(400.0));
    driver.set_screen(at(300.0));
    {
        let mut st = driver.state.lock().unwrap();
        for _ in 0..6 {
            st.hierarchy_delays.push_back(Duration::from_millis(60));
        }
    }
    let mut cfg = FlowExecutionConfig::new(ws.path().to_path_buf());
    cfg.tap_settle_timeout = Duration::from_millis(300);
    let out = FlowExecutor::new(cfg)
        .execute_yaml(
            &driver,
            "appId: dev.deja.checkout\n---\n- tapOn:\n    id: today.answer\n",
            &CancellationToken::new(),
        )
        .await;
    assert!(out.passed, "{:#?}", out.failed_step);
    assert_eq!(deja98_taps(&driver), vec![(195.0, 320.0)]);
}

/// Writes `files` to a workspace, runs `root.yaml` from disk and from a closure snapshot, checks
/// that both agree on the failing step's source, and returns the outcome.
async fn deja100_run(
    files: &[(&str, &str)],
    driver: &MockDriver,
) -> deja_flow::FlowExecutionOutcome {
    let ws = TempDir::new("deja100");
    for (path, text) in files {
        let path = ws.path().join(path);
        fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
        fs::write(path, text).expect("flow");
    }
    let mut config = FlowExecutionConfig::new(ws.path().to_path_buf());
    config.default_step_timeout = Duration::ZERO;
    let root = ws.path().join("root.yaml");
    let cancel = CancellationToken::new();
    let from_disk = FlowExecutor::new(config.clone())
        .execute_file(driver, &root, &cancel)
        .await;
    let closure = collect_flow_closure(
        &fs::canonicalize(ws.path()).expect("workspace"),
        &fs::canonicalize(&root).expect("root"),
    )
    .expect("closure");
    let from_snapshot = FlowExecutor::new(config.with_closure_snapshot(&closure))
        .execute_file(driver, &root, &cancel)
        .await;
    assert_eq!(
        from_disk.failed_step.as_ref().map(|f| &f.source),
        from_snapshot.failed_step.as_ref().map(|f| &f.source),
    );
    from_disk
}

fn deja100_source(out: &deja_flow::FlowExecutionOutcome) -> (Option<&str>, Option<u32>) {
    let source = out
        .failed_step
        .as_ref()
        .expect("failed step")
        .source
        .as_ref()
        .expect("source");
    (source.flow_file.as_deref(), source.flow_line)
}

#[tokio::test]
async fn deja100_innermost_failing_step_owns_the_source() {
    let driver = MockDriver::full();
    let missing = "- assertVisible: Missing\n";
    let child_ok = "appId: dev.deja.checkout\n---\n- back\n";
    let child_fails = format!("appId: dev.deja.checkout\n---\n- back\n\n{missing}");
    let cases: Vec<(String, String, (&str, u32))> = vec![
        // Parent step after a passing subflow: the child was popped.
        (
            format!("appId: dev.deja.checkout\n---\n- runFlow: sub/child.yaml\n{missing}"),
            child_ok.to_string(),
            ("root.yaml", 4),
        ),
        // Child step.
        (
            "appId: dev.deja.checkout\n---\n- runFlow: sub/child.yaml\n".to_string(),
            child_fails.clone(),
            ("sub/child.yaml", 5),
        ),
        // Child step reached through retry.
        (
            "appId: dev.deja.checkout\n---\n- retry:\n    maxRetries: 1\n    file: sub/child.yaml\n"
                .to_string(),
            child_fails,
            ("sub/child.yaml", 5),
        ),
        // Inline blocks.
        (
            "appId: dev.deja.checkout\n---\n- repeat:\n    times: 1\n    commands:\n      - runFlow:\n          commands:\n            - back\n            - assertVisible: Missing\n"
                .to_string(),
            child_ok.to_string(),
            ("root.yaml", 9),
        ),
        // Hooks.
        (
            "appId: dev.deja.checkout\nonFlowStart:\n  - assertVisible: Missing\n---\n- back\n"
                .to_string(),
            child_ok.to_string(),
            ("root.yaml", 3),
        ),
        (
            "appId: dev.deja.checkout\nonFlowComplete:\n  - back\n  - assertVisible: Missing\n---\n- back\n"
                .to_string(),
            child_ok.to_string(),
            ("root.yaml", 4),
        ),
        // A subflow that cannot be parsed is blamed on the step that references it.
        (
            "appId: dev.deja.checkout\n---\n- back\n- runFlow: sub/child.yaml\n".to_string(),
            "appId: dev.deja.checkout\n---\n- noSuchCommand: 1\n".to_string(),
            ("root.yaml", 4),
        ),
    ];
    for (root, child, (file, line)) in &cases {
        let out = deja100_run(&[("root.yaml", root), ("sub/child.yaml", child)], &driver).await;
        assert!(!out.passed);
        assert_eq!(deja100_source(&out), (Some(*file), Some(*line)), "{root}");
    }
}

#[tokio::test]
async fn deja100_string_flows_have_a_line_but_no_file_and_early_errors_have_neither() {
    let ws = TempDir::new("deja100-string");
    let mut config = FlowExecutionConfig::new(ws.path().to_path_buf());
    config.default_step_timeout = Duration::ZERO;
    let executor = FlowExecutor::new(config);
    let driver = MockDriver::full();
    let cancel = CancellationToken::new();
    let out = executor
        .execute_yaml(
            &driver,
            "appId: dev.deja.checkout\n---\n- back\n- assertVisible: Missing\n",
            &cancel,
        )
        .await;
    assert_eq!(deja100_source(&out), (None, Some(4)));

    let out = executor.execute_yaml(&driver, "- nope: 1\n", &cancel).await;
    assert_eq!(out.failed_step.expect("failed step").source, None);
}

#[tokio::test]
async fn deja100_flow_file_is_redacted() {
    let ws = TempDir::new("deja100-secret");
    fs::write(
        ws.path().join("hunter2-secret.yaml"),
        "appId: dev.deja.checkout\n---\n- assertVisible: Missing\n",
    )
    .expect("flow");
    let mut config = FlowExecutionConfig::new(ws.path().to_path_buf());
    config.default_step_timeout = Duration::ZERO;
    config.redactor = create_redactor(
        &ws.path().to_string_lossy(),
        None,
        &["hunter2-secret".to_string()],
    );
    let out = FlowExecutor::new(config)
        .execute_file(
            &MockDriver::full(),
            Path::new("hunter2-secret.yaml"),
            &CancellationToken::new(),
        )
        .await;
    assert_eq!(
        deja100_source(&out),
        (Some("<redacted-fixture-value>.yaml"), Some(3))
    );
    assert!(
        !serde_json::to_string(&out)
            .expect("json")
            .contains("hunter2")
    );
}

#[tokio::test]
async fn deja99_no_keyboard_focus_is_unknown_unless_the_app_crashed() {
    let flow = [(
        "root.yaml",
        "appId: dev.deja.checkout\n---\n- inputText: hi\n",
    )];
    let driver = MockDriver::full();
    driver.state.lock().unwrap().no_keyboard_focus = true;

    let out = deja100_run(&flow, &driver).await;
    let step = out.failed_step.as_ref().expect("failed step");
    assert_eq!(step.kind, StepFailureKind::NoKeyboardFocus);
    assert_eq!(step.message, "no keyboard focus: no focused text field");
    let failure = out.failure.expect("failure");
    assert_eq!(failure.category, FailureCategory::Unknown);
    assert!(!failure.repair_eligible);
    assert!(out.crash_probe_completed, "the crash probe must still run");

    driver.state.lock().unwrap().crash_signal = Some(DriverCrashSignal {
        source: CrashSignalSource::CrashReport,
        report_file: Some("app.ips".to_string()),
        process: None,
        detail: None,
    });
    let out = deja100_run(&flow, &driver).await;
    let failure = out.failure.expect("failure");
    assert_eq!(failure.category, FailureCategory::AppCrash);
    assert!(!failure.repair_eligible);
}

#[tokio::test]
async fn deja83_missed_waits_and_scrolls_list_similar_ids_first() {
    let mut nodes: Vec<UiNode> = (0..56)
        .map(|i| {
            let frame = UiRect::new(0.0, 10.0 * i as f64, 390.0, 10.0);
            node(i, None, &format!("post.{i}"), &format!("Post {i}"), frame)
        })
        .collect();
    for (i, name) in ["home", "search", "inbox", "profile"].iter().enumerate() {
        let frame = UiRect::new(90.0 * i as f64, 800.0, 90.0, 40.0);
        nodes.push(node(56 + i, None, &format!("tab.{name}"), "", frame));
    }
    let driver = MockDriver::full();
    driver.set_screen(hierarchy_of(nodes));
    for step in [
        "- assertVisible:\n    id: tab.feed\n",
        "- scrollUntilVisible:\n    element:\n      id: tab.feed\n    timeout: 3000\n",
    ] {
        let root = format!("appId: dev.deja.checkout\n---\n{step}");
        let out = deja100_run(&[("root.yaml", &root)], &driver).await;
        let context = out
            .failed_step
            .expect("failed step")
            .visible_context
            .expect("visible context");
        assert_eq!(
            context.items()[..4],
            ["tab.home", "tab.search", "tab.inbox", "tab.profile"],
            "{step}"
        );
    }
}

#[test]
fn junit_redaction_hides_a_url_password_when_a_fixture_value_covers_the_scheme() {
    let redactor = create_redactor(
        "/tmp/ws",
        None,
        &["blue-sample", "sample postgres"].map(String::from),
    );
    let provider = provider_key_redactor(std::iter::empty::<(&str, &str)>());
    let xml = "<testsuite><testcase name=\"a\"><failure message=\"blue-sample postgres://user:supersecretpw@db.example.com\"/></testcase></testsuite>";
    let redacted = redact_junit_with_redactors(xml, &redactor, &provider);
    assert!(redacted.contains("@db.example.com"), "{redacted}");
    for secret in ["supersecretpw", "blue-", "postgres"] {
        assert!(!redacted.contains(secret), "{redacted}");
    }
}

#[tokio::test]
async fn deja113_take_screenshot_appends_png_before_every_check() {
    async fn shoot(ws: &TempDir, path: &str, no_clobber: bool) -> deja_flow::FlowExecutionOutcome {
        let driver = MockDriver::full();
        driver.set_screen(hierarchy_of(vec![]));
        let mut cfg = FlowExecutionConfig::new(ws.path().to_path_buf());
        cfg.screenshot_no_clobber = no_clobber;
        let yaml = format!("appId: dev.deja.checkout\n---\n- takeScreenshot: \"{path}\"\n");
        FlowExecutor::new(cfg)
            .execute_yaml(&driver, &yaml, &CancellationToken::new())
            .await
    }

    let ws = TempDir::new("deja113-png");
    let root = std::fs::canonicalize(ws.path()).unwrap();
    for (path, file) in [
        ("01-home", "01-home.png"),
        ("02-home.png", "02-home.png"),
        ("03-home.PNG", "03-home.PNG"),
        ("screens/01-home", "screens/01-home.png"),
        // A dot in the name is no extension.
        ("v1.2-home", "v1.2-home.png"),
        ("photo.jpg", "photo.jpg.png"),
        (
            "\u{e9}cran-\u{65e5}\u{672c}",
            "\u{e9}cran-\u{65e5}\u{672c}.png",
        ),
    ] {
        let out = shoot(&ws, path, false).await;
        assert!(out.passed, "{path}: {:#?}", out.failed_step);
        assert_eq!(out.screenshots, [root.join(file)], "{path}");
        assert!(root.join(file).is_file(), "{path}");
        let yaml = format!("appId: a.b\n---\n- takeScreenshot: \"{path}\"\n");
        let label = deja_flow::parse_flow(&yaml).unwrap().steps[0].display_label();
        assert_eq!(label, format!("Take screenshot \"{file}\""));
    }

    // The existing file is the one with the suffix, not the one the flow names.
    std::fs::write(root.join("taken.png"), "keep").unwrap();
    std::fs::write(root.join("free"), "keep").unwrap();
    assert!(!shoot(&ws, "taken", true).await.passed);
    assert_eq!(std::fs::read(root.join("taken.png")).unwrap(), b"keep");
    assert!(shoot(&ws, "free", true).await.passed);
    assert_eq!(std::fs::read(root.join("free")).unwrap(), b"keep");

    let outside = TempDir::new("deja113-outside");
    let absolute = outside.path().join("abs").display().to_string();
    for path in ["../escape", "a/../../escape", absolute.as_str()] {
        let out = shoot(&ws, path, false).await;
        assert!(!out.passed, "{path}");
        assert!(out.screenshots.is_empty(), "{path}");
    }
    assert!(!root.parent().unwrap().join("escape.png").exists());

    #[cfg(unix)]
    {
        let target = outside.path().join("target.png");
        std::fs::write(&target, "keep").unwrap();
        std::os::unix::fs::symlink(&target, root.join("link.png")).unwrap();
        std::os::unix::fs::symlink(outside.path(), root.join("dir")).unwrap();
        for path in ["link", "link.png", "dir/shot"] {
            assert!(!shoot(&ws, path, false).await.passed, "{path}");
        }
        assert_eq!(std::fs::read(&target).unwrap(), b"keep");
        assert!(!outside.path().join("shot.png").exists());
    }
    assert!(!outside.path().join("abs.png").exists());
}

// ---------------------------------------------------------------------------------------------
// Passive UI graph recording

fn graph_screen(title: &str, buttons: &[(&str, &str)]) -> UiHierarchy {
    let frame = |row: usize| UiRect::new(20.0, 80.0 * (row + 1) as f64, 200.0, 40.0);
    let mut heading = node(0, None, "", title, frame(0));
    heading.element_type = "Heading".to_string();
    let mut nodes = vec![heading];
    for (index, (id, label)) in buttons.iter().enumerate() {
        nodes.push(node(index + 1, None, id, label, frame(index + 1)));
    }
    hierarchy_of(nodes)
}

fn observed_run_config(ws: &TempDir) -> (FlowExecutionConfig, deja_flow::StepObservationLog) {
    let log = deja_flow::StepObservationLog::default();
    let mut config = FlowExecutionConfig::new(ws.path().to_path_buf());
    config.default_step_timeout = Duration::from_millis(60);
    config.step_observations = Some(log.clone());
    (config, log)
}

fn to_graph(steps: &[deja_flow::StepObservation]) -> deja_flow::GraphObservations {
    let build = "a".repeat(64);
    deja_flow::graph_observations(
        steps,
        deja_flow::ObservationContext {
            platform: "ios",
            build_fingerprint: &build,
            at: "2026-12-01T00:00:00Z",
        },
        &|text| text.replace("hunter2", "<redacted>"),
    )
}

const OBSERVED_FLOW: &str = "appId: dev.deja.checkout\n---\n- launchApp\n- assertVisible: Welcome\n\
    - tapOn: Settings\n- assertVisible: Preferences\n- tapOn:\n    id: missing\n";

fn observed_driver() -> MockDriver {
    let driver = MockDriver::full();
    driver.set_screen(graph_screen(
        "Welcome",
        &[("settings_btn", "Settings"), ("", "Account hunter2")],
    ));
    driver.push_tap_screen(graph_screen("Preferences", &[("", "Dark mode")]));
    driver
}

#[tokio::test]
async fn records_the_screens_around_each_action() {
    let ws = TempDir::new("observe");
    let (config, log) = observed_run_config(&ws);
    let outcome = FlowExecutor::new(config)
        .execute_yaml(&observed_driver(), OBSERVED_FLOW, &CancellationToken::new())
        .await;
    assert!(!outcome.passed);

    let graph = to_graph(&log.take());
    let titles: Vec<&str> = graph.screens.iter().map(|s| s.title.as_str()).collect();
    assert_eq!(titles, ["Welcome", "Preferences"], "one entry per visit");
    assert_eq!(graph.screens[0].elements[2].label, "Account <redacted>");

    let (welcome, preferences) = (
        &graph.screens[0].screen_fingerprint,
        &graph.screens[1].screen_fingerprint,
    );
    let edges: Vec<_> = graph
        .edges
        .iter()
        .map(|seen| {
            let e = &seen.edge;
            (
                e.action_kind.as_str(),
                &e.from_screen,
                &e.to_screen,
                e.selector.as_str(),
                seen.succeeded,
            )
        })
        .collect();
    let launch = deja_core::LAUNCH_SCREEN.to_string();
    assert_eq!(
        edges,
        [
            ("launch", &launch, welcome, "", true),
            // The flow says `Settings`; the edge names the element that this found.
            ("tap", welcome, preferences, "id=settings_btn", true),
            ("tap", preferences, preferences, "id=missing", false),
        ]
    );
    assert!(log.take().is_empty());
}

#[tokio::test]
async fn a_flow_that_only_looks_records_its_screen() {
    let flow =
        "appId: dev.deja.checkout\n---\n- assertVisible: Welcome\n- assertVisible: Settings\n";
    let mut runs = Vec::new();
    for record in [true, false] {
        let ws = TempDir::new("observe-look");
        let (mut config, log) = observed_run_config(&ws);
        if !record {
            config.step_observations = None;
        }
        let driver = observed_driver();
        let outcome = FlowExecutor::new(config)
            .execute_yaml(&driver, flow, &CancellationToken::new())
            .await;
        assert!(outcome.passed, "{:?}", outcome.failed_step);
        runs.push(driver.events());
        if record {
            let graph = to_graph(&log.take());
            let titles: Vec<&str> = graph.screens.iter().map(|s| s.title.as_str()).collect();
            assert_eq!(titles, ["Welcome"]);
            assert_eq!(graph.screens[0].app_id, "dev.deja.checkout");
            assert!(graph.edges.is_empty());
        }
    }
    assert_eq!(runs[0], runs[1], "without extra driver calls");
}

#[tokio::test]
async fn an_ignored_failure_is_recorded_as_a_failure() {
    let ws = TempDir::new("observe-optional");
    let (config, log) = observed_run_config(&ws);
    let flow = "appId: dev.deja.checkout\n---\n- launchApp\n- assertVisible: Welcome\n\
        - scrollUntilVisible:\n    element: Nowhere\n    timeout: 50\n    optional: true\n";
    let outcome = FlowExecutor::new(config)
        .execute_yaml(&observed_driver(), flow, &CancellationToken::new())
        .await;
    assert!(outcome.passed, "{:?}", outcome.failed_step);
    let graph = to_graph(&log.take());
    let last = graph.edges.last().unwrap();
    assert!(!last.succeeded, "{last:?}");
    assert_eq!(last.edge.action_kind.as_str(), "scroll");
    // Tells it apart from a plain `scroll`, which leaves the selector empty.
    assert!(last.edge.selector.starts_with("gesture="), "{last:?}");
}

#[tokio::test]
async fn recording_adds_no_driver_calls() {
    // The flow without its failing last step, whose number of polls depends on time.
    let flow = OBSERVED_FLOW.split("- tapOn:\n").next().unwrap();
    let mut runs = Vec::new();
    for record in [false, true] {
        let ws = TempDir::new("observe-calls");
        let (mut config, log) = observed_run_config(&ws);
        if !record {
            config.step_observations = None;
        }
        let driver = observed_driver();
        let outcome = FlowExecutor::new(config)
            .execute_yaml(&driver, flow, &CancellationToken::new())
            .await;
        assert!(outcome.passed, "{:?}", outcome.failed_step);
        assert_eq!(log.take().len(), if record { 2 } else { 0 });
        runs.push(driver.events());
    }
    assert_eq!(runs[0], runs[1]);
}

#[tokio::test]
async fn an_unseen_result_is_not_guessed() {
    let ws = TempDir::new("observe-unseen");
    let (config, log) = observed_run_config(&ws);
    let driver = observed_driver();
    // Nothing looks at the screen between the tap and the text, or after the text.
    let flow =
        "appId: dev.deja.checkout\n---\n- launchApp\n- tapOn: Settings\n- inputText: hunter2\n";
    let outcome = FlowExecutor::new(config)
        .execute_yaml(&driver, flow, &CancellationToken::new())
        .await;
    assert!(outcome.passed);
    let graph = to_graph(&log.take());
    assert_eq!(graph.screens.len(), 1);
    assert_eq!(graph.edges.len(), 1, "only the launch: {:?}", graph.edges);
}

#[test]
fn a_screen_is_its_structure_without_keyboard_chrome_or_typed_text() {
    let redact = |text: &str| text.to_string();
    let plain = graph_screen("Log in", &[("email", "Email"), ("go", "Continue")]);
    let base = deja_flow::observe_screen(&plain, &redact);
    assert_eq!(base.title, "Log in");
    assert_eq!(base.elements[1].bounds_bucket, [1, 4, 10, 1]);

    let mut busy = plain.clone();
    busy.nodes[1].value = Some("user@example.com".to_string());
    busy.nodes[1].frame.y += 3.0;
    busy.nodes[1].has_focus = true;
    let mut extra = |index, parent, kind: &str, label: &str| {
        let mut n = node(index, parent, "", label, UiRect::new(0.0, 0.0, 10.0, 10.0));
        n.element_type = kind.to_string();
        busy.nodes.push(n);
    };
    extra(10, None, "Keyboard", "");
    extra(11, Some(10), "Button", "Return");
    extra(12, None, "StatusBar", "");
    extra(13, Some(12), "StaticText", "10:42");
    let busy = deja_flow::observe_screen(&busy, &redact);
    assert_eq!(base.fingerprint, busy.fingerprint);
    assert!(!format!("{busy:?}").contains("user@example.com"));

    // Without a heading, the topmost text tells screens apart.
    let bare = |text: &str| {
        let mut n = node(0, None, "", text, UiRect::new(0.0, 0.0, 10.0, 10.0));
        n.element_type = "StaticText".to_string();
        deja_flow::observe_screen(&hierarchy_of(vec![n]), &redact)
    };
    assert_ne!(bare("Order placed").fingerprint, bare("Failed").fingerprint);
}

#[test]
fn text_typed_into_a_field_is_neither_observed_nor_a_new_screen() {
    use deja_core::GraphActionKind;
    const TYPED: &str = "my-private-typed-text";
    let redact = |text: &str| text.to_string();
    let frame = UiRect::new(20.0, 200.0, 200.0, 40.0);
    for (kind, id, hint) in [
        ("EditText", "", Some("Street")),
        ("EditText", "street", None),
        ("android.widget.EditText", "", None),
        ("TextInputEditText", "street", Some("Street")),
        ("AutoCompleteTextView", "", Some("Street")),
        ("TextField", "street", Some("Street")),
        ("SecureTextField", "", Some("Street")),
        ("SearchField", "", Some("Street")),
        ("TextArea", "", Some("Street")),
        ("XCUIElementTypeTextField", "", Some("Street")),
    ] {
        // No heading, so the topmost text names the screen.
        let mut empty = graph_screen("", &[(id, ""), ("go", "Continue")]);
        empty.nodes.remove(0);
        let field = empty.nodes[0].index;
        empty.nodes[0].element_type = kind.to_string();
        empty.nodes[0].placeholder_value = hint.map(str::to_string);
        // Android reports the hint as text, or else the description.
        empty.nodes[0].label = hint.unwrap_or("Where you live").to_string();

        let mut filled = empty.clone();
        filled.nodes[0].label = TYPED.to_string();
        filled.nodes[0].title = "Where you live".to_string();
        filled.nodes[0].value = Some(TYPED.to_string());
        filled.nodes[0].has_focus = true;
        for (index, kind, id, label) in [
            (20, "StaticText", "", TYPED),
            (21, "StaticText", "line", TYPED),
            (22, "Button", "", "Clear text"),
            (23, "Link", "", TYPED),
        ] {
            let mut inside = node(index, Some(field), id, label, frame);
            inside.element_type = kind.to_string();
            filled.nodes.push(inside);
        }

        let before = deja_flow::observe_screen(&empty, &redact);
        let after = deja_flow::observe_screen(&filled, &redact);
        assert_eq!(before, after, "{kind}");
        assert_eq!(after.elements[0].label, hint.unwrap_or_default());
        let controls: Vec<_> = deja_flow::live_controls(&filled, &redact)
            .into_iter()
            .map(|(element, _)| element)
            .collect();
        assert!(!format!("{controls:?}").contains(TYPED), "{kind}");
        assert_eq!(deja_flow::find_text(&filled, TYPED, &redact), None);
        assert!(deja_flow::static_texts(&filled, &redact).is_empty());

        // Neither do the actions on the field, or on something in it.
        let (empty, filled) = (Arc::new(empty), Arc::new(filled));
        let step = |action_kind, before: &Arc<UiHierarchy>, target| deja_flow::StepObservation {
            app_id: "dev.deja.checkout".to_string(),
            before: Some(Arc::clone(before)),
            action_kind: Some(action_kind),
            gesture: None,
            selector: None,
            target,
            after: Some(Arc::clone(&filled)),
            succeeded: true,
            duration_ms: 1,
        };
        let steps = [
            step(GraphActionKind::Input, &empty, Some(empty.nodes[0].clone())),
            step(GraphActionKind::Input, &filled, None),
            step(GraphActionKind::Tap, &filled, Some(filled.nodes[2].clone())),
            step(GraphActionKind::Tap, &filled, Some(filled.nodes[5].clone())),
        ];
        let graph = to_graph(&steps);
        assert_eq!(graph.screens.len(), 1, "{kind}");
        assert_eq!(graph.edges.len(), 4);
        assert!(!format!("{graph:?}").contains(TYPED), "{kind}: {graph:#?}");
        let key = &before.elements[0].element_key;
        assert!(graph.edges.iter().all(|seen| seen.edge.selector == *key));
    }
}

#[test]
fn text_that_an_ancestor_copies_from_a_field_is_not_observed() {
    const TYPED: &str = "my-private-typed-text";
    let redact = |text: &str| text.to_string();
    let frame = UiRect::new(20.0, 10.0, 200.0, 40.0);
    for around in ["StaticText", "Heading", "Dialog", "Group", "Cell", "Button"] {
        for field in ["TextField", "TextArea", "EditText"] {
            for id in ["", "note"] {
                // The field is not a direct child, and out of view, so only its ancestors show.
                let screen = |typed: &str| {
                    let mut nodes = Vec::new();
                    let mut add = |parent, kind: &str, id: &str, label: &str| {
                        let mut n = node(nodes.len(), parent, id, label, frame);
                        n.element_type = kind.to_string();
                        nodes.push(n);
                    };
                    let copied = format!("Note: {typed}");
                    add(None, "Application", "", &copied);
                    add(Some(0), around, id, &copied);
                    add(Some(1), "StaticText", "", &copied);
                    add(Some(2), field, "", typed);
                    add(Some(0), "StaticText", "", "Your notes");
                    nodes[1].title = copied;
                    nodes[3].placeholder_value = Some("Write here".to_string());
                    nodes[3].is_on_screen = false;
                    hierarchy_of(nodes)
                };
                let (empty, filled) = (screen(""), screen(TYPED));
                let before = deja_flow::observe_screen(&empty, &redact);
                let after = deja_flow::observe_screen(&filled, &redact);
                assert_eq!(before, after, "{around} around {field}");
                assert!(!after.title.contains("Note:"), "{after:?}");
                let around_node = &filled.nodes[1];
                assert_eq!(deja_flow::element_text(&filled, around_node), "");
                assert_eq!(deja_flow::find_text(&filled, "Note: ", &redact), None);
                assert_eq!(deja_flow::static_texts(&filled, &redact), ["Your notes"]);
                let controls = deja_flow::live_controls(&filled, &redact);
                assert!(controls.iter().all(|(element, _)| element.label.is_empty()));
            }
        }
    }

    // A parent loop in a malformed tree ends.
    let mut looped = graph_screen("Loop", &[("a", "A"), ("b", "B")]);
    looped.nodes[1].parent_index = Some(2);
    looped.nodes[2].parent_index = Some(1);
    looped.nodes[2].element_type = "TextField".to_string();
    let _ = deja_flow::observe_screen(&looped, &redact);
}

#[test]
fn elements_that_share_an_id_have_different_keys() {
    let rows = graph_screen("List", &[("row", "Privacy"), ("row", "About")]);
    let screen = deja_flow::observe_screen(&rows, &|text| text.to_string());
    let keys: Vec<&str> = screen
        .elements
        .iter()
        .map(|el| el.element_key.as_str())
        .collect();
    assert_eq!(
        keys,
        ["text=list", "id=row&text=privacy", "id=row&text=about"]
    );
}

#[tokio::test]
async fn long_presses_and_double_taps_are_recorded_as_what_they_are() {
    let ws = TempDir::new("observe-gestures");
    let (config, log) = observed_run_config(&ws);
    let flow = "appId: dev.deja.checkout\n---\n- launchApp\n- longPressOn: Settings\n\
        - assertVisible: Welcome\n- doubleTapOn: Settings\n- assertVisible: Welcome\n";
    let outcome = FlowExecutor::new(config)
        .execute_yaml(&observed_driver(), flow, &CancellationToken::new())
        .await;
    assert!(outcome.passed, "{:?}", outcome.failed_step);
    let graph = to_graph(&log.take());
    let actions: Vec<(&str, &str)> = graph
        .edges
        .iter()
        .map(|seen| (seen.edge.action_kind.as_str(), seen.edge.selector.as_str()))
        .collect();
    assert_eq!(
        actions,
        [
            ("launch", ""),
            ("longPress", "id=settings_btn"),
            ("doubleTap", "id=settings_btn"),
        ]
    );
}

#[test]
fn secrets_with_whitespace_are_redacted_before_it_is_collapsed() {
    let secrets = ["open  sesame\tnow".to_string(), "two words".to_string()];
    let redactor = deja_core::create_redactor("/work/app", None, &secrets);
    let redact = |text: &str| redactor.redact(text);
    let mut screen = graph_screen(
        "Code open  sesame\tnow",
        &[
            ("open  sesame\tnow", "Use open  sesame\tnow"),
            ("", "two\n words"),
        ],
    );
    let mut text = node(
        9,
        None,
        "",
        "It is open  sesame\tnow",
        screen.nodes[0].frame,
    );
    text.element_type = "StaticText".to_string();
    screen.nodes.push(text);
    let seen = format!(
        "{:?} {:?}",
        deja_flow::observe_screen(&screen, &redact),
        deja_flow::static_texts(&screen, &redact)
    );
    for leak in ["sesame", "two words"] {
        assert!(!seen.contains(leak), "{leak} in {seen}");
    }
    assert!(seen.contains("Use <redacted"), "{seen}");
    // Nor does shortening leave the start of a secret behind.
    let long = format!("{} open  sesame\tnow", "x".repeat(110));
    assert!(!deja_flow::redacted_line(&long, 120, &redact).contains("open"));
}

#[test]
fn controls_with_the_same_key_get_handles_of_their_own() {
    let redact = |text: &str| text.to_string();
    let rows = graph_screen(
        "Orders",
        &[
            ("", "Order 1234"),
            ("", "Order 5678"),
            ("", "Order 5678"),
            ("", "Help"),
            ("order", "Total 1"),
            ("order", "Total 2"),
        ],
    );
    let controls = deja_flow::live_controls(&rows, &redact);
    let handles: Vec<(&str, &str)> = controls
        .iter()
        .map(|(element, node)| (element.element_key.as_str(), node.label.as_str()))
        .collect();
    assert_eq!(
        handles,
        [
            ("text=order #@1", "Order 1234"),
            ("text=order #@2", "Order 5678"),
            ("text=help", "Help"),
            ("id=order&text=total #@1", "Total 1"),
            ("id=order&text=total #@2", "Total 2"),
        ]
    );
    for (handle, label) in handles {
        let found = deja_flow::find_element(&rows, handle, &redact).unwrap();
        assert_eq!(found.label, label);
    }
    assert!(deja_flow::find_element(&rows, "text=order #", &redact).is_none());
    // The graph still knows them as one kind of row.
    let screen = deja_flow::observe_screen(&rows, &redact);
    assert_eq!(screen.elements[1].element_key, "text=order #");
    assert_eq!(screen.elements[2].element_key, "text=order #");
}

#[test]
fn the_same_text_at_two_places_on_a_picture_gets_two_handles() {
    let redact = |text: &str| text.to_string();
    let mut screen = graph_screen("Levels", &[("", "Play"), ("", "Play"), ("", "Back")]);
    for node in &mut screen.nodes {
        node.observation_source = ObservationSource::Pixels;
        node.element_type = "StaticText".to_string();
    }
    let handles: Vec<String> = deja_flow::live_controls(&screen, &redact)
        .into_iter()
        .map(|(element, _)| element.element_key)
        .collect();
    assert_eq!(
        handles,
        ["text=levels", "text=play@1", "text=play@2", "text=back"]
    );
    for (handle, index) in [("text=play@1", 1), ("text=play@2", 2)] {
        let found = deja_flow::find_element(&screen, handle, &redact).unwrap();
        assert_eq!(found.index, index);
    }
    assert!(deja_flow::find_element(&screen, "text=play", &redact).is_none());
}

/// Runs one step with a short timeout.
async fn run_step(driver: &MockDriver, step: &str) -> deja_flow::FlowExecutionOutcome {
    let ws = TempDir::new("one-step");
    let mut config = FlowExecutionConfig::new(ws.path().to_path_buf());
    config.default_step_timeout = Duration::from_millis(60);
    let yaml = format!("appId: dev.deja.checkout\n---\n{step}\n");
    FlowExecutor::new(config)
        .execute_yaml(driver, &yaml, &CancellationToken::new())
        .await
}

#[tokio::test]
async fn only_the_error_that_fails_a_step_makes_its_tree_unreadable() {
    // The captures after the wait fail, which the step ignores. Then the tap itself fails.
    let driver = MockDriver::full();
    let play = node(0, None, "", "Play", UiRect::new(20.0, 100.0, 200.0, 44.0));
    driver.push_hierarchy(hierarchy_of(vec![play]));
    {
        let mut state = driver.state.lock().unwrap();
        state.fail_all_hierarchies_transient = true;
        state.fail_tap_count = usize::MAX;
    }
    let outcome = run_step(&driver, "- tapOn: Play").await;
    let captures = driver.events().into_iter();
    let captures = captures.filter(|event| matches!(event, DriverEvent::Hierarchy { .. }));
    assert!(captures.count() > 1, "one of them failed");
    let message = outcome.failed_step.unwrap().message;
    assert!(message.contains("transient tap failure"), "{message}");
    assert!(!outcome.tree_was_unreadable);

    // Here the tree is the reason.
    let driver = MockDriver::full();
    driver.state.lock().unwrap().fail_all_hierarchies_transient = true;
    let outcome = run_step(&driver, "- tapOn: Play").await;
    assert!(!outcome.passed && outcome.tree_was_unreadable);
}

#[tokio::test]
async fn a_wait_whose_capture_never_ended_is_no_miss_on_a_readable_screen() {
    let driver = MockDriver::full();
    driver.state.lock().unwrap().hierarchy_delay = Some(Duration::from_secs(30));
    let outcome = run_step(&driver, "- tapOn: Play").await;
    assert!(!outcome.passed && outcome.tree_was_unreadable);

    // The first capture says that the element is missing, whatever happens to the second one.
    driver.state.lock().unwrap().hierarchy_delays = VecDeque::from([Duration::ZERO]);
    let outcome = run_step(&driver, "- tapOn: Play").await;
    assert!(!outcome.passed && !outcome.tree_was_unreadable);
}

#[tokio::test]
async fn a_tap_on_a_place_does_not_ask_for_the_tree_after_it() {
    for (step, expected) in [
        ("- tapOn:\n    point: 10,10", false),
        ("- tapOn: Play", true),
        (
            "- tapOn:\n    point: 10,10\n    retryTapIfNoChange: true",
            true,
        ),
    ] {
        let driver = MockDriver::with_caps(
            "ios",
            DriverCapabilities::with([
                DriverCapability::AccessibilityTree,
                DriverCapability::CompoundAct,
            ]),
        );
        let play = node(0, None, "", "Play", UiRect::new(20.0, 100.0, 200.0, 44.0));
        driver.set_screen(hierarchy_of(vec![play]));
        let outcome = run_step(&driver, step).await;
        assert!(outcome.passed, "{step}: {:?}", outcome.failed_step);
        let asked = driver.state.lock().unwrap().asked_for_tree.clone();
        assert_eq!(asked[0], expected, "{step}");
    }
}

/// The tap on the place turns the screen. Nobody has looked at it since.
#[tokio::test]
async fn a_percentage_after_a_tap_on_a_place_uses_the_size_of_the_turned_screen() {
    let screen = |width, height| {
        let mut screen = hierarchy_of(vec![node(
            0,
            None,
            "",
            "Play",
            UiRect::new(20.0, 100.0, 200.0, 44.0),
        )]);
        screen.viewport = Some(UiSize::new(width, height));
        screen
    };
    let steps = "- assertVisible: Play\n- tapOn:\n    point: 10,10\n- tapOn:\n    point: 50%,50%";
    for (is_readable, expected) in [(true, (422.0, 195.0)), (false, (195.0, 422.0))] {
        let driver = MockDriver::with_caps(
            "ios",
            DriverCapabilities::with([
                DriverCapability::AccessibilityTree,
                DriverCapability::CompoundAct,
            ]),
        );
        driver.push_hierarchy(screen(390.0, 844.0));
        driver.set_screen(screen(390.0, 844.0));
        driver.push_tap_screen(screen(844.0, 390.0));
        // Without a new size, the last known one is the best guess.
        driver.state.lock().unwrap().fail_all_hierarchies_transient = !is_readable;
        let outcome = run_step(&driver, steps).await;
        assert!(outcome.passed, "{:?}", outcome.failed_step);
        let taps: Vec<_> = driver
            .events()
            .into_iter()
            .filter_map(|event| match event {
                DriverEvent::Tap(x, y) => Some((x, y)),
                _ => None,
            })
            .collect();
        assert_eq!(taps, [(10.0, 10.0), expected]);
        assert_eq!(driver.state.lock().unwrap().asked_for_tree, [false, false]);
    }
}

#[tokio::test]
async fn a_css_tap_that_changes_nothing_is_retried() {
    for (changes, taps) in [(false, 2), (true, 1)] {
        let driver = MockDriver::with_caps(
            "web",
            DriverCapabilities::with([
                DriverCapability::AccessibilityTree,
                DriverCapability::CssSelectors,
            ]),
        );
        let screen = |label: &str| {
            let frame = UiRect::new(20.0, 100.0, 200.0, 44.0);
            hierarchy_of(vec![
                node(0, None, "", label, frame),
                node(1, Some(0), "", "Icon", frame),
            ])
        };
        driver.set_screen(screen("Play"));
        if changes {
            driver.push_tap_screen(screen("Pause"));
        }
        let step = "- tapOn:\n    css: .card\n    retryTapIfNoChange: true";
        let outcome = run_step(&driver, step).await;
        assert!(outcome.passed, "{:?}", outcome.failed_step);
        assert_eq!(driver.state.lock().unwrap().tap_calls, taps);
    }
}

/// The hard rule of replay: whatever OCR read never makes a step or an assertion pass.
#[tokio::test]
async fn replay_never_accepts_text_that_was_read_from_pixels() {
    let ws = TempDir::new("pixels-fail-closed");
    let screen = |source: deja_core::ObservationSource| {
        let frame = UiRect::new(20.0, 100.0, 200.0, 44.0);
        let mut play = node(0, None, "play", "Play", frame);
        play.observation_source = source;
        hierarchy_of(vec![play])
    };
    for (step, passes_on_tree) in [
        ("- tapOn: Play", true),
        ("- longPressOn: Play", true),
        ("- assertVisible: Play", true),
        ("- assertVisible:\n    id: play", true),
        (
            "- extendedWaitUntil:\n    visible: Play\n    timeout: 50",
            true,
        ),
        // Pixels do not prove that something is gone, either.
        ("- assertNotVisible: Other", true),
        ("- assertNotVisible: Play", false),
    ] {
        for source in [
            deja_core::ObservationSource::Tree,
            deja_core::ObservationSource::Pixels,
        ] {
            let driver = MockDriver::full();
            driver.set_screen(screen(source));
            let mut cfg = FlowExecutionConfig::new(ws.path().to_path_buf());
            cfg.default_step_timeout = Duration::from_millis(50);
            let yaml = format!("appId: dev.deja.checkout\n---\n{step}\n");
            let outcome = FlowExecutor::new(cfg)
                .execute_yaml(&driver, &yaml, &CancellationToken::new())
                .await;
            let expected = passes_on_tree && !source.is_pixels();
            assert_eq!(
                outcome.passed, expected,
                "{step} on {source:?}: {:?}",
                outcome.failed_step
            );
        }
    }
    // A condition on such a screen is not met.
    for condition in ["visible: Play", "notVisible: Other"] {
        let driver = MockDriver::full();
        driver.set_screen(screen(deja_core::ObservationSource::Pixels));
        let mut cfg = FlowExecutionConfig::new(ws.path().to_path_buf());
        cfg.default_step_timeout = Duration::from_millis(50);
        let yaml = format!(
            "appId: dev.deja.checkout\n---\n- runFlow:\n    when:\n      {condition}\n    commands:\n      - back\n"
        );
        let outcome = FlowExecutor::new(cfg)
            .execute_yaml(&driver, &yaml, &CancellationToken::new())
            .await;
        assert!(outcome.passed, "{condition}: {:?}", outcome.failed_step);
        assert!(
            !driver
                .events()
                .iter()
                .any(|event| format!("{event:?}").starts_with("Back")),
            "{condition}"
        );
    }
}

/// A white 10x10 PNG whose first `changed` pixels are black.
fn picture(changed: usize) -> Vec<u8> {
    let mut rgba = [0, 0, 0, 255].repeat(changed);
    rgba.extend([255; 4].repeat(100 - changed));
    Pixels::from_rgba(10, 10, rgba).unwrap().encode().unwrap()
}

#[test]
fn assert_screenshot_is_parsed_in_both_forms() {
    let parse = |step: &str| parse_flow(&format!("appId: a.b\n---\n- assertScreenshot{step}\n"));
    for (step, path, optional) in [
        (": home.png", "home.png", false),
        (": shots/home.v2", "shots/home.v2.png", false),
        (":\n    path: ' home '", "home.png", false),
        (
            ":\n    path: home\n    thresholdPercentage: 98.5\n    optional: true",
            "home.png",
            true,
        ),
        (
            ":\n    path: home\n    maxDiffPercent: ${LIMIT}\n    label: Home",
            "home.png",
            false,
        ),
    ] {
        let flow = parse(step).unwrap_or_else(|err| panic!("{step}: {err}"));
        let [FlowStep::AssertScreenshot(parsed)] = &flow.steps[..] else {
            panic!("{:?}", flow.steps);
        };
        assert_eq!(parsed.path, path);
        assert_eq!(parsed.options.optional, optional, "{step}");
    }
    for (step, reason) in [
        ("", "assertScreenshot"),
        (": ''", "must not be empty"),
        (":\n    label: x", "missing required `path`"),
        (":\n    path: a\n    maxDiffPercent: 101", "from 0 to 100"),
        (":\n    path: a\n    maxDiffPercent: NaN", "from 0 to 100"),
        (
            ":\n    path: a\n    thresholdPercentage: -1",
            "from 0 to 100",
        ),
        (
            ":\n    path: a\n    thresholdPercentage: 90\n    maxDiffPercent: 10",
            "not both",
        ),
        (":\n    path: a\n    cropOn: Save", "cropOn"),
    ] {
        let err = parse(step).unwrap_err().to_string();
        assert!(err.contains(reason), "{step}: {err}");
    }
    for command in [
        "assertWithAI",
        "assertNoDefectsWithAi",
        "startRecording",
        "stopRecording",
    ] {
        let flow = format!("appId: a.b\n---\n- {command}: x\n");
        assert!(matches!(
            parse_flow(&flow),
            Err(FlowParseError::UnsupportedCommand { .. })
        ));
    }
}

/// Runs `steps` in `flows/main.yaml` while the screen has `changed` black pixels.
async fn assert_screen(
    ws: &TempDir,
    steps: &str,
    screenshot: Vec<u8>,
    with_closure: bool,
) -> deja_flow::FlowExecutionOutcome {
    let main = ws.path().join("flows/main.yaml");
    fs::create_dir_all(main.parent().unwrap()).unwrap();
    fs::write(&main, format!("appId: dev.deja.checkout\n---\n{steps}")).unwrap();
    let driver = MockDriver::full();
    driver.set_screen(hierarchy_of(vec![]));
    driver.state.lock().unwrap().screenshot = Some(screenshot);
    let mut config = FlowExecutionConfig::new(ws.path().to_path_buf());
    if with_closure {
        let closure = collect_flow_closure(ws.path(), &main).unwrap();
        config = config.with_closure_snapshot(&closure);
        // The baseline comes from the closure that was hashed, not from the disk.
        let _ = fs::remove_file(ws.path().join("flows/home.png"));
    }
    config.env = BTreeMap::from([("LIMIT".to_string(), "10".to_string())]);
    FlowExecutor::new(config)
        .execute_file(&driver, &main, &CancellationToken::new())
        .await
}

#[tokio::test]
async fn assert_screenshot_compares_the_screen_with_its_baseline() {
    let ws = TempDir::new("assert-screenshot");
    let write_baseline = || {
        fs::create_dir_all(ws.path().join("flows")).unwrap();
        fs::write(ws.path().join("flows/home.png"), picture(0)).unwrap();
    };
    for with_closure in [false, true] {
        for (options, changed, passes) in [
            ("", 0, true),
            // Like Maestro, 95% have to match.
            ("", 5, true),
            ("", 6, false),
            ("\n    thresholdPercentage: 90", 10, true),
            ("\n    thresholdPercentage: 90", 11, false),
            // `7.0 / 100.0 * 100.0` is a bit more than 7.
            ("\n    thresholdPercentage: 93", 7, true),
            ("\n    thresholdPercentage: 93.1", 7, false),
            ("\n    maxDiffPercent: 7", 7, true),
            ("\n    maxDiffPercent: 0", 1, false),
            ("\n    maxDiffPercent: ${LIMIT}", 10, true),
            ("\n    maxDiffPercent: ${LIMIT}", 11, false),
            ("\n    maxDiffPercent: 0\n    optional: true", 50, true),
        ] {
            write_baseline();
            let steps = format!("- assertScreenshot:\n    path: home{options}\n");
            let out = assert_screen(&ws, &steps, picture(changed), with_closure).await;
            assert_eq!(out.passed, passes, "{steps}: {:?}", out.failed_step);
            assert_eq!(out.assertions_executed, 1);
            if passes {
                assert!(out.visual_mismatch.is_none());
                continue;
            }
            let failure = out.failure.unwrap();
            assert_eq!(failure.category, FailureCategory::ProductAssertion);
            assert!(!failure.repair_eligible);
            let step = out.failed_step.unwrap();
            assert_eq!(step.kind, StepFailureKind::AssertionFailed);
            let count = format!("({changed} of 100 pixels)");
            assert!(step.message.contains(&count), "{}", step.message);
            let mismatch = out.visual_mismatch.unwrap();
            assert_eq!(mismatch.current, picture(changed));
            let diff = Pixels::decode(&mismatch.diff.unwrap()).unwrap();
            let (pixels, _) = diff.rgba().as_chunks::<4>();
            let red = pixels.iter().filter(|p| **p == [255, 0, 0, 255]).count();
            assert_eq!(red, changed);
        }
    }

    // Another size fails whatever the threshold is.
    write_baseline();
    let wide = Pixels::from_rgba(20, 5, vec![255; 400]).unwrap();
    let steps = "- assertScreenshot:\n    path: home\n    maxDiffPercent: 100\n";
    let out = assert_screen(&ws, steps, wide.encode().unwrap(), true).await;
    let step = out.failed_step.unwrap();
    assert!(step.message.contains("20x5") && step.message.contains("10x10"));
    assert_eq!(
        out.failure.unwrap().category,
        FailureCategory::ProductAssertion
    );
    assert!(out.visual_mismatch.unwrap().diff.is_none());
}

#[tokio::test]
async fn pictures_of_an_ignored_mismatch_are_not_kept_for_a_later_failure() {
    let ws = TempDir::new("assert-screenshot-optional");
    fs::create_dir_all(ws.path().join("flows")).unwrap();
    fs::write(ws.path().join("flows/home.png"), picture(0)).unwrap();
    let steps = "- assertScreenshot:\n    path: home\n    optional: true\n- assertVisible:\n    text: Nowhere\n    timeout: 20\n";
    let out = assert_screen(&ws, steps, picture(50), true).await;
    assert_eq!(out.failed_step.unwrap().command, "assertVisible");
    assert!(out.visual_mismatch.is_none());
}

#[tokio::test]
async fn a_threshold_with_decimals_includes_its_limit() {
    let ws = TempDir::new("assert-screenshot-decimals");
    fs::create_dir_all(ws.path().join("flows")).unwrap();
    // 1,000 pixels, the first ones black.
    let screen = |changed: usize| {
        let mut rgba = vec![255; 4_000];
        rgba[..changed * 4].copy_from_slice(&[0, 0, 0, 255].repeat(changed));
        let pixels = Pixels::from_rgba(100, 10, rgba).unwrap();
        pixels.encode().unwrap()
    };
    fs::write(ws.path().join("flows/home.png"), screen(0)).unwrap();
    for option in ["thresholdPercentage: 99.9", "maxDiffPercent: 0.1"] {
        let steps = format!("- assertScreenshot:\n    path: home\n    {option}\n");
        let out = assert_screen(&ws, &steps, screen(1), false).await;
        assert!(out.passed, "{option}: {:?}", out.failed_step);
        let out = assert_screen(&ws, &steps, screen(2), false).await;
        let message = out.failed_step.unwrap().message;
        assert!(message.ends_with("more than the allowed 0.1%"), "{message}");
    }
}

#[tokio::test]
async fn hooks_do_not_replace_the_pictures_of_the_failure() {
    let ws = TempDir::new("assert-screenshot-hooks");
    let root = fs::canonicalize(ws.path()).unwrap();
    fs::write(root.join("home.png"), picture(0)).unwrap();
    fs::write(root.join("other.png"), picture(90)).unwrap();
    let main = root.join("main.yaml");
    // The screen has 50 changed pixels: 50 differ from `home`, and 40 from `other`.
    let failing = "- assertScreenshot: home\n";
    let passing = "- assertScreenshot:\n    path: home\n    maxDiffPercent: 50\n";
    let hook = |percent: u32| {
        format!(
            "onFlowComplete:\n  - assertScreenshot:\n      path: other\n      maxDiffPercent: {percent}\n"
        )
    };
    for is_workspace_hook in [false, true] {
        for (steps, hook_limit, red) in [
            (failing, 0, Some(50)),
            (failing, 100, Some(50)),
            (passing, 0, Some(40)),
            (passing, 100, None),
        ] {
            let hook = hook(hook_limit);
            let (suite_hook, flow_hook) = if is_workspace_hook {
                (hook.as_str(), "")
            } else {
                ("", hook.as_str())
            };
            fs::write(
                root.join("config.yaml"),
                format!("{suite_hook}flows: ['*']\n"),
            )
            .unwrap();
            let flow = format!("appId: dev.deja.checkout\n{flow_hook}---\n{steps}");
            fs::write(&main, flow).unwrap();
            let suite = deja_flow::Suite::plan(
                &deja_flow::SuiteOptions {
                    workspace_root: &root,
                    path: &root,
                    config_file: None,
                },
                &deja_flow::TagFilter::default(),
            )
            .unwrap();
            let mut config = FlowExecutionConfig::new(root.clone());
            assert_eq!(suite.hooks.is_some(), is_workspace_hook);
            if let Some(hooks) = suite.hooks {
                config = config.with_workspace_hooks(std::sync::Arc::new(hooks));
            }
            let driver = MockDriver::full();
            driver.set_screen(hierarchy_of(vec![]));
            driver.state.lock().unwrap().screenshot = Some(picture(50));
            let out = FlowExecutor::new(config)
                .execute_file(&driver, &main, &CancellationToken::new())
                .await;
            let shown = out.visual_mismatch.map(|mismatch| {
                assert_eq!(mismatch.current, picture(50));
                let diff = Pixels::decode(&mismatch.diff.unwrap()).unwrap();
                let (pixels, _) = diff.rgba().as_chunks::<4>();
                pixels.iter().filter(|p| **p == [255, 0, 0, 255]).count()
            });
            assert_eq!(shown, red, "{steps} {suite_hook} {flow_hook}");
        }
    }
}

#[tokio::test]
async fn assert_screenshot_reads_only_pictures_in_the_workspace() {
    let ws = TempDir::new("assert-screenshot-paths");
    let outside = TempDir::new("assert-screenshot-outside");
    fs::write(outside.path().join("home.png"), picture(0)).unwrap();
    fs::create_dir_all(ws.path().join("flows")).unwrap();
    fs::write(ws.path().join("flows/text.png"), "no picture").unwrap();
    let name = outside.path().file_name().unwrap().to_str().unwrap();
    let above = format!("../../{name}/home.png");
    let absolute = outside.path().join("home.png").display().to_string();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&absolute, ws.path().join("flows/link.png")).unwrap();
    for path in [
        &above,
        &absolute,
        "missing.png",
        "text.png",
        #[cfg(unix)]
        "link.png",
    ] {
        // `optional` does not hide that the flow is wrong.
        let steps = format!("- assertScreenshot:\n    path: {path}\n    optional: true\n");
        let out = assert_screen(&ws, &steps, picture(0), false).await;
        let step = out.failed_step.expect(path);
        assert_eq!(step.kind, StepFailureKind::ParseOrConfinement, "{path}");
        assert_eq!(out.failure.unwrap().category, FailureCategory::Runner);
        if path != "text.png" {
            let main = ws.path().join("flows/main.yaml");
            assert!(collect_flow_closure(ws.path(), &main).is_err(), "{path}");
        }
    }
}

// ============================================================================
// onFlowFailure
// ============================================================================

fn home_screen(label: &str) -> UiHierarchy {
    hierarchy_of(vec![node(
        0,
        None,
        "home",
        label,
        UiRect::new(0.0, 0.0, 390.0, 844.0),
    )])
}

fn failure_hook_config(root: &Path) -> FlowExecutionConfig {
    let mut cfg = FlowExecutionConfig::new(root.to_path_buf());
    cfg.default_step_timeout = Duration::from_millis(60);
    cfg.capture_failure_screenshot = true;
    cfg
}

fn typed_texts(driver: &MockDriver) -> Vec<String> {
    driver
        .events()
        .into_iter()
        .filter_map(|event| match event {
            DriverEvent::InputText(text) => Some(text),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn on_flow_failure_runs_only_after_a_failure_and_before_on_flow_complete() {
    let ws = TempDir::new("failure-hook-order");
    let yaml = |assertion: &str| {
        format!(
            "appId: a\nonFlowStart:\n  - inputText: start\nonFlowComplete:\n  - inputText: complete\nonFlowFailure:\n  - inputText: failure\n---\n- assertVisible: {assertion}\n"
        )
    };
    for (assertion, expected) in [
        ("Home", &["start", "complete"][..]),
        ("Missing", &["start", "failure", "complete"]),
    ] {
        let driver = MockDriver::full();
        driver.set_screen(home_screen("Home"));
        let out = FlowExecutor::new(failure_hook_config(ws.path()))
            .execute_yaml(&driver, &yaml(assertion), &CancellationToken::new())
            .await;
        assert_eq!(out.passed, assertion == "Home");
        assert_eq!(typed_texts(&driver), expected);
        assert_eq!(out.failure_screenshot.is_some(), !out.passed);
        assert!(out.hook_errors.is_empty(), "{:?}", out.hook_errors);
    }

    // The main steps passed, so a failing `onFlowComplete` is no reason to run it.
    let driver = MockDriver::full();
    driver.set_screen(home_screen("Home"));
    let yaml = "appId: a\nonFlowComplete:\n  - assertVisible: Missing\nonFlowFailure:\n  - inputText: failure\n---\n- back\n";
    let out = FlowExecutor::new(failure_hook_config(ws.path()))
        .execute_yaml(&driver, yaml, &CancellationToken::new())
        .await;
    assert!(!out.passed);
    assert!(typed_texts(&driver).is_empty());
}

#[tokio::test]
async fn on_flow_failure_never_masks_the_failure_or_its_evidence() {
    let ws = TempDir::new("failure-hook-mask");
    let driver = MockDriver::full();
    driver.set_screen(home_screen("Broken"));
    driver.push_tap_screen(home_screen("Clean"));
    // The app that the hook starts has crashed too, which says nothing about the failure.
    driver.state.lock().unwrap().crash_signals_by_app.insert(
        "other.app".to_string(),
        DriverCrashSignal {
            source: CrashSignalSource::CrashReport,
            report_file: None,
            process: None,
            detail: None,
        },
    );
    let yaml = "appId: a\nonFlowFailure:\n  - tapOn: Broken\n  - launchApp: other.app\n  - assertVisible: tok-hook-secret\nonFlowComplete:\n  - stopApp\n  - assertVisible: CompleteMissing\n---\n- tapOn: PrimaryMissing\n";
    let mut cfg = failure_hook_config(ws.path());
    cfg.redactor = deja_core::create_redactor("/ws", None, &["tok-hook-secret".to_string()]);
    let out = FlowExecutor::new(cfg)
        .execute_yaml(&driver, yaml, &CancellationToken::new())
        .await;

    let failed = out.failed_step.expect("failed step");
    assert!(failed.label.contains("PrimaryMissing"), "{failed:?}");
    assert_eq!(failed.failed_app_id.as_deref(), Some("a"));
    assert_eq!(
        out.failure.map(|failure| failure.category),
        Some(FailureCategory::Selector)
    );
    assert_eq!(out.app_id.as_deref(), Some("a"));
    assert!(out.crash_probe_completed);

    // The screen, the picture and the crash check are from before the first step of the hook.
    let last = out.last_hierarchy.expect("hierarchy");
    assert_eq!(last.nodes[0].label, "Broken");
    assert!(matches!(out.failure_screenshot, Some(Ok(_))));
    let events = driver.events();
    let at = |wanted: &dyn Fn(&DriverEvent) -> bool| {
        let found: Vec<usize> = (0..events.len()).filter(|i| wanted(&events[*i])).collect();
        assert_eq!(found.len(), 1, "{events:?}");
        found[0]
    };
    let screenshot = at(&|e| matches!(e, DriverEvent::TakeScreenshot));
    let probe = at(&|e| matches!(e, DriverEvent::CheckAppCrash(app) if app == "a"));
    let launch =
        at(&|e| matches!(e, DriverEvent::LaunchApp { app_id, .. } if app_id == "other.app"));
    // `onFlowComplete` still acts on the app of the flow.
    let stop = at(&|e| matches!(e, DriverEvent::StopApp(app) if app == "a"));
    assert!(screenshot < launch && probe < launch && launch < stop);

    assert_eq!(out.hook_errors.len(), 2, "{:?}", out.hook_errors);
    assert!(out.hook_errors[0].starts_with("onFlowFailure: "));
    assert!(!out.hook_errors[0].contains("tok-hook-secret"));
    assert!(out.hook_errors[1].contains("CompleteMissing"));
}

#[tokio::test]
async fn on_flow_failure_is_skipped_when_cancelled_and_cannot_turn_a_failure_into_a_timeout() {
    let ws = TempDir::new("failure-hook-cancel");
    let driver = MockDriver::full();
    driver.set_screen(home_screen("Home"));
    let hook = "appId: a\nonFlowFailure:\n  - inputText: failure\n---\n- extendedWaitUntil:\n    visible: Never\n    timeout: 10000\n";

    let cancel = CancellationToken::new();
    let trigger = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        trigger.cancel();
    });
    let out = FlowExecutor::new(failure_hook_config(ws.path()))
        .execute_yaml(&driver, hook, &cancel)
        .await;
    assert_eq!(out.failed_step.unwrap().kind, StepFailureKind::Cancelled);
    assert!(typed_texts(&driver).is_empty());

    // Out of time in the main steps: there is no time for the hook either.
    let mut cfg = failure_hook_config(ws.path());
    cfg.flow_timeout = Some(Duration::from_millis(100));
    let out = FlowExecutor::new(cfg)
        .execute_yaml(&driver, hook, &CancellationToken::new())
        .await;
    assert_eq!(out.failed_step.unwrap().kind, StepFailureKind::Timeout);
    assert!(typed_texts(&driver).is_empty());

    // Out of time in the hook: the flow failed before that.
    let yaml = "appId: a\nonFlowFailure:\n  - extendedWaitUntil:\n      visible: Never\n      timeout: 10000\n---\n- assertVisible: Missing\n";
    let mut cfg = failure_hook_config(ws.path());
    cfg.flow_timeout = Some(Duration::from_millis(400));
    let out = FlowExecutor::new(cfg)
        .execute_yaml(&driver, yaml, &CancellationToken::new())
        .await;
    assert!(out.failed_step.unwrap().label.contains("Missing"));
    assert_eq!(
        out.failure.map(|failure| failure.category),
        Some(FailureCategory::ProductAssertion)
    );
    assert_eq!(out.hook_errors.len(), 1, "{:?}", out.hook_errors);
}

/// Time can run out while the evidence is collected. The flow has failed by then, so it did not time out.
#[tokio::test]
async fn on_flow_failure_keeps_the_failure_when_time_runs_out_before_the_hook() {
    let ws = TempDir::new("failure-hook-late");
    let driver = MockDriver::full();
    driver.set_screen(home_screen("Home"));
    driver.state.lock().unwrap().crash_check_delay = Some(Duration::from_secs(10));
    let yaml = "appId: a\nonFlowFailure:\n  - inputText: failure\n---\n- assertVisible: Missing\n";
    let mut cfg = failure_hook_config(ws.path());
    cfg.flow_timeout = Some(Duration::from_millis(400));
    let out = FlowExecutor::new(cfg)
        .execute_yaml(&driver, yaml, &CancellationToken::new())
        .await;
    assert!(typed_texts(&driver).is_empty());
    let failed = out.failed_step.expect("failed step");
    assert!(failed.label.contains("Missing"), "{failed:?}");
    assert_ne!(failed.kind, StepFailureKind::Timeout);
}

#[tokio::test]
async fn the_screen_of_a_failure_is_audited_with_and_without_a_failure_hook() {
    let ws = TempDir::new("failure-hook-audit");
    let button = node(0, None, "", "", UiRect::new(10.0, 10.0, 100.0, 60.0));
    for hook in ["", "onFlowFailure:\n  - back\n"] {
        let driver = MockDriver::full();
        driver.set_screen(hierarchy_of(vec![button.clone()]));
        let mut cfg = failure_hook_config(ws.path());
        cfg.audit = Some(deja_core::audit::AuditCategories::all());
        let yaml = format!("appId: a\n{hook}---\n- assertVisible: Missing\n");
        let out = FlowExecutor::new(cfg)
            .execute_yaml(&driver, &yaml, &CancellationToken::new())
            .await;
        assert!(!out.passed);
        assert!(!out.audit.findings.is_empty(), "{hook:?}");
    }
}

#[tokio::test]
async fn failure_hooks_run_from_the_inside_out_and_keep_the_first_evidence() {
    let ws = TempDir::new("failure-hook-nested");
    let root = fs::canonicalize(ws.path()).unwrap();
    fs::write(
        root.join("config.yaml"),
        "flows: [main.yaml]\nonFlowFailure:\n  - inputText: workspace failure\nonFlowComplete:\n  - inputText: workspace complete\n",
    )
    .unwrap();
    fs::write(
        root.join("child.yaml"),
        "appId: a\nonFlowFailure:\n  - tapOn: Broken\n  - inputText: child failure\n---\n- assertVisible: Missing\n",
    )
    .unwrap();
    let main = root.join("main.yaml");
    let flow = |optional: &str| {
        format!(
            "appId: a\nonFlowFailure:\n  - inputText: flow failure\nonFlowComplete:\n  - inputText: flow complete\n---\n- runFlow:\n    file: child.yaml\n{optional}- assertVisible: Clean\n- assertVisible: Later\n"
        )
    };
    fs::write(&main, flow("")).unwrap();
    let suite = deja_flow::Suite::plan(
        &deja_flow::SuiteOptions {
            workspace_root: &root,
            path: &root,
            config_file: None,
        },
        &deja_flow::TagFilter::default(),
    )
    .unwrap();
    let hooks = Arc::new(suite.hooks.expect("hooks"));

    let run = async || {
        let driver = MockDriver::full();
        driver.set_screen(home_screen("Broken"));
        driver.push_tap_screen(home_screen("Clean"));
        let mut cfg = failure_hook_config(&root).with_workspace_hooks(Arc::clone(&hooks));
        cfg.app_id_override = Some("a".to_string());
        let out = FlowExecutor::new(cfg)
            .execute_file(&driver, &main, &CancellationToken::new())
            .await;
        (out, typed_texts(&driver))
    };
    let after_child = [
        "flow failure",
        "flow complete",
        "workspace failure",
        "workspace complete",
    ];

    let (out, typed) = run().await;
    assert!(out.failed_step.unwrap().label.contains("Missing"));
    assert_eq!(typed[0], "child failure");
    assert_eq!(typed[1..], after_child);
    assert_eq!(out.last_hierarchy.unwrap().nodes[0].label, "Broken");

    // The failure of an optional subflow is not the one that fails the flow.
    fs::write(&main, flow("    optional: true\n")).unwrap();
    let (out, typed) = run().await;
    assert!(out.failed_step.unwrap().label.contains("Later"));
    assert_eq!(typed[0], "child failure");
    assert_eq!(typed[1..], after_child);
    assert_eq!(out.last_hierarchy.unwrap().nodes[0].label, "Clean");
}

/// A flow that the hook runs has a hook of its own, which keeps evidence of its own failure.
#[tokio::test]
async fn a_failure_inside_on_flow_failure_does_not_replace_the_evidence() {
    let ws = TempDir::new("failure-hook-in-hook");
    fs::write(
        ws.path().join("cleanup.yaml"),
        "appId: a\nonFlowFailure:\n  - inputText: cleanup failure\n---\n- assertVisible: CleanupMissing\n",
    )
    .unwrap();
    let driver = MockDriver::full();
    driver.set_screen(home_screen("Broken"));
    driver.push_tap_screen(home_screen("Clean"));
    let yaml = "appId: a\nonFlowFailure:\n  - tapOn: Broken\n  - runFlow: cleanup.yaml\n---\n- assertVisible: PrimaryMissing\n";
    let out = FlowExecutor::new(failure_hook_config(ws.path()))
        .execute_yaml(&driver, yaml, &CancellationToken::new())
        .await;

    assert_eq!(typed_texts(&driver), ["cleanup failure"]);
    assert!(out.failed_step.unwrap().label.contains("PrimaryMissing"));
    assert_eq!(out.last_hierarchy.unwrap().nodes[0].label, "Broken");
    assert!(matches!(out.failure_screenshot, Some(Ok(_))));
    assert!(out.crash_probe_completed);
    assert!(
        out.hook_errors
            .iter()
            .any(|err| err.contains("CleanupMissing")),
        "{:?}",
        out.hook_errors
    );
}

/// A crash check that fails says nothing, but once the hook has run, it is too late for another one.
#[tokio::test]
async fn the_outcome_says_that_on_flow_failure_ran_even_if_the_crash_check_failed() {
    let ws = TempDir::new("failure-hook-crash-check");
    for (hook, ran) in [("onFlowFailure:\n  - inputText: hook\n", true), ("", false)] {
        let driver = MockDriver::full();
        driver.set_screen(home_screen("Home"));
        driver.state.lock().unwrap().crash_check_fails_once = true;
        let yaml = format!("appId: a\n{hook}---\n- assertVisible: Missing\n");
        let out = FlowExecutor::new(failure_hook_config(ws.path()))
            .execute_yaml(&driver, &yaml, &CancellationToken::new())
            .await;
        assert!(!out.passed && out.flow_started);
        assert!(!out.crash_probe_completed);
        assert_eq!(out.failure_hooks_ran, ran);
        assert_eq!(typed_texts(&driver).len(), usize::from(ran));
    }
}

#[tokio::test]
async fn a_flow_has_started_once_there_is_a_session() {
    let ws = TempDir::new("flow-started");
    // The guard fails before any step has ended.
    let yaml = "appId: a\n---\n- runFlow:\n    when:\n      true: ${missing.value}\n    commands:\n      - back\n";
    for has_session in [true, false] {
        let driver = MockDriver::full();
        driver.state.lock().unwrap().no_session = !has_session;
        let out = FlowExecutor::new(failure_hook_config(ws.path()))
            .execute_yaml(&driver, yaml, &CancellationToken::new())
            .await;
        assert!(!out.passed);
        assert!(out.timing.steps.is_empty(), "{:?}", out.timing);
        assert_eq!(out.flow_started, has_session);
    }
}
