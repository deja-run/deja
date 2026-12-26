//! A small simulated app, shared by the heal tests of several crates.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use deja_flow::{
    CancellationToken, DriverCapabilities, DriverCapability, DriverCrashSignal, DriverError,
    DriverFuture, KeyPress, LaunchOptions, OpenLinkOptions, PlatformDriver, SwipeParams,
    UiHierarchy, UiNode, UiPoint, UiRect, UiSize,
};

pub const APP: &str = "com.example.notes";

/// How the simulated device handles saved app states.
#[derive(Clone, Copy, Default)]
pub struct SavedStates {
    /// Saving fails with this message.
    pub save_error: Option<&'static str>,
    /// On a saved state, the app opens but ignores taps.
    pub are_stale: bool,
}

/// Screens of `(id, label)` buttons. Without an id, it is only a text. Tapping a button named in `links` opens another screen.
#[derive(Clone)]
pub struct App {
    caps: DriverCapabilities,
    screens: Vec<Vec<(&'static str, &'static str)>>,
    links: Vec<(usize, &'static str, usize)>,
    pub crash: Option<DriverCrashSignal>,
    /// A screen that the accessibility tree says nothing about, and its screenshot.
    pub canvas: Option<(usize, Vec<u8>)>,
    /// What reading the tree of the `canvas` screen fails with. `None` gives an empty tree.
    pub canvas_error: Option<fn() -> DriverError>,
    /// Another screen whose tree cannot be read either.
    pub second_canvas: Option<usize>,
    /// Reading the tree of these screens takes longer than any wait.
    pub canvas_hangs: bool,
    /// The tree of the `canvas` screen has one button without an id and a name.
    pub canvas_has_unnamed_control: bool,
    /// The size of the screen that the driver knows from launching the app.
    pub launch_viewport: Option<UiSize>,
    /// `None` when the device cannot save app states.
    pub saved_states: Option<SavedStates>,
    /// The next separate keychain reset fails, and the clean launch after it opens an app that ignores
    /// taps.
    pub hiccup: Arc<AtomicBool>,
    ignores_next_taps: Arc<AtomicBool>,
    ignores_taps: Arc<Mutex<bool>>,
    screen: Arc<Mutex<usize>>,
    calls: Arc<Mutex<Vec<&'static str>>>,
}

impl App {
    pub fn new(
        screens: Vec<Vec<(&'static str, &'static str)>>,
        links: Vec<(usize, &'static str, usize)>,
    ) -> Self {
        Self {
            caps: DriverCapabilities::with([
                DriverCapability::AccessibilityTree,
                DriverCapability::ClearState,
                DriverCapability::ClearKeychain,
                DriverCapability::AppCrashReports,
            ]),
            screens,
            links,
            crash: None,
            canvas: None,
            canvas_error: None,
            second_canvas: None,
            canvas_hangs: false,
            canvas_has_unnamed_control: false,
            launch_viewport: None,
            saved_states: None,
            hiccup: Arc::default(),
            ignores_next_taps: Arc::default(),
            ignores_taps: Arc::default(),
            screen: Arc::default(),
            calls: Arc::default(),
        }
    }

    /// "Save" has become "Save note", and opens a screen that says "Saved".
    pub fn renamed() -> Self {
        Self::new(
            vec![
                vec![
                    ("save_note_button", "Save note"),
                    ("cancel_button", "Cancel"),
                ],
                vec![("done", "Saved")],
            ],
            vec![(0, "Save note", 1)],
        )
    }

    pub fn count(&self, call: &str) -> usize {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| **c == call)
            .count()
    }

    fn act(&self, call: &'static str) -> DriverFuture<'_, ()> {
        self.calls.lock().unwrap().push(call);
        Box::pin(async { Ok(()) })
    }

    pub fn frame(row: usize) -> UiRect {
        UiRect::new(20.0, 100.0 + 60.0 * row as f64, 200.0, 44.0)
    }
}

impl PlatformDriver for App {
    fn platform(&self) -> &'static str {
        "ios"
    }
    fn capabilities(&self) -> &DriverCapabilities {
        &self.caps
    }
    fn ensure_session<'a>(&'a self, _: &'a CancellationToken) -> DriverFuture<'a, ()> {
        self.act("session")
    }
    fn launch_app<'a>(
        &'a self,
        _: &'a str,
        options: &'a LaunchOptions,
        _: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        *self.ignores_taps.lock().unwrap() = if options.clear_state {
            self.ignores_next_taps.swap(false, Ordering::SeqCst)
        } else {
            self.saved_states.is_some_and(|states| states.are_stale)
        };
        *self.screen.lock().unwrap() = 0;
        self.act("launch")
    }
    fn stop_app<'a>(&'a self, _: &'a str, _: &'a CancellationToken) -> DriverFuture<'a, ()> {
        self.act("stop")
    }
    fn kill_app<'a>(&'a self, _: &'a str, _: &'a CancellationToken) -> DriverFuture<'a, ()> {
        self.act("kill")
    }
    fn clear_state<'a>(&'a self, _: &'a str, _: &'a CancellationToken) -> DriverFuture<'a, ()> {
        self.act("clear")
    }
    fn clear_keychain<'a>(&'a self, _: &'a CancellationToken) -> DriverFuture<'a, ()> {
        if self.hiccup.swap(false, Ordering::SeqCst) {
            self.ignores_next_taps.store(true, Ordering::SeqCst);
            return Box::pin(async {
                Err(DriverError::InvalidArgument("keychain is busy".to_string()))
            });
        }
        self.act("keychain")
    }
    fn open_link<'a>(
        &'a self,
        _: Option<&'a str>,
        _: &'a str,
        _: &'a OpenLinkOptions,
        _: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        self.act("link")
    }
    fn add_media<'a>(&'a self, _: &'a [PathBuf], _: &'a CancellationToken) -> DriverFuture<'a, ()> {
        self.act("media")
    }
    fn hierarchy<'a>(
        &'a self,
        app_id: &'a str,
        _: bool,
        _: Option<&'a str>,
        _: &'a CancellationToken,
    ) -> DriverFuture<'a, UiHierarchy> {
        Box::pin(async move {
            let screen = *self.screen.lock().unwrap();
            let is_canvas = self.canvas.as_ref().is_some_and(|(at, _)| *at == screen)
                || self.second_canvas == Some(screen);
            if is_canvas && self.canvas_hangs {
                std::future::pending::<()>().await;
            }
            if is_canvas && let Some(error) = self.canvas_error {
                return Err(error());
            }
            let shown: &[(&str, &str)] = match (is_canvas, self.canvas_has_unnamed_control) {
                (false, _) => &self.screens[screen],
                (true, true) => &[("", "")],
                (true, false) => &[],
            };
            let nodes = shown
                .iter()
                .enumerate()
                .map(|(i, (id, label))| UiNode {
                    index: i,
                    source: "app".to_string(),
                    element_type: if id.is_empty() && !is_canvas {
                        "StaticText"
                    } else {
                        "Button"
                    }
                    .to_string(),
                    identifier: (*id).to_string(),
                    label: (*label).to_string(),
                    enabled: true,
                    hittable: true,
                    is_on_screen: true,
                    frame: Self::frame(i),
                    ..UiNode::default()
                })
                .collect();
            let mut hierarchy = UiHierarchy {
                density: None,
                app_id: app_id.to_string(),
                state: "runningForeground".to_string(),
                viewport: Some(UiSize::new(390.0, 844.0)),
                truncated: false,
                hierarchy_hash: String::new(),
                unchanged: false,
                nodes,
            };
            hierarchy.hierarchy_hash = hierarchy.hierarchy_hash_hex();
            Ok(hierarchy)
        })
    }
    fn tap_point<'a>(
        &'a self,
        _: &'a str,
        point: UiPoint,
        _: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        if *self.ignores_taps.lock().unwrap() {
            return self.act("tap");
        }
        let mut screen = self.screen.lock().unwrap();
        let tapped = self.screens[*screen].iter().enumerate().find(|(i, _)| {
            let frame = Self::frame(*i);
            (frame.y..frame.bottom()).contains(&point.y)
        });
        if let Some((_, (_, label))) = tapped
            && let Some((_, _, to)) = self
                .links
                .iter()
                .find(|(from, name, _)| from == &*screen && name == label)
        {
            *screen = *to;
        }
        self.act("tap")
    }
    fn long_press_point<'a>(
        &'a self,
        _: &'a str,
        _: UiPoint,
        _: Option<u64>,
        _: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        self.act("long-press")
    }
    fn double_tap_point<'a>(
        &'a self,
        _: &'a str,
        _: UiPoint,
        _: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        self.act("double-tap")
    }
    fn swipe<'a>(&'a self, _: &'a SwipeParams, _: &'a CancellationToken) -> DriverFuture<'a, ()> {
        self.act("swipe")
    }
    fn input_text<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
        _: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        self.act("input")
    }
    fn erase_text<'a>(
        &'a self,
        _: &'a str,
        _: u32,
        _: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        self.act("erase")
    }
    fn press_key<'a>(
        &'a self,
        _: &'a str,
        _: &'a KeyPress,
        _: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        self.act("key")
    }
    fn hide_keyboard<'a>(&'a self, _: &'a str, _: &'a CancellationToken) -> DriverFuture<'a, ()> {
        self.act("hide-keyboard")
    }
    fn back<'a>(&'a self, _: &'a str, _: &'a CancellationToken) -> DriverFuture<'a, ()> {
        self.act("back")
    }
    fn last_viewport<'a>(&'a self, _: &'a CancellationToken) -> DriverFuture<'a, Option<UiSize>> {
        Box::pin(async { Ok(self.launch_viewport) })
    }
    /// Only asked by a run that may use checkpoints.
    fn checkpoint_scope<'a>(
        &'a self,
        _: &'a CancellationToken,
    ) -> DriverFuture<'a, Option<String>> {
        self.calls.lock().unwrap().push("checkpoint");
        let scope = self.saved_states.map(|_| "simulated".to_string());
        Box::pin(async move { Ok(scope) })
    }
    fn snapshot_app_state<'a>(
        &'a self,
        _: &'a str,
        dest: &'a Path,
        _: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        self.calls.lock().unwrap().push("snapshot");
        Box::pin(async move {
            if let Some(error) = self.saved_states.and_then(|states| states.save_error) {
                return Err(DriverError::InvalidArgument(error.to_string()));
            }
            std::fs::create_dir_all(dest)?;
            Ok(())
        })
    }
    fn restore_app_state<'a>(
        &'a self,
        _: &'a str,
        _: &'a Path,
        _: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        self.act("restore")
    }
    fn take_screenshot<'a>(
        &'a self,
        _: &'a str,
        _: &'a CancellationToken,
    ) -> DriverFuture<'a, Vec<u8>> {
        self.calls.lock().unwrap().push("screenshot");
        let picture = self.canvas.as_ref().map(|(_, picture)| picture.clone());
        Box::pin(async { Ok(picture.unwrap_or_default()) })
    }
    fn check_app_crash<'a>(
        &'a self,
        _: &'a str,
        _: u64,
        _: &'a CancellationToken,
    ) -> DriverFuture<'a, Option<DriverCrashSignal>> {
        Box::pin(async { Ok(self.crash.clone()) })
    }
    fn shutdown<'a>(&'a self) -> DriverFuture<'a, ()> {
        self.act("shutdown")
    }
}
