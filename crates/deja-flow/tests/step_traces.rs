//! Per-step traces (`FlowExecutionConfig::trace`).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use deja_core::{FailureCategory, StepTraceStatus, TraceTapPoint};
use deja_flow::{
    DriverCapabilities, DriverCapability, DriverCrashSignal, DriverError, DriverFuture,
    FlowExecutionConfig, FlowExecutionOutcome, FlowExecutor, KeyPress, LaunchOptions,
    OpenLinkOptions, PlatformDriver, StepTrace, StepTraceSink, SwipeParams, UiHierarchy, UiNode,
    UiPoint, UiRect, UiSize,
};
use tokio_util::sync::CancellationToken;

#[derive(Debug, Default)]
struct Sink {
    steps: Mutex<Vec<StepTrace>>,
    /// Counts the steps after this many instead of keeping them.
    limit: Option<usize>,
    dropped: AtomicU32,
}

impl StepTraceSink for Sink {
    fn begin(&self) {
        self.steps.lock().unwrap().clear();
    }

    fn record(&self, step: StepTrace) {
        if self.is_full() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        } else {
            self.steps.lock().unwrap().push(step);
        }
    }

    fn is_full(&self) -> bool {
        self.limit
            .is_some_and(|limit| self.steps.lock().unwrap().len() >= limit)
    }
}

/// Shows a "Buy" button until it is tapped, then "Done". Logs its calls.
struct Shop {
    caps: DriverCapabilities,
    log: Mutex<Vec<&'static str>>,
    screenshots_fail: bool,
    after_screenshot: AfterScreenshot,
    /// Where the last tap or swipe started.
    touched: Mutex<Option<UiPoint>>,
}

/// What the button does while a slow screenshot is taken.
#[derive(Clone, Copy, PartialEq)]
enum AfterScreenshot {
    Stays,
    /// It is 100 points further down after every screenshot.
    Moves,
    /// Only the first screenshot moves it.
    MovesOnce,
    /// It moves too, and the first hierarchy after every screenshot does not have it.
    Blinks,
}

impl Shop {
    fn new() -> Self {
        Self {
            caps: DriverCapabilities::with([DriverCapability::AccessibilityTree]),
            log: Mutex::default(),
            screenshots_fail: false,
            after_screenshot: AfterScreenshot::Stays,
            touched: Mutex::default(),
        }
    }

    fn label(&self) -> &'static str {
        let tapped = self.log.lock().unwrap().contains(&"tap");
        if tapped { "Done" } else { "Buy" }
    }

    fn button(&self) -> Option<UiRect> {
        let blinks = self.log.lock().unwrap().last() == Some(&"screenshot");
        if blinks && self.after_screenshot == AfterScreenshot::Blinks {
            return None;
        }
        let moved = match self.after_screenshot {
            AfterScreenshot::Stays => 0.0,
            AfterScreenshot::MovesOnce => 100.0 * self.count("screenshot").min(1) as f64,
            _ => 100.0 * self.count("screenshot") as f64,
        };
        Some(UiRect::new(100.0, 200.0 + moved, 40.0, 20.0))
    }

    fn done<'a>(&'a self, call: &'static str) -> DriverFuture<'a, ()> {
        self.log.lock().unwrap().push(call);
        Box::pin(async { Ok(()) })
    }

    fn count(&self, call: &str) -> usize {
        let log = self.log.lock().unwrap();
        log.iter().filter(|c| **c == call).count()
    }
}

type Cancel<'a> = &'a CancellationToken;

impl PlatformDriver for Shop {
    fn platform(&self) -> &'static str {
        "ios"
    }
    fn capabilities(&self) -> &DriverCapabilities {
        &self.caps
    }
    fn ensure_session<'a>(&'a self, _: Cancel<'a>) -> DriverFuture<'a, ()> {
        self.done("session")
    }
    fn launch_app<'a>(
        &'a self,
        _: &'a str,
        _: &'a LaunchOptions,
        _: Cancel<'a>,
    ) -> DriverFuture<'a, ()> {
        self.done("launch")
    }
    fn stop_app<'a>(&'a self, _: &'a str, _: Cancel<'a>) -> DriverFuture<'a, ()> {
        self.done("stop")
    }
    fn kill_app<'a>(&'a self, _: &'a str, _: Cancel<'a>) -> DriverFuture<'a, ()> {
        self.done("kill")
    }
    fn clear_state<'a>(&'a self, _: &'a str, _: Cancel<'a>) -> DriverFuture<'a, ()> {
        self.done("clear")
    }
    fn clear_keychain<'a>(&'a self, _: Cancel<'a>) -> DriverFuture<'a, ()> {
        self.done("keychain")
    }
    fn open_link<'a>(
        &'a self,
        _: Option<&'a str>,
        _: &'a str,
        _: &'a OpenLinkOptions,
        _: Cancel<'a>,
    ) -> DriverFuture<'a, ()> {
        self.done("link")
    }
    fn add_media<'a>(&'a self, _: &'a [PathBuf], _: Cancel<'a>) -> DriverFuture<'a, ()> {
        self.done("media")
    }
    fn hierarchy<'a>(
        &'a self,
        app_id: &'a str,
        _: bool,
        _: Option<&'a str>,
        _: Cancel<'a>,
    ) -> DriverFuture<'a, UiHierarchy> {
        let (label, button) = (self.label(), self.button());
        self.log.lock().unwrap().push("hierarchy");
        Box::pin(async move {
            Ok(UiHierarchy {
                app_id: app_id.to_string(),
                viewport: Some(UiSize::new(390.0, 844.0)),
                nodes: Vec::from_iter(button.map(|frame| UiNode {
                    element_type: "Button".to_string(),
                    label: label.to_string(),
                    hittable: true,
                    frame,
                    ..UiNode::default()
                })),
                ..UiHierarchy::default()
            })
        })
    }
    fn tap_point<'a>(&'a self, _: &'a str, at: UiPoint, _: Cancel<'a>) -> DriverFuture<'a, ()> {
        *self.touched.lock().unwrap() = Some(at);
        self.done("tap")
    }
    fn long_press_point<'a>(
        &'a self,
        _: &'a str,
        _: UiPoint,
        _: Option<u64>,
        _: Cancel<'a>,
    ) -> DriverFuture<'a, ()> {
        self.done("press")
    }
    fn double_tap_point<'a>(
        &'a self,
        _: &'a str,
        _: UiPoint,
        _: Cancel<'a>,
    ) -> DriverFuture<'a, ()> {
        self.done("double")
    }
    fn swipe<'a>(&'a self, params: &'a SwipeParams, _: Cancel<'a>) -> DriverFuture<'a, ()> {
        *self.touched.lock().unwrap() = Some(params.start);
        self.done("swipe")
    }
    fn input_text<'a>(&'a self, _: &'a str, _: &'a str, _: Cancel<'a>) -> DriverFuture<'a, ()> {
        self.done("input")
    }
    fn erase_text<'a>(&'a self, _: &'a str, _: u32, _: Cancel<'a>) -> DriverFuture<'a, ()> {
        self.done("erase")
    }
    fn press_key<'a>(&'a self, _: &'a str, _: &'a KeyPress, _: Cancel<'a>) -> DriverFuture<'a, ()> {
        self.done("key")
    }
    fn hide_keyboard<'a>(&'a self, _: &'a str, _: Cancel<'a>) -> DriverFuture<'a, ()> {
        self.done("keyboard")
    }
    fn back<'a>(&'a self, _: &'a str, _: Cancel<'a>) -> DriverFuture<'a, ()> {
        self.done("back")
    }
    fn take_screenshot<'a>(&'a self, _: &'a str, _: Cancel<'a>) -> DriverFuture<'a, Vec<u8>> {
        let label = self.label();
        self.log.lock().unwrap().push("screenshot");
        Box::pin(async move {
            if self.screenshots_fail {
                return Err(DriverError::Cancelled);
            }
            Ok(label.as_bytes().to_vec())
        })
    }
    fn check_app_crash<'a>(
        &'a self,
        _: &'a str,
        _: u64,
        _: Cancel<'a>,
    ) -> DriverFuture<'a, Option<DriverCrashSignal>> {
        Box::pin(async { Ok(None) })
    }
    fn shutdown<'a>(&'a self) -> DriverFuture<'a, ()> {
        self.done("shutdown")
    }
}

const FLOW: &str = "appId: dev.deja.shop\n---\n- launchApp\n- tapOn: Buy\n- tapOn:\n    text: Rate us\n    optional: true\n- runFlow:\n    when:\n      visible: Nothing\n    commands:\n      - back\n- inputText: hunter2\n- swipe:\n    start: 50%, 80%\n    end: 50%, 20%\n- assertVisible: Missing\n";

async fn run(shop: &Shop, sink: Option<Arc<Sink>>) -> FlowExecutionOutcome {
    run_flow(shop, sink, FLOW).await
}

async fn run_flow(shop: &Shop, sink: Option<Arc<Sink>>, flow: &str) -> FlowExecutionOutcome {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let ws = std::env::temp_dir().join(format!(
        "deja-step-traces-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("shop.yaml"), flow).unwrap();
    let mut config = FlowExecutionConfig::new(ws.clone());
    config.default_step_timeout = std::time::Duration::from_millis(50);
    config.trace = sink.map(|sink| sink as Arc<dyn StepTraceSink>);
    let outcome = FlowExecutor::new(config)
        .execute_file(shop, Path::new("shop.yaml"), &CancellationToken::new())
        .await;
    std::fs::remove_dir_all(ws).unwrap();
    outcome
}

#[tokio::test]
async fn steps_are_recorded_with_the_screen_they_acted_on() {
    let (shop, sink) = (Shop::new(), Arc::new(Sink::default()));
    let outcome = run(&shop, Some(Arc::clone(&sink))).await;
    let failed = outcome.failed_step.unwrap();
    let steps = std::mem::take(&mut *sink.steps.lock().unwrap());

    use StepTraceStatus::{Failed, Passed, Skipped};
    let seen: Vec<_> = steps
        .iter()
        .map(|step| {
            let record = &step.record;
            let shot = step.screenshot.as_deref().unwrap_or_default();
            (
                record.action.as_str(),
                record.status,
                record.flow_line.unwrap(),
                std::str::from_utf8(shot).unwrap(),
            )
        })
        .collect();
    assert_eq!(
        seen,
        [
            ("launchApp", Passed, 3, "Buy"),
            // The screen before the tap, with the button that was tapped.
            ("tapOn", Passed, 4, "Buy"),
            ("tapOn", Skipped, 5, "Done"),
            ("runFlow", Skipped, 8, ""),
            ("inputText", Passed, 13, "Done"),
            ("swipe", Passed, 14, "Done"),
            ("assertVisible", Failed, 17, "Done"),
        ]
    );
    let point = |x, y| {
        Some(TraceTapPoint {
            x,
            y,
            viewport_width: 390.0,
            viewport_height: 844.0,
        })
    };
    assert_eq!(steps[1].record.tap_point, point(120.0, 210.0));
    assert_eq!(steps[2].record.tap_point, None);
    let swipe = steps[5].record.tap_point.unwrap();
    assert!((swipe.x - 195.0).abs() < 1.0 && (swipe.y - 675.2).abs() < 1.0);
    for (at, label) in [(1, "Buy"), (4, "Done"), (6, "Done")] {
        let tree = steps[at].record.hierarchy.as_ref().unwrap();
        assert_eq!(tree.nodes[0].label.as_deref(), Some(label), "step {at}");
    }
    assert!(!steps[4].record.command.contains("hunter2"));
    assert_eq!(steps[0].record.flow_file.as_deref(), Some("shop.yaml"));

    let last = &steps[6];
    assert_eq!(last.step_index, failed.step_index);
    let error = last.record.error.as_ref().unwrap();
    assert_eq!(error.message, failed.message);
    assert_eq!(error.category, Some(FailureCategory::ProductAssertion));
}

#[tokio::test]
async fn tracing_is_free_when_off_and_never_changes_the_result() {
    let plain = Shop::new();
    let expected = run(&plain, None).await;
    assert_eq!(plain.count("screenshot"), 0);

    let traced = Shop {
        screenshots_fail: true,
        ..Shop::new()
    };
    let sink = Arc::new(Sink::default());
    let outcome = run(&traced, Some(Arc::clone(&sink))).await;
    assert_eq!(outcome.failed_step, expected.failed_step);
    assert_eq!(outcome.failure, expected.failure);
    assert_eq!(outcome.timing.steps.len(), expected.timing.steps.len());
    assert!(traced.count("screenshot") > 0);
    let steps = sink.steps.lock().unwrap();
    assert_eq!(steps.len(), 7);
    assert!(steps.iter().all(|step| step.screenshot.is_none()));
}

#[tokio::test]
async fn a_gesture_never_uses_a_point_from_before_a_slow_screenshot() {
    for after_screenshot in [AfterScreenshot::Moves, AfterScreenshot::Blinks] {
        for (gesture, command) in [
            ("tap", "- tapOn: Buy"),
            (
                "swipe",
                "- swipe:\n    from: Buy\n    start: 50%, 50%\n    end: 50%, 10%",
            ),
        ] {
            let (shop, sink) = (
                Shop {
                    after_screenshot,
                    ..Shop::new()
                },
                Arc::new(Sink::default()),
            );
            let flow = format!("appId: dev.deja.shop\n---\n- launchApp\n{command}\n");
            let outcome = run_flow(&shop, Some(Arc::clone(&sink)), &flow).await;
            assert!(outcome.passed, "{gesture}: {:?}", outcome.failed_step);

            let log = shop.log.lock().unwrap().clone();
            let at = log.iter().position(|call| *call == gesture).unwrap();
            assert_eq!(log[at - 1], "hierarchy", "{gesture}: {log:?}");
            let earlier = log[..at].iter().filter(|c| **c == "screenshot").count();
            assert!(earlier > 1, "{gesture}: {log:?}");
            let y = 210.0 + 100.0 * earlier as f64;
            let touched = shop.touched.lock().unwrap().unwrap();
            assert_eq!((touched.x, touched.y), (120.0, y), "{gesture}");

            let steps = sink.steps.lock().unwrap();
            let record = &steps[1].record;
            let point = record.tap_point.unwrap();
            assert_eq!((point.x, point.y), (120.0, y), "{gesture}");
            let frame = record.hierarchy.as_ref().unwrap().nodes[0].frame.unwrap();
            assert_eq!(frame.y + 10.0, y, "{gesture}");
            assert!(
                steps[1].screenshot.is_none(),
                "{gesture}: no screenshot shows the target where it was touched"
            );
        }
    }
}

#[tokio::test]
async fn a_screenshot_retaken_after_the_target_moved_is_kept() {
    let shop = Shop {
        after_screenshot: AfterScreenshot::MovesOnce,
        ..Shop::new()
    };
    let sink = Arc::new(Sink::default());
    let flow = "appId: dev.deja.shop\n---\n- tapOn: Buy\n";
    let outcome = run_flow(&shop, Some(Arc::clone(&sink)), flow).await;
    assert!(outcome.passed, "{:?}", outcome.failed_step);
    assert_eq!(shop.touched.lock().unwrap().unwrap().y, 310.0);
    assert_eq!(shop.count("screenshot"), 2);
    let steps = sink.steps.lock().unwrap();
    assert_eq!(steps[0].screenshot.as_deref(), Some(&b"Buy"[..]));
    assert_eq!(steps[0].record.tap_point.unwrap().y, 310.0);
}

#[tokio::test]
async fn a_full_sink_costs_no_device_calls() {
    const FLOW: &str = "appId: dev.deja.shop\n---\n- launchApp\n- tapOn: Buy\n- hideKeyboard\n- swipe:\n    start: 50%, 80%\n    end: 50%, 20%\n";
    let plain = Shop::new();
    assert!(run_flow(&plain, None, FLOW).await.passed);

    let shop = Shop::new();
    let sink = Arc::new(Sink {
        limit: Some(0),
        ..Sink::default()
    });
    assert!(run_flow(&shop, Some(Arc::clone(&sink)), FLOW).await.passed);
    assert_eq!(sink.dropped.load(Ordering::Relaxed), 4);
    assert_eq!(shop.count("screenshot"), 0);
    assert_eq!(shop.count("hierarchy"), plain.count("hierarchy"));
}

#[tokio::test]
async fn an_optional_run_flow_that_failed_is_recorded_as_skipped() {
    const FLOW: &str = "appId: dev.deja.shop\n---\n- launchApp\n- runFlow:\n    optional: true\n    commands:\n      - hideKeyboard\n      - assertVisible: Missing\n- hideKeyboard\n";
    let (shop, sink) = (Shop::new(), Arc::new(Sink::default()));
    let outcome = run_flow(&shop, Some(Arc::clone(&sink)), FLOW).await;
    assert!(outcome.passed, "{:?}", outcome.failed_step);
    let steps = sink.steps.lock().unwrap();

    use StepTraceStatus::{Failed, Passed, Skipped};
    let seen: Vec<_> = steps
        .iter()
        .map(|step| (step.record.action.as_str(), step.record.status))
        .collect();
    assert_eq!(
        seen,
        [
            ("launchApp", Passed),
            ("hideKeyboard", Passed),
            ("assertVisible", Failed),
            ("runFlow", Skipped),
            ("hideKeyboard", Passed),
        ]
    );
    let wrapper = &steps[3].record;
    assert_eq!(wrapper.flow_file.as_deref(), Some("shop.yaml"));
    assert_eq!(wrapper.flow_line, Some(4));
    let (reason, child) = (&wrapper.error, &steps[2].record.error);
    assert!(reason.is_some());
    assert_eq!(reason, child);
}
