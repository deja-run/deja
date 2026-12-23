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
struct Sink(Mutex<Vec<StepTrace>>);

impl StepTraceSink for Sink {
    fn begin(&self) {
        self.0.lock().unwrap().clear();
    }

    fn record(&self, step: StepTrace) {
        self.0.lock().unwrap().push(step);
    }
}

/// Shows a "Buy" button until it is tapped, then "Done". Logs its calls.
struct Shop {
    caps: DriverCapabilities,
    log: Mutex<Vec<&'static str>>,
    screenshots_fail: bool,
}

impl Shop {
    fn new() -> Self {
        Self {
            caps: DriverCapabilities::with([DriverCapability::AccessibilityTree]),
            log: Mutex::default(),
            screenshots_fail: false,
        }
    }

    fn label(&self) -> &'static str {
        let tapped = self.log.lock().unwrap().contains(&"tap");
        if tapped { "Done" } else { "Buy" }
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
        let label = self.label();
        self.log.lock().unwrap().push("hierarchy");
        Box::pin(async move {
            Ok(UiHierarchy {
                app_id: app_id.to_string(),
                viewport: Some(UiSize::new(390.0, 844.0)),
                nodes: vec![UiNode {
                    element_type: "Button".to_string(),
                    label: label.to_string(),
                    hittable: true,
                    frame: UiRect::new(100.0, 200.0, 40.0, 20.0),
                    ..UiNode::default()
                }],
                ..UiHierarchy::default()
            })
        })
    }
    fn tap_point<'a>(&'a self, _: &'a str, _: UiPoint, _: Cancel<'a>) -> DriverFuture<'a, ()> {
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
    fn swipe<'a>(&'a self, _: &'a SwipeParams, _: Cancel<'a>) -> DriverFuture<'a, ()> {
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
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let ws = std::env::temp_dir().join(format!(
        "deja-step-traces-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("shop.yaml"), FLOW).unwrap();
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
    let steps = std::mem::take(&mut *sink.0.lock().unwrap());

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
    let steps = sink.0.lock().unwrap();
    assert_eq!(steps.len(), 7);
    assert!(steps.iter().all(|step| step.screenshot.is_none()));
}
