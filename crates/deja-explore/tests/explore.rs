//! `explore_goal` against a scripted app: no device, no network, no model.

use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use deja_core::{ObservationSource, UiTransitionGraph, create_redactor, spellings};
use deja_explore::{
    ChooseContext, Chooser, ChooserError, ChooserFuture, ExploreAction, ExploreError,
    ExploreOptions, ExploreReport, GraphFrontierChooser, OcrFallback, OcrFrame, OcrFuture,
    OcrProvider, StopReason, explore_goal,
};
use deja_flow::{
    CancellationToken, DriverCapabilities, DriverCapability, DriverCrashSignal, DriverError,
    DriverFuture, FlowExecutionConfig, KeyPress, LaunchOptions, OpenLinkOptions, PlatformDriver,
    SwipeParams, UiHierarchy, UiNode, UiPoint, UiRect, UiSize,
};
use deja_store::{SqliteStoreOptions, SqliteWalkStore};

const APP: &str = "dev.deja.shop";

/// `(type, id, label)`. The tree does not have rows of the type `Canvas`: they are only drawn. With one
/// of the type `Busy`, there is no tree at all.
type Row = (&'static str, &'static str, String);

/// Screens as `(name, rows)`. The first one is where the app starts.
struct App {
    screens: Vec<(&'static str, Vec<Row>)>,
    /// `(screen, label or id) -> screen`.
    taps: Vec<(&'static str, &'static str, &'static str)>,
    /// Taps on this label work only until the app is launched a second time.
    works_once: Option<&'static str>,
    caps: DriverCapabilities,
    state: Mutex<AppState>,
}

#[derive(Default)]
struct AppState {
    stack: Vec<&'static str>,
    launches: usize,
    cleared: usize,
    typed: BTreeMap<String, String>,
    focus: Option<String>,
    log: Vec<String>,
}

fn row(kind: &'static str, id: &'static str, label: &str) -> Row {
    (kind, id, label.to_string())
}

fn is_field(kind: &str) -> bool {
    matches!(kind, "TextField" | "EditText")
}

fn shop() -> App {
    App {
        screens: vec![
            (
                "home",
                vec![
                    row("Heading", "", "Shop"),
                    row("Button", "delete_all", "Delete account"),
                    row("Button", "", "Offers (3)"),
                    row("Button", "menu_btn", "Menu"),
                ],
            ),
            ("blank", vec![]),
            ("offers", vec![row("Heading", "", "Offers")]),
            (
                "menu",
                vec![
                    row("Heading", "", "Menu"),
                    row("Button", "", "Help + FAQ"),
                    row("Button", "", "Settings"),
                ],
            ),
            ("help", vec![row("Heading", "", "Answers")]),
            (
                "settings",
                vec![
                    row("Heading", "", "Settings"),
                    row("Switch", "dark", "Dark mode"),
                ],
            ),
        ],
        taps: vec![
            ("home", "Offers (3)", "offers"),
            ("home", "Menu", "menu"),
            ("menu", "Help + FAQ", "help"),
            ("menu", "Settings", "settings"),
        ],
        works_once: None,
        caps: DriverCapabilities::with([
            DriverCapability::AccessibilityTree,
            DriverCapability::SystemBack,
            DriverCapability::ClearState,
        ]),
        state: Mutex::default(),
    }
}

impl App {
    fn rows(&self, screen: &str) -> &[Row] {
        &self
            .screens
            .iter()
            .find(|(name, _)| *name == screen)
            .unwrap()
            .1
    }

    fn frame(index: usize) -> UiRect {
        UiRect::new(20.0, 50.0 * (index + 1) as f64, 200.0, 40.0)
    }

    fn log(&self) -> Vec<String> {
        self.state.lock().unwrap().log.clone()
    }
}

fn done<'a, T: Send + 'a>(value: T) -> DriverFuture<'a, T> {
    Box::pin(std::future::ready(Ok(value)))
}

impl PlatformDriver for App {
    fn platform(&self) -> &'static str {
        "android"
    }

    fn capabilities(&self) -> &DriverCapabilities {
        &self.caps
    }

    /// Like the web driver, which opens an empty page for every new flow.
    fn ensure_session<'a>(&'a self, _: &'a CancellationToken) -> DriverFuture<'a, ()> {
        self.state.lock().unwrap().stack = vec!["blank"];
        done(())
    }

    fn launch_app<'a>(
        &'a self,
        app_id: &'a str,
        opts: &'a LaunchOptions,
        _: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        assert_eq!(app_id, APP);
        let mut state = self.state.lock().unwrap();
        state.stack = vec![self.screens[0].0];
        state.launches += 1;
        state.cleared += usize::from(opts.clear_state);
        state.typed.clear();
        state.focus = None;
        state.log.push("launch".into());
        done(())
    }

    fn hierarchy<'a>(
        &'a self,
        _: &'a str,
        _: bool,
        _: Option<&'a str>,
        _: &'a CancellationToken,
    ) -> DriverFuture<'a, UiHierarchy> {
        let state = self.state.lock().unwrap();
        let rows = self.rows(state.stack.last().unwrap());
        if rows.iter().any(|(kind, ..)| *kind == "Busy") {
            return Box::pin(std::future::ready(Err(DriverError::TreeBusy {
                operation: "hierarchy".into(),
                consecutive: 5,
                retry_after_ms: 5000,
                detail: "never idle".into(),
            })));
        }
        let nodes = rows
            .iter()
            .enumerate()
            .filter(|(_, (kind, ..))| *kind != "Canvas")
            .map(|(index, (kind, id, label))| UiNode {
                index,
                element_type: (*kind).to_string(),
                identifier: (*id).to_string(),
                // The Android driver reports the text of a field here, or else its hint.
                label: match state.typed.get(*id) {
                    Some(typed) if is_field(kind) => typed.clone(),
                    _ => label.clone(),
                },
                placeholder_value: is_field(kind).then(|| label.clone()),
                value: state.typed.get(*id).filter(|_| !is_field(kind)).cloned(),
                has_focus: state.focus.as_deref() == Some(*id),
                hittable: true,
                frame: Self::frame(index),
                ..UiNode::default()
            })
            .collect();
        done(UiHierarchy {
            app_id: APP.into(),
            viewport: Some(UiSize::new(390.0, 844.0)),
            nodes,
            ..UiHierarchy::default()
        })
    }

    fn tap_point<'a>(
        &'a self,
        _: &'a str,
        point: UiPoint,
        _: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        let mut state = self.state.lock().unwrap();
        let screen = *state.stack.last().unwrap();
        let (kind, id, label) = self
            .rows(screen)
            .iter()
            .enumerate()
            .find(|(index, _)| {
                let frame = Self::frame(*index);
                point.y >= frame.y && point.y <= frame.bottom()
            })
            .unwrap()
            .1;
        state.log.push(format!("tap {label}"));
        let broken = self.works_once == Some(label.as_str()) && state.launches > 1;
        if is_field(kind) {
            state.focus = Some((*id).to_string());
        } else if *kind == "Switch" {
            state.typed.insert((*id).to_string(), "1".into());
        } else if !broken
            && let Some((_, _, next)) = self
                .taps
                .iter()
                .find(|(from, name, _)| *from == screen && *name == label)
        {
            state.stack.push(next);
        }
        done(())
    }

    fn back<'a>(&'a self, _: &'a str, _: &'a CancellationToken) -> DriverFuture<'a, ()> {
        let mut state = self.state.lock().unwrap();
        if state.stack.len() > 1 {
            state.stack.pop();
        }
        state.log.push("back".into());
        done(())
    }

    fn input_text<'a>(
        &'a self,
        _: &'a str,
        text: &'a str,
        _: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        let mut state = self.state.lock().unwrap();
        let field = state.focus.clone().unwrap();
        state.typed.insert(field, text.to_string());
        state.log.push(format!("type {text}"));
        done(())
    }

    fn swipe<'a>(&'a self, _: &'a SwipeParams, _: &'a CancellationToken) -> DriverFuture<'a, ()> {
        self.state.lock().unwrap().log.push("swipe".into());
        done(())
    }

    fn stop_app<'a>(&'a self, _: &'a str, _: &'a CancellationToken) -> DriverFuture<'a, ()> {
        done(())
    }
    fn kill_app<'a>(&'a self, _: &'a str, _: &'a CancellationToken) -> DriverFuture<'a, ()> {
        done(())
    }
    fn clear_state<'a>(&'a self, _: &'a str, _: &'a CancellationToken) -> DriverFuture<'a, ()> {
        done(())
    }
    fn clear_keychain<'a>(&'a self, _: &'a CancellationToken) -> DriverFuture<'a, ()> {
        done(())
    }
    fn open_link<'a>(
        &'a self,
        _: Option<&'a str>,
        _: &'a str,
        _: &'a OpenLinkOptions,
        _: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        done(())
    }
    fn add_media<'a>(&'a self, _: &'a [PathBuf], _: &'a CancellationToken) -> DriverFuture<'a, ()> {
        done(())
    }
    fn long_press_point<'a>(
        &'a self,
        _: &'a str,
        _: UiPoint,
        _: Option<u64>,
        _: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        done(())
    }
    fn double_tap_point<'a>(
        &'a self,
        _: &'a str,
        _: UiPoint,
        _: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        done(())
    }
    fn erase_text<'a>(
        &'a self,
        _: &'a str,
        _: u32,
        _: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        done(())
    }
    fn press_key<'a>(
        &'a self,
        _: &'a str,
        _: &'a KeyPress,
        _: &'a CancellationToken,
    ) -> DriverFuture<'a, ()> {
        done(())
    }
    fn hide_keyboard<'a>(&'a self, _: &'a str, _: &'a CancellationToken) -> DriverFuture<'a, ()> {
        done(())
    }
    fn take_screenshot<'a>(
        &'a self,
        _: &'a str,
        _: &'a CancellationToken,
    ) -> DriverFuture<'a, Vec<u8>> {
        let mut state = self.state.lock().unwrap();
        state.log.push("screenshot".into());
        let (width, height) = (390.0, 844.0);
        let lines: Vec<_> = self
            .rows(state.stack.last().unwrap())
            .iter()
            .enumerate()
            .map(|(index, (_, _, label))| {
                let frame = Self::frame(index);
                serde_json::json!({
                    "text": label,
                    "confidence": 1.0,
                    "x": frame.x / width,
                    // Like Vision, from the bottom.
                    "y": 1.0 - frame.bottom() / height,
                    "width": frame.width / width,
                    "height": frame.height / height,
                })
            })
            .collect();
        let picture = serde_json::json!({ "width": 390, "height": 844, "lines": lines });
        done(picture.to_string().into_bytes())
    }
    fn check_app_crash<'a>(
        &'a self,
        _: &'a str,
        _: u64,
        _: &'a CancellationToken,
    ) -> DriverFuture<'a, Option<DriverCrashSignal>> {
        done(None)
    }
    fn shutdown<'a>(&'a self) -> DriverFuture<'a, ()> {
        done(())
    }
}

/// Stands in for a model: plays back answers and keeps what it was shown.
#[derive(Default)]
struct Scripted {
    answers: Mutex<VecDeque<Result<ExploreAction, ChooserError>>>,
    seen: Mutex<Vec<String>>,
}

impl Scripted {
    fn new(answers: impl IntoIterator<Item = ExploreAction>) -> Self {
        Self {
            answers: Mutex::new(answers.into_iter().map(Ok).collect()),
            seen: Mutex::default(),
        }
    }
}

impl Chooser for Scripted {
    fn name(&self) -> &str {
        "scripted"
    }

    fn choose<'a>(&'a self, context: &'a ChooseContext<'a>) -> ChooserFuture<'a> {
        let mut seen = self.seen.lock().unwrap();
        seen.push(format!("{context:?}"));
        let next = self.answers.lock().unwrap().pop_front();
        Box::pin(std::future::ready(
            next.unwrap_or(Err(ChooserError::NothingLeft)),
        ))
    }

    fn model_calls(&self) -> u64 {
        self.seen.lock().unwrap().len() as u64
    }
}

fn tap(element: &str) -> ExploreAction {
    ExploreAction::TapOn {
        element: element.into(),
    }
}

fn assert_text(text: &str) -> ExploreAction {
    ExploreAction::AssertVisible { text: text.into() }
}

fn options(goal: &str) -> ExploreOptions {
    let mut flow = FlowExecutionConfig::new(std::env::temp_dir());
    flow.default_step_timeout = Duration::from_millis(50);
    flow.redactor = create_redactor("/work/app", None, &["hunter22".to_string()]);
    ExploreOptions {
        goal: goal.into(),
        app_id: APP.into(),
        build_fingerprint: "b".repeat(64),
        max_steps: 15,
        max_depth: None,
        flow,
        forbidden_values: vec![],
        verification_timeout: Duration::from_secs(5),
        settle_interval: Duration::ZERO,
        ocr: None,
    }
}

async fn explore(app: &App, chooser: &dyn Chooser, options: &ExploreOptions) -> ExploreReport {
    let mut graph = UiTransitionGraph::new(APP, "android");
    explore_goal(
        app,
        chooser,
        &mut graph,
        None,
        options,
        &CancellationToken::new(),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn finds_a_goal_without_a_model_and_verifies_it_from_a_clean_state() {
    let app = shop();
    let report = explore(&app, &GraphFrontierChooser, &options("Open the settings")).await;
    assert!(report.passed, "{report:#?}");
    assert_eq!(report.stop_reason, StopReason::Done);
    assert_eq!((report.model_calls, report.assertions), (0, 2));
    // The menu shows `Settings` too, so only `Dark mode` proves that the flow got there.
    // `Offers` came first and was a detour, so the flow leaves it out.
    assert_eq!(
        report.yaml.as_deref().unwrap(),
        "# Goal: Open the settings\nappId: \"dev.deja.shop\"\n---\n- launchApp:\n    clearState: true\n\
         - tapOn:\n    id: \"menu_btn\"\n- tapOn:\n    text: \"Settings\"\n- assertVisible: \"Settings\"\n\
         - assertVisible: \"Dark mode\"\n"
    );
    let log = app.log();
    assert_eq!(
        log[log.len() - 3..],
        ["launch", "tap Menu", "tap Settings"],
        "the verification is a run of its own"
    );
    assert_eq!(app.state.lock().unwrap().cleared, 2);
    assert!(!log.contains(&"tap Delete account".to_string()));
}

#[tokio::test]
async fn a_known_graph_leads_straight_to_the_goal() {
    let mut graph = UiTransitionGraph::new(APP, "android");
    let mut options = options("Open the settings");
    let cancel = CancellationToken::new();
    let mut taps = Vec::new();
    for _ in 0..2 {
        let app = shop();
        let report = explore_goal(
            &app,
            &GraphFrontierChooser,
            &mut graph,
            None,
            &options,
            &cancel,
        )
        .await
        .unwrap();
        assert!(report.passed);
        taps.push((report.steps.len(), report.new_screens));
    }
    assert!(taps[1].0 < taps[0].0, "{taps:?}");
    assert_eq!(taps[1], (4, 0), "menu, settings, assert, done");

    options.max_steps = 0;
    let err = explore_goal(
        &shop(),
        &GraphFrontierChooser,
        &mut graph,
        None,
        &options,
        &cancel,
    )
    .await;
    assert!(matches!(err, Err(ExploreError::InvalidOptions(_))));
}

#[tokio::test]
async fn refuses_a_flow_that_would_hold_a_credential_in_any_spelling() {
    // URL encoding keeps the `.` and base64 has a `+`, which selectors escape.
    let secret = "shopper.k/\"o'>>@example.com".to_string();
    let mut options = options("Read the profile");
    options.forbidden_values = vec![secret.clone()];
    let forms = spellings(&secret);
    assert!(forms.iter().any(|form| form.contains("%40example.com")));
    assert!(forms.iter().any(|form| form.contains('+')), "{forms:?}");
    for shown in forms {
        let mut app = shop();
        app.screens[0].1.push(row("Text", "", &shown));
        let model = Scripted::new([assert_text(&shown), ExploreAction::Done]);
        let mut graph = UiTransitionGraph::new(APP, "android");
        let result = explore_goal(
            &app,
            &model,
            &mut graph,
            None,
            &options,
            &CancellationToken::new(),
        )
        .await;
        let Err(err @ ExploreError::ForbiddenValue) = result else {
            panic!("{shown}: {result:#?}");
        };
        assert!(!err.to_string().contains(&shown));
        assert_eq!(app.state.lock().unwrap().launches, 1, "not even verified");
    }
}

#[tokio::test]
async fn saves_the_graph_even_if_the_goal_is_not_found() {
    let root = std::env::temp_dir().join(format!("deja-explore-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let store = SqliteWalkStore::open_writable(SqliteStoreOptions::new(&root)).unwrap();
    let mut graph = UiTransitionGraph::new(APP, "android");
    let report = explore_goal(
        &shop(),
        &GraphFrontierChooser,
        &mut graph,
        Some(&store),
        &options("Find the lottery"),
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    assert!(!report.passed);
    assert_eq!(report.yaml, None);
    let stored = store.load_graph(APP, "android", None).unwrap();
    assert_eq!(stored.nodes.len(), 5, "{}", stored.to_agent_summary());
    assert_eq!(stored.nodes.len(), graph.nodes.len());
    let sum = |graph: &UiTransitionGraph| graph.nodes.iter().map(|n| n.visit_count).sum::<u64>();
    assert_eq!(sum(&stored), sum(&graph));
    assert_eq!(stored.edges.len(), graph.edges.len());
    assert_eq!(
        stored
            .shortest_path("launch", "Settings")
            .unwrap()
            .steps
            .len(),
        3
    );
    store.close();
    std::fs::remove_dir_all(&root).unwrap();
}

#[tokio::test]
async fn fills_forms_with_variables_and_never_shows_their_values() {
    let mut app = shop();
    app.screens = vec![
        (
            "login",
            vec![
                row("Heading", "", "Welcome"),
                row("TextField", "email", "Email"),
                row("TextField", "password", "Password"),
                row("Button", "", "Log in"),
                row("Button", "", "Hint hunter22"),
            ],
        ),
        ("feed", vec![row("Heading", "", "Your feed")]),
    ];
    app.taps = vec![("login", "Log in", "feed")];
    let mut options = options("Log in and see the feed");
    options.flow.env = BTreeMap::from([
        ("TEST_EMAIL".to_string(), "user@example.com".to_string()),
        ("TEST_PASSWORD".to_string(), "hunter22".to_string()),
    ]);
    let report = explore(&app, &GraphFrontierChooser, &options).await;
    assert!(report.passed, "{report:#?}");
    let yaml = report.yaml.as_deref().unwrap();
    assert!(yaml.contains("- inputText: \"${TEST_PASSWORD}\""), "{yaml}");
    assert!(app.log().contains(&"type hunter22".to_string()));
    assert!(!format!("{report:?}").contains("hunter22"));

    let model = Scripted::default();
    let _ = explore(&app, &model, &options).await;
    let seen = model.seen.lock().unwrap().join("\n");
    assert!(seen.contains("TEST_PASSWORD"));
    assert!(!seen.contains("hunter22") && !seen.contains("user@example.com"));
}

#[tokio::test]
async fn text_typed_into_an_android_field_stays_out_of_the_graph() {
    const TYPED: &str = "my-private-typed-text";
    let root = std::env::temp_dir().join(format!("deja-explore-typed-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let store = SqliteWalkStore::open_writable(SqliteStoreOptions::new(&root)).unwrap();
    let mut app = shop();
    app.screens[0].1 = vec![
        row("Heading", "", "Profile"),
        // Without an id, so its name is all that tells it apart.
        row("EditText", "", "About you"),
        row("Button", "menu_btn", "Menu"),
    ];
    let model = Scripted::new([
        ExploreAction::InputText {
            element: Some("text=about you".into()),
            text: TYPED.into(),
        },
        // It is still the same field on the same screen.
        tap("text=about you"),
        assert_text(TYPED),
        tap("id=menu_btn"),
    ]);
    let mut graph = UiTransitionGraph::new(APP, "android");
    let report = explore_goal(
        &app,
        &model,
        &mut graph,
        Some(&store),
        &options("Fill in the profile"),
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    assert!(app.log().contains(&format!("type {TYPED}")));
    let ok: Vec<bool> = report.steps.iter().map(|step| step.ok).collect();
    assert_eq!(ok, [true, true, false, true], "{report:#?}");
    let profile = &report.steps[0].screen_fingerprint;
    assert!(
        report
            .steps
            .iter()
            .all(|step| step.screen_fingerprint == *profile)
    );

    let stored = store.load_graph(APP, "android", None).unwrap();
    assert_eq!(stored.nodes.len(), 2, "profile and menu: {stored:#?}");
    assert!(!format!("{graph:?} {stored:?}").contains(TYPED));
    store.close();
    for file in std::fs::read_dir(root.join(".deja/memory")).unwrap() {
        let path = file.unwrap().path();
        let bytes = std::fs::read(&path).unwrap();
        let leaked = bytes
            .windows(TYPED.len())
            .any(|part| part == TYPED.as_bytes());
        assert!(!leaked, "{}", path.display());
    }
    std::fs::remove_dir_all(&root).unwrap();
}

#[tokio::test]
async fn a_model_must_assert_before_it_is_done() {
    let app = shop();
    let model = Scripted::new([
        tap("id=menu_btn"),
        ExploreAction::Done,
        assert_text("Not on the screen"),
        assert_text("Menu"),
        ExploreAction::Done,
    ]);
    let report = explore(&app, &model, &options("Open the menu")).await;
    assert!(report.passed, "{report:#?}");
    let ok: Vec<bool> = report.steps.iter().map(|step| step.ok).collect();
    assert_eq!(ok, [true, false, false, true, true]);
    assert!(report.steps[1].note.contains("assert"));
    assert_eq!(report.model_calls, 5);

    // An action after the assertion makes it worthless.
    let model = Scripted::new([assert_text("Shop"), tap("id=menu_btn"), ExploreAction::Done]);
    let report = explore(&shop(), &model, &options("Open the menu")).await;
    assert!(!report.passed);
    assert_eq!(report.yaml, None);
}

#[tokio::test]
async fn a_flow_that_fails_its_verification_does_not_pass() {
    let mut app = shop();
    app.works_once = Some("Settings");
    let report = explore(&app, &GraphFrontierChooser, &options("Open the settings")).await;
    assert_eq!(report.stop_reason, StopReason::Done);
    assert!(!report.passed);
    assert!(report.yaml.is_some(), "kept for review");
    assert_eq!(report.failed_step.unwrap().command, "assertVisible");
    assert!(report.errors[0].contains("verification"));
}

#[tokio::test]
async fn stops_when_nothing_changes_or_the_model_goes_in_circles() {
    // Three different actions without any effect.
    let model = Scripted::new([
        tap("id=delete_all"),
        ExploreAction::Scroll,
        ExploreAction::Back,
        tap("id=menu_btn"),
    ]);
    let report = explore(&shop(), &model, &options("x")).await;
    assert_eq!(report.stop_reason, StopReason::Loop);
    assert_eq!(report.steps.len(), 3);

    // Every action has an effect, but it is always the same one.
    let model = Scripted::new((0..20).map(|step| match step % 2 {
        0 => tap("id=menu_btn"),
        _ => ExploreAction::Back,
    }));
    let report = explore(&shop(), &model, &options("x")).await;
    assert_eq!(report.stop_reason, StopReason::Loop);
    assert_eq!(report.steps.len(), 5);

    let model = Scripted::new([tap("id=menu_btn"), tap("text=settings"), assert_text("x")]);
    let mut bounded = options("x");
    bounded.max_steps = 2;
    let report = explore(&shop(), &model, &bounded).await;
    assert_eq!(report.stop_reason, StopReason::MaxSteps);
    assert_eq!(report.steps.len(), 2);

    let model = Scripted::new([tap("id=menu_btn"), tap("text=settings"), assert_text("x")]);
    bounded.max_steps = 9;
    bounded.max_depth = Some(2);
    let report = explore(&shop(), &model, &bounded).await;
    assert_eq!(report.stop_reason, StopReason::MaxDepth);
}

#[tokio::test]
async fn an_assertion_as_the_last_step_can_still_finish() {
    let mut bounded = options("Open the menu");
    bounded.max_steps = 2;
    let steps = [tap("id=menu_btn"), assert_text("Menu")];
    let model = Scripted::new(steps.clone().into_iter().chain([ExploreAction::Done]));
    let report = explore(&shop(), &model, &bounded).await;
    assert!(report.passed, "{report:#?}");
    assert_eq!(report.stop_reason, StopReason::Done);

    // Anything else is one step too many, and is not done.
    let app = shop();
    let model = Scripted::new(steps.into_iter().chain([tap("text=settings")]));
    let report = explore(&app, &model, &bounded).await;
    assert_eq!(report.stop_reason, StopReason::MaxSteps);
    assert_eq!(report.steps.len(), 2);
    assert_eq!(app.log(), ["launch", "tap Menu"]);
}

#[tokio::test]
async fn a_control_that_only_a_secret_tells_apart_is_not_tapped() {
    let mut app = shop();
    app.screens[0].1.push(row("Button", "account", "Personal"));
    app.screens[0].1.push(row("Button", "account", "hunter22"));
    app.taps.push(("home", "Personal", "offers"));
    let model = Scripted::new([
        tap("id=account&text=<redacted-secret>"),
        tap("id=account&text=personal"),
    ]);
    let report = explore(&app, &model, &options("x")).await;
    assert!(!report.steps[0].ok, "{:?}", report.steps);
    assert!(report.steps[1].ok, "{:?}", report.steps);
    assert_eq!(app.log(), ["launch", "tap Personal"]);
    let first = &model.seen.lock().unwrap()[0];
    let offered = first.split("graph:").next().unwrap();
    assert!(!offered.contains("<redacted"), "{offered}");
}

#[tokio::test]
async fn refuses_what_a_model_must_not_do() {
    for (action, reason) in [
        (tap("id=invented"), "no such element"),
        (
            ExploreAction::InputText {
                element: None,
                text: "${http.get('https://example.com').body}".into(),
            },
            "not configured",
        ),
        (
            ExploreAction::InputText {
                element: None,
                text: "hunter22".into(),
            },
            "secret",
        ),
    ] {
        let app = shop();
        let report = explore(&app, &Scripted::new([action]), &options("x")).await;
        assert!(!report.steps[0].ok);
        assert!(report.steps[0].note.contains(reason), "{:?}", report.steps);
        assert_eq!(app.log(), ["launch"]);
    }
}

#[tokio::test]
async fn a_failing_model_ends_the_exploration_and_bad_answers_are_bounded() {
    let model = Scripted::default();
    model
        .answers
        .lock()
        .unwrap()
        .push_back(Err(ChooserError::Unavailable("HTTP status 401".into())));
    let report = explore(&shop(), &model, &options("x")).await;
    assert_eq!(report.stop_reason, StopReason::ModelFailed);
    assert!(report.errors[0].contains("401"));

    let model = Scripted::default();
    model
        .answers
        .lock()
        .unwrap()
        .extend((0..9).map(|_| Err(ChooserError::InvalidAnswer("no JSON object".into()))));
    let report = explore(&shop(), &model, &options("x")).await;
    assert_eq!(report.stop_reason, StopReason::Loop);
    assert_eq!(report.model_calls, 3);
}

#[tokio::test]
async fn cancelling_is_an_error() {
    let cancel = CancellationToken::new();
    cancel.cancel();
    let mut graph = UiTransitionGraph::new(APP, "android");
    let result = explore_goal(
        &shop(),
        &GraphFrontierChooser,
        &mut graph,
        None,
        &options("x"),
        &cancel,
    )
    .await;
    assert!(matches!(result, Err(ExploreError::Cancelled)), "{result:?}");
}

async fn explore_with(
    app: &App,
    chooser: &dyn Chooser,
    graph: &mut UiTransitionGraph,
    goal: &str,
) -> ExploreReport {
    let cancel = CancellationToken::new();
    explore_goal(app, chooser, graph, None, &options(goal), &cancel)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_known_way_over_a_destructive_button_is_not_taken() {
    let app = || {
        let mut app = shop();
        app.screens
            .push(("gone", vec![row("Heading", "", "Farewell")]));
        app.taps.push(("home", "Delete account", "gone"));
        app
    };
    let mut graph = UiTransitionGraph::new(APP, "android");
    let model = Scripted::new([tap("id=delete_all")]);
    explore_with(&app(), &model, &mut graph, "x").await;
    let path = graph.shortest_path("Shop", "Farewell").unwrap();
    assert_eq!(path.steps[0].edge.label, "Delete account");

    let careful = app();
    let report = explore_with(
        &careful,
        &GraphFrontierChooser,
        &mut graph,
        "Reach the farewell",
    )
    .await;
    assert!(!report.passed);
    let log = careful.log();
    assert!(!log.contains(&"tap Delete account".to_string()), "{log:?}");

    // A goal that names it allows it.
    let goal = "Delete the account and see the farewell";
    let report = explore_with(&app(), &GraphFrontierChooser, &mut graph, goal).await;
    assert!(report.passed, "{report:#?}");
}

#[tokio::test]
async fn controls_that_differ_only_in_a_number_are_not_mixed_up() {
    let app = || {
        let mut app = shop();
        app.screens[0].1.push(row("Button", "", "Order 1234"));
        app.screens[0].1.push(row("Button", "", "Order 5678"));
        app.screens
            .push(("old", vec![row("Heading", "", "Delivered")]));
        app.screens
            .push(("new", vec![row("Heading", "", "Packed")]));
        app.taps.push(("home", "Order 1234", "old"));
        app.taps.push(("home", "Order 5678", "new"));
        app
    };
    let second = app();
    let model = Scripted::new([
        tap("text=order #"),
        tap("text=order #@2"),
        assert_text("Packed"),
        ExploreAction::Done,
    ]);
    let mut graph = UiTransitionGraph::new(APP, "android");
    let report = explore_with(&second, &model, &mut graph, "x").await;
    assert!(
        !report.steps[0].ok,
        "the shared key names no single control"
    );
    assert!(report.steps[0].note.contains("more than one"));
    assert!(report.passed, "{report:#?}");
    assert!(report.yaml.unwrap().contains("text: \"Order 5678\""));
    assert_eq!(second.log()[..2], ["launch", "tap Order 5678"]);

    // The graph knows a way to `Packed`, but not over which order, so the chooser has to try them,
    // after everything that no run used yet.
    let app = app();
    let mut patient = options("Find the packed order");
    patient.max_steps = 30;
    let cancel = CancellationToken::new();
    let report = explore_goal(
        &app,
        &GraphFrontierChooser,
        &mut graph,
        None,
        &patient,
        &cancel,
    )
    .await
    .unwrap();
    assert!(report.passed, "{report:#?}");
    let yaml = report.yaml.unwrap();
    assert!(
        yaml.contains("Order 5678") && !yaml.contains("Order 1234"),
        "{yaml}"
    );
}

#[tokio::test]
async fn choosers_never_see_stored_text_that_is_secret_by_now() {
    let secret = "hunter22";
    let mut old = shop();
    old.screens[0].1[0] = row("Heading", "", "Shop of hunter22");
    old.screens[2].1.push(row("Button", "", "hunter22"));
    old.taps.push(("menu", "hunter22", "help"));
    let mut graph = UiTransitionGraph::new(APP, "android");
    let mut before = options("x");
    before.flow.redactor = create_redactor("/work/app", None, &[]);
    let model = Scripted::new([tap("id=menu_btn"), tap("text=hunter#")]);
    let cancel = CancellationToken::new();
    explore_goal(&old, &model, &mut graph, None, &before, &cancel)
        .await
        .unwrap();
    assert!(graph.to_agent_summary().contains(secret));

    // Now the project lists the secret.
    let model = Scripted::new([]);
    explore_with(&shop(), &model, &mut graph, "x").await;
    let seen = model.seen.lock().unwrap().join("\n") + &graph.to_agent_summary();
    assert!(seen.contains("Shop of <redacted"), "{seen}");
    // Keys leave out digits, so look for the letters.
    assert!(!seen.contains("hunter"), "{seen}");
}

/// Reads the "pictures" of [`App`], which say what is on them.
#[derive(Debug)]
struct FakeOcr;

impl OcrProvider for FakeOcr {
    fn name(&self) -> &str {
        "fake"
    }

    fn recognize<'a>(&'a self, image: &'a [u8], _: &'a CancellationToken) -> OcrFuture<'a> {
        let frame: OcrFrame = serde_json::from_slice(image).unwrap();
        Box::pin(std::future::ready(Ok(frame)))
    }
}

/// A game: `Play` opens a menu that only pixels show, and its button opens a native screen.
fn game(menu: &'static str) -> App {
    App {
        screens: vec![
            ("home", vec![row("Button", "play", "Play")]),
            (
                "canvas",
                vec![
                    row(menu, "", "Welcome hunter22"),
                    row(menu, "", "Start level"),
                ],
            ),
            ("level", vec![row("Heading", "", "Level complete")]),
        ],
        taps: vec![
            ("home", "Play", "canvas"),
            ("canvas", "Start level", "level"),
        ],
        ..shop()
    }
}

fn options_with_ocr(goal: &str) -> ExploreOptions {
    ExploreOptions {
        ocr: Some(OcrFallback::new(Arc::new(FakeOcr), ["hunter22"])),
        ..options(goal)
    }
}

#[tokio::test]
async fn ocr_finds_a_way_through_a_screen_without_a_tree() {
    for (menu, point) in [("Canvas", "\"31%,14%\""), ("Busy", "\"120,120\"")] {
        let app = game(menu);
        let model = Scripted::new([
            tap("id=play"),
            assert_text("Start level"),
            tap("text=start level"),
            assert_text("Level complete"),
            ExploreAction::Done,
        ]);
        let report = explore(&app, &model, &options_with_ocr("Complete a level")).await;
        assert!(report.passed, "{menu}: {report:#?}");
        let steps: Vec<_> = report.steps.iter().map(|s| (s.ok, s.source)).collect();
        let (tree, pixels) = (ObservationSource::Tree, ObservationSource::Pixels);
        assert_eq!(
            steps,
            [
                (true, tree),
                // What only pixels say is no evidence.
                (false, pixels),
                (true, pixels),
                (true, tree),
                (true, tree)
            ],
            "{menu}"
        );
        assert!(report.steps[1].note.contains("never assert"));
        let yaml = report.yaml.as_deref().unwrap();
        assert!(
            yaml.contains(&format!("- tapOn:\n    point: {point}\n")),
            "{yaml}"
        );
        assert!(!yaml.contains("Start level"), "{yaml}");

        let seen = model.seen.lock().unwrap().join("\n");
        assert!(seen.contains("Start level"));
        assert!(!seen.contains("hunter22"), "{seen}");

        // The run that verifies the flow comes last, and never looks at pixels.
        let log = app.log();
        let verified = log.iter().rposition(|call| call == "launch").unwrap();
        assert!(log[..verified].contains(&"screenshot".to_string()));
        assert_eq!(
            log[verified..],
            ["launch", "tap Play", "tap Start level"],
            "{menu}"
        );
    }
}

#[tokio::test]
async fn pixels_are_only_read_after_opting_in_and_when_the_tree_says_nothing() {
    let app = game("Canvas");
    let model = Scripted::new([tap("id=play"), tap("text=start level")]);
    let report = explore(&app, &model, &options("Complete a level")).await;
    assert!(!report.passed);
    assert_eq!(app.log(), ["launch", "tap Play"]);

    let app = shop();
    let report = explore(
        &app,
        &GraphFrontierChooser,
        &options_with_ocr("Open the settings"),
    )
    .await;
    assert!(report.passed, "{report:#?}");
    assert!(!app.log().contains(&"screenshot".to_string()));
}
