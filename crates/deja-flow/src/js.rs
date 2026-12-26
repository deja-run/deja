//! Sandboxed JavaScript for `evalScript`, `runScript`, `assertTrue`, `true:` conditions, and `${...}`.
//!
//! Each flow run gets its own engine on its own thread, started by the first script. Scripts have no
//! access to files, processes, or modules, and reach the network only through a [`ScriptHttpClient`].
//! Every evaluation has a fresh global scope. Only `output` lives as long as the flow.
//!
//! Loops, recursion, and time are limited. A script that ignores its time limit, for example in a slow
//! regular expression, is abandoned together with its thread, so a flow never hangs on it.

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock, mpsc};
use std::task::{Context as TaskContext, Poll, Waker};
use std::time::{Duration, Instant};

use boa_engine::builtins::promise::PromiseState;
use boa_engine::builtins::typed_array::TypedArrayKind;
use boa_engine::context::{ContextBuilder, HostHooks};
use boa_engine::module::IdleModuleLoader;
use boa_engine::object::FunctionObjectBuilder;
use boa_engine::object::builtins::{JsPromise, JsProxy, JsTypedArray};
use boa_engine::property::PropertyKey;
use boa_engine::realm::Realm;
use boa_engine::{
    Context, JsError, JsNativeError, JsObject, JsResult, JsString, JsValue, NativeFunction, Script,
    Source,
};
use deja_core::{ProviderKeyRedactor, secret_floor};
use serde::Deserialize;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

use crate::executor::{MAX_INTERPOLATED_BYTES, read_workspace_file};
use crate::random::{CITIES, FIRST_NAMES, LAST_NAMES, Random};

/// Default time one script may run. Waiting for HTTP responses does not count.
pub const DEFAULT_SCRIPT_TIMEOUT: Duration = Duration::from_secs(10);

/// Longest time one script may wait for HTTP responses.
const HTTP_WAIT_LIMIT: Duration = Duration::from_secs(120);
/// Requests one script may send.
const MAX_HTTP_REQUESTS: usize = 100;
/// Largest body of an HTTP request, which the network proxy of a run can still record and replay. The files of
/// a `multipartForm` must fit in together with the rest of the form.
pub const MAX_HTTP_REQUEST_BODY_BYTES: usize = 32 * 1024 * 1024;
/// How long after its time limit a script that does not stop is abandoned.
const ABANDON_GRACE: Duration = Duration::from_secs(1);

const LOOP_ITERATION_LIMIT: u64 = 5_000_000;
const RECURSION_LIMIT: usize = 512;
/// VM cycles between two checks of the time limit.
const CYCLES_PER_CHECK: u32 = 10_000;

/// Stack of an engine thread. The system only allocates the part that is used.
const STACK_BYTES: usize = 512 * 1024 * 1024;
/// Brackets allowed in one source. Deeply nested ones overflow the stack of the parser, which would
/// end the process. This many fit into [`STACK_BYTES`] even when all of them are nested.
const MAX_OPENING_BRACKETS: usize = 10_000;
/// Engine threads that may exist at once, including abandoned ones.
const MAX_ENGINES: usize = 64;

/// `console.log` lines kept per script.
const MAX_LOG_LINES: usize = 200;
/// Longest `console.log` line or error message taken from a script. A longer one is left out: its
/// start could end with a part of a secret, which redaction does not find. Callers redact the text
/// before they shorten it.
const MAX_RAW_DIAGNOSTIC_CHARS: usize = 64 * 1024;

/// Values looked at when searching `output` for secrets.
const MAX_SECRET_SCAN_VALUES: usize = 10_000;
const MAX_SECRET_SCAN_DEPTH: usize = 16;

/// Replaces the log lines and the error message of a script when `output` may hold secrets that the
/// search did not see, so that redaction would not find them.
const OMITTED_DIAGNOSTIC: &str = "script diagnostic omitted: output was deleted, or contains a \
    Proxy, a getter, or too many values, so it cannot be scanned for secrets without side effects";

const PRELUDE: &str = include_str!("js_prelude.js");
const FAKER: &str = include_str!("js_faker.js");

/// Globals that a flow variable with the same name does not replace.
const RESERVED_GLOBALS: &[&str] = &[
    "output",
    "maestro",
    "http",
    "json",
    "console",
    "faker",
    "relativePoint",
    "globalThis",
];

/// An HTTP request from a script.
#[derive(Clone, PartialEq, Eq)]
pub struct ScriptHttpRequest {
    /// Upper case.
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
    /// The fields of a `multipart/form-data` body. There is no `body` then.
    pub form: Vec<ScriptFormField>,
}

/// One field of the `multipartForm` of a request.
#[derive(Clone, PartialEq, Eq)]
pub struct ScriptFormField {
    pub name: String,
    pub value: ScriptFormValue,
}

#[derive(Clone, PartialEq, Eq)]
pub enum ScriptFormValue {
    Text(String),
    File {
        /// Without its folder.
        file_name: String,
        media_type: Option<String>,
        bytes: Vec<u8>,
    },
}

impl fmt::Debug for ScriptHttpRequest {
    /// Shows only the method, because everything else can contain secrets.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScriptHttpRequest")
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}

/// The response to a [`ScriptHttpRequest`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ScriptHttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl fmt::Debug for ScriptHttpResponse {
    /// Shows only the status, because everything else can contain secrets.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScriptHttpResponse")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

/// Sends the requests of `http.*` calls in scripts.
///
/// `deja-flow` has no HTTP code of its own, so callers that allow network access inject a client.
pub trait ScriptHttpClient: Send + Sync + fmt::Debug {
    /// Sends `request` and waits for the response. Runs on a thread where blocking is fine.
    ///
    /// Must limit time and response size, and should stop early once `cancel` fires. The error is shown
    /// to the user, so it must not contain headers, bodies, credentials, or query strings.
    fn send(
        &self,
        request: &ScriptHttpRequest,
        cancel: &CancellationToken,
    ) -> Result<ScriptHttpResponse, String>;
}

/// The default [`ScriptHttpClient`]: refuses every request.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoScriptHttp;

impl ScriptHttpClient for NoScriptHttp {
    fn send(
        &self,
        _request: &ScriptHttpRequest,
        _cancel: &CancellationToken,
    ) -> Result<ScriptHttpResponse, String> {
        Err("network access is not available to scripts here".to_string())
    }
}

/// Secrets that only became known while a flow ran, such as a token from a login request.
///
/// Clones share their values. Keep a clone of [`crate::FlowExecutionConfig::runtime_secrets`] to redact
/// what is reported after the run.
#[derive(Clone, Default)]
pub struct RuntimeSecrets(Arc<RwLock<BTreeSet<String>>>);

impl fmt::Debug for RuntimeSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RuntimeSecrets({} values)", self.values().len())
    }
}

impl RuntimeSecrets {
    /// Remembers `value` if `name` looks like the name of a secret.
    pub fn record(&self, name: &str, value: &str) {
        if secret_floor(name).is_some_and(|floor| is_long_enough(value, floor)) {
            self.extend([value.to_string()]);
        }
    }

    fn extend(&self, values: impl IntoIterator<Item = String>) {
        self.0
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .extend(values);
    }

    fn values(&self) -> std::sync::RwLockReadGuard<'_, BTreeSet<String>> {
        self.0.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// `redactor`, which also hides these secrets, as they are and as they look inside of JSON, which is
    /// how `console.log` shows objects.
    #[must_use]
    pub fn add_to(&self, redactor: &ProviderKeyRedactor) -> ProviderKeyRedactor {
        let values = self.values();
        if values.is_empty() {
            return redactor.clone();
        }
        let escaped: Vec<String> = values
            .iter()
            .filter_map(|value| json_escaped(value))
            .collect();
        redactor.with_secrets(values.iter().chain(&escaped).map(String::as_str))
    }
}

/// `value` as it looks between the quotes of a JSON string, if that is different.
fn json_escaped(value: &str) -> Option<String> {
    let quoted = serde_json::to_string(value).ok()?;
    let escaped = quoted.strip_prefix('"')?.strip_suffix('"')?;
    (escaped != value).then(|| escaped.to_string())
}

fn is_long_enough(value: &str, floor: usize) -> bool {
    value.encode_utf16().count() >= floor
}

/// Why a script has no result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ScriptError {
    /// The script is invalid or threw an error.
    Failed(String),
    Limit(String),
    Cancelled,
}

/// The value of a script's last expression.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ScriptValue {
    /// Like `String(value)`, so `undefined` and `null` become those words.
    pub text: String,
    /// Whether the value counts as true in `assertTrue` and `true:` conditions.
    pub truthy: bool,
}

pub(crate) struct ScriptInput<'a> {
    pub source: &'a str,
    /// Workspace-relative path of a script file, for error messages.
    pub file: Option<&'a str>,
    pub env: Vec<(String, String)>,
    pub platform: &'a str,
    pub app_id: Option<&'a str>,
    /// `false` when only the effects of the script matter. The value is then empty.
    pub needs_value: bool,
    pub files: ScriptFiles,
}

/// The files that a script may send in a form.
#[derive(Debug, Clone)]
pub(crate) struct ScriptFiles {
    pub canonical_workspace: PathBuf,
    /// Relative paths start here.
    pub base_dir: PathBuf,
}

/// What one evaluation produced. `logs` are not redacted yet.
#[derive(Debug)]
pub(crate) struct Evaluation {
    pub result: Result<ScriptValue, ScriptError>,
    pub logs: Vec<String>,
}

/// The JavaScript state of one flow run.
pub(crate) struct ScriptRuntime {
    http: Arc<dyn ScriptHttpClient>,
    timeout: Duration,
    secrets: RuntimeSecrets,
    /// Makes the values of `faker` the same in every run.
    seed: Option<u64>,
    engine: EngineState,
    /// Text from `copyTextFrom` or `setClipboard`, which scripts see as `maestro.copiedText`.
    pub copied_text: Option<String>,
}

enum EngineState {
    NotStarted,
    Running(mpsc::Sender<Job>),
    /// A script was abandoned, and `output` was lost with it.
    Stopped,
}

struct Job {
    source: String,
    file: Option<String>,
    env: Vec<(String, String)>,
    platform: String,
    app_id: Option<String>,
    copied_text: Option<String>,
    needs_value: bool,
    files: ScriptFiles,
    limits: JobLimits,
    reply: oneshot::Sender<Reply>,
}

#[derive(Clone)]
struct JobLimits {
    timeout: Duration,
    clock: Arc<Clock>,
    cancel: CancellationToken,
}

struct Reply {
    result: Result<ScriptValue, ScriptError>,
    logs: Vec<String>,
    secrets: Vec<String>,
}

impl ScriptRuntime {
    pub fn new(
        http: Arc<dyn ScriptHttpClient>,
        timeout: Duration,
        secrets: RuntimeSecrets,
        seed: Option<u64>,
    ) -> Self {
        Self {
            http,
            timeout,
            secrets,
            seed,
            engine: EngineState::NotStarted,
            copied_text: None,
        }
    }

    /// Runs a script and records the secrets it got. Returns soon after `cancel` or the time limit,
    /// whatever the script does.
    pub async fn evaluate(
        &mut self,
        input: ScriptInput<'_>,
        cancel: &CancellationToken,
    ) -> Evaluation {
        let limits = JobLimits {
            timeout: self.timeout,
            clock: Arc::new(Clock::start()),
            cancel: cancel.child_token(),
        };
        // Also stops the script when this future is dropped.
        let _stop = limits.cancel.clone().drop_guard();
        let (reply_to, mut reply) = oneshot::channel();
        let job = Job {
            source: input.source.to_string(),
            file: input.file.map(str::to_string),
            env: input.env,
            platform: input.platform.to_string(),
            app_id: input.app_id.map(str::to_string),
            copied_text: self.copied_text.clone(),
            needs_value: input.needs_value,
            files: input.files,
            limits: limits.clone(),
            reply: reply_to,
        };
        if let Err(error) = self.submit(job) {
            return Evaluation {
                result: Err(error),
                logs: Vec::new(),
            };
        }

        let give_up_after = self.timeout + ABANDON_GRACE;
        let failure = loop {
            let left = give_up_after.saturating_sub(limits.clock.running());
            tokio::select! {
                biased;
                () = cancel.cancelled() => break ScriptError::Cancelled,
                received = &mut reply => match received {
                    Ok(reply) => {
                        self.secrets.extend(reply.secrets);
                        if limits.is_over() {
                            self.engine = EngineState::Stopped;
                        }
                        return Evaluation { result: reply.result, logs: reply.logs };
                    }
                    Err(_) => break ScriptError::Limit("the script engine stopped".to_string()),
                },
                () = tokio::time::sleep(left.max(Duration::from_millis(10))) => {
                    if limits.clock.running() >= give_up_after
                        || limits.clock.waited() >= HTTP_WAIT_LIMIT + give_up_after
                    {
                        break timeout_error(self.timeout);
                    }
                }
            }
        };
        self.engine = EngineState::Stopped;
        Evaluation {
            result: Err(failure),
            logs: Vec::new(),
        }
    }

    fn submit(&mut self, job: Job) -> Result<(), ScriptError> {
        if matches!(self.engine, EngineState::NotStarted) {
            self.engine = EngineState::Running(start_engine(Arc::clone(&self.http), self.seed)?);
        }
        let stopped = || {
            ScriptError::Limit(
                "an earlier script of this flow was stopped, so no more scripts can run"
                    .to_string(),
            )
        };
        let EngineState::Running(jobs) = &self.engine else {
            return Err(stopped());
        };
        jobs.send(job).map_err(|_| stopped())
    }
}

fn timeout_error(timeout: Duration) -> ScriptError {
    ScriptError::Limit(format!(
        "the script ran longer than {} ms",
        timeout.as_millis()
    ))
}

impl JobLimits {
    fn is_over(&self) -> bool {
        self.cancel.is_cancelled() || self.clock.running() >= self.timeout
    }

    fn error(&self) -> ScriptError {
        if self.cancel.is_cancelled() {
            ScriptError::Cancelled
        } else {
            timeout_error(self.timeout)
        }
    }
}

/// Measures the time a script runs, without the time it waits for HTTP responses.
struct Clock {
    started: Instant,
    waits: Mutex<Waits>,
}

#[derive(Default)]
struct Waits {
    done: Duration,
    since: Option<Instant>,
}

impl Clock {
    fn start() -> Self {
        Self {
            started: Instant::now(),
            waits: Mutex::default(),
        }
    }

    fn waits(&self) -> std::sync::MutexGuard<'_, Waits> {
        self.waits.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn waited(&self) -> Duration {
        let waits = self.waits();
        waits.done + waits.since.map_or(Duration::ZERO, |since| since.elapsed())
    }

    fn running(&self) -> Duration {
        let waited = self.waited();
        self.started.elapsed().saturating_sub(waited)
    }

    fn wait_for<T>(&self, work: impl FnOnce() -> T) -> T {
        self.waits().since = Some(Instant::now());
        let result = work();
        let mut waits = self.waits();
        if let Some(since) = waits.since.take() {
            waits.done += since.elapsed();
        }
        result
    }
}

/// Counts a live engine thread.
struct EngineSlot;

static LIVE_ENGINES: AtomicUsize = AtomicUsize::new(0);

impl EngineSlot {
    fn take() -> Option<Self> {
        let slot = Self;
        // Dropping `slot` gives the place back if there is none left.
        (LIVE_ENGINES.fetch_add(1, Ordering::SeqCst) < MAX_ENGINES).then_some(slot)
    }
}

impl Drop for EngineSlot {
    fn drop(&mut self) {
        LIVE_ENGINES.fetch_sub(1, Ordering::SeqCst);
    }
}

fn start_engine(
    http: Arc<dyn ScriptHttpClient>,
    seed: Option<u64>,
) -> Result<mpsc::Sender<Job>, ScriptError> {
    let slot = EngineSlot::take()
        .ok_or_else(|| ScriptError::Limit("too many scripts are still running".to_string()))?;
    let (jobs, queue) = mpsc::channel::<Job>();
    std::thread::Builder::new()
        .name("deja-script".to_string())
        .stack_size(STACK_BYTES)
        .spawn(move || {
            let _slot = slot;
            run_engine(&http, Random::new(seed), &queue);
        })
        .map_err(|err| ScriptError::Limit(format!("cannot start the script engine: {err}")))?;
    Ok(jobs)
}

fn run_engine(http: &Arc<dyn ScriptHttpClient>, mut random: Random, queue: &mpsc::Receiver<Job>) {
    let mut engine = Engine::new();
    while let Ok(job) = queue.recv() {
        HOST.set(Some(Host {
            http: Arc::clone(http),
            files: job.files.clone(),
            random: random.clone(),
            limits: job.limits.clone(),
            requests: 0,
            logs: Vec::new(),
            secrets: BTreeSet::new(),
            incomplete_scan: false,
        }));
        let result = match engine {
            Ok(ref mut engine) => engine.evaluate(&job),
            Err(ref message) => Err(ScriptError::Limit(message.clone())),
        };
        let host = HOST.take();
        let (mut logs, secrets, incomplete_scan) = host.map_or_else(Default::default, |host| {
            random = host.random;
            (host.logs, host.secrets, host.incomplete_scan)
        });
        if incomplete_scan && !logs.is_empty() {
            logs = vec![OMITTED_DIAGNOSTIC.to_string()];
        }
        // An interrupted script leaves the engine in an undefined state, so do not use it again.
        let stop = job.limits.is_over();
        let _ = job.reply.send(Reply {
            result,
            logs,
            secrets: secrets.into_iter().collect(),
        });
        if stop {
            return;
        }
    }
}

/// What the native functions of the running script need.
struct Host {
    http: Arc<dyn ScriptHttpClient>,
    files: ScriptFiles,
    /// Where `faker` gets its values from.
    random: Random,
    limits: JobLimits,
    requests: usize,
    logs: Vec<String>,
    secrets: BTreeSet<String>,
    /// Whether `output` may hold secrets that are not in `secrets`.
    incomplete_scan: bool,
}

thread_local! {
    static HOST: RefCell<Option<Host>> = const { RefCell::new(None) };
}

fn with_host<T>(use_host: impl FnOnce(&mut Host) -> T) -> JsResult<T> {
    HOST.with_borrow_mut(|host| host.as_mut().map(use_host))
        .ok_or_else(|| {
            JsNativeError::error()
                .with_message("no script is running")
                .into()
        })
}

/// Rejects sources that would overflow the stack, also in `eval` and `new Function`.
fn check_source(source: impl Iterator<Item = u16>) -> Result<(), String> {
    let brackets = source
        .filter(|unit| b"([{".iter().any(|b| u16::from(*b) == *unit))
        .count();
    if brackets > MAX_OPENING_BRACKETS {
        return Err(format!(
            "the script has more than {MAX_OPENING_BRACKETS} opening brackets"
        ));
    }
    Ok(())
}

struct Hooks;

impl HostHooks for Hooks {
    fn ensure_can_compile_strings(
        &self,
        _realm: Realm,
        parameters: &[JsString],
        body: &JsString,
        _direct: bool,
        _context: &mut Context,
    ) -> JsResult<()> {
        let sources = parameters.iter().chain([body]);
        check_source(sources.flat_map(|source| source.iter()))
            .map_err(|message| JsNativeError::range().with_message(message).into())
    }
}

struct Engine {
    context: Context,
    output: JsObject,
    maestro: JsObject,
}

impl Engine {
    fn new() -> Result<Self, String> {
        // The default module loader would let `import()` read files.
        let mut context = ContextBuilder::new()
            .host_hooks(Rc::new(Hooks))
            .module_loader(Rc::new(IdleModuleLoader))
            .build()
            .map_err(|err| format!("cannot start the script engine: {err}"))?;
        let limits = context.runtime_limits_mut();
        limits.set_loop_iteration_limit(LOOP_ITERATION_LIMIT);
        limits.set_recursion_limit(RECURSION_LIMIT);
        let output = JsObject::with_object_proto(context.intrinsics());
        let maestro = JsObject::with_object_proto(context.intrinsics());
        Ok(Self {
            context,
            output,
            maestro,
        })
    }

    fn evaluate(&mut self, job: &Job) -> Result<ScriptValue, ScriptError> {
        if job.source.trim().is_empty() {
            return Ok(ScriptValue::default());
        }
        check_source(job.source.encode_utf16()).map_err(ScriptError::Limit)?;

        self.run_in_new_realm(job).map_err(|failure| match failure {
            Failure::Interrupted => job.limits.error(),
            Failure::Error(error) => {
                let omit = with_host(|host| host.incomplete_scan).unwrap_or(true);
                script_error(&error, job.file.as_deref(), omit)
            }
        })
    }

    fn run_in_new_realm(&mut self, job: &Job) -> Result<ScriptValue, Failure> {
        let realm = self.context.create_realm()?;
        let outer = self.context.enter_realm(realm);
        let global = self.context.global_object();
        let result = self.run(job);

        // `output = {...}` replaces the shared object. Also after an error, which can show its values.
        let replacement = match own_property(&global, &PropertyKey::from(JsString::from("output")))
        {
            OwnProperty::Value(output) => output
                .as_object()
                .filter(|output| !JsObject::equals(output, &self.output)),
            // Security: `output` existed before the script ran, so the script deleted it. It could have
            // replaced it before that, and shown secrets of an object that nobody can find anymore. So
            // this must count as incomplete, like a getter, which could return anything.
            OwnProperty::Missing | OwnProperty::Unreadable => {
                let _ = with_host(|host| host.incomplete_scan = true);
                None
            }
        };
        self.collect_secrets(&self.output.clone());
        if let Some(output) = replacement {
            self.collect_secrets(&output);
            if result.is_ok() {
                self.output = output;
            }
        }
        self.context.enter_realm(outer);
        result
    }

    fn run(&mut self, job: &Job) -> Result<ScriptValue, Failure> {
        self.define_globals(job)?;

        // On the first line, so that the line numbers in errors stay right. `void 0` keeps the directive
        // from becoming the value of a script without expressions.
        let code = format!("'use strict';void 0;{}", job.source);
        let path = job.file.as_deref().unwrap_or("script");
        let source = Source::from_bytes(&code).with_path(Path::new(path));
        let script = Script::parse(source, None, &mut self.context)?;
        let value = self.run_with_limits(&script, &job.limits)?;
        let value = self.settle(value)?;
        if job.needs_value {
            self.script_value_of(&value)
        } else {
            Ok(ScriptValue::default())
        }
    }

    fn define_globals(&mut self, job: &Job) -> JsResult<()> {
        let context = &mut self.context;
        let prelude = context.eval(Source::from_bytes(PRELUDE))?;
        let native = |function, context: &Context| -> JsValue {
            FunctionObjectBuilder::new(context.realm(), NativeFunction::from_fn_ptr(function))
                .build()
                .into()
        };
        let functions = [native(console_log, context), native(http_send, context)];
        if let Some(install) = prelude.as_object() {
            install.call(&JsValue::undefined(), &functions, context)?;
        }
        // Most scripts do not need it, so they do not wait for it either.
        if job.source.contains("faker") {
            let names =
                serde_json::json!({"first": FIRST_NAMES, "last": LAST_NAMES, "cities": CITIES});
            let args = [
                native(next_random, context),
                JsString::from(names.to_string()).into(),
            ];
            if let Some(create) = context.eval(Source::from_bytes(FAKER))?.as_object() {
                let faker = create.call(&JsValue::undefined(), &args, context)?;
                context.global_object().create_data_property(
                    JsString::from("faker"),
                    faker,
                    context,
                )?;
            }
        }

        let optional = |text: &Option<String>| {
            text.as_deref()
                .map_or_else(JsValue::undefined, |text| JsString::from(text).into())
        };
        for (name, value) in [
            ("platform", JsString::from(job.platform.as_str()).into()),
            ("appId", optional(&job.app_id)),
            ("copiedText", optional(&job.copied_text)),
        ] {
            self.maestro
                .create_data_property(JsString::from(name), value, context)?;
        }

        let global = context.global_object();
        for (name, value) in &job.env {
            if !RESERVED_GLOBALS.contains(&name.as_str()) {
                // Fails only for constants such as `undefined`, which then keep their value.
                let _ = global.create_data_property(
                    JsString::from(name.as_str()),
                    JsString::from(value.as_str()),
                    context,
                );
            }
        }
        for (name, object) in [("output", &self.output), ("maestro", &self.maestro)] {
            global.create_data_property(JsString::from(name), object.clone(), context)?;
        }
        Ok(())
    }

    fn run_with_limits(&mut self, script: &Script, limits: &JobLimits) -> Result<JsValue, Failure> {
        let mut evaluation =
            pin!(script.evaluate_async_with_budget(&mut self.context, CYCLES_PER_CHECK));
        let mut task = TaskContext::from_waker(Waker::noop());
        loop {
            if let Poll::Ready(result) = evaluation.as_mut().poll(&mut task) {
                return Ok(result?);
            }
            if limits.is_over() {
                return Err(Failure::Interrupted);
            }
        }
    }

    /// Runs the callbacks of promises, and unwraps `value` if it is a promise.
    fn settle(&mut self, value: JsValue) -> JsResult<JsValue> {
        self.context.run_jobs()?;
        let Some(promise) = value
            .as_object()
            .and_then(|object| JsPromise::from_object(object.clone()).ok())
        else {
            return Ok(value);
        };
        match promise.state() {
            PromiseState::Fulfilled(value) => Ok(value),
            PromiseState::Rejected(reason) => Err(JsError::from_opaque(reason)),
            PromiseState::Pending => Err(JsNativeError::error()
                .with_message("the script returned a promise that never settles")
                .into()),
        }
    }

    fn script_value_of(&mut self, value: &JsValue) -> Result<ScriptValue, Failure> {
        // One more than fits, so a longer text is still too long for whoever uses it.
        let units: Vec<u16> = value
            .to_string(&mut self.context)?
            .iter()
            .take(MAX_INTERPOLATED_BYTES + 1)
            .collect();
        let text = String::from_utf16_lossy(&units);
        Ok(ScriptValue {
            truthy: value.to_boolean() && is_truthy_text(&text),
            text,
        })
    }

    fn collect_secrets(&mut self, output: &JsObject) {
        let mut scan = SecretScan::default();
        scan.visit_js(output, &mut self.context);
        let _ = with_host(|host| {
            host.secrets.append(&mut scan.found);
            host.incomplete_scan |= scan.incomplete;
        });
    }
}

/// An own property, looked up without running any JavaScript.
enum OwnProperty {
    /// Also for properties that exist only by the rules of a built-in, such as the elements of a typed
    /// array, and for every property of a proxy.
    Missing,
    Value(JsValue),
    /// A getter or setter.
    Unreadable,
}

fn own_property(object: &JsObject, key: &PropertyKey) -> OwnProperty {
    let Ok(object) = object.try_borrow() else {
        return OwnProperty::Unreadable;
    };
    match object.properties().get(key) {
        None => OwnProperty::Missing,
        Some(property) => property
            .value()
            .cloned()
            .map_or(OwnProperty::Unreadable, OwnProperty::Value),
    }
}

/// Maestro decides `assertTrue` and `true:` conditions by the text of the value.
fn is_truthy_text(text: &str) -> bool {
    !(text.trim().is_empty()
        || text.eq_ignore_ascii_case("false")
        || text == "undefined"
        || text == "null"
        || text.trim().parse::<f64>() == Ok(0.0))
}

enum Failure {
    Error(JsError),
    Interrupted,
}

impl From<JsError> for Failure {
    fn from(error: JsError) -> Self {
        Self::Error(error)
    }
}

/// Turns `error` into one message, with the line for script files. With `omit`, a text that the script
/// chose is left out.
fn script_error(error: &JsError, file: Option<&str>, omit: bool) -> ScriptError {
    // `Error: text (path:line:column)`, then one line for each stack frame.
    let full = error.to_string();
    let message = full.split("\n    at ").next().unwrap_or(&full).trim();
    let message = strip_position(message, " (", ":", ")").unwrap_or(message);
    // Syntax errors have the position in the text. The column is wrong on the first line.
    let (message, syntax_line) = match strip_position(message, " at line ", ", col ", "") {
        Some(rest) => (rest, message[rest.len()..].split([' ', ',']).nth(3)),
        None => (message, None),
    };
    let length = message.chars().count();
    let message = if length > MAX_RAW_DIAGNOSTIC_CHARS {
        format!("(an error message of {length} characters is too long to show)")
    } else {
        message.to_string()
    };
    if error
        .as_native()
        .is_some_and(JsNativeError::is_runtime_limit)
    {
        // This text is always from the engine.
        return ScriptError::Limit(message);
    }
    let message = if omit {
        OMITTED_DIAGNOSTIC.to_string()
    } else {
        message
    };
    let Some(file) = file else {
        return ScriptError::Failed(message);
    };
    let line = full
        .split_once(&format!("({file}:"))
        .and_then(|(_, position)| position.split(':').next())
        .or(syntax_line)
        .and_then(|line| line.parse::<u32>().ok());
    ScriptError::Failed(match line {
        Some(line) => format!("{file}:{line}: {message}"),
        None => format!("{file}: {message}"),
    })
}

/// `message` without the position it ends with: `open`, something, `separator`, digits, `close`.
fn strip_position<'a>(
    message: &'a str,
    open: &str,
    separator: &str,
    close: &str,
) -> Option<&'a str> {
    let (rest, position) = message.strip_suffix(close)?.rsplit_once(open)?;
    let (line, column) = position.rsplit_once(separator)?;
    let is_number = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    let line = line.rsplit(':').next()?;
    (is_number(line) && is_number(column)).then_some(rest)
}

fn console_log(_this: &JsValue, args: &[JsValue], context: &mut Context) -> JsResult<JsValue> {
    let line = args
        .first()
        .cloned()
        .unwrap_or_default()
        .to_string(context)?;
    with_host(|host| {
        if host.logs.len() < MAX_LOG_LINES {
            host.logs.push(if line.len() > MAX_RAW_DIAGNOSTIC_CHARS {
                format!("(a line of {} characters is too long to show)", line.len())
            } else {
                line.to_std_string_lossy()
            });
        } else if host.logs.len() == MAX_LOG_LINES {
            host.logs
                .push(format!("(only the first {MAX_LOG_LINES} lines are shown)"));
        }
    })?;
    Ok(JsValue::undefined())
}

/// The next random number between 0 and 1. With an argument, starts again from that seed instead.
fn next_random(_this: &JsValue, args: &[JsValue], _context: &mut Context) -> JsResult<JsValue> {
    let seed = args.first().and_then(JsValue::as_number);
    with_host(|host| match seed {
        Some(seed) => {
            // The bits, so that every number is another seed. `-0` is `0`.
            host.random = Random::new(Some((seed + 0.0).to_bits()));
            JsValue::undefined()
        }
        None => host.random.fraction().into(),
    })
}

/// A field as `js_prelude.js` passes it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawFormField {
    name: String,
    #[serde(default)]
    text: String,
    file_path: Option<String>,
    media_type: Option<String>,
}

impl ScriptFiles {
    fn read_form(&self, json: &str) -> Result<Vec<ScriptFormField>, String> {
        let fields: Vec<RawFormField> = serde_json::from_str(json)
            .map_err(|_| "multipartForm has a text that is not valid Unicode".to_string())?;
        let mut left = MAX_HTTP_REQUEST_BODY_BYTES as u64;
        let mut form = Vec::with_capacity(fields.len());
        for field in fields {
            let value = match field.file_path {
                None => ScriptFormValue::Text(field.text),
                Some(path) => {
                    let bytes = read_workspace_file(
                        &self.canonical_workspace,
                        &self.base_dir,
                        &path,
                        left,
                        "multipartForm",
                    )
                    .map_err(|err| match err.to_string() {
                        message if message.contains(&path) => message,
                        message => format!("{message} (`{path}`)"),
                    })?;
                    left = left.saturating_sub(bytes.len() as u64);
                    ScriptFormValue::File {
                        file_name: Path::new(&path)
                            .file_name()
                            .map(|name| name.to_string_lossy().into_owned())
                            .unwrap_or_default(),
                        media_type: field.media_type,
                        bytes,
                    }
                }
            };
            form.push(ScriptFormField {
                name: field.name,
                value,
            });
        }
        Ok(form)
    }
}

/// `send(method, url, body, form, ...headerNamesAndValues)`
fn http_send(_this: &JsValue, args: &[JsValue], context: &mut Context) -> JsResult<JsValue> {
    let mut texts = Vec::with_capacity(args.len());
    for arg in args {
        texts.push(if arg.is_undefined() {
            None
        } else {
            Some(arg.to_string(context)?.to_std_string_lossy())
        });
    }
    let mut texts = texts.into_iter();
    let mut next = || texts.next().flatten();
    let method = next().unwrap_or_default().to_ascii_uppercase();
    let url = next().unwrap_or_default();
    let body = next();
    let form = next();
    let mut headers = Vec::new();
    while let (Some(name), Some(value)) = (next(), next()) {
        headers.push((name, value));
    }

    let error = |message: String| JsNativeError::error().with_message(message);
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(error("http: the method is not valid".to_string()).into());
    }
    let form = match form {
        Some(form) => with_host(|host| host.files.read_form(&form))?
            .map_err(|message| error(format!("http: {message}")))?,
        None => Vec::new(),
    };
    let request = ScriptHttpRequest {
        method,
        url,
        headers,
        body,
        form,
    };
    let (client, limits) = with_host(|host| {
        host.requests += 1;
        if host.requests > MAX_HTTP_REQUESTS {
            return Err(format!(
                "http: a script can send at most {MAX_HTTP_REQUESTS} requests"
            ));
        }
        if host.limits.clock.waited() >= HTTP_WAIT_LIMIT {
            return Err("http: the script waited too long for responses".to_string());
        }
        host.find_secrets(&request.headers, request.body.as_deref());
        host.find_form_secrets(&request.form);
        Ok((Arc::clone(&host.http), host.limits.clone()))
    })?
    .map_err(error)?;

    let response = limits
        .clock
        .wait_for(|| client.send(&request, &limits.cancel))
        .map_err(|message| error(format!("http: {message}")))?;
    with_host(|host| host.find_secrets(&response.headers, Some(&response.body)))?;

    let headers = JsObject::with_object_proto(context.intrinsics());
    let mut joined = std::collections::BTreeMap::<String, String>::new();
    for (name, value) in response.headers {
        joined
            .entry(name.to_ascii_lowercase())
            .and_modify(|all| {
                all.push(',');
                all.push_str(&value);
            })
            .or_insert(value);
    }
    for (name, value) in joined {
        headers.create_data_property(JsString::from(name), JsString::from(value), context)?;
    }
    let result = JsObject::with_object_proto(context.intrinsics());
    let ok = (200..300).contains(&response.status);
    for (name, value) in [
        ("ok", JsValue::from(ok)),
        ("status", JsValue::from(i32::from(response.status))),
        ("body", JsString::from(response.body).into()),
        ("headers", headers.into()),
    ] {
        result.create_data_property(JsString::from(name), value, context)?;
    }
    Ok(result.into())
}

impl Host {
    /// Remembers credentials in HTTP headers and secret-named fields of a JSON body.
    fn find_secrets(&mut self, headers: &[(String, String)], body: Option<&str>) {
        let mut scan = SecretScan::default();
        for (name, value) in headers {
            let is_credential = ["authorization", "cookie", "set-cookie"]
                .iter()
                .any(|known| name.to_ascii_lowercase().ends_with(known));
            let floor = if is_credential {
                Some(deja_core::KEY_FLOOR)
            } else {
                secret_floor(name)
            };
            scan.add(value, floor);
            // `Bearer <token>`: the token can also show up alone.
            if let Some((_, token)) = value.split_once(' ') {
                scan.add(token, floor);
            }
        }
        if let Some(json) = body.and_then(|body| serde_json::from_str(body).ok()) {
            scan.visit_json(&json, None);
        }
        self.secrets.append(&mut scan.found);
    }

    /// Remembers the texts of secret-named fields.
    fn find_form_secrets(&mut self, form: &[ScriptFormField]) {
        let mut scan = SecretScan::default();
        for field in form {
            if let ScriptFormValue::Text(text) = &field.value {
                scan.add(text, secret_floor(&field.name));
            }
        }
        self.secrets.append(&mut scan.found);
    }
}

/// Finds the values of secret-named fields, and everything inside them.
#[derive(Default)]
struct SecretScan {
    found: BTreeSet<String>,
    /// Whether there may be more secrets, in values that the search could not or did not look at.
    incomplete: bool,
}

impl SecretScan {
    fn add(&mut self, value: &str, floor: Option<usize>) {
        if floor.is_some_and(|floor| is_long_enough(value, floor)) {
            self.found.insert(value.to_string());
        }
    }

    /// Adds a string or number. Does nothing for other values, whose text is no secret.
    fn add_primitive(&mut self, value: &JsValue, floor: Option<usize>, context: &mut Context) {
        if floor.is_some()
            && (value.is_string() || value.is_number() || value.is_bigint())
            && let Ok(text) = value.to_string(context)
        {
            self.add(&text.to_std_string_lossy(), floor);
        }
    }

    /// Adds the elements of `array`, and returns how many there are. Reading them runs no JavaScript.
    fn visit_typed_array(
        &mut self,
        array: &JsTypedArray,
        floor: Option<usize>,
        queued: &mut usize,
        context: &mut Context,
    ) -> usize {
        let length = array.length(context).unwrap_or(0);
        let too_short = matches!(
            array.kind(),
            Some(TypedArrayKind::Uint8 | TypedArrayKind::Uint8Clamped)
        );
        // Without a secret name, or with at most three digits each, the elements cannot be secrets. So
        // they do not count against the limit, however many there are.
        if floor.is_none() || too_short {
            return length;
        }
        for index in 0..length {
            if *queued == MAX_SECRET_SCAN_VALUES {
                self.incomplete = true;
                break;
            }
            *queued += 1;
            match array.at(index as i64, context) {
                Ok(value) => self.add_primitive(&value, floor, context),
                Err(_) => self.incomplete = true,
            }
        }
        length
    }

    fn visit_json(&mut self, value: &serde_json::Value, floor: Option<usize>) {
        match value {
            serde_json::Value::String(text) => self.add(text, floor),
            serde_json::Value::Number(number) => self.add(&number.to_string(), floor),
            serde_json::Value::Array(items) => {
                for item in items {
                    self.visit_json(item, floor);
                }
            }
            serde_json::Value::Object(fields) => {
                for (name, field) in fields {
                    self.visit_json(field, secret_floor(name).or(floor));
                }
            }
            serde_json::Value::Null | serde_json::Value::Bool(_) => {}
        }
    }

    /// Searches `output`. Never runs JavaScript: a getter or a proxy could change something or send
    /// requests. Finding one of them makes the search incomplete.
    fn visit_js(&mut self, output: &JsObject, context: &mut Context) {
        // Values near the top come first, so each object is first seen at its smallest depth.
        let mut queue = VecDeque::from([(JsValue::from(output.clone()), None, 0)]);
        let mut queued = 1;
        // The lowest floor each object was searched with. Objects can contain themselves.
        let mut searched = HashMap::<JsObject, Option<usize>>::new();
        while let Some((value, floor, depth)) = queue.pop_front() {
            let Some(object) = value.as_object() else {
                self.add_primitive(&value, floor, context);
                continue;
            };
            if let Some(before) = searched.get(&object)
                && floor.is_none_or(|floor| before.is_some_and(|before| before <= floor))
            {
                continue;
            }
            searched.insert(object.clone(), floor);
            if JsProxy::from_object(object.clone()).is_ok() {
                self.incomplete = true;
                continue;
            }
            // The characters of a `String` object and the elements of a typed array have keys, but they
            // are not stored as properties.
            let built_in = if let Some(text) = object.downcast_ref::<JsString>() {
                self.add(&text.to_std_string_lossy(), floor);
                text.len()
            } else if let Ok(array) = JsTypedArray::from_object(object.clone()) {
                self.visit_typed_array(&array, floor, &mut queued, context)
            } else {
                0
            };
            let Ok(keys) = object.own_property_keys(context) else {
                self.incomplete = true;
                continue;
            };
            let is_stored = |key: &PropertyKey| match key {
                PropertyKey::Index(index) => index.get() as usize >= built_in,
                _ => true,
            };
            for key in keys.into_iter().filter(is_stored) {
                if depth == MAX_SECRET_SCAN_DEPTH || queued == MAX_SECRET_SCAN_VALUES {
                    self.incomplete = true;
                    break;
                }
                let OwnProperty::Value(field) = own_property(&object, &key) else {
                    self.incomplete = true;
                    continue;
                };
                let name = match &key {
                    PropertyKey::String(name) => name.to_std_string_lossy(),
                    PropertyKey::Index(index) => index.get().to_string(),
                    PropertyKey::Symbol(_) => String::new(),
                };
                queued += 1;
                queue.push_back((field, secret_floor(&name).or(floor), depth + 1));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Answers with a fixed response and remembers the requests.
    #[derive(Debug, Default)]
    struct FakeHttp {
        response: ScriptHttpResponse,
        requests: Mutex<Vec<ScriptHttpRequest>>,
    }

    impl ScriptHttpClient for FakeHttp {
        fn send(
            &self,
            request: &ScriptHttpRequest,
            _cancel: &CancellationToken,
        ) -> Result<ScriptHttpResponse, String> {
            self.requests.lock().unwrap().push(request.clone());
            Ok(self.response.clone())
        }
    }

    /// Never answers, whatever happens to `cancel`.
    #[derive(Debug)]
    struct StuckHttp;

    impl ScriptHttpClient for StuckHttp {
        fn send(
            &self,
            _request: &ScriptHttpRequest,
            _cancel: &CancellationToken,
        ) -> Result<ScriptHttpResponse, String> {
            std::thread::sleep(Duration::from_secs(5));
            Err("late".to_string())
        }
    }

    struct Scripts {
        runtime: ScriptRuntime,
        env: Vec<(String, String)>,
        files: ScriptFiles,
    }

    impl Scripts {
        fn new() -> Self {
            Self::with(Arc::new(NoScriptHttp), DEFAULT_SCRIPT_TIMEOUT)
        }

        fn with(http: Arc<dyn ScriptHttpClient>, timeout: Duration) -> Self {
            Self {
                runtime: ScriptRuntime::new(http, timeout, RuntimeSecrets::default(), Some(1)),
                env: Vec::new(),
                files: ScriptFiles {
                    canonical_workspace: PathBuf::from("/nowhere"),
                    base_dir: PathBuf::from("/nowhere"),
                },
            }
        }

        async fn run_file(&mut self, source: &str, file: Option<&str>) -> Evaluation {
            let input = ScriptInput {
                source,
                file,
                env: self.env.clone(),
                platform: "ios",
                app_id: Some("dev.deja.checkout"),
                needs_value: true,
                files: self.files.clone(),
            };
            self.runtime
                .evaluate(input, &CancellationToken::new())
                .await
        }

        async fn run(&mut self, source: &str) -> Result<ScriptValue, ScriptError> {
            self.run_file(source, None).await.result
        }

        async fn text(&mut self, source: &str) -> String {
            self.run(source)
                .await
                .unwrap_or_else(|err| panic!("{source}: {err:?}"))
                .text
        }

        async fn failure(&mut self, source: &str) -> String {
            match self.run(source).await {
                Err(ScriptError::Failed(message)) => message,
                other => panic!("{source}: {other:?}"),
            }
        }

        async fn limit(&mut self, source: &str) -> String {
            match self.run(source).await {
                Err(ScriptError::Limit(message)) => message,
                other => panic!("{source}: {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn values_become_text_like_in_maestro() {
        let mut js = Scripts::new();
        js.env = vec![
            ("NAME".to_string(), "duo".to_string()),
            ("COUNT".to_string(), "2".to_string()),
            ("output".to_string(), "not replaced".to_string()),
        ];
        for (source, text) in [
            ("1 + 1", "2"),
            ("1.50", "1.5"),
            ("NAME == 'duo' ? 'two' : 'one'", "two"),
            ("COUNT + 1", "21"),
            ("MISSING", "undefined"),
            ("typeof MISSING", "undefined"),
            ("null", "null"),
            ("", ""),
            ("const a = 1; // no value", "undefined"),
            ("`${NAME}-${Math.max(1, 3)}`", "duo-3"),
            ("({a: {b: 'c'}}).a.b", "c"),
            (
                "maestro.platform + ' ' + maestro.appId",
                "ios dev.deja.checkout",
            ),
            ("maestro.copiedText", "undefined"),
            ("json('{\"a\": [1, 2]}').a[1]", "2"),
            ("relativePoint(0.5, 0.251)", "50%,26%"),
            ("typeof output", "object"),
            ("(async () => 'done')()", "done"),
        ] {
            assert_eq!(js.text(source).await, text, "{source}");
        }
        js.runtime.copied_text = Some("copied".to_string());
        assert_eq!(js.text("maestro.copiedText").await, "copied");
    }

    #[tokio::test]
    async fn only_output_survives_an_evaluation() {
        let mut js = Scripts::new();
        js.text("var local = 1; const JSON = 2; output.user = {name: 'Ann'}; output.f = () => 7")
            .await;
        assert_eq!(js.text("typeof local").await, "undefined");
        assert_eq!(
            js.text("JSON.stringify(output.user)").await,
            r#"{"name":"Ann"}"#
        );
        assert_eq!(js.text("output.f()").await, "7");
        js.text("output = {fresh: 1}").await;
        assert_eq!(
            js.text("output.user + ' ' + output.fresh").await,
            "undefined 1"
        );
    }

    #[tokio::test]
    async fn truth_follows_the_text_of_the_value() {
        let mut js = Scripts::new();
        for (source, truthy) in [
            ("true", true),
            ("'yes'", true),
            ("({})", true),
            ("-1", true),
            ("false", false),
            ("'False'", false),
            ("0", false),
            ("'0.0'", false),
            ("''", false),
            ("' '", false),
            ("null", false),
            ("'null'", false),
            ("undefined", false),
            ("NaN", false),
            ("MISSING", false),
        ] {
            assert_eq!(js.run(source).await.unwrap().truthy, truthy, "{source}");
        }
    }

    #[tokio::test]
    async fn errors_are_one_line_with_the_place_in_a_file() {
        let mut js = Scripts::new();
        assert_eq!(js.failure("throw new Error('boom')").await, "Error: boom");
        assert_eq!(js.failure("throw 'text'").await, "\"text\"");
        assert!(js.failure("a b").await.starts_with("SyntaxError"));
        assert!(js.failure("${A} == 1").await.starts_with("SyntaxError"));
        let rejected = js.failure("Promise.reject(new Error('later'))").await;
        assert_eq!(rejected, "Error: later");
        let pending = js.failure("new Promise(() => {})").await;
        assert!(pending.contains("never settles"), "{pending}");

        for (source, start) in [
            ("const a = 1;\n\nmissing.field;", "s/login.js:3: TypeError"),
            ("\nthrow new Error('boom')", "s/login.js:2: Error: boom"),
            ("\n\na b", "s/login.js:3: SyntaxError"),
            ("\nhttp.get(1)", "s/login.js:2: TypeError: http:"),
        ] {
            let result = js.run_file(source, Some("s/login.js")).await.result;
            let Err(ScriptError::Failed(message)) = result else {
                panic!("{result:?}");
            };
            assert!(message.starts_with(start), "{message}");
            assert!(!message.contains(", col "), "{message}");
        }
    }

    #[tokio::test]
    async fn runaway_scripts_end_and_the_engine_stays_usable() {
        let mut js = Scripts::new();
        js.text("output.kept = 'yes'").await;
        js.limit("while (true) {}").await;
        js.limit("[1].forEach(() => { while (true) {} })").await;
        js.limit("function f() { return f() } f()").await;
        js.limit("try { while (true) {} } catch (e) {}").await;
        js.limit(&"(".repeat(MAX_OPENING_BRACKETS + 1)).await;
        assert!(
            js.failure("eval('['.repeat(20000))")
                .await
                .contains("opening brackets")
        );
        assert_eq!(js.text("output.kept").await, "yes");
    }

    #[tokio::test]
    async fn slow_scripts_are_stopped_or_abandoned() {
        let slow_calls = "const f = (n) => n < 1 ? 1 : f(n - 1) + f(n - 1); f(60)";
        let slow_native = "/^(a+)+$/.test('a'.repeat(28) + 'b')";
        for source in [slow_calls, slow_native] {
            let mut js = Scripts::with(Arc::new(NoScriptHttp), Duration::from_millis(200));
            let started = Instant::now();
            assert!(js.limit(source).await.contains("longer than 200 ms"));
            assert!(started.elapsed() < Duration::from_secs(4), "{source}");
            assert!(js.limit("1").await.contains("no more scripts"));
        }
    }

    #[tokio::test]
    async fn cancellation_ends_a_script_at_once() {
        for http in [false, true] {
            let mut js = Scripts::with(Arc::new(StuckHttp), Duration::from_secs(60));
            let cancel = CancellationToken::new();
            let stop = cancel.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(100)).await;
                stop.cancel();
            });
            let input = ScriptInput {
                source: if http {
                    "http.get('https://example.com')"
                } else {
                    "const f = (n) => n < 1 ? 1 : f(n - 1) + f(n - 1); f(60)"
                },
                file: None,
                env: Vec::new(),
                platform: "ios",
                app_id: None,
                needs_value: true,
                files: js.files.clone(),
            };
            let started = Instant::now();
            let result = js.runtime.evaluate(input, &cancel).await.result;
            assert_eq!(result, Err(ScriptError::Cancelled));
            assert!(started.elapsed() < Duration::from_secs(2));
        }
    }

    #[tokio::test]
    async fn waiting_for_http_does_not_use_up_the_time_limit() {
        #[derive(Debug)]
        struct SlowHttp;
        impl ScriptHttpClient for SlowHttp {
            fn send(
                &self,
                _request: &ScriptHttpRequest,
                _cancel: &CancellationToken,
            ) -> Result<ScriptHttpResponse, String> {
                std::thread::sleep(Duration::from_millis(2500));
                Ok(ScriptHttpResponse::default())
            }
        }
        let mut js = Scripts::with(Arc::new(SlowHttp), Duration::from_secs(1));
        assert_eq!(js.text("http.get('https://example.com').status").await, "0");
    }

    #[tokio::test]
    async fn scripts_have_no_access_to_files_or_the_network() {
        let mut js = Scripts::new();
        for name in ["require", "process", "Deno", "fetch", "XMLHttpRequest"] {
            assert_eq!(js.text(&format!("typeof {name}")).await, "undefined");
        }
        js.failure("import('./Cargo.toml')").await;
        let refused = js.failure("http.get('https://example.com')").await;
        assert!(refused.contains("network access is not available"));
    }

    #[tokio::test]
    async fn http_calls_reach_the_client() {
        let http = Arc::new(FakeHttp {
            response: ScriptHttpResponse {
                status: 201,
                headers: vec![
                    ("X-Id".to_string(), "1".to_string()),
                    ("x-id".to_string(), "2".to_string()),
                ],
                body: r#"{"id": 5}"#.to_string(),
            },
            requests: Mutex::default(),
        });
        let mut js = Scripts::with(http.clone(), DEFAULT_SCRIPT_TIMEOUT);
        let source = "const r = http.post('https://example.com/a', {headers: {A: 1}, body: 'b'});
            http.request('https://example.com', {method: 'patch'}); http.request('https://example.com');
            [r.ok, r.status, json(r.body).id, r.headers['x-id']].join(' ')";
        assert_eq!(js.text(source).await, "true 201 5 1,2");
        let requests = http.requests.lock().unwrap().clone();
        assert_eq!(
            requests[0],
            ScriptHttpRequest {
                method: "POST".to_string(),
                url: "https://example.com/a".to_string(),
                headers: vec![("A".to_string(), "1".to_string())],
                body: Some("b".to_string()),
                form: Vec::new(),
            }
        );
        assert_eq!(requests[1].method, "PATCH");
        assert_eq!(requests[2].method, "GET");
        assert!(!format!("{requests:?}").contains("example.com"));

        js.failure("http.post('https://example.com', {body: {}})")
            .await;
        for wrong in [
            "multipartForm: {}",
            "multipartForm: 'a=b'",
            "multipartForm: {a: {}}",
            "multipartForm: {a: '1'}, body: 'b'",
        ] {
            let wrong = js
                .failure(&format!("http.post('https://example.com', {{{wrong}}})"))
                .await;
            assert!(wrong.contains("multipartForm"), "{wrong}");
        }
        js.failure("http.get()").await;
        js.failure("http.request('https://example.com', {method: 'A B'})")
            .await;
        let many = "for (let i = 0; i < 200; i++) http.get('https://example.com')";
        assert!(js.failure(many).await.contains("at most 100 requests"));
    }

    #[tokio::test]
    async fn a_multipart_form_has_texts_and_files_of_the_workspace() {
        let dir = std::env::temp_dir().join(format!("deja-form-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("ws/flows")).unwrap();
        let root = dir.canonicalize().unwrap();
        std::fs::write(root.join("outside.txt"), "private").unwrap();
        std::fs::write(root.join("ws/logo.png"), b"\x89PNG").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(root.join("outside.txt"), root.join("ws/link.txt")).unwrap();

        let http = Arc::new(FakeHttp::default());
        let mut js = Scripts::with(http.clone(), DEFAULT_SCRIPT_TIMEOUT);
        js.files = ScriptFiles {
            canonical_workspace: root.join("ws"),
            base_dir: root.join("ws/flows"),
        };
        js.text(
            "http.post('https://example.com', {multipartForm: {count: 2, password: 'hunter2-hunter2', \
             none: null, logo: {filePath: '../logo.png', mediaType: 'image/png'}}})",
        )
        .await;
        let requests = std::mem::take(&mut *http.requests.lock().unwrap());
        let text = |name: &str, text: &str| ScriptFormField {
            name: name.to_string(),
            value: ScriptFormValue::Text(text.to_string()),
        };
        assert!(requests[0].body.is_none());
        assert!(
            requests[0].form
                == [
                    text("count", "2"),
                    text("password", "hunter2-hunter2"),
                    ScriptFormField {
                        name: "logo".to_string(),
                        value: ScriptFormValue::File {
                            file_name: "logo.png".to_string(),
                            media_type: Some("image/png".to_string()),
                            bytes: b"\x89PNG".to_vec(),
                        },
                    },
                ]
        );
        assert!(!format!("{requests:?}").contains("hunter2"));
        assert!(js.runtime.secrets.values().contains("hunter2-hunter2"));

        for path in [
            "../../outside.txt",
            "/etc/hosts",
            "../link.txt",
            "../missing.png",
            "..",
        ] {
            let message = js
                .failure(&format!(
                    "http.post('https://example.com', {{multipartForm: {{f: {{filePath: '{path}'}}}}}})"
                ))
                .await;
            assert!(message.contains(path), "{message}");
            assert!(!message.contains(&*root.to_string_lossy()), "{message}");
        }
        // One byte too many for both files together.
        let big = std::fs::File::create(root.join("ws/big.bin")).unwrap();
        big.set_len(MAX_HTTP_REQUEST_BODY_BYTES as u64 - 3).unwrap();
        let too_large = js
            .failure(
                "http.post('https://example.com', {multipartForm: {a: {filePath: '../big.bin'}, \
                 b: {filePath: '../logo.png'}}})",
            )
            .await;
        assert!(too_large.contains("logo.png"), "{too_large}");
        assert!(http.requests.lock().unwrap().is_empty());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn faker_makes_values_that_a_seed_repeats() {
        let mut js = Scripts::new();
        for (source, pattern) in [
            (
                "faker.internet.email()",
                r"^[a-z]+\.[a-z]+\d+@example\.com$",
            ),
            (
                "faker.internet.email('Ann', 'O\\'Neil')",
                r"^ann\.oneil\d+@example\.com$",
            ),
            ("faker.internet.userName()", r"^[a-z]+\.[a-z]+\d+$"),
            ("faker.person.firstName()", r"^[A-Z][a-z]+$"),
            ("faker.person.lastName()", r"^[A-Z][a-z]+$"),
            ("faker.person.fullName()", r"^[A-Z][a-z]+ [A-Z][a-z]+$"),
            ("faker.name.findName()", r"^[A-Z][a-z]+ [A-Z][a-z]+$"),
            (
                "faker.name.firstName() + faker.name.lastName()",
                r"^[A-Za-z]+$",
            ),
            ("faker.phone.number()", r"^\+1-\d{3}-555-01\d\d$"),
            ("faker.phone.number('##-#')", r"^\d\d-\d$"),
            ("faker.string.alphanumeric(12)", r"^[A-Za-z0-9]{12}$"),
            (
                "faker.string.alphanumeric({length: 3})",
                r"^[A-Za-z0-9]{3}$",
            ),
            (
                "faker.string.uuid()",
                r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
            ),
            ("faker.number.int({min: 3, max: 5})", r"^[345]$"),
            ("faker.number.int(1)", r"^[01]$"),
            ("faker.number.int()", r"^\d+$"),
            ("faker.lorem.words(4)", r"^[a-z]+( [a-z]+){3}$"),
            ("faker.lorem.sentence()", r"^[A-Z][a-z]*( [a-z]+){2,9}\.$"),
            ("faker.address.city()", r"^[A-Z][a-z]+$"),
            ("faker.location.city()", r"^[A-Z][a-z]+$"),
            ("faker.address.zipCode()", r"^\d{5}$"),
            ("faker.helpers.arrayElement(['a'])", "^a$"),
        ] {
            let value = js.text(source).await;
            let pattern = regex::Regex::new(pattern).unwrap();
            assert!(pattern.is_match(&value), "{source}: {value}");
        }

        // Rounding must not leave the range, also if no number with so few digits is in it.
        for (min, max, digits) in [
            (0.05, 0.14, 1),
            (1.24, 1.36, 1),
            (-0.14, -0.05, 1),
            (0.46, 0.54, 0),
            (0.6, 1.4, 0),
            (0.001, 0.004, 2),
        ] {
            let value = js
                .text(&format!(
                    "let out = 0; for (let i = 0; i < 200; i++) {{ \
                     const x = faker.number.float({{min: {min}, max: {max}, fractionDigits: {digits}}}); \
                     if (x < {min} || x > {max}) out++; }} out"
                ))
                .await;
            assert_eq!(value, "0", "{min} to {max} with {digits} digits");
        }
        let rounded = "faker.number.float({min: 0.96, max: 1.04, fractionDigits: 1})";
        assert_eq!(js.text(rounded).await, "1");

        // Every use goes on where the last one stopped, also in another script.
        let uuid = "faker.string.uuid()";
        let first = js.text(uuid).await;
        assert_ne!(js.text(uuid).await, first);
        js.text("faker.seed(42)").await;
        let seeded = js.text(uuid).await;
        assert_eq!(js.text(&format!("faker.seed(42); {uuid}")).await, seeded);
        assert_ne!(js.text(&format!("faker.seed(43); {uuid}")).await, seeded);
        // The seed of the run decides without `faker.seed`.
        assert_eq!(
            Scripts::new().text(uuid).await,
            Scripts::new().text(uuid).await
        );

        for wrong in [
            "faker.number.int({min: 2, max: 1})",
            "faker.string.alphanumeric(-1)",
            "faker.lorem.words(1e9)",
            "faker.seed('x')",
            "faker.helpers.arrayElement([])",
        ] {
            assert!(js.failure(wrong).await.contains("faker"), "{wrong}");
        }
    }

    #[tokio::test]
    async fn secrets_from_scripts_and_responses_are_recorded() {
        let http = FakeHttp {
            response: ScriptHttpResponse {
                status: 200,
                headers: vec![("Set-Cookie".to_string(), "sid=cookie-value".to_string())],
                body: r#"{"user": "ann-example", "accessToken": "from-the-body"}"#.to_string(),
            },
            requests: Mutex::default(),
        };
        let mut js = Scripts::with(Arc::new(http), DEFAULT_SCRIPT_TIMEOUT);
        let source = "http.get('https://example.com', {headers: {Authorization: 'Bearer sent-token'}});
            output.login = {password: 'pass-in-output', tokens: ['nested-token'], name: 'visible-name'};
            throw new Error('stop')";
        js.failure(source).await;
        let redactor = deja_core::provider_key_redactor(std::iter::empty::<(&str, &str)>());
        let redactor = js.runtime.secrets.add_to(&redactor);
        for secret in [
            "sent-token",
            "sid=cookie-value",
            "from-the-body",
            "pass-in-output",
            "nested-token",
        ] {
            let text = redactor.redact(&format!("got {secret} here"));
            assert_eq!(text, "got <redacted-secret> here", "{secret}");
        }
        assert_eq!(
            redactor.redact("visible-name ann-example"),
            "visible-name ann-example"
        );
        assert!(!format!("{:?}", js.runtime.secrets).contains("nested-token"));
    }

    #[tokio::test]
    async fn console_output_is_collected_and_bounded() {
        let mut js = Scripts::new();
        let source = "console.log('a', 1, {b: [2]}, null, undefined); console.error('second')";
        let logs = js.run_file(source, None).await.logs;
        assert_eq!(logs, [r#"a 1 {"b":[2]} null undefined"#, "second"]);
        let source = format!(
            "const big = 'x'.repeat(100000); console.log(big); for (let i = 0; i < {}; i++) console.log(i)",
            MAX_LOG_LINES + 5
        );
        let logs = js.run_file(&source, None).await.logs;
        assert_eq!(logs.len(), MAX_LOG_LINES + 1);
        assert_eq!(logs[0], "(a line of 100000 characters is too long to show)");
        let error = js.failure("throw new Error('x'.repeat(100000))").await;
        assert!(error.contains("too long to show"), "{error}");
        assert!(!error.contains("xx"), "{error}");
    }

    fn redacted(js: &Scripts, text: &str) -> String {
        let redactor = deja_core::provider_key_redactor(std::iter::empty::<(&str, &str)>());
        js.runtime.secrets.add_to(&redactor).redact(text)
    }

    #[tokio::test]
    async fn secrets_in_a_replaced_output_are_recorded_even_after_an_error() {
        let endings = [
            "throw new Error(output.apiToken)",
            "while (true) {}",
            "Promise.reject(output.apiToken)",
            "1",
        ];
        for ending in endings {
            let mut js = Scripts::new();
            js.text("output.first = 'kept'").await;
            let source = format!(
                "output.password = 'in-the-old-output'; output = {{apiToken: 'secret_thrown_12345'}};
                console.log(output.apiToken); {ending}"
            );
            let evaluation = js.run_file(&source, None).await;
            let texts = format!("{:?} {:?}", evaluation.result, evaluation.logs);
            assert!(texts.contains("secret_thrown_12345"), "{texts}");
            let texts = redacted(&js, &format!("{texts} in-the-old-output"));
            assert!(!texts.contains("secret_thrown_12345"), "{texts}");
            assert!(!texts.contains("in-the-old-output"), "{texts}");
            // Only a script that succeeds replaces the shared object.
            let kept = if ending == "1" { "undefined" } else { "kept" };
            assert_eq!(js.text("output.first").await, kept, "{ending}");
        }

        // A script that runs out of time.
        let mut js = Scripts::with(Arc::new(NoScriptHttp), Duration::from_millis(200));
        let source = "output = {apiToken: 'secret_slow_12345'}; console.log(output.apiToken);
            const f = (n) => n < 1 ? 1 : f(n - 1) + f(n - 1); f(60)";
        let logs = js.run_file(source, None).await.logs.join("");
        assert_eq!(logs, "secret_slow_12345");
        assert_eq!(redacted(&js, &logs), "<redacted-secret>");
    }

    #[tokio::test]
    async fn looking_for_secrets_never_runs_javascript() {
        let mut js = Scripts::new();
        js.text(
            "output.calls = 0;
            const count = () => { output.calls++; return 'never-returned' };
            output.token = {
                get value() { return count() },
                get broken() { count(); throw new Error('no') },
                plain: 'plain-secret-1',
                list: ['listed-secret-2'],
            };
            const traps = { get: count, ownKeys: count, getOwnPropertyDescriptor: count };
            output.proxy = new Proxy({ password: 'x' }, traps);
            'done'",
        )
        .await;
        assert_eq!(js.text("output.calls").await, "0");
        assert_eq!(
            redacted(&js, "plain-secret-1 listed-secret-2"),
            "<redacted-secret> <redacted-secret>"
        );

        // `output` itself can have a getter, too. It then does not replace the shared object.
        js.text(
            "const shared = output;
            Object.defineProperty(globalThis, 'output', { get() { shared.calls++; return {} } })",
        )
        .await;
        assert_eq!(js.text("output.calls").await, "0");
    }

    /// Asserts that neither the logs nor the error of `source` show `secret_proxy_12345`.
    async fn assert_hides_the_secret(js: &mut Scripts, source: &str) {
        let Evaluation { result, logs } = js.run_file(source, Some("s/a.js")).await;
        assert_eq!(logs, [OMITTED_DIAGNOSTIC], "{source}");
        let expected = format!("s/a.js:1: {OMITTED_DIAGNOSTIC}");
        assert_eq!(result, Err(ScriptError::Failed(expected)), "{source}");
    }

    #[tokio::test]
    async fn diagnostics_are_left_out_when_output_cannot_be_searched() {
        let secret = "{ apiToken: 'secret_proxy_12345' }";
        for (setup, value) in [
            (
                format!("output.secret = new Proxy({secret}, {{}})"),
                "output.secret.apiToken",
            ),
            (
                format!("output = new Proxy({secret}, {{}})"),
                "output.apiToken",
            ),
            (
                format!("output.a = [{{ b: new Proxy({secret}, {{}}) }}]"),
                "output.a[0].b.apiToken",
            ),
            (
                format!("output[Symbol.iterator] = new Proxy({secret}, {{}})"),
                "output[Symbol.iterator].apiToken",
            ),
            (
                "output.a = { get apiToken() { return 'secret_proxy_12345' } }".to_string(),
                "output.a.apiToken",
            ),
            (
                format!(
                    "const all = {secret};
                    Object.defineProperty(globalThis, 'output', {{ get: () => all }})"
                )
                .replace('\n', " "),
                "output.apiToken",
            ),
            (
                format!("let o = {secret}; for (let i = 0; i < 20; i++) o = {{ o }}; output.o = o"),
                "(() => { let o = output; while (o.o) o = o.o; return o.apiToken })()",
            ),
            (
                format!("output.list = Array(20000).fill(0); output.list.push({secret})"),
                "output.list[20000].apiToken",
            ),
        ] {
            let mut js = Scripts::new();
            let source = format!("{setup}; console.log({value}); throw new Error({value})");
            assert_hides_the_secret(&mut js, &source).await;
        }

        // `output` keeps the proxy, so a later script can show the secret, too.
        let mut js = Scripts::new();
        js.text(&format!("output = new Proxy({secret}, {{}}); 1"))
            .await;
        assert_hides_the_secret(
            &mut js,
            "console.log(output.apiToken); throw output.apiToken",
        )
        .await;

        // The search does not call the traps, and the script itself uses none here.
        let mut js = Scripts::new();
        let source = format!(
            "globalThis.calls = output.calls = {{ count: 0 }};
            const trap = () => {{ calls.count++; throw new Error('trap') }};
            const traps = {{ get: trap, has: trap, ownKeys: trap, getOwnPropertyDescriptor: trap,
                getPrototypeOf: trap }};
            const secret = {secret};
            output.secret = new Proxy(secret, traps);
            console.log(secret.apiToken); throw new Error(secret.apiToken)"
        );
        let texts = format!("{:?}", js.run_file(&source, None).await);
        assert!(!texts.contains("secret_proxy_12345"), "{texts}");
        assert_eq!(js.text("output.calls.count").await, "0");
    }

    #[tokio::test]
    async fn functions_and_cycles_in_output_do_not_hide_diagnostics() {
        let mut js = Scripts::new();
        let source = "const shared = {};
            shared.self = shared;
            shared.value = 'secret_shared_12345';
            output.first = shared;
            output.token = shared;
            output.page = { open: function () {}, close: () => 1, Item: class { a() {} } };
            console.log('a line');
            throw new Error('a reason')";
        let evaluation = js.run_file(source, None).await;
        assert_eq!(evaluation.logs, ["a line"]);
        assert_eq!(
            evaluation.result,
            Err(ScriptError::Failed("Error: a reason".to_string()))
        );
        assert_eq!(redacted(&js, "secret_shared_12345"), "<redacted-secret>");
    }

    #[tokio::test]
    async fn typed_arrays_and_boxed_strings_in_output_do_not_hide_diagnostics() {
        let mut js = Scripts::new();
        let source = "output.bytes = new Uint8Array(20000);
            output.token = { bytes: new Uint8ClampedArray(20000), none: new Int16Array(0) };
            output.lists = [Int8Array, Uint8Array, Uint8ClampedArray, Int16Array, Uint16Array,
                Int32Array, Uint32Array, Float32Array, Float64Array].map((List) => List.of(1, 2, 3));
            output.big = BigInt64Array.of(1n, 2n);
            output.title = new String('visible-title');
            output.long = new String('x'.repeat(20000));
            output.apiToken = new String('secret_boxed_12345');
            output.accessToken = Int32Array.of(5, 1234567890);
            output.sessionToken = new BigUint64Array([9876543210987n]);
            output.bytes.password = 'secret_on_array';
            output.title.password = 'secret_on_string';
            output.title[50] = { password: 'secret_at_index' };
            console.log('a line', output.apiToken, output.accessToken);
            throw new Error('a reason')";
        let evaluation = js.run_file(source, None).await;
        assert_eq!(
            evaluation.logs,
            [r#"a line "secret_boxed_12345" {"0":5,"1":1234567890}"#]
        );
        assert_eq!(
            evaluation.result,
            Err(ScriptError::Failed("Error: a reason".to_string()))
        );
        assert_eq!(
            redacted(&js, &evaluation.logs[0]),
            r#"a line "<redacted-secret>" {"0":5,"1":<redacted-secret>}"#
        );
        for secret in [
            "9876543210987",
            "secret_on_array",
            "secret_on_string",
            "secret_at_index",
        ] {
            assert_eq!(redacted(&js, secret), "<redacted-secret>");
        }
        assert_eq!(redacted(&js, "visible-title"), "visible-title");

        // Too many numbers that could be secrets.
        let mut js = Scripts::new();
        let source =
            "output.token = new Int32Array(20000).fill(1234567890); console.log(1); throw 1";
        assert_hides_the_secret(&mut js, source).await;
    }

    #[tokio::test]
    async fn looking_into_typed_arrays_and_boxed_strings_never_runs_javascript() {
        let setup = "globalThis.calls = output.calls = { count: 0 };
            const trap = () => { calls.count++; throw new Error('trap') };
            const traps = { get: trap, has: trap, ownKeys: trap, getOwnPropertyDescriptor: trap,
                getPrototypeOf: trap };
            const proxy = new Proxy({}, traps);
            const own = { get: trap };
            const methods = { value: trap };
            const values = [Int32Array.of(1234567890), new String('secret_boxed_12345')];
            for (const value of values) {
                for (const name of ['toString', 'valueOf', 'at', 'constructor', Symbol.toPrimitive]) {
                    Object.defineProperty(value, name, methods);
                }
            }";
        for (more, is_complete) in [
            // The search does not look at prototypes.
            ("Object.setPrototypeOf(value, proxy)", true),
            ("Object.defineProperty(value, 'length', own)", false),
            ("Object.defineProperty(value, 'extra', own)", false),
            ("value.extra = proxy", false),
        ] {
            // The `length` of a `String` object cannot change.
            let values = if more.contains("length") {
                "values.slice(0, 1)"
            } else {
                "values"
            };
            let mut js = Scripts::new();
            let source = format!(
                "{setup} for (const value of {values}) {{ {more} }}
                output.token = values; console.log('a line'); 1"
            );
            let evaluation = js.run_file(&source, None).await;
            assert!(evaluation.result.is_ok(), "{more}: {evaluation:?}");
            let line = if is_complete {
                "a line"
            } else {
                OMITTED_DIAGNOSTIC
            };
            assert_eq!(evaluation.logs, [line], "{more}");
            assert_eq!(js.text("output.calls.count").await, "0", "{more}");
            assert_eq!(
                redacted(&js, "1234567890 secret_boxed_12345"),
                "<redacted-secret> <redacted-secret>",
                "{more}"
            );
        }
    }

    #[tokio::test]
    async fn secrets_are_hidden_in_json_too() {
        let raw = "sec\"ret\\1\n\u{1}\u{e9}";
        for value in [
            r#"new String('sec"ret\\1\n\x01\xe9')"#,
            r#"'sec"ret\\1\n\x01\xe9'"#,
        ] {
            let mut js = Scripts::new();
            let source = format!(
                "output.token = {value}; console.log(output.token); console.log(output);
                console.log(String(output.token)); throw new Error(JSON.stringify(output))"
            );
            let Evaluation { result, logs } = js.run_file(&source, None).await;
            let Err(ScriptError::Failed(error)) = result else {
                panic!("{result:?}");
            };
            assert!(logs[1].contains(r#"sec\"ret\\1\n\u0001"#), "{logs:?}");
            let shown: Vec<String> = logs.iter().map(|line| redacted(&js, line)).collect();
            let json = r#"{"token":"<redacted-secret>"}"#;
            let first = if value.starts_with("new") {
                r#""<redacted-secret>""#
            } else {
                "<redacted-secret>"
            };
            assert_eq!(shown, [first, json, "<redacted-secret>"], "{value}");
            assert_eq!(redacted(&js, &error), format!("Error: {json}"), "{value}");
        }

        // The same for values that did not come from `output`.
        let secrets = RuntimeSecrets::default();
        secrets.record("API_TOKEN", raw);
        secrets.record("NAME", "not \"secret\"");
        let redactor = deja_core::provider_key_redactor(std::iter::empty::<(&str, &str)>());
        let text = serde_json::json!([raw, "not \"secret\""]).to_string();
        assert_eq!(
            secrets.add_to(&redactor).redact(&text),
            r#"["<redacted-secret>","not \"secret\""]"#
        );
    }

    #[tokio::test]
    async fn a_deleted_or_unreadable_output_binding_hides_diagnostics() {
        // The search can no longer find the object that `output` was before.
        for ending in [
            "delete globalThis.output",
            "Reflect.deleteProperty(globalThis, 'output')",
        ] {
            let mut js = Scripts::new();
            let source = format!(
                "output = {{ token: 'secret_proxy_12345' }}; const {{ token }} = output;
                console.log(output.token); {ending}; throw new Error(token)"
            )
            .replace('\n', " ");
            assert_hides_the_secret(&mut js, &source).await;
        }

        // The shared object is still searched and kept.
        let mut js = Scripts::new();
        let source = "output.apiToken = 'secret_deleted_12345'; delete globalThis.output; 1";
        assert_eq!(js.text(source).await, "1");
        assert_eq!(redacted(&js, "secret_deleted_12345"), "<redacted-secret>");
        assert_eq!(js.text("output.apiToken").await, "secret_deleted_12345");

        for accessor in ["get() { shared.calls++; return {} }", "set(_) {}"] {
            let mut js = Scripts::new();
            let source = format!(
                "const shared = output; shared.calls = 0; delete globalThis.output;
                Object.defineProperty(globalThis, 'output', {{ {accessor} }}); console.log('a line')"
            );
            let logs = js.run_file(&source, None).await.logs;
            assert_eq!(logs, [OMITTED_DIAGNOSTIC], "{accessor}");
            assert_eq!(js.text("output.calls").await, "0", "{accessor}");
        }
    }
}
