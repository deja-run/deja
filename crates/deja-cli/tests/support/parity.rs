//! The live parity suite: the flows of `spikes/005-parity` and the whole CLI and MCP loop, on any
//! platform that has the fixture app. A clean `PATH` proves that nothing needs Maestro, a JVM, Node or
//! Bun.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

/// The same as in `scripts/clean-path.sh`.
const FORBIDDEN_TOOLS: &[&str] = &[
    "maestro",
    "java",
    "bun",
    "bunx",
    "node",
    "nodejs",
    "npx",
    "npm",
    "playwright",
];
const SYSTEM_DIRS: [&str; 4] = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"];
const APP_ID: &str = "dev.deja.parity";
const LINK: &str = "dejaparity://item/7";

const PARITY: &str = "use every shared command";
const ORDER: &str = "check the order";
const LINKED: &str = "open an item link";
const WAITING: &str = "wait until it is cancelled";

pub fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../spikes/005-parity")
        .canonicalize()
        .expect("parity fixture")
}

/// The only `PATH` that the live tests give to `deja` and to the tools they start: the inherited one if
/// it is clean, as in `scripts/verify-*-live.sh`, or else links to the tools of the system. The system
/// directories themselves do not work: macOS always has a `java` there, and Linux images can have a
/// `java` or `node`.
pub fn clean_path() -> &'static str {
    static CLEAN: OnceLock<String> = OnceLock::new();
    CLEAN.get_or_init(|| {
        let inherited = std::env::var("PATH").unwrap_or_default();
        if is_clean(&inherited) {
            return inherited;
        }
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("clean-path");
        link_clean_tools(&SYSTEM_DIRS.map(Path::new), &dir);
        let path = dir.to_str().unwrap().to_string();
        assert!(is_clean(&path), "{path} is not clean");
        path
    })
}

/// Whether `path` has a shell, and none of the forbidden tools.
fn is_clean(path: &str) -> bool {
    let has = |tool: &str| std::env::split_paths(path).any(|dir| dir.join(tool).exists());
    has("sh") && !FORBIDDEN_TOOLS.iter().any(|tool| has(tool))
}

/// Fills `dir` with links to every tool in `from` except the forbidden ones.
fn link_clean_tools(from: &[&Path], dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    for entry in from.iter().filter_map(|dir| fs::read_dir(dir).ok()) {
        for entry in entry.flatten() {
            let name = entry.file_name();
            if !FORBIDDEN_TOOLS.iter().any(|tool| name == *tool) {
                // The first directory wins, as in a `PATH`.
                let _ = std::os::unix::fs::symlink(entry.path(), dir.join(name));
            }
        }
    }
}

#[test]
fn a_clean_path_has_no_forbidden_tool_of_the_system_directories() {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("clean-path-test-{}", std::process::id()));
    let (system, links) = (root.join("usr-bin"), root.join("links"));
    fs::create_dir_all(&system).unwrap();
    for tool in FORBIDDEN_TOOLS.iter().chain(&["sh", "google-chrome"]) {
        fs::write(system.join(tool), "").unwrap();
    }
    assert!(!is_clean(system.to_str().unwrap()));
    link_clean_tools(&[&system, &root.join("missing")], &links);
    let mut names: Vec<_> = fs::read_dir(&links)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    names.sort();
    let is_links_clean = is_clean(links.to_str().unwrap());
    fs::remove_dir_all(&root).unwrap();
    assert_eq!(names, ["google-chrome", "sh"]);
    assert!(is_links_clean);

    // What the live tests really use, on this computer.
    assert!(is_clean(clean_path()));
}

/// Tells the test how far a flow is. The flow asks it what to wait for on the screen, right before it does.
struct StepSignal {
    port: u16,
    /// What the flow then waits for.
    text: Arc<Mutex<&'static str>>,
    reached: Receiver<()>,
}

impl StepSignal {
    /// The app shows this, so the flow passes.
    const SHOWN: &'static str = "Déjà parity";
    /// The app never shows this, so the flow waits.
    const NEVER_SHOWN: &'static str = "This is never shown";

    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let text = Arc::new(Mutex::new(Self::SHOWN));
        let (sender, reached) = channel();
        let answer = Arc::clone(&text);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = BufReader::new(stream.unwrap());
                let mut line = String::new();
                while stream.read_line(&mut line).is_ok_and(|len| len > 2) {
                    line.clear();
                }
                let text = *answer.lock().unwrap();
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    text.len()
                );
                let _ = write!(stream.get_mut(), "{head}{text}");
                // The test is over once nobody listens.
                if sender.send(()).is_err() {
                    break;
                }
            }
        });
        Self {
            port,
            text,
            reached,
        }
    }

    fn flow(&self, app_id: &str) -> String {
        format!(
            "appId: {app_id}\n---\n- launchApp\n- evalScript: ${{output.text = http.get('http://127.0.0.1:{}/').body}}\n- extendedWaitUntil:\n    visible: ${{output.text}}\n    timeout: 120000\n",
            self.port
        )
    }

    /// From now on the flow waits in vain. Forgets the runs before.
    fn block(&self) {
        *self.text.lock().unwrap() = Self::NEVER_SHOWN;
        while self.reached.try_recv().is_ok() {}
    }

    fn wait_until_reached(&self) {
        let reached = self.reached.recv_timeout(Duration::from_secs(120));
        reached.expect("the flow gets to the step that waits");
    }
}

#[test]
fn a_flow_signals_that_it_waits() {
    let signal = StepSignal::start();
    let ask = || {
        let mut stream = TcpStream::connect(("127.0.0.1", signal.port)).unwrap();
        write!(stream, "GET / HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        answer
    };
    assert!(ask().ends_with(StepSignal::SHOWN));
    signal.wait_until_reached();
    ask();
    signal.block();
    let early = signal.reached.recv_timeout(Duration::from_millis(50));
    assert!(early.is_err(), "only runs after `block` count");
    assert!(ask().ends_with(StepSignal::NEVER_SHOWN));
    signal.wait_until_reached();
}

pub struct Parity<'a> {
    /// An empty directory, which becomes the workspace.
    pub ws: &'a Path,
    /// `PATH` and whatever else the platform needs.
    pub env: Vec<(String, String)>,
    /// Without `workspaceRoot`, `flowsDir` and `manifest`.
    pub config: Value,
    /// Replace the placeholders of the flows.
    pub app_id: &'a str,
    pub link: &'a str,
    /// What the app shows from its next launch on. `A|B` is `A` for one launch, then `B`.
    pub set_order: &'a dyn Fn(&str),
    /// Changes the fingerprint of the build.
    pub change_build: &'a dyn Fn(),
}

impl Parity<'_> {
    fn write(&self, path: &str, text: &str) {
        let path = self.ws.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn copy_flows(&self, from: &Path, to: &str) {
        for entry in fs::read_dir(from).unwrap().flatten() {
            let name = format!("{to}/{}", entry.file_name().to_str().unwrap());
            if entry.path().is_dir() {
                self.copy_flows(&entry.path(), &name);
            } else {
                let text = fs::read_to_string(entry.path()).unwrap();
                let text = text.replace(APP_ID, self.app_id).replace(LINK, self.link);
                self.write(&name, &text);
            }
        }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_deja"));
        command.current_dir(self.ws).args(args);
        for name in ["DEJA_MAESTRO", "DEJA_DEVICE", "JAVA_HOME"] {
            command.env_remove(name);
        }
        command.envs(self.env.iter().map(|(name, value)| (name, value)));
        command
    }

    /// Runs `deja <args> --json`.
    fn deja(&self, args: &[&str], exit: i32) -> Value {
        let started = Instant::now();
        let output = self
            .command(&[args, &["--json"]].concat())
            .stdin(Stdio::null())
            .output()
            .expect("spawn deja");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.code(),
            Some(exit),
            "deja {args:?}\nstdout={stdout}\nstderr={stderr}"
        );
        eprintln!(
            "PARITY exit {exit} after {} ms: deja {}",
            started.elapsed().as_millis(),
            args.join(" ")
        );
        serde_json::from_str(&stdout).unwrap_or_else(|err| panic!("{args:?}: {err}: {stdout}"))
    }

    /// The whole loop. Ends with the negative controls, since those make goals fail.
    pub fn run_suite(&self) {
        let mut config = self.config.clone();
        config["workspaceRoot"] = json!(".");
        config["manifest"] = json!("deja.walks.json");
        config["flowsDir"] = json!("flows");
        config["appId"] = json!(self.app_id);
        self.write("deja.config.json", &config.to_string());
        self.copy_flows(&fixture_dir().join("flows"), "flows");
        let signal = StepSignal::start();
        self.write("flows/waiting.yaml", &signal.flow(self.app_id));
        self.write("goals.txt", &format!("{PARITY}\n{ORDER}\n{LINKED}\n"));
        (self.set_order)("WC-1001");
        self.deja(&["doctor"], 0);

        // Cold verification, then a warm replay without a model.
        let mut runtime = String::new();
        for (goal, flow) in [
            (PARITY, "flows/parity.yaml"),
            (ORDER, "flows/order.yaml"),
            (LINKED, "flows/link.yaml"),
            (WAITING, "flows/waiting.yaml"),
        ] {
            let remembered = self.deja(&["remember", goal, "--flow", flow], 0);
            assert_eq!(remembered["outcome"], "remembered", "{remembered:#}");
            assert_eq!(remembered["modelCalls"], 0);
            runtime = remembered["runtime"].as_str().unwrap().to_string();
            let run = self.deja(&["run", goal, "--junit", "out/junit.xml"], 0);
            assert_eq!(run["outcome"], "passed", "{run:#}");
            assert_eq!(run["cacheStatus"], "hit");
            assert_eq!(run["modelCalls"], 0);
        }
        assert!(self.ws.join("out/junit.xml").is_file());

        // The first attempt sees the wrong order. That is flaky, and never a pass.
        (self.set_order)("WC-9999|WC-1001");
        let flaky = self.deja(&["run", ORDER, "--rerun-failed"], 7);
        assert_eq!(flaky["outcome"], "flaky", "{flaky:#}");
        assert_eq!(flaky["attempts"][0]["passed"], false);
        assert_eq!(flaky["attempts"][1]["passed"], true);
        let gate = ["gate", "--goals", "goals.txt", "--runtime", &runtime];
        assert_eq!(self.deja(&gate, 10)["verdict"], "closed");
        // Only a new pass opens the gate again.
        self.deja(&["run", ORDER, "--verify"], 0);
        assert_eq!(self.deja(&gate, 0)["verdict"], "passed");
        assert_eq!(
            self.deja(&["manifest", "check", "--untracked"], 0)["ok"],
            true
        );

        self.run_mcp(&signal);
        self.run_negative_controls(&gate);
    }

    fn run_mcp(&self, signal: &StepSignal) {
        let mut mcp = McpClient::start(self.command(&["mcp"]));
        let init = mcp.request("initialize", json!({"protocolVersion": "2024-11-05"}));
        assert_eq!(init["result"]["serverInfo"]["name"], "deja", "{init:#}");
        let tools = mcp.request("tools/list", json!({}));
        let tools = tools["result"]["tools"].as_array().unwrap();
        for name in ["deja_list", "deja_run", "deja_inspect"] {
            assert!(tools.iter().any(|tool| tool["name"] == name), "{name}");
        }

        let list = mcp.call("deja_list", json!({}));
        assert_eq!(list["walks"].as_array().unwrap().len(), 4, "{list:#}");
        let run = mcp.call("deja_run", json!({"goal": PARITY}));
        assert_eq!(run["outcome"], "passed", "{run:#}");
        assert_eq!(run["modelCalls"], 0);
        let saved = &mcp.call("deja_inspect", json!({}))["report"];
        assert_eq!(saved["goalKey"], PARITY, "{saved:#}");
        assert_eq!(saved["outcome"], "passed");

        // Cancelling stops the run in the middle of the flow, and frees the store and the device.
        signal.block();
        let id = mcp.send_call("deja_run", json!({"goal": WAITING}));
        signal.wait_until_reached();
        let cancelled = Instant::now();
        mcp.send(&json!({"jsonrpc": "2.0", "method": "$/cancelRequest", "params": {"id": id}}));
        let answer = mcp.receive();
        assert_eq!(answer["id"], id);
        assert_eq!(answer["error"]["code"], -32800, "{answer:#}");
        let waited = cancelled.elapsed();
        assert!(waited < Duration::from_secs(10), "{waited:?}");
        eprintln!("PARITY MCP cancel answered after {} ms", waited.as_millis());
        let run = mcp.call("deja_run", json!({"goal": ORDER}));
        assert_eq!(run["outcome"], "passed", "{run:#}");
        mcp.stop();
    }

    fn run_negative_controls(&self, gate: &[&str]) {
        // The product is wrong, so nothing may repair the flow.
        (self.set_order)("WC-9999");
        let failed = self.deja(&["run", ORDER], 1);
        assert_eq!(failed["passed"], false);
        assert_eq!(failed["failure"]["category"], "product_assertion");
        assert_eq!(failed["failure"]["repairEligible"], false, "{failed:#}");
        assert_eq!(self.deja(gate, 10)["verdict"], "closed");
        (self.set_order)("WC-1001");
        self.deja(&["run", ORDER, "--verify"], 0);
        assert_eq!(self.deja(gate, 0)["verdict"], "passed");

        // A flow that changed, or whose files cannot be used safely, does not run at all.
        let subflow = self.ws.join("flows/sub/dismiss.yaml");
        let text = fs::read_to_string(&subflow).unwrap();
        fs::write(&subflow, format!("{text}- assertVisible: Déjà parity\n")).unwrap();
        let changed = self.deja(&["run", ORDER], 6);
        assert_eq!(changed["outcome"], "flow-changed", "{changed:#}");
        assert!(changed["execution"].is_null(), "{changed:#}");
        let cycle = format!("{text}- runFlow: ../order.yaml\n");
        fs::write(&subflow, cycle).unwrap();
        let refused = self.deja(&["run", ORDER], 2);
        let message = refused["error"]["message"].as_str().unwrap();
        assert!(message.contains("cycle"), "{refused:#}");
        let check = self.deja(&["manifest", "check"], 8);
        assert!(check.to_string().contains("closure-error"), "{check:#}");
        fs::write(&subflow, text).unwrap();
        self.deja(&["manifest", "check"], 0);

        // Results for one build say nothing about the next one.
        (self.change_build)();
        let stale = self.deja(&["run", ORDER], 1);
        assert_eq!(stale["passed"], false);
        assert_eq!(stale["cacheMissReason"], "stale-build", "{stale:#}");
        assert!(stale["execution"].is_null(), "{stale:#}");
        assert_eq!(self.deja(gate, 10)["verdict"], "closed");
    }
}

/// `deja mcp` over stdio, with one JSON message per line.
struct McpClient {
    child: Child,
    stdin: Option<ChildStdin>,
    answers: Receiver<Value>,
    next_id: u64,
}

impl McpClient {
    fn start(mut command: Command) -> Self {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn deja mcp");
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let (sender, answers) = channel();
        thread::spawn(move || {
            for line in stdout.lines().map_while(Result::ok) {
                let answer = serde_json::from_str(&line).unwrap_or_else(|err| {
                    panic!("stdout must only have the protocol: {err}: {line}")
                });
                if sender.send(answer).is_err() {
                    break;
                }
            }
        });
        Self {
            stdin: child.stdin.take(),
            child,
            answers,
            next_id: 0,
        }
    }

    fn send(&mut self, message: &Value) {
        let stdin = self.stdin.as_mut().unwrap();
        writeln!(stdin, "{message}").unwrap();
        stdin.flush().unwrap();
    }

    fn receive(&self) -> Value {
        let answer = self.answers.recv_timeout(Duration::from_secs(300));
        answer.expect("an answer from deja mcp")
    }

    fn send_request(&mut self, method: &str, params: Value) -> u64 {
        self.next_id += 1;
        let id = self.next_id;
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        id
    }

    fn send_call(&mut self, tool: &str, arguments: Value) -> u64 {
        self.send_request("tools/call", json!({"name": tool, "arguments": arguments}))
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.send_request(method, params);
        let answer = self.receive();
        assert_eq!(answer["id"], id, "{answer:#}");
        answer
    }

    /// The structured result of a tool.
    fn call(&mut self, tool: &str, arguments: Value) -> Value {
        let answer = self.request("tools/call", json!({"name": tool, "arguments": arguments}));
        assert_ne!(answer["result"]["isError"], true, "{tool}: {answer:#}");
        let text = answer["result"]["content"][0]["text"].as_str();
        let text = text.unwrap_or_else(|| panic!("{tool}: {answer:#}"));
        serde_json::from_str(text).unwrap_or_else(|err| panic!("{tool}: {err}: {text}"))
    }

    /// Closing stdin ends the server, and with it the browser or the test runner.
    fn close(&mut self) -> Option<ExitStatus> {
        drop(self.stdin.take());
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if let Ok(Some(status)) = self.child.try_wait() {
                return Some(status);
            }
            thread::sleep(Duration::from_millis(50));
        }
        None
    }

    fn stop(mut self) {
        let status = self.close().expect("deja mcp ends after stdin is closed");
        assert!(status.success(), "{status}");
    }
}

impl Drop for McpClient {
    /// Also after a failed test, a killed server would leave its browser behind.
    fn drop(&mut self) {
        if self.close().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}
