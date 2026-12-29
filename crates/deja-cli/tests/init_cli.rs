//! `deja init`, run as a subprocess in throwaway projects.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use deja_cli::config::{CommandCapability, LoadConfigOptions, LoadedConfig, load_config};
use deja_core::{YamlValue, parse_walk_manifest, parse_yaml_documents};
use deja_flow::parse_flow;
use serde_json::Value;

static NONCE: AtomicU64 = AtomicU64::new(0);

struct Project(PathBuf);

impl Project {
    fn new(files: &[(&str, &str)]) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "deja-init-{}-{}",
            std::process::id(),
            NONCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        let project = Self(fs::canonicalize(&dir).unwrap());
        for (rel, text) in files {
            project.write(rel, text);
        }
        project
    }

    fn write(&self, rel: &str, text: &str) {
        let path = self.0.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn read(&self, rel: &str) -> String {
        fs::read_to_string(self.0.join(rel)).unwrap_or_else(|err| panic!("{rel}: {err}"))
    }

    fn deja(&self, args: &[&str]) -> (i32, String, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_deja"))
            .args(args)
            .current_dir(&self.0)
            .env_remove("DEJA_DEVICE")
            .env_remove("DEJA_MAESTRO")
            .env_remove("DEJA_TIMEOUT_MS")
            .output()
            .unwrap();
        (
            out.status.code().unwrap(),
            String::from_utf8(out.stdout).unwrap(),
            String::from_utf8(out.stderr).unwrap(),
        )
    }

    /// Runs `deja init --json` with `args` and returns the report.
    fn init(&self, args: &[&str]) -> Value {
        let (code, out, err) = self.deja(&[&["init", "--json"], args].concat());
        assert_eq!(code, 0, "{out}{err}");
        assert!(
            !out.contains(self.0.to_str().unwrap()),
            "local path in {out}"
        );
        serde_json::from_str(&out).unwrap()
    }

    /// Runs `deja init --json`, which must fail with exit 2 and change nothing.
    fn refused(&self, args: &[&str]) -> String {
        let before = self.snapshot();
        let (code, out, _) = self.deja(&[&["init", "--json"], args].concat());
        assert_eq!(code, 2, "{out}");
        assert_eq!(self.snapshot(), before);
        let error: Value = serde_json::from_str(&out).unwrap();
        error["error"]["code"].as_str().unwrap().to_string()
    }

    fn config(&self) -> LoadedConfig {
        load_config(&LoadConfigOptions {
            cwd: &self.0,
            explicit_config: None,
            capability: CommandCapability::Static,
            device_override: None,
            build_override: None,
            env: &BTreeMap::new(),
        })
        .unwrap()
    }

    fn snapshot(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        fn walk(dir: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
            for entry in fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    out.insert(path.clone(), Vec::new());
                    walk(&path, out);
                } else {
                    out.insert(path.clone(), fs::read(&path).unwrap_or_default());
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(&self.0, &mut out);
        out
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn flow(app: &str, step: &str) -> String {
    format!("appId: {app}\n---\n- launchApp\n- {step}\n")
}

/// Four flows: one runs a subflow, one is unsupported, and one is for another app.
fn maestro_project() -> Project {
    let app = "com.acme.shop";
    Project::new(&[
        ("Shop.xcodeproj/project.pbxproj", ""),
        (
            ".maestro/login.yaml",
            &flow(app, "runFlow: common/start.yaml"),
        ),
        (
            ".maestro/common/start.yaml",
            &flow(app, "assertVisible: Hi"),
        ),
        (".maestro/cart.yaml", &flow(app, "assertVisible: Cart")),
        (".maestro/record.yaml", &flow(app, "startRecording: demo")),
        (".maestro/other.yaml", &flow("com.acme.other", "tapOn: OK")),
    ])
}

#[test]
fn an_empty_project_gets_a_config_and_a_starter_flow() {
    for (args, platform, app_id) in [
        (&[][..], "ios", "com.example.app"),
        (&["--platform", "android"], "android", "com.example.app"),
        (&["--platform", "web"], "web", "http://127.0.0.1:3000"),
    ] {
        let project = Project::new(&[]);
        let report = project.init(args);
        assert_eq!(report["platform"], platform);
        assert_eq!(report["appIdSource"], "placeholder");
        assert_eq!(report["nextSteps"].as_array().unwrap().len(), 3);

        let config = project.config();
        assert_eq!(config.platform, platform);
        assert_eq!(config.app_id, app_id);
        assert_eq!(config.flows_dir.as_deref(), Some("flows"));
        let starter = parse_flow(&project.read("flows/smoke.yaml")).unwrap();
        assert_eq!(starter.steps.len(), 2);
        let written = project.snapshot().into_values().filter(|b| !b.is_empty());
        assert_eq!(written.count(), 2, "only the config and the flow");
    }
}

#[test]
fn project_files_and_flows_decide_the_platform() {
    for (files, platform) in [
        (&[("Package.swift", "")][..], "ios"),
        (&[("build.gradle.kts", "")], "android"),
        (&[("package.json", "{}")], "web"),
        // React Native: the native folders count, and iOS comes first.
        (
            &[
                ("package.json", "{}"),
                ("android/build.gradle", ""),
                ("ios/App.xcodeproj/x", ""),
            ],
            "ios",
        ),
        // A bundle ID is never a web app.
        (
            &[
                ("package.json", "{}"),
                ("android/gradlew", ""),
                ("maestro/a.yaml", "appId: com.acme.shop\n---\n- launchApp\n"),
            ],
            "android",
        ),
        (
            &[(
                "flows/a.yaml",
                "url: http://localhost:8080\n---\n- launchApp\n",
            )],
            "web",
        ),
    ] {
        let report = Project::new(files).init(&[]);
        assert_eq!(report["platform"], platform, "{files:?}");
    }
}

#[test]
fn maestro_flows_are_listed_and_problems_are_reported() {
    let project = maestro_project();
    let report = project.init(&["--from-maestro"]);
    assert_eq!(report["appId"], "com.acme.shop");
    assert_eq!(report["appIdSource"], "flows");
    let issues: BTreeMap<&str, &str> = report["flows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|flow| {
            let issue = flow["issue"]["code"].as_str().unwrap_or("");
            assert_eq!(flow["inManifest"], issue.is_empty());
            (flow["flow"].as_str().unwrap(), issue)
        })
        .collect();
    assert_eq!(
        issues,
        BTreeMap::from([
            (".maestro/cart.yaml", ""),
            (".maestro/login.yaml", ""),
            (".maestro/other.yaml", "other-app"),
            (".maestro/record.yaml", "unsupported-command"),
        ])
    );

    let config = project.config();
    assert_eq!(config.app_id, "com.acme.shop");
    assert_eq!(config.flows_dir.as_deref(), Some(".maestro"));
    let manifest = parse_walk_manifest(&project.read("deja.walks.json")).unwrap();
    let goals: Vec<&str> = manifest.walks.iter().map(|w| w.goal.as_str()).collect();
    assert_eq!(goals, ["cart", "login"]);
    // The hashes are the ones the other commands compute.
    let (code, out, err) = project.deja(&["manifest", "check"]);
    assert_eq!(code, 0, "{out}{err}");
}

#[test]
fn explicit_flow_patterns_are_authoritative() {
    let draft = flow("com.acme.draft", "tapOn: A");
    let none = Project::new(&[
        (".maestro/config.yaml", "flows:\n  - ready/*\n"),
        (".maestro/draft.yaml", &draft),
    ]);
    assert_eq!(none.refused(&["--from-maestro"]), "NO_FLOWS_FOUND");
    assert_eq!(
        none.refused(&["--from-maestro", ".maestro"]),
        "NO_FLOWS_FOUND"
    );
    let report = none.init(&["--dry-run"]);
    assert_eq!(report["flows"], serde_json::json!([]));
    assert_ne!(report["appId"], "com.acme.draft");
    let notes = report["notes"].to_string();
    assert!(notes.contains("selects no flow file"), "{notes}");

    // A broken flow does not bring the others in either.
    let broken = Project::new(&[
        (".maestro/config.yaml", "flows:\n  - ready/*\n"),
        (".maestro/draft.yaml", &draft),
        (".maestro/ready/a.yaml", &flow("com.acme.shop", "tapOn: A")),
        (".maestro/ready/b.yaml", "appId: [\n---\n- launchApp\n"),
    ]);
    let report = broken.init(&["--dry-run"]);
    let flows: Vec<&Value> = report["flows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|flow| &flow["flow"])
        .collect();
    assert_eq!(flows, [".maestro/ready/a.yaml", ".maestro/ready/b.yaml"]);
}

#[test]
fn app_id_variables_are_resolved_before_ranking() {
    let project = Project::new(&[
        (".maestro/config.yaml", "env:\n  APP_ID: com.acme.shop\n"),
        (".maestro/a.yaml", &flow("${APP_ID}", "tapOn: A")),
        (".maestro/b.yaml", &flow("${APP_ID}", "tapOn: B")),
        (".maestro/c.yaml", &flow("com.acme.other", "tapOn: C")),
        (".maestro/d.yaml", &flow("${UNKNOWN}", "tapOn: D")),
    ]);
    let report = project.init(&[]);
    assert_eq!(report["appId"], "com.acme.shop");
    assert_eq!(report["appIdSource"], "flows");
    assert_eq!(report["flows"][0]["inManifest"], true);
    assert_eq!(report["flows"][1]["inManifest"], true);
    assert_eq!(report["flows"][2]["issue"]["code"], "other-app");
}

#[test]
fn a_remote_site_needs_the_flag_which_the_config_then_keeps() {
    let project = Project::new(&[(
        ".maestro/a.yaml",
        &flow("https://staging.example.com", "tapOn: A"),
    )]);
    let refused = project.init(&["--dry-run", "--platform", "web"]);
    assert_eq!(refused["appIdSource"], "placeholder");
    assert!(refused["notes"].to_string().contains("--allow-remote-url"));

    let report = project.init(&["--allow-remote-url", "--device-profile", "pixel-8"]);
    assert_eq!(report["appId"], "https://staging.example.com");
    let config = project.config();
    assert!(config.allow_remote_url);
    assert!(config.screen_size.unwrap().to_string().contains("Pixel 8"));
}

#[test]
fn the_flag_for_remote_sites_is_kept_for_an_app_on_this_computer_too() {
    for (args, expected) in [
        (&["--allow-remote-url"][..], true),
        (&["--platform", "web"], false),
    ] {
        let local = flow("http://127.0.0.1:3000", "tapOn: A");
        let project = Project::new(&[(".maestro/a.yaml", &local)]);
        let report = project.init(args);
        assert_eq!(report["appId"], "http://127.0.0.1:3000");
        assert_eq!(project.config().allow_remote_url, expected, "{args:?}");
    }
}

#[test]
fn flows_that_the_platform_cannot_run_are_not_listed_as_ready() {
    let project = Project::new(&[
        (".maestro/a.yaml", &flow("com.acme.shop", "back")),
        (
            ".maestro/b.yaml",
            &flow("com.acme.shop", "toggleAirplaneMode"),
        ),
        (
            ".maestro/c.yaml",
            &flow(
                "com.acme.shop",
                "runFlow:\n    when:\n      platform: Android\n    commands:\n      - toggleAirplaneMode",
            ),
        ),
    ]);
    for (platform, ready) in [
        ("ios", [true, false, true]),
        ("android", [true, true, true]),
    ] {
        let report = project.init(&["--dry-run", "--platform", platform]);
        for (flow, ready) in report["flows"].as_array().unwrap().iter().zip(ready) {
            assert_eq!(flow["inManifest"], ready, "{platform} {flow}");
            if !ready {
                assert_eq!(flow["issue"]["code"], "unsupported-on-platform");
            }
        }
    }
}

#[test]
fn flows_in_subfolders_or_beside_a_broken_one_are_still_found() {
    let nested = Project::new(&[
        (".maestro/flows/a.yaml", &flow("com.acme.shop", "tapOn: A")),
        (".maestro/flows/b.yaml", "appId: [\n---\n- launchApp\n"),
    ]);
    let report = nested.init(&[]);
    assert_eq!(report["flows"][0]["goal"], "flows/a");
    assert_eq!(report["flows"][1]["issue"]["code"], "invalid-flow");
    // `deja test .maestro` would find nothing, so the next step names the flow.
    let step = report["nextSteps"][1].as_str().unwrap();
    assert!(step.contains("deja test .maestro/flows/a.yaml"), "{step}");
}

#[test]
fn flows_with_the_same_name_get_different_goals() {
    let named = "appId: com.acme.shop\nname: Log in\n---\n- launchApp\n";
    let project = Project::new(&[("maestro/a.yaml", named), ("maestro/b.yaml", named)]);
    let report = project.init(&[]);
    assert_eq!(report["flows"][0]["goal"], "Log in");
    assert_eq!(report["flows"][1]["goal"], "b");
}

#[test]
fn dry_run_writes_nothing() {
    for project in [Project::new(&[]), maestro_project()] {
        let before = project.snapshot();
        let report = project.init(&["--dry-run", "--ci", "--update-gitignore"]);
        assert_eq!(report["dryRun"], true);
        assert_eq!(report["files"].as_array().unwrap().len(), 4);
        assert_eq!(report["files"][0]["action"], "would-create");
        assert_eq!(project.snapshot(), before);
    }
}

#[test]
fn existing_files_are_kept_without_force() {
    for existing in [
        "deja.config.json",
        "deja.walks.json",
        ".github/workflows/deja.yml",
    ] {
        let project = maestro_project();
        project.write(existing, "mine");
        assert_eq!(project.refused(&["--ci"]), "ALREADY_EXISTS");
        assert_eq!(project.refused(&["--ci", "--dry-run"]), "ALREADY_EXISTS");
        project.init(&["--ci", "--force"]);
        assert_ne!(project.read(existing), "mine");
    }
}

#[test]
fn bad_input_is_refused() {
    let project = Project::new(&[("notes/readme.txt", "x")]);
    for (args, code) in [
        (&["--from-maestro"][..], "NO_FLOWS_FOUND"),
        (&["--from-maestro", "notes"], "NO_FLOWS_FOUND"),
        (&["--from-maestro", "missing"], "INVALID_FLOWS_DIR"),
        (&["--from-maestro", ".."], "INVALID_FLOWS_DIR"),
        (&["--from-maestro", "."], "INVALID_FLOWS_DIR"),
        (&["--app-id", "nodots"], "INVALID_APP_ID"),
        (&["--app-id", "https://example.com"], "INVALID_APP_ID"),
        (&["--config", "other.json"], "USAGE_ERROR"),
    ] {
        assert_eq!(project.refused(args), code, "{args:?}");
    }
}

#[cfg(unix)]
#[test]
fn links_are_never_written_through() {
    use std::os::unix::fs::symlink;
    let outside = Project::new(&[("target.json", "theirs")]);
    let project = Project::new(&[]);
    symlink(
        outside.0.join("target.json"),
        project.0.join("deja.config.json"),
    )
    .unwrap();
    assert_eq!(project.refused(&["--force"]), "OUTPUT_PATH_REFUSED");

    // A linked folder on the way is refused while planning, wherever it leads.
    for inside in [false, true] {
        let project = Project::new(&[("real/x", "")]);
        let target = if inside {
            &project.0.join("real")
        } else {
            &outside.0
        };
        symlink(target, project.0.join(".github")).unwrap();
        for args in [&["--ci"][..], &["--ci", "--dry-run"], &["--ci", "--force"]] {
            assert_eq!(project.refused(args), "OUTPUT_PATH_REFUSED", "{args:?}");
        }
    }
    assert_eq!(outside.read("target.json"), "theirs");
    assert!(!outside.0.join("workflows").exists());
}

#[test]
fn gitignore_changes_only_on_request() {
    let project = Project::new(&[(".gitignore", "build")]);
    assert_eq!(project.init(&[])["gitignore"], "not-ignored");
    assert_eq!(project.read(".gitignore"), "build");
    let report = project.init(&["--update-gitignore", "--force"]);
    assert_eq!(report["gitignore"], "updated");
    assert_eq!(project.read(".gitignore"), "build\n.deja/\n");
    let report = project.init(&["--update-gitignore", "--force"]);
    assert_eq!(report["gitignore"], "ignored");
    assert_eq!(project.read(".gitignore"), "build\n.deja/\n");
}

#[test]
fn the_workflow_is_valid_and_uses_real_flags() {
    for platform in ["ios", "android", "web"] {
        let project = Project::new(&[]);
        project.init(&["--ci", "--platform", platform]);
        let text = project.read(".github/workflows/deja.yml");
        let docs = parse_yaml_documents(&text).unwrap();
        let steps = docs[0]
            .get("jobs")
            .and_then(|jobs| jobs.get("flows"))
            .and_then(|job| job.get("steps"))
            .and_then(YamlValue::as_seq)
            .unwrap();
        for step in steps {
            let run = step.get("run").and_then(YamlValue::as_str).unwrap_or("");
            assert!(!run.contains("${{"), "{run}");
        }
        assert!(text.contains("uses: deja-run/deja/.github/actions/setup-deja@main"));
        // Without `affectedSources`, `--changed-from` would skip a change to app code only.
        let commands: Vec<&str> = text
            .lines()
            .map(str::trim)
            .filter(|line| !line.starts_with('#') && line.contains("deja run "))
            .collect();
        assert_eq!(commands.len(), 1);
        assert!(
            commands[0].ends_with(": deja run --all --verify"),
            "{commands:?}"
        );
        for hint in ["affectedSources", "#   --changed-from \"origin/$BASE_REF\""] {
            assert!(text.contains(hint), "{hint}");
        }
    }
    use clap::Parser;
    let run = [
        "deja",
        "run",
        "--all",
        "--verify",
        "--changed-from",
        "origin/main",
    ];
    deja_cli::cli::Cli::try_parse_from(run).unwrap();
}

#[test]
fn the_text_report_ends_with_three_next_steps() {
    let (code, out, _) = maestro_project().deja(&["init"]);
    assert_eq!(code, 0);
    let (report, steps) = out.split_once("Next steps:\n").unwrap();
    assert_eq!(steps.lines().count(), 3, "{steps}");
    assert!(
        report.contains("4 flow(s) found in .maestro, 2 listed"),
        "{report}"
    );
    assert!(report.contains("[unsupported-command]"), "{report}");
}

#[test]
fn suite_env_is_copied_to_the_config() {
    let project = Project::new(&[
        (
            ".maestro/config.yaml",
            "env:\n  APP: com.acme.shop\n  API_TOKEN: hunter2hunter2hunter2\n",
        ),
        (".maestro/a.yaml", &flow("${APP}", "assertVisible: Hi")),
    ]);
    let (_, out, _) = project.deja(&["init", "--dry-run", "--json", "--app-id", "com.acme.shop"]);
    assert!(
        out.contains("API_TOKEN") && !out.contains("hunter2"),
        "{out}"
    );

    let report = project.init(&["--app-id", "com.acme.shop"]);
    // `${APP}` is only known through the copied `env`.
    assert_eq!(report["flows"][0]["inManifest"], true, "{report}");
    let env = project.config().env;
    assert_eq!(env["APP"], "com.acme.shop");
    assert_eq!(env.len(), 2);
}

#[test]
fn flows_that_need_suite_hooks_are_not_listed_as_ready() {
    let app = "com.acme.shop";
    for (config, code) in [
        ("onFlowStart:\n  - launchApp\n", "workspace-hooks"),
        ("onFlowComplete:\n  - stopApp\n", "workspace-hooks"),
        (
            "onFlowStart:\n  - startRecording: x\n",
            "invalid-suite-config",
        ),
    ] {
        // In a subfolder, the suite finds no flows, but its config still counts.
        for file in [".maestro/a.yaml", ".maestro/sub/a.yaml"] {
            let project = Project::new(&[
                (".maestro/config.yaml", config),
                (file, &flow(app, "assertVisible: Hi")),
            ]);
            let report = project.init(&[]);
            assert_eq!(report["flows"][0]["issue"]["code"], code, "{report}");
            let manifest = parse_walk_manifest(&project.read("deja.walks.json")).unwrap();
            assert!(manifest.walks.is_empty());
        }
    }
}

#[test]
fn flows_without_a_header_are_recognized() {
    for dir in ["maestro", "flows"] {
        let file = format!("{dir}/a.yaml");
        for args in [&[][..], &["--from-maestro"], &["--from-maestro", dir]] {
            let project = Project::new(&[(&file, "- launchApp\n- assertVisible: Hi\n")]);
            let report = project.init(&[args, &["--app-id", "com.acme.shop"]].concat());
            assert_eq!(report["flows"][0]["goal"], "a", "{report}");
        }
    }
    // YAML of another tool is not a flow.
    let project = Project::new(&[("flows/etl.yaml", "- extract: db\n- load: s3\n")]);
    assert_eq!(project.init(&[])["flows"].as_array().unwrap().len(), 0);
}

#[test]
fn goals_are_ones_that_run_all_accepts() {
    let named = |name: &str| format!("appId: com.acme.shop\nname: \"{name}\"\n---\n- launchApp\n");
    let project = Project::new(&[
        ("maestro/a.yaml", &named("Log\\u200Din")),
        ("maestro/b\u{200d}c.yaml", &named("/Users\\u200B/x")),
        ("maestro/\u{200b}.yaml", &named("\\u202E")),
        ("maestro/d.yaml", &named("Pay now")),
    ]);
    project.init(&[]);
    let manifest = parse_walk_manifest(&project.read("deja.walks.json")).unwrap();
    let goals: Vec<&str> = manifest.walks.iter().map(|w| w.goal.as_str()).collect();
    assert_eq!(goals, ["a", "bc", "flow", "Pay now"]);

    // Nothing changed since HEAD, so the batch checks every goal but needs no simulator.
    project.write("App.app/Info.plist", "");
    let config = project.read("deja.config.json");
    project.write(
        "deja.config.json",
        &config.replacen('{', "{\"buildPath\": \"App.app\",", 1),
    );
    for args in [
        &["init", "-q"][..],
        &["add", "-A"],
        &[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.com",
            "commit",
            "--no-gpg-sign",
            "-qm",
            "x",
        ],
    ] {
        let git = Command::new("git")
            .args(args)
            .current_dir(&project.0)
            .status();
        assert!(git.unwrap().success());
    }
    let run_all = || {
        let device = "11111111-2222-3333-4444-555555555555";
        project.deja(&[
            "--no-daemon",
            "run",
            "--all",
            "--verify",
            "--json",
            "--changed-from",
            "HEAD",
            "--device",
            device,
        ])
    };
    let (code, out, err) = run_all();
    assert_eq!(code, 0, "{out}{err}");
    // The goal as it was in the flow would have stopped the whole batch.
    let manifest = project.read("deja.walks.json");
    project.write(
        "deja.walks.json",
        &manifest.replace("Pay now", "Pay\u{200d}now"),
    );
    let (code, out, err) = run_all();
    assert_eq!(code, 2);
    assert!((out + &err).contains("INVALID_GOAL"));
}

#[cfg(unix)]
#[test]
fn overwritten_files_keep_their_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let project = Project::new(&[("deja.config.json", "{}"), (".gitignore", "build\n")]);
    for (file, mode) in [("deja.config.json", 0o600), (".gitignore", 0o664)] {
        fs::set_permissions(project.0.join(file), fs::Permissions::from_mode(mode)).unwrap();
    }
    project.init(&["--force", "--update-gitignore"]);
    for (file, mode) in [("deja.config.json", 0o600), (".gitignore", 0o664)] {
        let meta = fs::metadata(project.0.join(file)).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, mode, "{file}");
    }
}

#[test]
fn a_negated_gitignore_entry_does_not_count() {
    let project = Project::new(&[(".gitignore", ".deja/\n!/.deja/\n")]);
    assert_eq!(project.init(&["--dry-run"])["gitignore"], "not-ignored");
    assert_eq!(
        project.init(&["--update-gitignore"])["gitignore"],
        "updated"
    );
    assert_eq!(project.read(".gitignore"), ".deja/\n!/.deja/\n.deja/\n");
}

#[test]
fn secret_values_of_flows_are_never_printed() {
    const SECRET: &str = "super-secret-value";
    let env = format!("env:\n  API_TOKEN: {SECRET}\n");
    let suite = (".maestro/config.yaml", env.as_str());
    let app = "appId: com.acme.${API_TOKEN}\n";
    let own_env = format!("{app}{env}---\n- launchApp\n");
    let from_suite = format!("{app}---\n- launchApp\n");
    // The step's `env` reaches the subflow, which names the app.
    let step_env =
        format!("- runFlow:\n    file: ../shared/sub.yaml\n    env:\n      API_TOKEN: {SECRET}\n");
    let subflow_env = "- runFlow: ../shared/sub.yaml\n";
    // A variable with a harmless name that is made from the secret one.
    let derived = format!(
        "{env}---\n- runFlow:\n    file: ../shared/sub.yaml\n    env:\n      TARGET: com.${{API_TOKEN}}.app\n"
    );
    let from_target = "appId: ${TARGET}\n---\n- launchApp\n";
    // This file cannot be loaded, but its header still counts.
    let broken = format!("{app}{env}---\n- launchApp\n- runFlow: missing.yaml\n");
    let hook = format!("{env}onFlowStart:\n  - startRecording: {SECRET}\n");
    // Subflows outside the suite that cannot be loaded, so nobody knows that this is a secret.
    let names_missing = format!("{env}---\n- runFlow: {SECRET}.yaml\n");
    let names_variable = format!("{env}---\n- runFlow: {SECRET}/${{NAME}}.yaml\n");
    let flow = |text| (".maestro/a.yaml", text);

    // The flag says whether the message quotes the value, so that the mask must show.
    for (name, files, quoted) in [
        ("flow header", vec![flow(own_env.as_str())], true),
        ("suite", vec![suite, flow(&from_suite)], true),
        (
            "step",
            vec![flow(&step_env), ("shared/sub.yaml", &from_suite)],
            true,
        ),
        (
            "subflow header",
            vec![flow(subflow_env), ("shared/sub.yaml", &own_env)],
            true,
        ),
        (
            "derived",
            vec![flow(&derived), ("shared/sub.yaml", from_target)],
            true,
        ),
        ("missing subflow", vec![flow(&broken)], false),
        (
            "invalid suite",
            vec![(".maestro/config.yaml", &hook), flow(&from_suite)],
            false,
        ),
        (
            "file that only the suite finds",
            vec![
                (".maestro/config.yaml", "flows: ['**/*.yaml']\n"),
                (".maestro/node_modules/kit/a.yaml", &own_env),
            ],
            true,
        ),
        ("subfolder", vec![(".maestro/sub/a.yaml", &own_env)], true),
        (
            "file named after the secret",
            vec![flow(subflow_env), ("shared/sub.yaml", &names_missing)],
            false,
        ),
        (
            "variable path with the secret",
            vec![flow(subflow_env), ("shared/sub.yaml", &names_variable)],
            false,
        ),
        (
            "suite hook",
            vec![
                (
                    ".maestro/config.yaml",
                    "onFlowStart:\n  - runFlow: ../shared/sub.yaml\n",
                ),
                flow("- launchApp\n"),
                ("shared/sub.yaml", &names_missing),
            ],
            false,
        ),
    ] {
        let project = Project::new(&files);
        for args in [&["init", "--dry-run"][..], &["init", "--dry-run", "--json"]] {
            let (code, out, err) = project.deja(&[args, &["--app-id", "com.acme.shop"]].concat());
            assert_eq!(code, 0, "{name}: {err}");
            let printed = out + &err;
            assert!(!printed.contains(SECRET), "{name}: {printed}");
            assert!(
                !quoted || printed.contains("<redacted"),
                "{name}: {printed}"
            );
        }
    }

    // An error after the flows were read uses the same mask.
    let project = Project::new(&[flow(&own_env)]);
    for args in [
        &["init", "--app-id", SECRET][..],
        &["init", "--json", "--app-id", SECRET],
    ] {
        let (code, out, err) = project.deja(args);
        assert_eq!(code, 2);
        assert!(!(out + &err).contains(SECRET));
    }
}

#[test]
fn fixed_words_of_the_report_are_never_masked() {
    for word in ["other-app", "would-create", "not-ignored", "placeholder"] {
        let flow =
            format!("appId: com.${{API_TOKEN}}\nenv:\n  API_TOKEN: {word}\n---\n- launchApp\n");
        let project = Project::new(&[(".maestro/a.yaml", &flow)]);
        let report = project.init(&["--dry-run"]);
        let issue = &report["flows"][0]["issue"];
        assert_eq!(issue["code"], "other-app", "{word}");
        assert_eq!(report["files"][0]["action"], "would-create", "{word}");
        assert_eq!(report["gitignore"], "not-ignored", "{word}");
        assert_eq!(report["appIdSource"], "placeholder", "{word}");
        // The same text from the flow is still a secret.
        let message = issue["message"].as_str().unwrap();
        assert!(
            !message.contains(word) && message.contains("<redacted"),
            "{message}"
        );

        let (_, out, _) = project.deja(&["init", "--dry-run"]);
        assert!(out.contains("[other-app]"), "{out}");
        assert!(!out.contains(&format!("com.{word}")), "{out}");
    }
}

/// A variable of a row that is called `runFlow` runs no file, so the hashes are only of the flow itself.
#[test]
fn the_manifest_gets_the_hashes_that_know_rows() {
    let app = "com.acme.shop";
    let header = "data:\n  - {runFlow: common/start.yaml, assertVisible: example}\n";
    let project = Project::new(&[
        ("Shop.xcodeproj/project.pbxproj", ""),
        (
            ".maestro/login.yaml",
            &format!("appId: {app}\n{header}---\n- launchApp\n- assertVisible: Done\n"),
        ),
        (".maestro/common/start.yaml", &flow(app, "back")),
    ]);
    project.init(&[]);
    let main = project.0.join(".maestro/login.yaml");
    let closure = deja_core::collect_flow_closure(&project.0, &main).unwrap();
    assert!(closure.legacy.is_some());
    let manifest: Value = serde_json::from_str(&project.read("deja.walks.json")).unwrap();
    let walk = manifest["walks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|walk| walk["flow"] == ".maestro/login.yaml")
        .unwrap();
    assert_eq!(walk["closureSha256"], closure.sha256);
    assert_eq!(
        walk["assertionsSha256"],
        deja_core::assertions_sha256(&closure).unwrap()
    );
    let (code, out, err) = project.deja(&["manifest", "check"]);
    assert_eq!(code, 0, "{out}{err}");
}
