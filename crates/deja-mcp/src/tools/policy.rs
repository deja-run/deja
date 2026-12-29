//! What a flow may do when an agent runs it: confinement, scripts, links and secrets.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use deja_core::{
    FlowClosure, FlowReferenceKind, assertions_sha256, bytes_hold_forbidden_value,
    collect_flow_closure, holds_forbidden_value,
};
use deja_flow::{
    EnvStack, FlowStep, MAX_PREFLIGHT_VISITS, OpenBrowserStep, OpenLinkStep, ParsedFlow,
    RunFlowTarget, parse_flow, screenshot_file_path,
};

use super::MAX_BATCH_TOTAL_AST_STEPS;
use crate::fs_safe::{parse_safe_relative_segments, verify_closure_files_nofollow};

pub(super) fn check_closure_forbidden_values(
    closure: &FlowClosure,
    forbidden_values: &[String],
) -> Result<(), String> {
    if forbidden_values.is_empty() {
        return Ok(());
    }
    for file in &closure.files {
        let holds = if file.kind == FlowReferenceKind::Media {
            bytes_hold_forbidden_value(&file.bytes, forbidden_values)
        } else {
            let text = String::from_utf8_lossy(&file.bytes);
            holds_forbidden_value(&text, forbidden_values)
        };
        if holds {
            return Err(format!(
                "flow closure file `{}` contains a configured fixture credential or secret value; pass credentials via env instead of committing them",
                file.source
            ));
        }
    }
    Ok(())
}

pub(super) fn verify_unchanged_closure(
    workspace_root: &Path,
    flow_abs_path: &Path,
    expected_closure_sha256: &str,
    expected_assertions_sha256: &str,
) -> Result<(), String> {
    let live = collect_flow_closure(workspace_root, flow_abs_path)
        .map_err(|err| format!("flow closure became unreadable during execution: {err}"))?;
    verify_closure_files_nofollow(workspace_root, &live)?;
    if !live.accepts(expected_closure_sha256) {
        return Err(format!(
            "the flow or a file it runs changed during execution (started with {}, now {})",
            expected_closure_sha256, live.sha256
        ));
    }
    let live_assertions = assertions_sha256(&live)
        .map_err(|err| format!("failed to hash flow assertions during recheck: {err}"))?;
    if live_assertions != expected_assertions_sha256 {
        return Err(format!(
            "the flow's assertions changed during execution (started with {}, now {})",
            expected_assertions_sha256, live_assertions
        ));
    }
    Ok(())
}

pub(super) fn validate_closure_mcp_policy(
    closure: &FlowClosure,
    platform: &str,
    expected_app_id: &str,
    screenshots_dir: &Path,
    canonical_workspace: &Path,
    base_env: &BTreeMap<String, String>,
) -> Result<(), (&'static str, String)> {
    validate_closure_mcp_policy_with_overrides(
        closure,
        None,
        platform,
        expected_app_id,
        screenshots_dir,
        canonical_workspace,
        base_env,
        &BTreeMap::new(),
    )
}

/// [`validate_closure_mcp_policy`] with variables that win over every other `env`. `parsed_main` stands
/// in for a main file that is not itself a flow, as for the hooks of a workspace `config.yaml`.
#[allow(clippy::too_many_arguments)]
pub(super) fn validate_closure_mcp_policy_with_overrides(
    closure: &FlowClosure,
    parsed_main: Option<&ParsedFlow>,
    platform: &str,
    expected_app_id: &str,
    screenshots_dir: &Path,
    canonical_workspace: &Path,
    base_env: &BTreeMap<String, String>,
    overrides: &BTreeMap<String, String>,
) -> Result<(), (&'static str, String)> {
    let mut parsed_by_path: BTreeMap<&str, ParsedFlow> = BTreeMap::new();
    for file in &closure.files {
        let has_parsed = parsed_main.is_some() && file.path == closure.main;
        if file.kind != FlowReferenceKind::Flow || has_parsed {
            continue;
        }
        let text = std::str::from_utf8(&file.bytes).map_err(|err| {
            (
                "CLOSURE_ERROR",
                format!("flow `{}` is not valid UTF-8: {err}", file.source),
            )
        })?;
        let parsed = parse_flow(text).map_err(|err| {
            (
                "CLOSURE_ERROR",
                format!("flow `{}` failed to parse: {err}", file.source),
            )
        })?;
        parsed_by_path.insert(file.path.as_str(), parsed);
    }
    if let Some(parsed) = parsed_main {
        parsed_by_path.insert(closure.main.as_str(), parsed.clone());
    }

    let mut validated: HashSet<String> = HashSet::new();
    let mut visited_states: HashSet<(String, BTreeMap<String, String>)> = HashSet::new();
    let mut visits: usize = 0;
    let mut call_stack: Vec<String> = Vec::new();

    if parsed_by_path.contains_key(closure.main.as_str()) {
        validate_closure_mcp_tree(
            closure.main.as_str(),
            &parsed_by_path,
            platform,
            expected_app_id,
            screenshots_dir,
            canonical_workspace,
            base_env,
            overrides,
            &mut validated,
            &mut visited_states,
            &mut visits,
            &mut call_stack,
        )?;
    }

    // Belt-and-suspenders: ensure every YAML flow file in the closure was checked even if
    // unreached through static `runFlow`/`retry` edges.
    for (path, parsed) in &parsed_by_path {
        if !validated.contains(*path) {
            validate_mcp_flow_policy(
                parsed,
                platform,
                expected_app_id,
                screenshots_dir,
                canonical_workspace,
                base_env,
                overrides,
                true,
                None,
            )?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_closure_mcp_tree(
    rel_path: &str,
    parsed_by_path: &BTreeMap<&str, ParsedFlow>,
    platform: &str,
    expected_app_id: &str,
    screenshots_dir: &Path,
    canonical_workspace: &Path,
    env: &BTreeMap<String, String>,
    overrides: &BTreeMap<String, String>,
    validated: &mut HashSet<String>,
    visited_states: &mut HashSet<(String, BTreeMap<String, String>)>,
    visits: &mut usize,
    call_stack: &mut Vec<String>,
) -> Result<(), (&'static str, String)> {
    if call_stack.iter().any(|p| p == rel_path) {
        return Ok(());
    }
    let state_key = (rel_path.to_string(), env.clone());
    if !visited_states.insert(state_key) {
        return Ok(());
    }
    *visits = visits.saturating_add(1);
    if *visits > MAX_PREFLIGHT_VISITS {
        return Err((
            "CONFINEMENT_ERROR",
            format!(
                "MCP flow policy preflight exceeded maximum visit budget ({MAX_PREFLIGHT_VISITS}); simplify subflow fan-out"
            ),
        ));
    }
    let Some(parsed) = parsed_by_path.get(rel_path) else {
        return Ok(());
    };
    validate_mcp_flow_policy(
        parsed,
        platform,
        expected_app_id,
        screenshots_dir,
        canonical_workspace,
        env,
        overrides,
        true,
        None,
    )?;
    validated.insert(rel_path.to_string());

    let mut env_stack = EnvStack::with_overrides(env.clone(), overrides.clone());
    let mut header_frame = BTreeMap::new();
    for (k, v) in &parsed.header.env {
        let interp = env_stack.interpolate(v).map_err(|err| {
            (
                "CONFINEMENT_ERROR",
                format!("flow `{rel_path}` header env `{k}` interpolation failed: {err}"),
            )
        })?;
        header_frame.insert(k.clone(), interp);
    }
    if !header_frame.is_empty() {
        env_stack.push(header_frame);
    }

    call_stack.push(rel_path.to_string());
    let dir = Path::new(rel_path)
        .parent()
        .unwrap_or_else(|| Path::new(""));
    for steps in [
        &parsed.header.on_flow_start,
        &parsed.steps,
        &parsed.header.on_flow_failure,
        &parsed.header.on_flow_complete,
    ] {
        validate_closure_mcp_subflows(
            dir,
            steps,
            parsed_by_path,
            platform,
            expected_app_id,
            screenshots_dir,
            canonical_workspace,
            &mut env_stack,
            overrides,
            validated,
            visited_states,
            visits,
            call_stack,
        )?;
    }
    call_stack.pop();
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_closure_mcp_subflows(
    current_dir: &Path,
    steps: &[FlowStep],
    parsed_by_path: &BTreeMap<&str, ParsedFlow>,
    platform: &str,
    expected_app_id: &str,
    screenshots_dir: &Path,
    canonical_workspace: &Path,
    env_stack: &mut EnvStack,
    overrides: &BTreeMap<String, String>,
    validated: &mut HashSet<String>,
    visited_states: &mut HashSet<(String, BTreeMap<String, String>)>,
    visits: &mut usize,
    call_stack: &mut Vec<String>,
) -> Result<(), (&'static str, String)> {
    for step in steps {
        match step {
            FlowStep::RunFlow(rf) => {
                let mut child_frame = BTreeMap::new();
                for (k, v) in &rf.env {
                    let interp = env_stack.interpolate(v).map_err(|err| {
                        (
                            "CONFINEMENT_ERROR",
                            format!("runFlow env `{k}` interpolation failed: {err}"),
                        )
                    })?;
                    child_frame.insert(k.clone(), interp);
                }
                let pushed = !child_frame.is_empty();
                if pushed {
                    env_stack.push(child_frame);
                }
                let res = match &rf.target {
                    RunFlowTarget::File(sub) => {
                        let resolved = resolve_closure_rel_path(current_dir, sub);
                        let merged = env_stack.merged();
                        validate_closure_mcp_tree(
                            &resolved,
                            parsed_by_path,
                            platform,
                            expected_app_id,
                            screenshots_dir,
                            canonical_workspace,
                            &merged,
                            overrides,
                            validated,
                            visited_states,
                            visits,
                            call_stack,
                        )
                    }
                    RunFlowTarget::Commands(cmds) => validate_closure_mcp_subflows(
                        current_dir,
                        cmds,
                        parsed_by_path,
                        platform,
                        expected_app_id,
                        screenshots_dir,
                        canonical_workspace,
                        env_stack,
                        overrides,
                        validated,
                        visited_states,
                        visits,
                        call_stack,
                    ),
                };
                if pushed {
                    env_stack.pop();
                }
                res?;
            }
            FlowStep::Retry(rt) => {
                let mut child_frame = BTreeMap::new();
                for (k, v) in &rt.env {
                    let interp = env_stack.interpolate(v).map_err(|err| {
                        (
                            "CONFINEMENT_ERROR",
                            format!("retry env `{k}` interpolation failed: {err}"),
                        )
                    })?;
                    child_frame.insert(k.clone(), interp);
                }
                let pushed = !child_frame.is_empty();
                if pushed {
                    env_stack.push(child_frame);
                }
                let res = match &rt.target {
                    RunFlowTarget::File(sub) => {
                        let resolved = resolve_closure_rel_path(current_dir, sub);
                        let merged = env_stack.merged();
                        validate_closure_mcp_tree(
                            &resolved,
                            parsed_by_path,
                            platform,
                            expected_app_id,
                            screenshots_dir,
                            canonical_workspace,
                            &merged,
                            overrides,
                            validated,
                            visited_states,
                            visits,
                            call_stack,
                        )
                    }
                    RunFlowTarget::Commands(cmds) => validate_closure_mcp_subflows(
                        current_dir,
                        cmds,
                        parsed_by_path,
                        platform,
                        expected_app_id,
                        screenshots_dir,
                        canonical_workspace,
                        env_stack,
                        overrides,
                        validated,
                        visited_states,
                        visits,
                        call_stack,
                    ),
                };
                if pushed {
                    env_stack.pop();
                }
                res?;
            }
            FlowStep::Repeat(rep) => {
                validate_closure_mcp_subflows(
                    current_dir,
                    &rep.commands,
                    parsed_by_path,
                    platform,
                    expected_app_id,
                    screenshots_dir,
                    canonical_workspace,
                    env_stack,
                    overrides,
                    validated,
                    visited_states,
                    visits,
                    call_stack,
                )?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn resolve_closure_rel_path(current_dir: &Path, target: &str) -> String {
    let joined = if current_dir.as_os_str().is_empty() {
        PathBuf::from(target)
    } else {
        current_dir.join(target)
    };
    let mut out = PathBuf::new();
    for component in joined.components() {
        match component {
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::RootDir => out.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() && !out.has_root() {
                    out.push("..");
                }
            }
            Component::Normal(part) => out.push(part),
        }
    }
    out.to_string_lossy().replace('\\', "/")
}

#[allow(clippy::too_many_arguments)]
pub(super) fn validate_mcp_flow_policy(
    parsed: &ParsedFlow,
    platform: &str,
    expected_app_id: &str,
    screenshots_dir: &Path,
    canonical_workspace: &Path,
    base_env: &BTreeMap<String, String>,
    overrides: &BTreeMap<String, String>,
    allow_file_and_media: bool,
    mut total_ast_steps: Option<&mut usize>,
) -> Result<(), (&'static str, String)> {
    let mut env_stack = EnvStack::with_overrides(base_env.clone(), overrides.clone());
    let mut header_frame = BTreeMap::new();
    for (k, v) in &parsed.header.env {
        let interp = env_stack.interpolate(v).map_err(|err| {
            (
                "CONFINEMENT_ERROR",
                format!("header env `{k}` interpolation failed: {err}"),
            )
        })?;
        header_frame.insert(k.clone(), interp);
    }
    if !header_frame.is_empty() {
        env_stack.push(header_frame);
    }

    for steps in [
        &parsed.header.on_flow_start,
        &parsed.steps,
        &parsed.header.on_flow_failure,
        &parsed.header.on_flow_complete,
    ] {
        check_mcp_steps_recursive(
            steps,
            platform,
            expected_app_id,
            screenshots_dir,
            canonical_workspace,
            &mut env_stack,
            allow_file_and_media,
            total_ast_steps.as_deref_mut(),
        )?;
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn check_mcp_steps_recursive(
    steps: &[FlowStep],
    platform: &str,
    expected_app_id: &str,
    screenshots_dir: &Path,
    canonical_workspace: &Path,
    env_stack: &mut EnvStack,
    allow_file_and_media: bool,
    mut total_ast_steps: Option<&mut usize>,
) -> Result<(), (&'static str, String)> {
    for step in steps {
        if let Some(ref mut count) = total_ast_steps {
            **count = count.saturating_add(1);
            if **count > MAX_BATCH_TOTAL_AST_STEPS {
                return Err((
                    "CONFINEMENT_ERROR",
                    format!(
                        "batch exceeds maximum expanded step count ({MAX_BATCH_TOTAL_AST_STEPS})"
                    ),
                ));
            }
        }
        match step {
            FlowStep::ClearKeychain => {
                return Err((
                    "DEVICE_WIDE_COMMAND_FORBIDDEN",
                    "device-wide `clearKeychain` is forbidden in app-confined MCP flows"
                        .to_string(),
                ));
            }
            FlowStep::LaunchApp(launch) if launch.clear_keychain => {
                return Err((
                    "DEVICE_WIDE_COMMAND_FORBIDDEN",
                    "device-wide `launchApp.clearKeychain: true` is forbidden in app-confined MCP flows"
                        .to_string(),
                ));
            }
            FlowStep::AirplaneMode(_) => {
                return Err((
                    "DEVICE_WIDE_COMMAND_FORBIDDEN",
                    format!(
                        "device-wide `{}` is forbidden in app-confined MCP flows",
                        step.command_name()
                    ),
                ));
            }
            FlowStep::RunScript(_) if !allow_file_and_media => {
                return Err((
                    "CONFINEMENT_ERROR",
                    "`runScript` is not allowed in `deja_exec_batch`; use `evalScript`, or `deja_remember` with a workspace flow"
                        .to_string(),
                ));
            }
            FlowStep::OpenLink(OpenLinkStep { link: url, .. })
            | FlowStep::OpenBrowser(OpenBrowserStep { url, .. }) => {
                let command = step.command_name();
                if platform != "web" {
                    return Err((
                        "DEVICE_WIDE_COMMAND_FORBIDDEN",
                        format!(
                            "`{command}` is forbidden in app-confined MCP flows on `{platform}` because it can open external apps outside `{expected_app_id}`"
                        ),
                    ));
                }
                validate_web_open_link_origin(command, url, expected_app_id, env_stack)?;
            }
            FlowStep::RunFlow(rf) => {
                let mut child_frame = BTreeMap::new();
                for (k, v) in &rf.env {
                    let interp = env_stack.interpolate(v).map_err(|err| {
                        (
                            "CONFINEMENT_ERROR",
                            format!("runFlow env `{k}` interpolation failed: {err}"),
                        )
                    })?;
                    child_frame.insert(k.clone(), interp);
                }
                let pushed = !child_frame.is_empty();
                if pushed {
                    env_stack.push(child_frame);
                }
                let res = match &rf.target {
                    RunFlowTarget::File(_) if !allow_file_and_media => Err((
                        "CONFINEMENT_ERROR",
                        "`runFlow.file` is not allowed in `deja_exec_batch`; pass inline steps or use `deja_remember`"
                            .to_string(),
                    )),
                    RunFlowTarget::File(_) => Ok(()),
                    RunFlowTarget::Commands(cmds) => check_mcp_steps_recursive(
                        cmds,
                        platform,
                        expected_app_id,
                        screenshots_dir,
                        canonical_workspace,
                        env_stack,
                        allow_file_and_media,
                        total_ast_steps.as_deref_mut(),
                    ),
                };
                if pushed {
                    env_stack.pop();
                }
                res?;
            }
            FlowStep::Retry(rt) => {
                let mut child_frame = BTreeMap::new();
                for (k, v) in &rt.env {
                    let interp = env_stack.interpolate(v).map_err(|err| {
                        (
                            "CONFINEMENT_ERROR",
                            format!("retry env `{k}` interpolation failed: {err}"),
                        )
                    })?;
                    child_frame.insert(k.clone(), interp);
                }
                let pushed = !child_frame.is_empty();
                if pushed {
                    env_stack.push(child_frame);
                }
                let res = match &rt.target {
                    RunFlowTarget::File(_) if !allow_file_and_media => Err((
                        "CONFINEMENT_ERROR",
                        "`retry.file` is not allowed in `deja_exec_batch`; pass inline steps"
                            .to_string(),
                    )),
                    RunFlowTarget::File(_) => Ok(()),
                    RunFlowTarget::Commands(cmds) => check_mcp_steps_recursive(
                        cmds,
                        platform,
                        expected_app_id,
                        screenshots_dir,
                        canonical_workspace,
                        env_stack,
                        allow_file_and_media,
                        total_ast_steps.as_deref_mut(),
                    ),
                };
                if pushed {
                    env_stack.pop();
                }
                res?;
            }
            FlowStep::Repeat(rep) => {
                check_mcp_steps_recursive(
                    &rep.commands,
                    platform,
                    expected_app_id,
                    screenshots_dir,
                    canonical_workspace,
                    env_stack,
                    allow_file_and_media,
                    total_ast_steps.as_deref_mut(),
                )?;
            }
            FlowStep::AddMedia(_) if !allow_file_and_media => {
                return Err((
                    "CONFINEMENT_ERROR",
                    "`addMedia` is not allowed in `deja_exec_batch`; use `deja_remember` with a workspace flow"
                        .to_string(),
                ));
            }
            FlowStep::TakeScreenshot(ts) => {
                let resolved = env_stack.interpolate(&ts.path).map_err(|err| {
                    (
                        "PATH_CONFINEMENT",
                        format!("takeScreenshot path interpolation failed: {err}"),
                    )
                })?;
                if resolved.contains("${") {
                    if !allow_file_and_media {
                        return Err((
                            "PATH_CONFINEMENT",
                            format!(
                                "takeScreenshot path `{resolved}` contains an unresolvable variable"
                            ),
                        ));
                    }
                    // For file-backed subflows receiving dynamic env vars, runtime
                    // `exec_take_screenshot` enforces strict confinement and no-clobber on the
                    // fully interpolated path inside the isolated per-attempt directory.
                    continue;
                }
                let with_ext = screenshot_file_path(&resolved);
                let segments = parse_safe_relative_segments(&with_ext).map_err(|msg| {
                    (
                        "PATH_CONFINEMENT",
                        format!("unconfined takeScreenshot path `{resolved}`: {msg}"),
                    )
                })?;
                if segments.iter().any(|s| s.starts_with('.')) {
                    return Err((
                        "PATH_CONFINEMENT",
                        format!(
                            "takeScreenshot path `{resolved}` cannot contain hidden path segments"
                        ),
                    ));
                }
                // Refuse any existing symlink along the path from workspace root down to the
                // dedicated `mcp-screenshots/` parent directory (actual writes go into a fresh
                // per-attempt `attempt-<ms>-<pid>-<seq>/` subdirectory with `create_new(true)`).
                if let Ok(rel_from_ws) = screenshots_dir.strip_prefix(canonical_workspace) {
                    let mut cursor = canonical_workspace.to_path_buf();
                    for comp in rel_from_ws.components() {
                        if let Component::Normal(seg) = comp {
                            cursor.push(seg);
                            if let Ok(meta) = fs::symlink_metadata(&cursor)
                                && meta.file_type().is_symlink()
                            {
                                return Err((
                                    "PATH_CONFINEMENT",
                                    format!(
                                        "takeScreenshot path `{resolved}` traverses a symbolic link"
                                    ),
                                ));
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn validate_web_open_link_origin(
    command: &str,
    raw_link: &str,
    expected_app_id: &str,
    env_stack: &EnvStack,
) -> Result<(), (&'static str, String)> {
    let resolved = resolve_static_template(raw_link, env_stack, command)
        .map_err(|msg| ("APP_ID_CONFINEMENT", msg))?;

    let Some(expected_origin) = parse_loopback_origin(expected_app_id) else {
        return Err((
            "APP_ID_CONFINEMENT",
            format!(
                "configured web appId `{expected_app_id}` is not a valid loopback http/https origin"
            ),
        ));
    };
    let Some(link_origin) = parse_loopback_origin(&resolved) else {
        return Err((
            "APP_ID_CONFINEMENT",
            format!(
                "{command} target `{resolved}` must be a loopback http:// or https:// URL matching `{expected_app_id}`"
            ),
        ));
    };
    if link_origin != expected_origin {
        return Err((
            "APP_ID_CONFINEMENT",
            format!(
                "{command} target `{resolved}` escapes configured web origin `{expected_app_id}`"
            ),
        ));
    }
    Ok(())
}

fn resolve_static_template(
    raw: &str,
    env_stack: &EnvStack,
    location: &str,
) -> Result<String, String> {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;

    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'$' && bytes[i + 1] == b'{' {
            let name_start = i + 2;
            let Some(rel_close) = raw[name_start..].find('}') else {
                return Err(format!(
                    "{location} contains unclosed variable expression `{raw}`"
                ));
            };
            let var_name = &raw[name_start..name_start + rel_close];
            let valid_ident = !var_name.is_empty() && {
                let mut vb = var_name.bytes();
                let first = vb.next().expect("non-empty");
                (first.is_ascii_alphabetic() || first == b'_')
                    && vb.all(|b| b.is_ascii_alphanumeric() || b == b'_')
            };
            if !valid_ident {
                return Err(format!(
                    "{location} uses dynamic or invalid variable expression `{raw}`"
                ));
            }
            let Some(val) = env_stack.get(var_name) else {
                return Err(format!(
                    "{location} uses unresolvable variable `{raw}` (`{var_name}` is not defined)"
                ));
            };
            if val.contains("${") {
                return Err(format!(
                    "{location} resolved `{var_name}` to nested variable expression `{val}`"
                ));
            }
            out.push_str(val);
            i = name_start + rel_close + 1;
            continue;
        }
        let ch = raw[i..].chars().next().expect("valid UTF-8");
        out.push(ch);
        i += ch.len_utf8();
    }

    if out.trim().is_empty() {
        return Err(format!("{location} resolved to an empty value"));
    }
    Ok(out)
}

/// Parse an `http://` or `https://` loopback URL into its canonical `(scheme, host, port)` origin,
/// rejecting non-loopback hosts, userinfo (`@`), backslashes, whitespace/control chars, and
/// invalid ports.
fn parse_loopback_origin(url: &str) -> Option<(&'static str, String, u16)> {
    if url.is_empty() || url.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return None;
    }
    let (scheme, default_port, rest) = if url.len() >= 7 && url[..7].eq_ignore_ascii_case("http://")
    {
        ("http", 80u16, &url[7..])
    } else if url.len() >= 8 && url[..8].eq_ignore_ascii_case("https://") {
        ("https", 443u16, &url[8..])
    } else {
        return None;
    };

    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return None;
    }

    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open.find(']')?;
        let host = after_open[..close].to_ascii_lowercase();
        let tail = &after_open[close + 1..];
        let port = if tail.is_empty() {
            default_port
        } else {
            let port_str = tail.strip_prefix(':')?;
            parse_origin_port(port_str)?
        };
        (host, port)
    } else if let Some((h, port_str)) = authority.split_once(':') {
        if port_str.contains(':') {
            return None;
        }
        (h.to_ascii_lowercase(), parse_origin_port(port_str)?)
    } else {
        (authority.to_ascii_lowercase(), default_port)
    };

    if !matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1") {
        return None;
    }
    Some((scheme, host, port))
}

fn parse_origin_port(raw: &str) -> Option<u16> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = raw.parse::<u16>().ok()?;
    (port > 0).then_some(port)
}
