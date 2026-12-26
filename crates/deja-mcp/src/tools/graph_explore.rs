//! `deja_graph` and `deja_explore`.

use std::time::Duration;

use deja_core::{Goal, LAUNCH_SCREEN, normalize_goal};
use deja_explore::{
    Chooser, DEFAULT_MAX_STEPS, ExploreError, ExploreOptions, GraphFrontierChooser,
    MAX_STEPS_LIMIT, OpenAiCompatibleChooser, explore_goal,
};
use deja_flow::{DriverError, FlowExecutionConfig};
use deja_store::{SqliteWalkStore, StoreError};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use super::args::{
    optional_bool, optional_non_empty_string, optional_u64_in_range, parse_arguments_object,
    require_non_empty_string,
};
use super::session::{
    WarmAcquireError, WarmSessionState, apply_action_fail_fast_min_wait,
    ensure_warm_driver_and_install,
};
use super::{ToolContext, ToolDispatchResult, store_options, tool_error, tool_response};
use crate::backend::McpDriverContext;
use crate::redaction::RedactionContext;

/// Every `action` of `deja_graph`; the first is the default.
pub(super) const GRAPH_ACTIONS: [&str; 5] = ["summary", "json", "mermaid", "path", "frontier"];

/// How often `deja_explore` looks whether a screen has settled.
const EXPLORE_SETTLE_INTERVAL: Duration = Duration::from_millis(250);

pub(super) fn handle_deja_graph(
    ctx: &ToolContext,
    raw_args: Value,
    cancel: &CancellationToken,
) -> ToolDispatchResult {
    if cancel.is_cancelled() {
        return ToolDispatchResult::Cancelled;
    }
    ToolDispatchResult::Response(match graph_payload(ctx, &raw_args) {
        Ok(payload) => tool_response(&ctx.redaction, payload, false),
        Err((code, message)) => tool_error(&ctx.redaction, code, &message),
    })
}

fn graph_payload(ctx: &ToolContext, raw_args: &Value) -> Result<Value, (&'static str, String)> {
    let invalid = |message: String| ("INVALID_INPUT", message);
    let map =
        parse_arguments_object(raw_args, &["action", "from", "to", "screen"]).map_err(invalid)?;
    let action = optional_non_empty_string(map, "action").map_err(invalid)?;
    let action = action.as_deref().unwrap_or(GRAPH_ACTIONS[0]);
    if !GRAPH_ACTIONS.contains(&action) {
        return Err(invalid(format!(
            "`action` must be one of {}",
            GRAPH_ACTIONS.join(", ")
        )));
    }
    for (key, owner) in [("from", "path"), ("to", "path"), ("screen", "frontier")] {
        if map.contains_key(key) && action != owner {
            return Err(invalid(format!("`{key}` is only for `action: {owner}`")));
        }
    }

    let store_error = |err: StoreError| (err.code(), err.to_string());
    let store = SqliteWalkStore::open_readonly(store_options(&ctx.config)).map_err(store_error)?;
    let graph = store.load_graph(&ctx.config.app_id, &ctx.config.platform, None);
    store.close();
    // Before anything shortens a text: the project can have more secrets now than when it was recorded.
    let redaction = ctx.redaction.with_env_secrets(&ctx.config.env);
    let graph = graph
        .map_err(store_error)?
        .redacted(&|text| redaction.redact_str(text));

    let not_found = |query: &str| {
        (
            "SCREEN_NOT_FOUND",
            format!("no known screen matches \"{query}\""),
        )
    };
    Ok(match action {
        "json" => json!({ "graph": graph }),
        "mermaid" => json!({ "mermaid": graph.to_mermaid() }),
        "path" => {
            let from = optional_non_empty_string(map, "from")
                .map_err(invalid)?
                .unwrap_or_else(|| LAUNCH_SCREEN.to_string());
            let to = require_non_empty_string(map, "to").map_err(invalid)?;
            let path = graph.shortest_path(&from, &to).ok_or_else(|| {
                [&from, &to]
                    .into_iter()
                    .find(|query| graph.matching_screens(query).is_empty())
                    .map_or_else(
                        || {
                            (
                                "PATH_NOT_FOUND",
                                format!("no known way from \"{from}\" to \"{to}\""),
                            )
                        },
                        |query| not_found(query),
                    )
            })?;
            json!({ "path": path })
        }
        "frontier" => {
            let screen = optional_non_empty_string(map, "screen").map_err(invalid)?;
            let wanted = screen.as_deref().map(|query| graph.matching_screens(query));
            if let (Some(query), Some([])) = (&screen, wanted.as_deref()) {
                return Err(not_found(query));
            }
            let screens: Vec<Value> = graph
                .nodes
                .iter()
                .map(|node| (node, node.screen_fingerprint.as_str()))
                .filter(|(_, screen)| wanted.as_ref().is_none_or(|wanted| wanted.contains(screen)))
                .map(|(node, screen)| {
                    json!({
                        "screenFingerprint": screen,
                        "title": node.title,
                        "unused": graph.frontier_candidates(screen),
                    })
                })
                .collect();
            json!({ "screens": screens })
        }
        _ => json!({
            "screens": graph.nodes.len(),
            "edges": graph.edges.len(),
            "summary": graph.to_agent_summary(),
        }),
    })
}

struct ExploreRequest {
    goal: Goal,
    max_steps: usize,
    max_depth: Option<usize>,
    deterministic: bool,
}

fn parse_explore_request(raw_args: &Value) -> Result<ExploreRequest, String> {
    let map = parse_arguments_object(raw_args, &["goal", "maxSteps", "maxDepth", "deterministic"])?;
    let goal =
        normalize_goal(&require_non_empty_string(map, "goal")?).map_err(|err| err.to_string())?;
    let max_steps = optional_u64_in_range(map, "maxSteps", 1, MAX_STEPS_LIMIT as u64)?;
    let max_depth = optional_u64_in_range(map, "maxDepth", 1, 50)?;
    Ok(ExploreRequest {
        goal,
        max_steps: max_steps.map_or(DEFAULT_MAX_STEPS, |steps| steps as usize),
        max_depth: max_depth.map(|depth| depth as usize),
        deterministic: optional_bool(map, "deterministic", false)?,
    })
}

pub(super) async fn handle_deja_explore(
    ctx: &ToolContext,
    raw_args: Value,
    cancel: &CancellationToken,
) -> ToolDispatchResult {
    if !ctx.config.mcp_explore {
        return ToolDispatchResult::Response(tool_error(
            &ctx.redaction,
            "EXPLORE_DISABLED",
            "deja_explore is disabled; set `mcp.explore: true` in deja.config.json to enable graph exploration",
        ));
    }
    let request = match parse_explore_request(&raw_args) {
        Ok(request) => request,
        Err(msg) => {
            return ToolDispatchResult::Response(tool_error(&ctx.redaction, "INVALID_INPUT", &msg));
        }
    };
    if !ctx.config.explore_backend_available {
        return ToolDispatchResult::Response(tool_error(
            &ctx.redaction,
            "UNSUPPORTED_PHASE",
            "this server was built without an exploration backend (DEJA-71)",
        ));
    }
    // Screens go to the model if there is one, so secret-like variables are hidden even if nothing
    // lists them.
    let redaction = ctx.redaction.with_env_secrets(&ctx.config.env);
    if let Err((code, msg)) = ctx
        .config
        .driver_context_requiring_build(ctx.config.verification_timeout_ms, None)
    {
        return ToolDispatchResult::Response(tool_error(&redaction, code, &msg));
    }

    let mut session = tokio::select! {
        biased;
        _ = cancel.cancelled() => return ToolDispatchResult::Cancelled,
        guard = ctx.exec_mutex.lock() => guard,
    };
    let explored = if cancel.is_cancelled() {
        Err(ExploreFailure::Cancelled)
    } else {
        explore_on_warm_driver(ctx, &request, &redaction, &mut session, cancel).await
    };
    let response = if cancel.is_cancelled() || matches!(explored, Err(ExploreFailure::Cancelled)) {
        session.teardown_driver().await;
        ToolDispatchResult::Cancelled
    } else {
        ToolDispatchResult::Response(match explored {
            Ok(payload) => {
                let passed = payload["passed"] == true;
                tool_response(&redaction, payload, !passed)
            }
            Err(ExploreFailure::Error(code, msg)) => tool_error(&redaction, code, &msg),
            Err(ExploreFailure::Cancelled) => unreachable!("handled above"),
        })
    };
    // Release the daemon lease while this request still holds `exec_mutex` (DEJA-78).
    session.release_daemon_lease_if_any().await;
    response
}

enum ExploreFailure {
    Cancelled,
    Error(&'static str, String),
}

impl From<DriverError> for ExploreFailure {
    fn from(err: DriverError) -> Self {
        match err {
            DriverError::Cancelled => Self::Cancelled,
            err => Self::Error("DRIVER_ERROR", err.to_string()),
        }
    }
}

impl From<StoreError> for ExploreFailure {
    fn from(err: StoreError) -> Self {
        Self::Error(err.code(), err.to_string())
    }
}

async fn explore_on_warm_driver(
    ctx: &ToolContext,
    request: &ExploreRequest,
    redaction: &RedactionContext,
    session: &mut WarmSessionState,
    cancel: &CancellationToken,
) -> Result<Value, ExploreFailure> {
    let config = &ctx.config;
    let model = if request.deterministic {
        None
    } else {
        OpenAiCompatibleChooser::from_env(&config.process_env)
            .map_err(|msg| ExploreFailure::Error("MODEL_CONFIG_ERROR", msg))?
    };
    let chooser: &dyn Chooser = match &model {
        Some(model) => model,
        None => &GraphFrontierChooser,
    };

    // Like `deja_run`: whoever holds the store also has the device, so take the store lock before
    // touching the driver or installing anything.
    let store = SqliteWalkStore::open_writable(store_options(config))?;
    let explored = async {
        let build_path = config.build_path.as_ref().expect("validated build_path");
        let build_fingerprint = session
            .fingerprint_build(
                &config.canonical_workspace_root,
                build_path,
                &config.platform,
            )
            .map_err(|err| {
                ExploreFailure::Error(
                    "FINGERPRINT_ERROR",
                    format!("failed to fingerprint build: {err}"),
                )
            })?;
        let driver_ctx = config
            .driver_context_requiring_build(
                config.verification_timeout_ms,
                Some(build_fingerprint.clone()),
            )
            .map_err(|(code, msg)| ExploreFailure::Error(code, msg))?;
        explore_with_store(
            ctx,
            request,
            redaction,
            session,
            cancel,
            chooser,
            &store,
            &driver_ctx,
            &build_fingerprint,
        )
        .await
    }
    .await;
    store.close();
    explored
}

#[allow(clippy::too_many_arguments)]
async fn explore_with_store(
    ctx: &ToolContext,
    request: &ExploreRequest,
    redaction: &RedactionContext,
    session: &mut WarmSessionState,
    cancel: &CancellationToken,
    chooser: &dyn Chooser,
    store: &SqliteWalkStore,
    driver_ctx: &McpDriverContext,
    build_fingerprint: &str,
) -> Result<Value, ExploreFailure> {
    let config = &ctx.config;
    let runtime = ctx.factory.resolve_runtime(driver_ctx, cancel).await?;
    ensure_warm_driver_and_install(
        session,
        ctx.factory.as_ref(),
        driver_ctx,
        &runtime,
        Some(build_fingerprint),
        cancel,
    )
    .await
    .map_err(|err| match err {
        WarmAcquireError::Cancelled => ExploreFailure::Cancelled,
        WarmAcquireError::Driver(msg) => ExploreFailure::Error("DRIVER_ATTACH_FAILED", msg),
    })?;

    let mut flow = FlowExecutionConfig::new(config.canonical_workspace_root.clone());
    flow.app_id_override = Some(config.app_id.clone());
    flow.env = config.env.clone();
    apply_action_fail_fast_min_wait(&mut flow, config.action_fail_fast_min_wait_ms);
    flow.redactor = redaction.redactor.clone();
    flow.provider_redactor = redaction.provider.clone();
    flow.allow_system_clipboard = false;
    let options = ExploreOptions {
        goal: request.goal.text.clone(),
        app_id: config.app_id.clone(),
        build_fingerprint: build_fingerprint.to_string(),
        max_steps: request.max_steps,
        max_depth: request.max_depth,
        flow,
        forbidden_values: config.forbidden_values.clone(),
        verification_timeout: Duration::from_millis(config.verification_timeout_ms),
        settle_interval: EXPLORE_SETTLE_INTERVAL,
        ocr: None,
    };

    let mut graph = store.load_graph(&config.app_id, &config.platform, None)?;
    let driver = session.driver.as_deref().expect("warm driver present");
    let report = explore_goal(driver, chooser, &mut graph, Some(store), &options, cancel)
        .await
        .map_err(|err| match err {
            ExploreError::Cancelled => ExploreFailure::Cancelled,
            ExploreError::Driver(err) => err.into(),
            err @ ExploreError::ForbiddenValue => {
                ExploreFailure::Error("FORBIDDEN_SECRET", err.to_string())
            }
            ExploreError::Ocr(err) => ExploreFailure::Error("OCR_ERROR", err.to_string()),
            ExploreError::InvalidOptions(msg) => ExploreFailure::Error("INVALID_INPUT", msg),
        })?;

    let mut payload = serde_json::to_value(report).expect("explore report JSON");
    payload["buildFingerprint"] = json!(build_fingerprint);
    payload["runtime"] = json!(runtime);
    Ok(payload)
}
