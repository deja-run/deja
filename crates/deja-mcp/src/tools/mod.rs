//! MCP tool definitions, strict input validation, warm-session execution, and redacted
//! structured responses for `deja_list`, `deja_inspect`, `deja_run`, `deja_remember`,
//! `deja_exec_batch` (`deja_run_steps` alias), `deja_graph`, `deja_heal`, `deja_fix`, `deja_verify`,
//! `deja_test`, `deja_shots`, `deja_stats`, `deja_gate`, `deja_net`, and gated `deja_explore`.

mod agent;
mod args;
mod batch;
mod commands;
mod graph_explore;
mod inspect;
mod net;
mod policy;
mod remember;
mod reports;
mod run;
mod session;

use std::sync::Arc;

use deja_core::{DEFAULT_FLOW_SCHEMA_VERSION, Goal, WalkIdentity};
use deja_explore::MAX_STEPS_LIMIT;
use deja_store::{ConsumerFlows, ConsumerFlowsOptions, SqliteStoreOptions};
use serde_json::{Value, json};
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::sync::CancellationToken;

use crate::backend::{McpDriverFactory, McpServerConfig};
use crate::redaction::RedactionContext;

use batch::handle_deja_exec_batch;
use graph_explore::{GRAPH_ACTIONS, handle_deja_explore, handle_deja_graph};
use inspect::{handle_deja_inspect, handle_deja_list};
use remember::handle_deja_remember;
use run::handle_deja_run;
pub(crate) use session::DRIVER_SHUTDOWN_TIMEOUT;
pub use session::WarmSessionState;

/// Maximum serialized byte size of `steps` accepted by `deja_exec_batch` / `deja_run_steps` (64 KiB).
pub const MAX_BATCH_YAML_BYTES: usize = 64 * 1024;

/// Minimum top-level steps in `deja_exec_batch`.
pub const MIN_BATCH_STEPS: usize = 1;

/// Maximum top-level steps in `deja_exec_batch` (checked post-parse to block YAML anchor amplification).
pub const MAX_BATCH_STEPS: usize = 50;

/// Maximum total AST step nodes allowed across nested inline blocks/hooks in `deja_exec_batch`.
const MAX_BATCH_TOTAL_AST_STEPS: usize = 250;

/// Maximum timeout override accepted by `deja_exec_batch` (10 minutes).
const MAX_BATCH_TIMEOUT_MS: u64 = 600_000;

/// Maximum retries accepted by `deja_run` / `deja_remember` over MCP.
const MAX_MCP_RETRIES: u8 = 5;

/// Shared execution context passed into tool handlers.
pub struct ToolContext {
    pub config: McpServerConfig,
    pub redaction: RedactionContext,
    pub factory: Arc<dyn McpDriverFactory>,
    pub exec_mutex: Arc<AsyncMutex<WarmSessionState>>,
}

/// Outcome of dispatching a single `tools/call` invocation.
pub enum ToolDispatchResult {
    /// Standard MCP `CallToolResult` JSON object (`{ content, structuredContent, isError }`).
    Response(Value),
    /// Request was cancelled (server replies with JSON-RPC `-32800` unless shutting down).
    Cancelled,
}

/// Returns `true` if `name` is a recognized MCP tool (including the `deja_run_steps` alias
/// and `deja_explore`, even when disabled so `deja_explore` returns `EXPLORE_DISABLED`).
#[must_use]
pub fn is_known_tool(name: &str) -> bool {
    matches!(
        name,
        "deja_list"
            | "deja_inspect"
            | "deja_run"
            | "deja_remember"
            | "deja_exec_batch"
            | "deja_run_steps"
            | "deja_graph"
            | "deja_heal"
            | "deja_fix"
            | "deja_verify"
            | "deja_test"
            | "deja_shots"
            | "deja_stats"
            | "deja_gate"
            | "deja_net"
            | "deja_explore"
    )
}

/// Return the MCP `tools/list` schema catalogue.
///
/// Every tool sets `additionalProperties: false` and never exposes confinement overrides
/// (`workspaceRoot`, `appId`, `platform`, `device`, `store`, `buildPath`, `acceptAssertionChange`).
/// `deja_gate` can name other `stores`, but only reads them.
/// `deja_explore` is included ONLY when BOTH `mcp_explore` AND `explore_backend_available` are `true`.
#[must_use]
pub fn tool_definitions(mcp_explore: bool, explore_backend_available: bool) -> Vec<Value> {
    let mut tools = vec![
        json!({
            "name": "deja_list",
            "description": "List valid local Déjà walks from the configured read-only SQLite store without invoking a driver or model.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "deja_inspect",
            "description": "Inspect a stored walk and its validation history by `goal`, or read a saved redacted JSON report confined strictly inside `.deja/reports/` (defaults to latest report when omitted).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "goal": {
                        "type": "string",
                        "description": "Goal name to inspect in the read-only SQLite store (mutually exclusive with `report`)."
                    },
                    "report": {
                        "type": "string",
                        "description": "Workspace-relative path strictly inside `.deja/reports/` (mutually exclusive with `goal`)."
                    }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "deja_run",
            "description": "Replay a remembered Déjà walk on the current build with zero model calls, warm driver reuse, flaky retry support, and pruned visibleElements diagnostics.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "goal": {
                        "type": "string",
                        "description": "Goal name of the remembered walk to replay."
                    },
                    "verify": {
                        "type": "boolean",
                        "description": "Re-verify a changed or unvalidated consumer flow in manifest mode."
                    },
                    "rerunFailed": {
                        "type": "boolean",
                        "description": "Rerun a failed replay once on identical bytes to detect flakiness."
                    },
                    "retries": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 5,
                        "description": "Additional retry attempts after an initial failure (0..=5)."
                    }
                },
                "required": ["goal"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "deja_remember",
            "description": "Validate, execute on a warm driver, and atomically persist a reviewed workspace-relative maestro/v1 YAML flow only on a complete pass.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "goal": {
                        "type": "string",
                        "description": "Goal name to remember on a complete pass."
                    },
                    "flow": {
                        "type": "string",
                        "description": "Workspace-relative path outside `.deja/` pointing to a `.yaml` or `.yml` maestro/v1 flow."
                    },
                    "retries": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 5,
                        "description": "Additional retry attempts after an initial failure (0..=5)."
                    }
                },
                "required": ["goal", "flow"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "deja_exec_batch",
            "description": "Execute a confined batch of 1 to 50 maestro/v1 steps (<= 64 KiB) directly on the warm driver and return per-step timings plus pruned visibleElements (also callable via alias `deja_run_steps`).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "steps": {
                        "description": "1 to 50 maestro/v1 steps as a YAML string or array of step objects/strings (serialized <= 64 KiB).",
                        "oneOf": [
                            { "type": "string" },
                            { "type": "array", "minItems": 1, "maxItems": 50 }
                        ]
                    },
                    "timeoutMs": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 600000,
                        "description": "Optional batch execution timeout in milliseconds."
                    },
                    "observeFinal": {
                        "type": "boolean",
                        "description": "Whether to return pruned visibleElements (top 30) from the final screen on pass (default: true)."
                    }
                },
                "required": ["steps"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "deja_graph",
            "description": "Read the map of app screens and the actions between them that earlier runs recorded, without a device or model. `summary` (about 400 tokens) is the cheapest way to learn how to move around the app; `path` gives the fewest actions between two screens; `frontier` lists elements no run has used yet.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": GRAPH_ACTIONS,
                        "description": "What to return (default: summary)."
                    },
                    "from": {
                        "type": "string",
                        "description": "`path` only: start screen as a fingerprint, title, or part of a title or element. Default: `launch`, the app launch."
                    },
                    "to": {
                        "type": "string",
                        "description": "Required for `path`: target screen, given like `from`."
                    },
                    "screen": {
                        "type": "string",
                        "description": "`frontier` only: screen to list, given like `from`. Default: every known screen."
                    }
                },
                "additionalProperties": false
            }
        }),
    ];
    tools.extend(agent::definitions());
    tools.extend(commands::definitions());
    tools.push(net::definition());

    if mcp_explore && explore_backend_available {
        tools.push(json!({
            "name": "deja_explore",
            "description": "Find a way to `goal` in the running app, write it as a maestro/v1 flow with an assertion, and verify that flow from a clean state. Returns the flow as `yaml`; save it in the workspace and call `deja_remember` to keep it. Enabled via `mcp.explore: true`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "goal": {
                        "type": "string",
                        "description": "What the flow should reach, for example `open the privacy settings`."
                    },
                    "maxSteps": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_STEPS_LIMIT,
                        "description": "Most actions to take before giving up (default: 15)."
                    },
                    "maxDepth": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 50,
                        "description": "Most actions between the app launch and the goal."
                    },
                    "deterministic": {
                        "type": "boolean",
                        "description": "Never ask the model configured with `DEJA_MODEL_BASE_URL` (default: false)."
                    }
                },
                "required": ["goal"],
                "additionalProperties": false
            }
        }));
    }

    tools
}

/// Dispatch a validated tool call, enforcing cancellation, confinement, and redaction.
pub async fn dispatch_tool_call(
    ctx: Arc<ToolContext>,
    name: &str,
    raw_arguments: Value,
    cancel: CancellationToken,
) -> ToolDispatchResult {
    if cancel.is_cancelled() {
        return ToolDispatchResult::Cancelled;
    }

    match name {
        "deja_list" => handle_deja_list(&ctx, raw_arguments, &cancel),
        "deja_inspect" => handle_deja_inspect(&ctx, raw_arguments, &cancel),
        // Each execution handler releases any daemon lease itself while still holding
        // `exec_mutex`, so queued requests that are cancelled never wait on it.
        "deja_run" => handle_deja_run(&ctx, raw_arguments, &cancel, None).await,
        "deja_remember" => handle_deja_remember(&ctx, raw_arguments, &cancel).await,
        "deja_exec_batch" | "deja_run_steps" => {
            handle_deja_exec_batch(&ctx, raw_arguments, &cancel).await
        }
        "deja_graph" => handle_deja_graph(&ctx, raw_arguments, &cancel),
        "deja_heal" => agent::handle_heal(&ctx, raw_arguments, &cancel).await,
        "deja_fix" => agent::handle_fix(&ctx, &raw_arguments),
        "deja_verify" => agent::handle_verify(&ctx, &raw_arguments, &cancel).await,
        "deja_test" => commands::handle_test(&ctx, &raw_arguments, &cancel).await,
        "deja_shots" => commands::handle_shots(&ctx, &raw_arguments, &cancel).await,
        "deja_stats" => commands::handle_stats(&ctx, &raw_arguments, &cancel).await,
        "deja_gate" => commands::handle_gate(&ctx, &raw_arguments, &cancel).await,
        "deja_net" => net::handle_net(&ctx, &raw_arguments, &cancel).await,
        "deja_explore" => handle_deja_explore(&ctx, raw_arguments, &cancel).await,
        _ => ToolDispatchResult::Response(tool_error(
            &ctx.redaction,
            "INVALID_INPUT",
            &format!("unknown tool `{name}`"),
        )),
    }
}

fn tool_response(redaction: &RedactionContext, payload: Value, is_error: bool) -> Value {
    tool_response_as_is(redaction.redact_json(&payload), is_error)
}

/// [`tool_response`] for a payload that is redacted already.
fn tool_response_as_is(redacted: Value, is_error: bool) -> Value {
    let text = serde_json::to_string(&redacted).unwrap_or_else(|_| "{}".to_string());
    json!({
        "content": [
            {
                "type": "text",
                "text": text,
            }
        ],
        "structuredContent": redacted,
        "isError": is_error,
    })
}

pub(crate) fn tool_error(redaction: &RedactionContext, code: &str, message: &str) -> Value {
    let payload = json!({
        "code": code,
        "message": redaction.redact_str(message),
    });
    tool_response(redaction, payload, true)
}

fn store_options(config: &McpServerConfig) -> SqliteStoreOptions {
    let mut opts = SqliteStoreOptions::new(&config.canonical_workspace_root);
    if let Some(ref id) = config.store_id {
        opts = opts.with_store_id(id.clone());
    }
    opts
}

fn build_consumer_flows(config: &McpServerConfig) -> Result<Option<ConsumerFlows>, String> {
    let Some(ref manifest_rel) = config.manifest_path else {
        return Ok(None);
    };
    let mut opts = ConsumerFlowsOptions::new(&config.canonical_workspace_root, manifest_rel)
        .with_forbidden_values(config.forbidden_values.clone());
    if let Some(ref flows_dir) = config.flows_dir {
        opts = opts.with_flows_dir(flows_dir);
    }
    ConsumerFlows::new(opts)
        .map(Some)
        .map_err(|err| err.to_string())
}

fn make_walk_identity(
    config: &McpServerConfig,
    goal: &Goal,
    build_fingerprint: String,
) -> WalkIdentity {
    WalkIdentity {
        goal: goal.text.clone(),
        app_id: config.app_id.clone(),
        platform: config.platform.clone(),
        flow_schema_version: DEFAULT_FLOW_SCHEMA_VERSION.to_string(),
        build_fingerprint,
        adapter: config.adapter.clone(),
        browser: config.browser.clone(),
    }
}
