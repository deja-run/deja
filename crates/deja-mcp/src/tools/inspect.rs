//! `deja_list` and `deja_inspect`.

use deja_core::{StoredWalk, normalize_goal};
use deja_store::SqliteWalkStore;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use super::args::{optional_non_empty_string, parse_arguments_object};
use super::{ToolContext, ToolDispatchResult, store_options, tool_error, tool_response};
use crate::fs_safe::read_confined_report_file;

pub(super) fn handle_deja_list(
    ctx: &ToolContext,
    raw_args: Value,
    cancel: &CancellationToken,
) -> ToolDispatchResult {
    if cancel.is_cancelled() {
        return ToolDispatchResult::Cancelled;
    }
    if let Err(msg) = parse_arguments_object(&raw_args, &[]) {
        return ToolDispatchResult::Response(tool_error(&ctx.redaction, "INVALID_INPUT", &msg));
    }

    let store = match SqliteWalkStore::open_readonly(store_options(&ctx.config)) {
        Ok(s) => s,
        Err(err) => {
            return ToolDispatchResult::Response(tool_error(
                &ctx.redaction,
                err.code(),
                &err.to_string(),
            ));
        }
    };

    let walks = match store.list_walks() {
        Ok(w) => w,
        Err(err) => {
            store.close();
            return ToolDispatchResult::Response(tool_error(
                &ctx.redaction,
                err.code(),
                &err.to_string(),
            ));
        }
    };
    let store_label = store.store_label();
    store.close();

    let exported: Vec<StoredWalk> = walks
        .iter()
        .map(|w| ctx.redaction.sanitize_walk_for_export(w))
        .collect();

    let payload = json!({
        "store": store_label,
        "manifest": ctx.config.manifest_path,
        "count": exported.len(),
        "walks": exported,
    });
    ToolDispatchResult::Response(tool_response(&ctx.redaction, payload, false))
}

pub(super) fn handle_deja_inspect(
    ctx: &ToolContext,
    raw_args: Value,
    cancel: &CancellationToken,
) -> ToolDispatchResult {
    if cancel.is_cancelled() {
        return ToolDispatchResult::Cancelled;
    }
    let map = match parse_arguments_object(&raw_args, &["goal", "report"]) {
        Ok(m) => m,
        Err(msg) => {
            return ToolDispatchResult::Response(tool_error(&ctx.redaction, "INVALID_INPUT", &msg));
        }
    };

    let goal_arg = match optional_non_empty_string(map, "goal") {
        Ok(v) => v,
        Err(msg) => {
            return ToolDispatchResult::Response(tool_error(&ctx.redaction, "INVALID_INPUT", &msg));
        }
    };
    let report_arg = match optional_non_empty_string(map, "report") {
        Ok(v) => v,
        Err(msg) => {
            return ToolDispatchResult::Response(tool_error(&ctx.redaction, "INVALID_INPUT", &msg));
        }
    };

    if goal_arg.is_some() && report_arg.is_some() {
        return ToolDispatchResult::Response(tool_error(
            &ctx.redaction,
            "INVALID_INPUT",
            "`goal` and `report` are mutually exclusive; specify at most one",
        ));
    }

    if let Some(raw_goal) = goal_arg {
        let norm_goal = match normalize_goal(&raw_goal) {
            Ok(g) => g,
            Err(err) => {
                return ToolDispatchResult::Response(tool_error(
                    &ctx.redaction,
                    "INVALID_INPUT",
                    &err.to_string(),
                ));
            }
        };

        let store = match SqliteWalkStore::open_readonly(store_options(&ctx.config)) {
            Ok(s) => s,
            Err(err) => {
                return ToolDispatchResult::Response(tool_error(
                    &ctx.redaction,
                    err.code(),
                    &err.to_string(),
                ));
            }
        };
        let store_label = store.store_label();

        let walks = match store.list_walks() {
            Ok(w) => w,
            Err(err) => {
                store.close();
                return ToolDispatchResult::Response(tool_error(
                    &ctx.redaction,
                    err.code(),
                    &err.to_string(),
                ));
            }
        };

        let matched = walks
            .iter()
            .find(|w| {
                w.goal_key == norm_goal.key
                    && w.app_id == ctx.config.app_id
                    && w.platform == ctx.config.platform
                    && w.adapter == ctx.config.adapter
                    && w.browser == ctx.config.browser
            })
            .or_else(|| walks.iter().find(|w| w.goal_key == norm_goal.key));

        let Some(walk) = matched else {
            store.close();
            return ToolDispatchResult::Response(tool_error(
                &ctx.redaction,
                "WALK_NOT_FOUND",
                &format!("no walk found for goal {:?}", raw_goal),
            ));
        };

        let validation_runs = match store.list_validation_runs(&walk.identity()) {
            Ok(runs) => runs,
            Err(err) => {
                store.close();
                return ToolDispatchResult::Response(tool_error(
                    &ctx.redaction,
                    err.code(),
                    &err.to_string(),
                ));
            }
        };
        store.close();

        let exported_walk = ctx.redaction.sanitize_walk_for_export(walk);
        let payload = json!({
            "store": store_label,
            "walk": exported_walk,
            "validationRuns": validation_runs,
        });
        return ToolDispatchResult::Response(tool_response(&ctx.redaction, payload, false));
    }

    let report_rel = report_arg.unwrap_or_else(|| match ctx.config.store_id.as_deref() {
        Some(id) => format!(".deja/reports/stores/{id}/latest.json"),
        None => ".deja/reports/latest.json".to_string(),
    });

    let (_path, raw_text) = match read_confined_report_file(
        &ctx.config.canonical_workspace_root,
        ctx.config.store_id.as_deref(),
        &report_rel,
    ) {
        Ok(r) => r,
        Err((code, msg)) => {
            return ToolDispatchResult::Response(tool_error(&ctx.redaction, code, &msg));
        }
    };

    let mut parsed: Value = match serde_json::from_str(&raw_text) {
        Ok(v) => v,
        Err(err) => {
            return ToolDispatchResult::Response(tool_error(
                &ctx.redaction,
                "INVALID_REPORT",
                &format!("report `{report_rel}` is not valid JSON: {err}"),
            ));
        }
    };

    if let Some(obj) = parsed.as_object_mut()
        && let Some(raw_goal) = obj
            .get("identity")
            .and_then(|id| id.get("goal"))
            .and_then(Value::as_str)
    {
        let safe_key = ctx.redaction.redact_goal_key(raw_goal);
        obj.insert("goalKey".to_string(), Value::String(safe_key));
    }

    let payload = json!({
        "reportPath": report_rel,
        "report": parsed,
    });
    ToolDispatchResult::Response(tool_response(&ctx.redaction, payload, false))
}
