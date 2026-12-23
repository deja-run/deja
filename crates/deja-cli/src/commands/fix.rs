//! `deja fix [<failure>]`: explains a saved failure without a device or a model.

use std::path::Path;

use deja_core::format_fix_markdown;
use deja_explore::{diagnose_failure, load_failure};

use crate::CliDeps;
use crate::cli::FixArgs;
use crate::commands::exec_common::emit_early_exec_error;
use crate::config::{CommandCapability, LoadConfigOptions, load_config};
use crate::exit_codes::{EXIT_OK, EXIT_USAGE_OR_CONFIG};
use crate::fs_safe::lexical_normalize;
use crate::output::RedactionContext;

pub fn run(args: &FixArgs, explicit_config: Option<&Path>, json_mode: bool, deps: &CliDeps) -> u8 {
    let stop = |redaction: &RedactionContext, code: &str, message: &str| {
        let exit = EXIT_USAGE_OR_CONFIG;
        emit_early_exec_error(
            deps, "fix", "fix", None, json_mode, false, redaction, code, message, exit,
        )
    };
    let config = match load_config(&LoadConfigOptions {
        cwd: &deps.cwd,
        explicit_config,
        capability: CommandCapability::Static,
        device_override: None,
        build_override: None,
        env: &deps.env,
    }) {
        Ok(config) => config,
        Err(err) => {
            let redaction =
                RedactionContext::new(&deps.cwd, deps.home_dir.as_deref(), &[], &deps.env);
            return stop(&redaction, "CONFIG_ERROR", &err.to_string());
        }
    };
    // The packet quotes the flow, so the values of its secret-like variables have to go as well.
    let redaction = RedactionContext::with_flow_env(
        &config.workspace_root,
        deps.home_dir.as_deref(),
        &config.forbidden_values,
        &deps.env,
        &config.env,
    );
    let path = args
        .failure
        .as_ref()
        .map(|path| lexical_normalize(&deps.cwd.join(path)));
    let bundle = match load_failure(&config.workspace_root, path.as_deref()) {
        Ok(bundle) => bundle,
        Err(err) => return stop(&redaction, "NO_FAILURE_EVIDENCE", &err.to_string()),
    };
    let packet = diagnose_failure(&config.workspace_root, &bundle, &|value| {
        redaction.redact_json(value)
    });
    if json_mode {
        let text = serde_json::to_string_pretty(&packet).expect("fix packet serializes");
        deps.output.writeln_stdout(&text);
    } else {
        deps.output.write_stdout(&format_fix_markdown(&packet));
    }
    EXIT_OK
}
