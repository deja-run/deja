//! `deja checkpoints list` and `deja checkpoints prune`.

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use deja_flow::{
    CheckpointEntry, CheckpointEntryStatus, CheckpointLimits, PruneScope, list_checkpoints,
    prune_checkpoints,
};
use serde_json::json;

use crate::CliDeps;
use crate::cli::{CheckpointsArgs, CheckpointsCommand, CheckpointsPruneArgs};
use crate::commands::exec_common::{checkpoint_limits, checkpoints_dir, emit_early_exec_error};
use crate::exit_codes::{EXIT_FAILURE, EXIT_OK, EXIT_USAGE_OR_CONFIG};
use crate::output::RedactionContext;

pub fn run(args: &CheckpointsArgs, json_mode: bool, deps: &CliDeps) -> u8 {
    let result = checkpoints_dir(deps).and_then(|dir| match &args.command {
        CheckpointsCommand::List => list(dir, json_mode, deps),
        CheckpointsCommand::Prune(args) => prune(args, dir, json_mode, deps),
    });
    result.unwrap_or_else(|message| {
        let redaction = RedactionContext::new(&deps.cwd, deps.home_dir.as_deref(), &[], &deps.env);
        emit_early_exec_error(
            deps,
            "checkpoints",
            "checkpoints",
            None,
            json_mode,
            false,
            &redaction,
            "CHECKPOINTS_ERROR",
            &message,
            EXIT_USAGE_OR_CONFIG,
        )
    })
}

fn list(dir: PathBuf, json_mode: bool, deps: &CliDeps) -> Result<u8, String> {
    let entries = list_checkpoints(&dir)?;
    let limits = checkpoint_limits(deps)?;
    let total: u64 = entries.iter().map(|entry| entry.size_bytes).sum();
    if json_mode {
        let value = json!({
            "schemaVersion": 1,
            "totalBytes": total,
            "maxBytes": limits.max_bytes,
            "ttlDays": limits.ttl.as_secs() / (24 * 60 * 60),
            "checkpoints": entries,
        });
        let text = serde_json::to_string_pretty(&value).map_err(|err| err.to_string())?;
        deps.output.writeln_stdout(&text);
        return Ok(EXIT_OK);
    }
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |now| now.as_millis() as u64);
    for entry in &entries {
        let status = match entry.status {
            CheckpointEntryStatus::Ready => "ready",
            CheckpointEntryStatus::Unverifiable => "unverifiable",
            CheckpointEntryStatus::Corrupt => "corrupt",
        };
        deps.output.writeln_stdout(&format!(
            "{}  {status:<12}  {:<7}  {:>10}  used {} h ago  {}",
            &entry.key[..12],
            platform(entry),
            size(entry.size_bytes),
            now_ms.saturating_sub(entry.last_used_at_ms) / (60 * 60 * 1000),
            entry.app_id.as_deref().unwrap_or("-").escape_debug()
        ));
    }
    deps.output.writeln_stdout(&format!(
        "{} checkpoint(s), {} of {}",
        entries.len(),
        size(total),
        size(limits.max_bytes)
    ));
    Ok(EXIT_OK)
}

fn prune(
    args: &CheckpointsPruneArgs,
    dir: PathBuf,
    json_mode: bool,
    deps: &CliDeps,
) -> Result<u8, String> {
    let scope = if args.all {
        PruneScope::All
    } else {
        let mut limits = checkpoint_limits(deps)?;
        if let Some(days) = args.max_age_days {
            limits.ttl = CheckpointLimits::days(days);
        }
        PruneScope::Limits(limits)
    };
    let report = prune_checkpoints(&dir, scope)?;
    if json_mode {
        let text = serde_json::to_string_pretty(&report).map_err(|err| err.to_string())?;
        deps.output.writeln_stdout(&text);
    } else {
        for entry in &report.removed_entries {
            deps.output.writeln_stdout(&format!(
                "removed {}  {:<7}  {:>10}  {}",
                &entry.key[..12],
                platform(entry),
                size(entry.size_bytes),
                entry.app_id.as_deref().unwrap_or("-").escape_debug()
            ));
        }
        deps.output.writeln_stdout(&format!(
            "Removed {} checkpoint(s) and {} leftover(s), freed {}; kept {} ({})",
            report.removed.len(),
            report.removed_leftovers,
            size(report.freed_bytes),
            report.kept,
            size(report.kept_bytes)
        ));
    }
    if report.failed > 0 {
        deps.output.writeln_stderr(&format!(
            "deja checkpoints error: {} item(s) could not be removed",
            report.failed
        ));
        return Ok(EXIT_FAILURE);
    }
    Ok(EXIT_OK)
}

/// `ios`, `android`, `web`, or `-` for a damaged entry. A manifest can be edited, so the text is not trusted.
fn platform(entry: &CheckpointEntry) -> String {
    let platform = entry.platform.as_deref().unwrap_or("-");
    platform.escape_debug().to_string()
}

/// `bytes` in the largest unit that keeps it at 1 or more: a web checkpoint has a few KiB, one of iOS
/// many MiB.
fn size(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    match bytes as f64 {
        n if n < KIB => format!("{bytes} B"),
        // Smaller than a MiB also after rounding.
        n if n < 1023.95 * KIB => format!("{:.1} KiB", n / KIB),
        n => format!("{:.1} MiB", n / (KIB * KIB)),
    }
}

#[cfg(test)]
mod tests {
    use super::size;

    #[test]
    fn sizes_use_a_unit_that_fits() {
        for (bytes, text) in [
            (0, "0 B"),
            (1023, "1023 B"),
            (1024, "1.0 KiB"),
            (2_600, "2.5 KiB"),
            (1024 * 1024 - 1, "1.0 MiB"),
            (512 * 1024 * 1024, "512.0 MiB"),
        ] {
            assert_eq!(size(bytes), text);
        }
    }
}
