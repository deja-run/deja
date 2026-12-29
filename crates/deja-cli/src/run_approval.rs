//! What `deja mcp` allows a command to run. The server checks flows before it starts the command, which reads
//! them from disk again, so the command compares what it read with what was checked.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use deja_core::FlowClosure;
use deja_mcp::McpApprovedSuite;

use crate::config::LoadedConfig;

/// Error code for a run that is not the approved one.
pub(crate) const FLOW_CHANGED: &str = "FLOW_CHANGED";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunApproval {
    /// See [`LoadedConfig::config_sha256`].
    pub config_sha256: String,
    pub workspace_root: PathBuf,
    pub env_overrides: BTreeMap<String, String>,
    pub suites: Vec<McpApprovedSuite>,
}

impl RunApproval {
    /// The approved suites with the variables and hooks of `config`. There are none if anything else in
    /// `config` differs.
    fn suites_like<'a>(
        &'a self,
        config: &'a LoadedConfig,
    ) -> impl Iterator<Item = &'a McpApprovedSuite> {
        let same_project = config.config_sha256 == self.config_sha256
            && config.workspace_root == self.workspace_root
            && config.env_overrides == self.env_overrides;
        let hooks = config.workspace_hooks.as_ref();
        let hooks = hooks.map(|hooks| hooks.closure.sha256.as_str());
        self.suites.iter().filter(move |suite| {
            same_project && suite.env == config.env && suite.hooks_sha256.as_deref() == hooks
        })
    }

    /// Fails unless `config` is that of an approved suite.
    pub(crate) fn check_config(&self, config: &LoadedConfig) -> Result<(), String> {
        match self.suites_like(config).next() {
            Some(_) => Ok(()),
            None => Err(
                "the configuration or the hooks of the suite changed after they were checked; nothing was run"
                    .to_string(),
            ),
        }
    }

    /// Fails unless `flows`, as workspace-relative paths, are exactly the approved ones.
    pub(crate) fn check_members<'a>(
        &self,
        flows: impl Iterator<Item = &'a str>,
    ) -> Result<(), String> {
        let approved = self.suites.iter().flat_map(|suite| suite.flows.keys());
        let approved: BTreeSet<&str> = approved.map(String::as_str).collect();
        let flows: BTreeSet<&str> = flows.collect();
        match flows.symmetric_difference(&approved).next() {
            None => Ok(()),
            Some(flow) => Err(format!(
                "{flow}: this flow was added or removed after the suite was checked; nothing was run"
            )),
        }
    }

    /// Fails unless `closure` was approved for a run with `config`.
    pub(crate) fn check_flow(
        &self,
        config: &LoadedConfig,
        closure: &FlowClosure,
    ) -> Result<(), String> {
        self.check_config(config)?;
        let main = closure.files.iter().find(|file| file.path == closure.main);
        let main = main.map_or("", |file| file.source.as_str());
        let is_approved = self.suites_like(config).any(|suite| {
            suite
                .flows
                .get(main)
                .is_some_and(|sha| closure.accepts(sha))
        });
        if is_approved {
            Ok(())
        } else {
            Err(format!(
                "{main}: the flow or a file it uses changed after it was checked, so it was not run"
            ))
        }
    }
}
