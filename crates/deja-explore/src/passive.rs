//! Fills the graph from ordinary flow runs, with what they saw anyway.

use deja_core::{ProviderKeyRedactor, Redactor, redact_combined, secret_floor};
use deja_flow::{GraphObservations, ObservationContext, StepObservationLog, graph_observations};
use deja_store::{SqliteWalkStore, now_iso8601};

/// Takes what a run logged, redacted. Screens show what flows typed, so the values of `env` variables
/// that look secret are hidden too, whether or not the project lists them as secrets.
#[must_use]
pub fn observe_run<'a>(
    log: &StepObservationLog,
    platform: &str,
    redactor: &Redactor,
    provider: &ProviderKeyRedactor,
    env: impl IntoIterator<Item = (&'a String, &'a String)>,
) -> GraphObservations {
    let secrets = env
        .into_iter()
        .filter(|(name, value)| {
            secret_floor(name).is_some_and(|floor| value.chars().count() >= floor)
        })
        .map(|(_, value)| value.as_str());
    let provider = provider.with_secrets(secrets);
    let context = ObservationContext {
        platform,
        // `record_run_graph` fills it in.
        build_fingerprint: "",
        at: &now_iso8601(),
    };
    graph_observations(&log.take(), context, &|text| {
        redact_combined(redactor, &provider, text)
    })
}

/// Saves what the attempts of one run saw. The graph only helps later runs, so a failure is only logged.
pub fn record_run_graph<'a>(
    store: &SqliteWalkStore,
    build_fingerprint: &str,
    attempts: impl IntoIterator<Item = &'a GraphObservations>,
) {
    let mut screens = Vec::new();
    let mut edges = Vec::new();
    for attempt in attempts {
        screens.extend(attempt.screens.iter().cloned());
        edges.extend(attempt.edges.iter().cloned());
    }
    for screen in &mut screens {
        screen.last_build_fingerprint = build_fingerprint.to_string();
    }
    for seen in &mut edges {
        seen.edge.last_build_fingerprint = build_fingerprint.to_string();
    }
    if let Err(err) = store.record_graph_observations(&screens, &edges) {
        tracing::debug!(code = err.code(), "could not save the UI graph");
    }
}
