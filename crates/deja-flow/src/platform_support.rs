//! Commands that a platform can never run, found without running the flow.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use deja_core::{FlowClosure, FlowReferenceKind};

use crate::parser::{
    Condition, FlowStep, ParsedFlow, RunFlowTarget, parse_flow, resolve_closure_rel_path,
};

/// A step that always fails on the platform it was checked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsupportedStep {
    /// [`deja_core::ClosureFile::source`] of the flow that holds the step.
    pub source: String,
    pub command: &'static str,
}

/// The first step of `closure` that no driver for `platform` supports. Steps behind a `when` or `while`
/// for another platform, or in a `repeat` with `times: 0`, never run and do not count. Files that are not valid flows are left out.
#[must_use]
pub fn find_unsupported_step(closure: &FlowClosure, platform: &str) -> Option<UnsupportedStep> {
    let flows: BTreeMap<&str, (&str, ParsedFlow)> = closure
        .files
        .iter()
        .filter(|file| file.kind == FlowReferenceKind::Flow)
        .filter_map(|file| {
            let flow = parse_flow(std::str::from_utf8(&file.bytes).ok()?).ok()?;
            Some((file.path.as_str(), (file.source.as_str(), flow)))
        })
        .collect();
    let mut seen = BTreeSet::from([closure.main.clone()]);
    let mut pending = vec![closure.main.clone()];
    while let Some(path) = pending.pop() {
        let Some((source, flow)) = flows.get(path.as_str()) else {
            continue;
        };
        let mut subflows = Vec::new();
        let header = &flow.header;
        for steps in [&header.on_flow_start, &flow.steps, &header.on_flow_complete] {
            if let Some(command) = first_unsupported(steps, platform, &mut subflows) {
                return Some(UnsupportedStep {
                    source: (*source).to_string(),
                    command,
                });
            }
        }
        let dir = Path::new(&path).parent().unwrap_or(Path::new(""));
        for subflow in subflows {
            let subflow = resolve_closure_rel_path(dir, subflow);
            if seen.insert(subflow.clone()) {
                pending.push(subflow);
            }
        }
    }
    None
}

fn first_unsupported<'a>(
    steps: &'a [FlowStep],
    platform: &str,
    subflows: &mut Vec<&'a str>,
) -> Option<&'static str> {
    let may_run = |condition: &Option<Condition>| {
        condition
            .as_ref()
            .and_then(|condition| condition.platform.as_ref())
            .is_none_or(|only| only.contains("${") || only.eq_ignore_ascii_case(platform))
    };
    steps.iter().find_map(|step| {
        let target = match step {
            FlowStep::RunFlow(run) if may_run(&run.when) => &run.target,
            FlowStep::Retry(retry) => &retry.target,
            FlowStep::Repeat(repeat) if repeat.times == Some(0) => return None,
            FlowStep::Repeat(repeat) if may_run(&repeat.while_cond) => {
                return first_unsupported(&repeat.commands, platform, subflows);
            }
            _ => return (!is_supported(step, platform)).then(|| step.command_name()),
        };
        match target {
            RunFlowTarget::File(path) => {
                subflows.push(path);
                None
            }
            RunFlowTarget::Commands(steps) => first_unsupported(steps, platform, subflows),
        }
    })
}

/// The clipboard commands work everywhere, because the flow itself remembers what it copied.
fn is_supported(step: &FlowStep, platform: &str) -> bool {
    match step {
        FlowStep::AirplaneMode(_) => platform == "android",
        FlowStep::Back => platform != "ios",
        FlowStep::PressKey(step) => {
            platform != "ios"
                || step.modifiers.is_empty() && !step.key.trim().eq_ignore_ascii_case("back")
        }
        FlowStep::OpenLink(step) => platform != "ios" || step.auto_verify != Some(true),
        FlowStep::ClearKeychain => platform != "web",
        FlowStep::LaunchApp(step) => platform != "web" || !step.clear_keychain,
        FlowStep::AddMedia(_) => platform != "web",
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use deja_core::ClosureFile;

    use super::*;

    fn check(platform: &str, files: &[(&str, &str)]) -> Option<(String, &'static str)> {
        let closure = FlowClosure {
            main: files[0].0.to_string(),
            files: files
                .iter()
                .map(|(path, steps)| ClosureFile {
                    path: (*path).to_string(),
                    sha256: String::new(),
                    bytes: format!("appId: a.b\n---\n{steps}\n").into_bytes(),
                    kind: FlowReferenceKind::Flow,
                    source: format!("flows/{path}"),
                })
                .collect(),
            sha256: String::new(),
        };
        find_unsupported_step(&closure, platform).map(|step| (step.source, step.command))
    }

    #[test]
    fn a_repeat_that_never_runs_does_not_count() {
        for body in ["- back", "- runFlow: sub/b.yaml"] {
            let repeat =
                |times: u32| format!("- repeat:\n    times: {times}\n    commands:\n      {body}");
            let found = |times: u32| {
                check(
                    "ios",
                    &[("a.yaml", &repeat(times)), ("sub/b.yaml", "- back")],
                )
            };
            assert_eq!(found(0), None, "{body}");
            assert_eq!(found(1).map(|(_, command)| command), Some("back"), "{body}");
        }
    }

    #[test]
    fn commands_are_checked_for_the_platform() {
        for (steps, command, supported) in [
            ("- back", "back", &["android", "web"][..]),
            ("- pressKey: Back", "pressKey", &["android", "web"]),
            (
                "- setOrientation: PORTRAIT",
                "setOrientation",
                &["ios", "android", "web"],
            ),
            (
                "- setLocation:\n    latitude: 1\n    longitude: 2",
                "setLocation",
                &["ios", "android", "web"],
            ),
            (
                "- travel:\n    points: [\"1,2\", \"1,3\"]",
                "travel",
                &["ios", "android", "web"],
            ),
            ("- clearKeychain", "clearKeychain", &["ios", "android"]),
            (
                "- launchApp:\n    clearKeychain: true",
                "launchApp",
                &["ios", "android"],
            ),
            (
                "- setAirplaneMode: enabled",
                "setAirplaneMode",
                &["android"],
            ),
            ("- toggleAirplaneMode", "toggleAirplaneMode", &["android"]),
            ("- setClipboard: x", "", &["ios", "android", "web"]),
            ("- tapOn: x", "", &["ios", "android", "web"]),
        ] {
            for platform in ["ios", "android", "web"] {
                let found = check(platform, &[("a.yaml", steps)]);
                let expected =
                    (!supported.contains(&platform)).then(|| ("flows/a.yaml".to_string(), command));
                assert_eq!(found, expected, "{steps} on {platform}");
            }
        }
    }

    #[test]
    fn only_steps_that_can_run_count() {
        let guarded = "- runFlow:\n    when:\n      platform: Android\n    file: sub/b.yaml";
        let files = [("a.yaml", guarded), ("sub/b.yaml", "- back")];
        assert_eq!(check("ios", &files), None);
        let plain = [("a.yaml", "- runFlow: sub/b.yaml"), files[1]];
        assert_eq!(
            check("ios", &plain),
            Some(("flows/sub/b.yaml".to_string(), "back"))
        );
        let nested = "- repeat:\n    times: 2\n    commands:\n      - runFlow:\n          when:\n            visible: X\n          commands:\n            - back";
        assert!(check("ios", &[("a.yaml", nested)]).is_some());
    }
}
