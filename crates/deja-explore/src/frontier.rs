//! Explores without a model: matches words of the goal with what the screen and the graph offer.

use std::collections::{BTreeMap, BTreeSet};

use deja_core::{
    GraphActionKind, GraphEdge, GraphRoute, ObservedElement, canonical_goal_tokens, element_key,
    normalize_volatile_text,
};

use crate::{ChooseContext, Chooser, ChooserError, ChooserFuture, ExploreAction};

/// Words of a goal that say what to do rather than what to look for.
const FILLER: &[&str] = &[
    "a",
    "an",
    "and",
    "app",
    "are",
    "be",
    "button",
    "can",
    "check",
    "click",
    "display",
    "displayed",
    "enable",
    "find",
    "for",
    "from",
    "get",
    "go",
    "i",
    "in",
    "into",
    "is",
    "it",
    "my",
    "navigate",
    "of",
    "on",
    "open",
    "page",
    "press",
    "reach",
    "screen",
    "see",
    "should",
    "show",
    "shows",
    "shown",
    "tap",
    "that",
    "the",
    "then",
    "to",
    "toggle",
    "turn",
    "user",
    "verify",
    "view",
    "visible",
    "visit",
    "with",
];

/// Never pressed unless the goal names them.
const DESTRUCTIVE: &[&str] = &[
    "buy",
    "cancel",
    "delete",
    "erase",
    "logout",
    "pay",
    "purchase",
    "remove",
    "reset",
    "subscribe",
    "unsubscribe",
];

const TEXT_FIELDS: &[&str] = &[
    "edittext",
    "searchfield",
    "securetextfield",
    "textarea",
    "textfield",
    "textview",
];

/// Deterministic [`Chooser`] that needs no API key.
///
/// In order: assert and finish once every word of the goal was met, fill fields that a variable fits,
/// press what matches the goal, follow the graph to a screen that matches, and otherwise try what
/// nobody tried before.
#[derive(Debug, Clone, Copy, Default)]
pub struct GraphFrontierChooser;

impl Chooser for GraphFrontierChooser {
    fn name(&self) -> &str {
        "graph-frontier"
    }

    fn choose<'a>(&'a self, context: &'a ChooseContext<'a>) -> ChooserFuture<'a> {
        Box::pin(std::future::ready(choose(context)))
    }
}

/// Words worth matching, from text or from ids like `settingsButton`.
fn keywords(text: &str) -> BTreeSet<String> {
    let mut spaced = String::with_capacity(text.len());
    let mut after_lower = false;
    for c in text.chars() {
        if c.is_uppercase() && after_lower {
            spaced.push(' ');
        }
        after_lower = c.is_lowercase();
        spaced.push(c);
    }
    // The canonical tokens join `log in` to `login`, but only know ASCII.
    let mut words: BTreeSet<String> = canonical_goal_tokens(&spaced).into_iter().collect();
    words.extend(
        spaced
            .to_lowercase()
            .split(|c: char| !c.is_alphanumeric())
            .filter(|word| !word.is_ascii())
            .map(str::to_string),
    );
    words.retain(|word| !FILLER.contains(&word.as_str()));
    words
}

fn same_word(a: &str, b: &str) -> bool {
    let long_enough = a.chars().count().min(b.chars().count()) >= 4;
    a == b || (long_enough && (a.starts_with(b) || b.starts_with(a)))
}

fn matches(wanted: &BTreeSet<String>, words: &BTreeSet<String>) -> usize {
    wanted
        .iter()
        .filter(|want| words.iter().any(|word| same_word(want, word)))
        .count()
}

fn element_words(element: &ObservedElement) -> BTreeSet<String> {
    let mut words = keywords(&element.label);
    words.extend(keywords(&element.id));
    words
}

fn is_destructive(words: &BTreeSet<String>, goal: &BTreeSet<String>) -> bool {
    DESTRUCTIVE
        .iter()
        .any(|word| words.contains(*word) && !goal.contains(*word))
}

/// The key that the graph knows an element of the current screen by. Its own key can be a handle, see
/// [`deja_flow::live_controls`].
fn graph_key(element: &ObservedElement) -> String {
    let id_is_shared = element.element_key.contains("&text=");
    element_key(&element.role, &element.id, &element.label, id_is_shared)
}

/// Scrolls on one screen, at most. Something that moves by itself also looks like progress.
const MAX_SCROLLS: usize = 10;

/// Whether this chooser may do what `edge` did: no gestures or typing that it cannot repeat, and no taps
/// that it would not do on its own.
fn is_replayable(context: &ChooseContext<'_>, goal: &BTreeSet<String>, edge: &GraphEdge) -> bool {
    match edge.action_kind {
        GraphActionKind::Tap => {
            let mut words = keywords(&edge.label);
            words.extend(keywords(&edge.selector));
            !is_destructive(&words, goal)
        }
        GraphActionKind::Back => context.can_go_back,
        // Swipes and directed scrolls say so in the selector.
        GraphActionKind::Scroll => edge.selector.is_empty(),
        GraphActionKind::LongPress
        | GraphActionKind::DoubleTap
        | GraphActionKind::Input
        | GraphActionKind::Launch => false,
    }
}

fn choose(context: &ChooseContext<'_>) -> Result<ExploreAction, ChooserError> {
    if context
        .history
        .last()
        .is_some_and(|last| last.ok && matches!(last.action, ExploreAction::AssertVisible { .. }))
    {
        return Ok(ExploreAction::Done);
    }

    let goal = keywords(context.goal);
    let here = context.screen.fingerprint.as_str();
    let tried = |action: &ExploreAction| {
        let mut uses = context
            .history
            .iter()
            .filter(|entry| entry.screen == here && entry.action == *action);
        if *action != ExploreAction::Scroll {
            return uses.next().is_some();
        }
        // The next scroll can show more, as long as the last one did.
        let count = uses.clone().count();
        count >= MAX_SCROLLS
            || uses
                .next_back()
                .is_some_and(|last| !(last.ok && last.changed))
    };

    // A word is met by using an element named like it, if that had an effect.
    let mut open = goal.clone();
    for entry in context.history.iter().filter(|e| e.ok && e.changed) {
        let done = keywords(&entry.target);
        open.retain(|want| !done.iter().any(|word| same_word(want, word)));
    }

    if let Some(assertion) = goal_assertion(context, &goal, &open).filter(|action| !tried(action)) {
        return Ok(assertion);
    }

    let elements = || context.screen.elements.iter().filter(|el| el.interactive);
    let is_field = |el: &ObservedElement| TEXT_FIELDS.contains(&el.role.as_str());
    for field in elements().filter(|el| is_field(el)) {
        if let Some(text) = text_for(field, context) {
            let action = ExploreAction::InputText {
                element: Some(field.element_key.clone()),
                text,
            };
            if !tried(&action) {
                return Ok(action);
            }
        }
    }

    let buttons: Vec<(&ObservedElement, BTreeSet<String>)> = elements()
        .filter(|el| !is_field(el))
        .map(|el| (el, element_words(el)))
        .filter(|(el, words)| {
            !is_destructive(words, &goal)
                && !tried(&ExploreAction::TapOn {
                    element: el.element_key.clone(),
                })
        })
        .collect();
    let tap = |el: &ObservedElement| ExploreAction::TapOn {
        element: el.element_key.clone(),
    };
    // `max_by_key` keeps the last of equals, and the first on the screen should win.
    if let Some((element, words)) = buttons
        .iter()
        .rev()
        .max_by_key(|(_, words)| matches(&open, words))
        && matches(&open, words) > 0
    {
        return Ok(tap(element));
    }

    // Nearest first.
    let routes = context
        .graph
        .routes_from(here, |edge| is_replayable(context, &goal, edge));
    let first_step = |route: &GraphRoute<'_>| {
        step_on_screen(context, &goal, route.first_edge).filter(|action| !tried(action))
    };
    let titles: BTreeMap<&str, &str> = context
        .graph
        .nodes
        .iter()
        .map(|node| (node.screen_fingerprint.as_str(), node.title.as_str()))
        .collect();
    let mut known: Vec<(usize, &GraphRoute<'_>)> = routes
        .iter()
        .filter_map(|route| {
            let title = titles.get(route.to_screen)?;
            Some((matches(&open, &keywords(title)), route))
        })
        .filter(|(score, _)| *score > 0)
        .collect();
    known.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.to_screen.cmp(b.1.to_screen)));
    if let Some(action) = known.iter().find_map(|(_, route)| first_step(route)) {
        return Ok(action);
    }

    let frontier: BTreeSet<String> = context
        .graph
        .frontier_candidates(here)
        .into_iter()
        .map(|el| el.element_key)
        .collect();
    if let Some((element, _)) = buttons
        .iter()
        .find(|(el, _)| frontier.contains(&graph_key(el)))
    {
        return Ok(tap(element));
    }

    let to_frontier = routes.iter().find_map(|route| {
        let action = first_step(route)?;
        let is_unexplored = !context
            .graph
            .frontier_candidates(route.to_screen)
            .is_empty();
        is_unexplored.then_some(action)
    });
    if let Some(action) = to_frontier {
        return Ok(action);
    }

    // The graph counts rows like `Order 1234` and `Order 5678` as one element, but they can lead to
    // different places.
    if let Some((element, _)) = buttons
        .iter()
        .find(|(el, _)| el.element_key != graph_key(el))
    {
        return Ok(tap(element));
    }

    if !tried(&ExploreAction::Scroll) {
        return Ok(ExploreAction::Scroll);
    }
    if context.can_go_back && !tried(&ExploreAction::Back) {
        return Ok(ExploreAction::Back);
    }
    Err(ChooserError::NothingLeft)
}

/// What to assert if this screen, together with what was pressed on the way, covers the whole goal.
fn goal_assertion(
    context: &ChooseContext<'_>,
    goal: &BTreeSet<String>,
    open: &BTreeSet<String>,
) -> Option<ExploreAction> {
    if goal.is_empty() {
        return None;
    }
    let shown: Vec<(&String, BTreeSet<String>)> = context
        .texts
        .iter()
        .map(|text| (text, keywords(text)))
        .collect();
    let covered = open.iter().all(|want| {
        shown
            .iter()
            .any(|(_, words)| words.iter().any(|word| same_word(want, word)))
    });
    if !covered {
        return None;
    }
    let (text, _) = shown.iter().rev().max_by_key(|(text, words)| {
        // A number or a date will not be the same on the next run.
        let is_stable = normalize_volatile_text(text) == text.to_lowercase();
        (
            matches(goal, words),
            is_stable,
            **text == context.screen.title,
        )
    })?;
    Some(ExploreAction::AssertVisible {
        text: (*text).clone(),
    })
}

/// A variable named like the field, such as `${LOGIN_EMAIL}` for `Email`, or for a search field what
/// the goal quotes.
fn text_for(field: &ObservedElement, context: &ChooseContext<'_>) -> Option<String> {
    let words = element_words(field);
    let variable = context
        .variables
        .iter()
        .map(|name| (matches(&words, &keywords(name)), name))
        .filter(|(score, _)| *score > 0)
        // The first name of equals.
        .rev()
        .max_by_key(|(score, _)| *score);
    if let Some((_, name)) = variable {
        return Some(format!("${{{name}}}"));
    }
    if field.role != "searchfield" {
        return None;
    }
    let quoted = context.goal.split(['"', '“', '”']).nth(1)?.trim();
    (!quoted.is_empty() && !quoted.contains("${")).then(|| quoted.to_string())
}

/// The first action of `path`, if the current screen offers it.
fn step_on_screen(
    context: &ChooseContext<'_>,
    goal: &BTreeSet<String>,
    edge: &GraphEdge,
) -> Option<ExploreAction> {
    if !is_replayable(context, goal, edge) {
        return None;
    }
    match edge.action_kind {
        GraphActionKind::Tap => {
            let elements = &context.screen.elements;
            let mut found = elements.iter().filter(|el| graph_key(el) == edge.selector);
            let element = found.next()?;
            // The graph does not know which of several rows the action used. What the element is called
            // now counts too: a key without a name can stay while the label becomes `Delete`.
            let is_clear = found.all(|other| other.element_key == element.element_key);
            (is_clear && !is_destructive(&element_words(element), goal)).then(|| {
                ExploreAction::TapOn {
                    element: element.element_key.clone(),
                }
            })
        }
        GraphActionKind::Scroll => Some(ExploreAction::Scroll),
        GraphActionKind::Back if context.can_go_back => Some(ExploreAction::Back),
        _ => None,
    }
}
