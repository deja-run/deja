//! Scores the elements of a screen against a selector that no longer matches.

use std::cmp::Ordering;

use super::patch::{SelectorPattern, Spelling, selector_for};
use super::{CandidateElement, ScoredCandidate, SelectorQuery};
use crate::semantic::{canonical_goal_tokens, goals_are_contradictory};

const MAX_SIMILARITY_CHARS: usize = 128;

/// Ranks the elements of a screen by how likely each is the one that `missing_selector` meant, best
/// first. The same input always gives the same order.
///
/// Names count most (`id` and text, by edits and shared words), then the element type and the position
/// if they are known, then whether the element can be used. Elements with neither name are left out, and
/// so are repeats of one control. Compare [`ScoredCandidate::score`] with
/// [`super::HealGuardConfig::min_confidence`] before using a result.
#[must_use]
pub fn rank_selector_candidates(
    missing_selector: &SelectorQuery,
    candidates: &[CandidateElement],
) -> Vec<ScoredCandidate> {
    let role = missing_selector
        .role
        .as_deref()
        .map(|role| role_family(role).to_string())
        .or_else(|| implied_role(missing_selector));

    let mut scored: Vec<(f64, usize, &str)> = Vec::new();
    for (i, candidate) in candidates.iter().enumerate() {
        let (name, text) = name_similarity(missing_selector, candidate);
        if candidate.id.trim().is_empty() && text.is_empty() {
            continue;
        }
        let mut total = 0.80 * name;
        let mut weight = 0.80;
        if let Some(ref role) = role
            && !candidate.role.is_empty()
        {
            total += 0.08 * f64::from(u8::from(role_family(&candidate.role) == role));
            weight += 0.08;
        }
        if let (Some(before), Some(now)) = (&missing_selector.bounds, &candidate.bounds) {
            total += 0.07 * before.proximity(now);
            weight += 0.07;
        }
        total += 0.05 * (f64::from(u8::from(candidate.enabled)) * 0.5);
        total += 0.05 * (f64::from(u8::from(candidate.interactive)) * 0.5);
        weight += 0.05;
        // Rounded, so that the order does not depend on the last bits of a float.
        let score = (total / weight * 10_000.0).round() / 10_000.0;
        scored.push((score.clamp(0.0, 1.0), i, text));
    }
    scored.sort_by(
        |(left_score, left, left_text), (right_score, right, right_text)| {
            right_score
                .partial_cmp(left_score)
                .unwrap_or(Ordering::Equal)
                .then_with(|| {
                    let id = |i: &usize| (candidates[*i].id.is_empty(), &candidates[*i].id);
                    id(left).cmp(&id(right))
                })
                .then_with(|| left_text.cmp(right_text))
                .then_with(|| left.cmp(right))
        },
    );

    let mut ranked: Vec<(usize, ScoredCandidate)> = Vec::new();
    for (score, i, text) in scored {
        let candidate = &candidates[i];
        // A button and its text are often two elements. Keep the better one.
        let repeats = ranked.iter().any(|(kept, best)| {
            let other = &candidates[*kept];
            (candidate.id.is_empty() || candidate.id == other.id)
                && best.text.as_deref().unwrap_or("") == text
                && other.overlaps(candidate)
        });
        if repeats {
            continue;
        }
        let others = || {
            let not_this = move |(j, other): &(usize, &CandidateElement)| {
                *j != i && !other.overlaps(candidate)
            };
            candidates.iter().enumerate().filter(not_this)
        };
        // The first spelling that finds no other element.
        let unique = |key: &str, value: &str, finds: &dyn Fn(&SelectorPattern<'_>) -> bool| {
            Spelling::ALL.into_iter().find(|spelling| {
                let selector = selector_for(key, value, *spelling);
                !value.is_empty() && !finds(&SelectorPattern::new(&selector))
            })
        };
        let id = unique("id", &candidate.id, &|id| {
            others().any(|(_, other)| id.matches(&other.id))
        });
        let unique_text = unique("text", text, &|text| {
            others().any(|(_, other)| other.texts().any(|other| text.matches(other)))
        });
        ranked.push((
            i,
            ScoredCandidate {
                id: Some(candidate.id.clone()).filter(|id| !id.is_empty()),
                text: Some(text.to_string()).filter(|text| !text.is_empty()),
                role: Some(candidate.role.clone()).filter(|role| !role.is_empty()),
                score: score as f32,
                unique_id: id.is_some(),
                unique_text: unique_text.is_some(),
                source: candidate.source,
                point: candidate.point.clone(),
                spelling_of_id: id.unwrap_or_default(),
                spelling_of_text: unique_text.unwrap_or_default(),
            },
        ));
    }
    ranked.into_iter().map(|(_, candidate)| candidate).collect()
}

/// How similar the names are, and the text of `candidate` that matched best.
fn name_similarity<'a>(query: &SelectorQuery, candidate: &'a CandidateElement) -> (f64, &'a str) {
    /// An `id` that resembles a text, or the other way around, says a little less.
    const CROSS: f64 = 0.85;
    let id = strip_id_package(&candidate.id);
    let best_text = |wanted: &str| {
        candidate
            .texts()
            .map(|text| (similarity(wanted, text), text))
            .fold((0.0, ""), |best, next| {
                if next.0 > best.0 || best.1.is_empty() {
                    next
                } else {
                    best
                }
            })
    };
    let by_id = query.id.as_deref().map(|wanted| {
        let wanted = strip_id_package(wanted);
        let (score, text) = best_text(wanted);
        (similarity(wanted, id).max(CROSS * score), text)
    });
    let by_text = query.text.as_deref().map(|wanted| {
        let (score, text) = best_text(wanted);
        (score.max(CROSS * similarity(wanted, id)), text)
    });
    match (by_id, by_text) {
        (Some((a, _)), Some((b, text))) => (0.7 * a.max(b) + 0.3 * a.min(b), text),
        (Some(only), None) | (None, Some(only)) => only,
        (None, None) => (0.0, candidate.texts().next().unwrap_or("")),
    }
}

/// `com.example:id/save` is about `save`.
fn strip_id_package(id: &str) -> &str {
    id.rsplit_once(":id/").map_or(id, |(_, name)| name)
}

/// Words that name the kind of element rather than the element.
const ROLE_WORDS: &[&str] = &[
    "button",
    "btn",
    "link",
    "tab",
    "cell",
    "row",
    "item",
    "field",
    "input",
    "textfield",
    "text",
    "label",
    "view",
    "icon",
    "image",
    "switch",
    "toggle",
    "checkbox",
    "id",
];

fn role_family(role: &str) -> &str {
    let lower = role.to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|word| lower.contains(word));
    if has(&["edittext", "textarea", "field", "input"]) {
        "field"
    } else if has(&["switch", "toggle", "checkbox"]) {
        "switch"
    } else if has(&["button", "btn"]) {
        "button"
    } else if has(&["link"]) {
        "link"
    } else if has(&["tab"]) {
        "tab"
    } else {
        role
    }
}

/// Element type that an `id` such as `save_button` gives away.
fn implied_role(query: &SelectorQuery) -> Option<String> {
    let words = split_words(query.id.as_deref()?);
    let family = role_family(words.last()?);
    matches!(family, "field" | "switch" | "button" | "link" | "tab").then(|| family.to_string())
}

/// Lowercase words, also split at `camelCase` and between letters and digits.
fn split_words(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut previous: Option<char> = None;
    for ch in text.chars().take(MAX_SIMILARITY_CHARS) {
        let boundary = previous.is_some_and(|p| {
            p.is_lowercase() && ch.is_uppercase() || p.is_numeric() != ch.is_numeric()
        });
        if (boundary || !ch.is_alphanumeric()) && !word.is_empty() {
            words.push(std::mem::take(&mut word));
        }
        if ch.is_alphanumeric() {
            word.extend(ch.to_lowercase());
            previous = Some(ch);
        } else {
            previous = None;
        }
    }
    if !word.is_empty() {
        words.push(word);
    }
    words
}

fn name_words(text: &str) -> Vec<String> {
    let words = split_words(text);
    let named: Vec<String> = words
        .iter()
        .filter(|word| !ROLE_WORDS.contains(&word.as_str()))
        .cloned()
        .collect();
    if named.is_empty() { words } else { named }
}

/// How alike two names are, `0.0..=1.0`.
fn similarity(left: &str, right: &str) -> f64 {
    let (a, b) = (name_words(left), name_words(right));
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let (a_text, b_text) = (a.join(" "), b.join(" "));
    if a_text == b_text {
        return 1.0;
    }

    let mut unused: Vec<&String> = b.iter().collect();
    let mut shared = 0.0;
    let mut shared_chars = 0;
    for word in &a {
        let same = unused.iter().position(|other| {
            *other == word || word.chars().count() >= 4 && edit_similarity(word, other) >= 0.8
        });
        if let Some(found) = same {
            unused.swap_remove(found);
            shared += 1.0;
            shared_chars += word.chars().count();
        }
    }
    let dice = 2.0 * shared / (a.len() + b.len()) as f64;
    // "Save" in "Save changes" says much; "a" in "Add a card" does not.
    let containment = if shared_chars >= 3 {
        shared / a.len().min(b.len()) as f64
    } else {
        dice
    };
    let mut score = edit_similarity(&a_text, &b_text).max(0.95 * (dice + containment) / 2.0);

    // "Sign in" and "Log in" mean the same.
    let canonical = |text: &str| {
        let joined = canonical_goal_tokens(text).join(" ");
        joined
            .replace("signin", "login")
            .replace("signout", "logout")
    };
    if a_text.is_ascii() && b_text.is_ascii() && canonical(&a_text) == canonical(&b_text) {
        score = score.max(0.9);
    }
    if goals_are_contradictory(&a_text, &b_text)
        || goals_are_contradictory(&canonical(&a_text), &canonical(&b_text))
    {
        score *= 0.5;
    }
    // "Item 1" is not "Item 2".
    let numbers = |words: &[String]| -> Vec<String> {
        let is_number = |word: &&String| word.chars().all(char::is_numeric);
        words.iter().filter(is_number).cloned().collect()
    };
    let (a_numbers, b_numbers) = (numbers(&a), numbers(&b));
    if !a_numbers.is_empty() && !b_numbers.is_empty() && a_numbers != b_numbers {
        score *= 0.6;
    }
    score.clamp(0.0, 0.99)
}

/// `1.0` minus the share of characters that have to be edited.
fn edit_similarity(left: &str, right: &str) -> f64 {
    let left: Vec<char> = left.chars().take(MAX_SIMILARITY_CHARS).collect();
    let right: Vec<char> = right.chars().take(MAX_SIMILARITY_CHARS).collect();
    let longest = left.len().max(right.len());
    if longest == 0 {
        return 1.0;
    }
    let mut row: Vec<usize> = (0..=right.len()).collect();
    for (i, a) in left.iter().enumerate() {
        let mut diagonal = row[0];
        row[0] = i + 1;
        for (j, b) in right.iter().enumerate() {
            let substitute = diagonal + usize::from(a != b);
            diagonal = row[j + 1];
            row[j + 1] = substitute.min(diagonal + 1).min(row[j] + 1);
        }
    }
    1.0 - row[right.len()] as f64 / longest as f64
}
