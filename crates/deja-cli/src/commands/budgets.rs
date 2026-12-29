//! Time budgets: how `deja stats` and `deja gate` decide that a goal got too slow.

use std::collections::BTreeMap;

use deja_core::audit::{baseline_p95, exceeds_baseline};
use deja_store::{RunEventStatus, StoredRunEvent, median};
use serde::{Deserialize, Serialize};

/// The limits for one goal.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Budgets {
    pub max_duration_ms: Option<u64>,
    pub regression_pct: Option<f64>,
}

impl Budgets {
    pub(crate) fn is_empty(&self) -> bool {
        self.max_duration_ms.is_none() && self.regression_pct.is_none()
    }
}

/// The limits of every goal.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct BudgetPolicy {
    /// For goals without a limit of their own.
    pub general: Budgets,
    /// By goal key, as written: a flow path may start with `./`. Each limit that is set here wins over the general one.
    pub per_goal: BTreeMap<String, Budgets>,
}

impl BudgetPolicy {
    pub(crate) fn is_empty(&self) -> bool {
        self.general.is_empty() && self.per_goal.is_empty()
    }

    pub(crate) fn for_goal(&self, goal_key: &str) -> Budgets {
        // A goal can be named `./checkout` itself, so the exact key comes first.
        let own = self
            .per_goal
            .get(goal_key)
            .or_else(|| self.per_goal.get(&format!("./{goal_key}")))
            .copied()
            .unwrap_or_default();
        Budgets {
            max_duration_ms: own.max_duration_ms.or(self.general.max_duration_ms),
            regression_pct: own.regression_pct.or(self.general.regression_pct),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum BudgetStatus {
    Ok,
    Exceeded,
    /// Too few earlier passed runs for a baseline, and no other budget was exceeded.
    NoBaseline,
    NoPassedRun,
}

impl BudgetStatus {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Exceeded => "EXCEEDED",
            Self::NoBaseline => "no baseline",
            Self::NoPassedRun => "no passed run",
        }
    }
}

/// A passed run against the limits of its goal.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct BudgetResult {
    pub(crate) status: BudgetStatus,
    pub(crate) latest_duration_ms: Option<u64>,
    /// p95 of the passed runs before the latest one.
    pub(crate) baseline_p95_ms: Option<u64>,
    /// Their median.
    pub(crate) baseline_median_ms: Option<u64>,
    pub(crate) baseline_runs: usize,
    /// Latest run compared with the p95.
    pub(crate) change_pct: Option<f64>,
    /// The limits that applied.
    pub(crate) max_duration_ms: Option<u64>,
    pub(crate) max_regression_pct: Option<f64>,
    pub(crate) exceeded_max_duration: bool,
    pub(crate) exceeded_regression: bool,
}

impl BudgetResult {
    /// `earlier_ms` are the durations of the passed runs before the latest one, in any order.
    pub(crate) fn new(latest_ms: Option<u64>, earlier_ms: &[u64], budgets: Budgets) -> Self {
        let baseline = baseline_p95(earlier_ms);
        let mut sorted = earlier_ms.to_vec();
        sorted.sort_unstable();
        let exceeded_max_duration = latest_ms
            .zip(budgets.max_duration_ms)
            .is_some_and(|(latest, max)| latest > max);
        let exceeded_regression = latest_ms
            .zip(baseline)
            .zip(budgets.regression_pct)
            .is_some_and(|((latest, baseline), pct)| exceeds_baseline(latest, baseline, pct));
        let status = if exceeded_max_duration || exceeded_regression {
            BudgetStatus::Exceeded
        } else if latest_ms.is_none() {
            BudgetStatus::NoPassedRun
        } else if budgets.regression_pct.is_some() && baseline.is_none() {
            BudgetStatus::NoBaseline
        } else {
            BudgetStatus::Ok
        };
        Self {
            status,
            latest_duration_ms: latest_ms,
            baseline_p95_ms: baseline,
            baseline_median_ms: baseline.and_then(|_| median(&sorted)),
            baseline_runs: earlier_ms.len(),
            change_pct: latest_ms
                .zip(baseline.filter(|baseline| *baseline > 0))
                .map(|(latest, baseline)| {
                    let change = (latest as f64 / baseline as f64 - 1.0) * 100.0;
                    (change * 10.0).round() / 10.0
                }),
            max_duration_ms: budgets.max_duration_ms,
            max_regression_pct: budgets.regression_pct,
            exceeded_max_duration,
            exceeded_regression,
        }
    }
}

/// The durations of the passed runs in `runs`. Failed and retried runs are left out, since their
/// duration says nothing about how fast the flow is.
pub(crate) fn passed_ms<'a>(runs: impl IntoIterator<Item = &'a StoredRunEvent>) -> Vec<u64> {
    runs.into_iter()
        .filter(|run| run.event.status == RunEventStatus::Passed)
        .map(|run| run.event.duration_ms)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_goals_own_limits_win_one_by_one() {
        let own = |max_duration_ms, regression_pct| Budgets {
            max_duration_ms,
            regression_pct,
        };
        let policy = BudgetPolicy {
            general: own(Some(1_000), Some(25.0)),
            per_goal: BTreeMap::from([
                ("slow".to_string(), own(Some(9_000), None)),
                ("noisy".to_string(), own(None, Some(80.0))),
            ]),
        };
        assert_eq!(policy.for_goal("slow"), own(Some(9_000), Some(25.0)));
        assert_eq!(policy.for_goal("noisy"), own(Some(1_000), Some(80.0)));
        assert_eq!(policy.for_goal("other"), policy.general);
        assert!(BudgetPolicy::default().is_empty());
    }

    #[test]
    fn a_dot_slash_is_ignored_only_without_an_exact_goal() {
        let max = |ms| Budgets {
            max_duration_ms: Some(ms),
            regression_pct: None,
        };
        let policy = BudgetPolicy {
            general: Budgets::default(),
            per_goal: BTreeMap::from([
                ("./checkout".to_string(), max(1)),
                ("./both".to_string(), max(2)),
                ("both".to_string(), max(3)),
                ("plain".to_string(), max(4)),
            ]),
        };
        assert_eq!(policy.for_goal("./checkout"), max(1));
        assert_eq!(policy.for_goal("checkout"), max(1));
        assert_eq!(policy.for_goal("./both"), max(2));
        assert_eq!(policy.for_goal("both"), max(3));
        assert_eq!(policy.for_goal("./plain"), Budgets::default());
    }
}
