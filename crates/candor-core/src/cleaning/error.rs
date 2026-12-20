//! Errors of rule matching, plan building, exclusions and confirmation.

use candor_os::{Message, OsError, ToMessage};
use candor_rules::RuleSetError;

use super::hash::PlanHash;
use super::plan::ItemId;

/// A failure while building or confirming a plan.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PlanError {
    /// The rule file was refused.
    #[error(transparent)]
    Rules(#[from] RuleSetError),
    /// An OS query failed for the whole plan (one item's failure is a skip, not this).
    #[error(transparent)]
    Os(#[from] OsError),
    /// The plan changed after the user saw it.
    #[error("plan hash {presented} does not match the plan ({actual})")]
    HashMismatch {
        /// The hash the user confirmed.
        presented: PlanHash,
        /// The hash of the plan given.
        actual: PlanHash,
    },
    /// A selected id is not in the plan.
    #[error("item {0:?} is not in the plan")]
    UnknownItem(ItemId),
    /// A selected item cannot be acted on (report-only).
    #[error("item {0:?} cannot be selected")]
    NotSelectable(ItemId),
    /// A plan hash given as text is not 64 hex digits.
    #[error("plan hash text is not 64 hex digits")]
    BadHashText,
    /// The plan could not be encoded for hashing.
    #[error("plan could not be encoded: {0}")]
    Encode(String),
    /// The exclusion file is invalid.
    #[error("exclusion list is invalid: {0}")]
    Exclusions(String),
    /// A rule glob does not compile (the rule lint normally refuses it first).
    #[error("rule {rule_id} has an invalid glob {pattern:?}")]
    Glob {
        /// The rule id.
        rule_id: String,
        /// The pattern (or the patterns joined, when the set failed).
        pattern: String,
    },
    /// The caller cancelled.
    #[error("plan building cancelled")]
    Cancelled,
} // End of enum PlanError.

impl PlanError {
    /// Wraps a JSON encoding error.
    #[must_use]
    pub fn encode(error: serde_json::Error) -> Self {
        Self::Encode(error.to_string())
    } // End of fn encode.
} // End of impl PlanError.

impl ToMessage for PlanError {
    fn to_message(&self) -> Message {
        match self {
            Self::Rules(_) => Message::new("plan-error-rules"),
            Self::Os(error) => error.to_message(),
            Self::HashMismatch { presented, actual } => Message::new("plan-error-hash-mismatch")
                .with_arg("presented", presented.to_string())
                .with_arg("actual", actual.to_string()),
            Self::UnknownItem(id) => Message::new("plan-error-unknown-item").with_arg("item", id.0),
            Self::NotSelectable(id) => {
                Message::new("plan-error-not-selectable").with_arg("item", id.0)
            }
            Self::BadHashText => Message::new("plan-error-bad-hash-text"),
            Self::Encode(_) => Message::new("plan-error-encode"),
            Self::Exclusions(_) => Message::new("plan-error-exclusions"),
            Self::Glob { rule_id, pattern } => Message::new("plan-error-glob")
                .with_arg("rule", rule_id.clone())
                .with_arg("pattern", pattern.clone()),
            Self::Cancelled => Message::new("plan-error-cancelled"),
        } // End of match self.
    } // End of fn to_message.
} // End of impl ToMessage for PlanError.
