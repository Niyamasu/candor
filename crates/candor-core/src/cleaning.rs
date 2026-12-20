//! Cleaning (part B): rule matching, the cleanup plan, the dry run and confirmation.
//!
//! Flow: the rules from `candor-rules` are matched against a read-only walk of their roots
//! (through `VolumeSource`, never following reparse points); every candidate passes the
//! exclusion list and the protected-path policy; the result is a [`plan::CleanupPlan`] (every
//! item, size, reason and risk) whose [`hash::PlanHash`] the user confirms. Only a
//! [`confirm::ConfirmedPlan`] reaches the executor (`crate::execute`).

pub mod builder;
pub mod confirm;
pub mod error;
pub mod exclusions;
pub mod hash;
pub mod matcher;
pub mod path_compare;
pub mod plan;
pub mod protected;
pub mod roots;
pub mod wide_path;

pub use builder::{PlanInputs, build_plan};
pub use confirm::{ConfirmChannel, ConfirmedPlan};
pub use error::PlanError;
pub use exclusions::{ExclusionHit, ExclusionList, ExclusionQuery, ExclusionScope};
pub use hash::{PlanHash, plan_hash};
pub use plan::{
    CleanupPlan, ItemId, ItemKind, PLAN_SCHEMA_VERSION, PlanAction, PlanId, PlanItem, PlanSkip,
    PlanTotals, RuleRef, SkipReason, held_until_purge, risk_index,
};
pub use protected::{ProtectedArea, ProtectedPaths};
