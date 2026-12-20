//! Per-item outcomes and the run summary.

use candor_os::{Limitation, Message, SystemProgram};
use serde::{Deserialize, Serialize};

use super::measure::VolumeMeasurement;
use crate::audit::AuditReceipt;
use crate::cleaning::{ItemId, PlanHash, PlanId, SkipReason};

/// What happened to one item.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "kebab-case")]
pub enum ActionOutcome {
    /// The action completed.
    Done,
    /// The item was left alone, with the reason.
    Skipped {
        /// Why.
        reason: SkipReason,
    },
    /// The action failed; the item is where the journal says.
    Failed {
        /// The error as a message.
        error: Message,
    },
} // End of enum ActionOutcome.

/// One item's result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionResult {
    /// The plan item.
    pub item: ItemId,
    /// The outcome.
    pub outcome: ActionOutcome,
    /// The audit record's sequence number, when one was written.
    pub audit_seq: Option<u64>,
} // End of struct ActionResult.

/// One elevated operation and the reason shown to the user before the UAC prompt (rule 8).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ElevationRecord {
    /// The plan items the one elevated operation covers.
    pub items: Vec<ItemId>,
    /// The OS tool the helper runs.
    pub program: SystemProgram,
    /// Why administrator rights are needed, as shown.
    pub reason: Message,
} // End of struct ElevationRecord.

/// The whole run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExecutionSummary {
    /// The plan id.
    pub plan_id: PlanId,
    /// The confirmed hash (equals the dry run's).
    pub plan_hash: PlanHash,
    /// One result per handled item, in id order (a cancelled run lists only the items it
    /// reached; a Limitation says how many were left).
    pub results: Vec<ActionResult>,
    /// Free space before and after, per touched volume.
    pub measurements: Vec<VolumeMeasurement>,
    /// What could not be done or measured.
    pub limitations: Vec<Limitation>,
    /// Allocated bytes moved into a quarantine store on the item's own volume: they are freed
    /// only when the quarantine is purged (rule 6).
    #[serde(default)]
    pub held_until_purge_bytes: u64,
    /// Every elevated operation, with the reason shown first.
    #[serde(default)]
    pub elevations: Vec<ElevationRecord>,
    /// The audit log head after the run (history and reports keep it, so a rebuilt chain is
    /// detectable).
    #[serde(default)]
    pub audit_head: Option<AuditReceipt>,
} // End of struct ExecutionSummary.
