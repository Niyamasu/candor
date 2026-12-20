//! [`ChangeRecord`]: one applied (or attempted) care action as stored in history before and
//! after the change (PLAN.md D.4 "History before change").

use candor_os::FileTime;
use serde::{Deserialize, Serialize};

use super::plan::CareAction;
use crate::cleaning::{ItemId, PlanHash};

/// Where a recorded change stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum ChangeStatus {
    /// Stored, not yet applied (a crash leaves this; the next run reads the value back).
    Pending,
    /// Applied and read back equal to the new value.
    Applied,
    /// The OS refused it; nothing changed.
    Failed {
        /// The OS error code, when there was one.
        os_code: Option<i32>,
    },
    /// Skipped because the current value was not the expected previous value.
    Drifted,
    /// Undone by a later change record.
    Undone,
} // End of enum ChangeStatus.

/// One change as stored in the history database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeRecord {
    /// The row id (0 before insertion).
    pub id: i64,
    /// The confirmed plan's hash.
    pub plan_hash: PlanHash,
    /// The plan item.
    pub item: ItemId,
    /// The item title.
    pub title: String,
    /// The action with its exact previous and new values.
    pub action: CareAction,
    /// Where it stands.
    pub status: ChangeStatus,
    /// When it was first stored.
    pub recorded_at: FileTime,
    /// When its status last changed.
    pub updated_at: FileTime,
    /// The Candor version that wrote it.
    pub tool_version: String,
    /// The record this one undoes, for undo records.
    pub undo_of: Option<i64>,
} // End of struct ChangeRecord.
