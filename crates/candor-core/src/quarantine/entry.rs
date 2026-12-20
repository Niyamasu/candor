//! The manifest line kept for every quarantined item.

use std::path::PathBuf;

use candor_os::{CapturedMetadata, FileTime};
use serde::{Deserialize, Serialize};

use crate::cleaning::{ItemId, PlanHash, RuleRef};

/// A quarantine session id (one per executed plan and volume); also the store sub-folder name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SessionId(pub String);

/// One quarantined item: where it came from, where it is, and everything needed to restore it
/// bit-exactly and verify the result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineEntry {
    /// The session.
    pub session: SessionId,
    /// The plan item.
    pub item: ItemId,
    /// The confirmed plan's hash.
    pub plan_hash: PlanHash,
    /// The rule behind the removal.
    pub rule: RuleRef,
    /// The original path.
    #[serde(with = "crate::cleaning::wide_path")]
    pub original_path: PathBuf,
    /// The path inside the store.
    #[serde(with = "crate::cleaning::wide_path")]
    pub stored_path: PathBuf,
    /// Identity, SDDL, streams, times and attributes captured before the move.
    pub metadata: CapturedMetadata,
    /// SHA-256 of the unnamed data stream, as 64 hex digits (`None` for folders).
    pub content_sha256: Option<String>,
    /// When it was quarantined.
    pub quarantined_at: FileTime,
} // End of struct QuarantineEntry.
