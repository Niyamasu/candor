//! The hash-chained audit log (part J): one record per deletion, quarantine, restore, purge
//! or OS mechanism run, in `%LOCALAPPDATA%\Candor\audit\*.jsonl`, append-only, never pruned.
//!
//! Each record carries a sequence number and `prev_hash`, the SHA-256 of the previous record's
//! exact line bytes; a new file starts from the previous file's last hash. `candor audit
//! verify` recomputes the chain and finds edited, deleted or reordered records. The log is
//! tamper-evident, not tamper-proof, so history and reports also keep the head hash.

use std::fmt;
use std::path::PathBuf;

use candor_os::{FileKey, FileTime, Message, OsCommand, ToMessage};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::cleaning::{ItemId, PlanHash, RuleRef};

pub mod file_sink;
pub mod verify;

pub use file_sink::FileAuditSink;
pub use verify::{
    AuditProblem, AuditProblemKind, AuditVerifyReport, verify_dir, verify_dir_against,
};

/// SHA-256 of one record line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct AuditHash(pub [u8; 32]);

impl AuditHash {
    /// Hashes one record line's exact bytes (without the line break).
    #[must_use]
    pub fn of_line(line: &[u8]) -> Self {
        let digest: [u8; 32] = Sha256::digest(line).into();

        Self(digest)
    } // End of fn of_line.
} // End of impl AuditHash.

impl fmt::Display for AuditHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(formatter, "{byte:02x}")?;
        } // End of for byte.

        Ok(())
    } // End of fn fmt.
} // End of impl fmt::Display for AuditHash.

/// The audited action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum AuditAction {
    /// Sent to the Recycle Bin.
    Recycle,
    /// Moved into quarantine.
    Quarantine,
    /// Deleted permanently by the user's separate choice.
    PermanentDelete,
    /// Restored from quarantine.
    Restore,
    /// Purged from quarantine.
    Purge,
    /// An OS mechanism ran.
    OsMechanism,
    /// A recovered file was written to the confirmed destination (part H.2).
    RecoverFile,
} // End of enum AuditAction.

/// How the action ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuditOutcome {
    /// Completed.
    Done,
    /// Skipped by a guard.
    Skipped,
    /// Failed.
    Failed,
} // End of enum AuditOutcome.

/// One audited event, before it is chained.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    /// The action.
    pub action: AuditAction,
    /// The outcome.
    pub outcome: AuditOutcome,
    /// The confirmed plan's hash, when the action came from a plan.
    pub plan_hash: Option<PlanHash>,
    /// The plan item.
    pub item: Option<ItemId>,
    /// The rule behind it.
    pub rule: Option<RuleRef>,
    /// The path acted on (paths are logged; contents never).
    #[serde(with = "crate::cleaning::wide_path")]
    pub path: PathBuf,
    /// The file key, when known.
    pub file_key: Option<FileKey>,
    /// Bytes involved (allocated size of the item).
    pub bytes: u64,
    /// The OS tool and exact arguments, for `OsMechanism`.
    pub command: Option<OsCommand>,
    /// The tool's exit code or the OS error code.
    pub code: Option<i32>,
} // End of struct AuditEvent.

/// One chained record (one JSON line).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditRecord {
    /// 1-based, gap-free across files.
    pub seq: u64,
    /// When it was written.
    pub time: FileTime,
    /// Hash of the previous record's line; all zeros for the first record ever.
    pub prev_hash: AuditHash,
    /// The event.
    pub event: AuditEvent,
} // End of struct AuditRecord.

/// What appending returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditReceipt {
    /// The record's sequence number.
    pub seq: u64,
    /// The record's own hash (the new head).
    pub hash: AuditHash,
} // End of struct AuditReceipt.

/// Appends chained records.
pub trait AuditSink {
    /// Chains and durably appends `event` written at `time`.
    ///
    /// # Errors
    ///
    /// [`AuditError`]; callers stop rather than act unrecorded.
    fn append(&mut self, event: AuditEvent, time: FileTime) -> Result<AuditReceipt, AuditError>;

    /// The last record's receipt, or `None` for an empty log.
    fn head(&self) -> Option<AuditReceipt>;
} // End of trait AuditSink.

/// An in-memory sink with the same chaining (for tests and dry runs).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemoryAuditSink {
    lines: Vec<Vec<u8>>,
    head: Option<AuditReceipt>,
} // End of struct MemoryAuditSink.

impl MemoryAuditSink {
    /// The record lines written so far, in order.
    #[must_use]
    pub fn lines(&self) -> &[Vec<u8>] {
        &self.lines
    } // End of fn lines.
} // End of impl MemoryAuditSink.

impl AuditSink for MemoryAuditSink {
    fn append(&mut self, event: AuditEvent, time: FileTime) -> Result<AuditReceipt, AuditError> {
        let (seq, prev_hash) = next_link(self.head);
        let record = AuditRecord {
            seq,
            time,
            prev_hash,
            event,
        };
        let line: Vec<u8> = serde_json::to_vec(&record).map_err(AuditError::encode)?;
        let receipt = AuditReceipt {
            seq,
            hash: AuditHash::of_line(&line),
        };

        self.lines.push(line);
        self.head = Some(receipt);
        Ok(receipt)
    } // End of fn append.

    fn head(&self) -> Option<AuditReceipt> {
        self.head
    } // End of fn head.
} // End of impl AuditSink for MemoryAuditSink.

/// The next sequence number and previous hash after `head`.
#[must_use]
pub fn next_link(head: Option<AuditReceipt>) -> (u64, AuditHash) {
    match head {
        Some(receipt) => (receipt.seq.saturating_add(1), receipt.hash),
        None => (1, AuditHash::default()),
    } // End of match head.
} // End of fn next_link.

/// A failure of the audit log.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AuditError {
    /// Reading or writing a log file failed.
    #[error("audit log {path:?}: {source}")]
    Io {
        /// The file.
        path: PathBuf,
        /// The I/O error.
        source: std::io::Error,
    },
    /// A record could not be encoded.
    #[error("audit record could not be encoded: {0}")]
    Encode(String),
    /// Verification found a broken chain.
    #[error("audit chain broken at record {seq} in {path:?}")]
    ChainBroken {
        /// The file.
        path: PathBuf,
        /// The first bad sequence number (or the line number when unparsable).
        seq: u64,
    },
} // End of enum AuditError.

impl AuditError {
    /// Wraps a JSON encoding error.
    #[must_use]
    pub fn encode(error: serde_json::Error) -> Self {
        Self::Encode(error.to_string())
    } // End of fn encode.
} // End of impl AuditError.

impl ToMessage for AuditError {
    fn to_message(&self) -> Message {
        match self {
            Self::Io { path, .. } => {
                Message::new("records-audit-error-io").with_arg("path", path.display().to_string())
            }
            Self::Encode(_) => Message::new("records-audit-error-encode"),
            Self::ChainBroken { path, seq } => Message::new("records-audit-error-chain-broken")
                .with_arg("path", path.display().to_string())
                .with_arg("seq", *seq),
        } // End of match self.
    } // End of fn to_message.
} // End of impl ToMessage for AuditError.

#[cfg(test)]
mod tests {
    use super::*;

    fn event() -> AuditEvent {
        AuditEvent {
            action: AuditAction::Quarantine,
            outcome: AuditOutcome::Done,
            plan_hash: None,
            item: None,
            rule: None,
            path: PathBuf::from(r"D:\x"),
            file_key: None,
            bytes: 1,
            command: None,
            code: None,
        }
    }

    #[test]
    fn memory_sink_chains_records() {
        let mut sink = MemoryAuditSink::default();
        let first: AuditReceipt = sink.append(event(), FileTime(1)).unwrap();
        let second: AuditReceipt = sink.append(event(), FileTime(2)).unwrap();
        let record: AuditRecord = serde_json::from_slice(&sink.lines()[1]).unwrap();

        assert_eq!(first.seq, 1);
        assert_eq!(second.seq, 2);
        assert_eq!(record.prev_hash, first.hash);
    } // End of fn memory_sink_chains_records.
} // End of mod tests.
