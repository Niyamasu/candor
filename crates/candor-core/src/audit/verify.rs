//! `candor audit verify`: recomputes the chain over every monthly file, oldest first.
//!
//! Each complete line must parse as a record whose `seq` is one more than the previous
//! record's and whose `prev_hash` is the SHA-256 of the previous line's exact bytes; the very
//! first record has `seq` 1 and an all-zero `prev_hash`. An edited record breaks the next
//! record's hash, a deleted one leaves a sequence gap, an inserted or reordered one breaks the
//! sequence, and a last line without a line break is a torn write. An edit of the newest
//! record is found only against a head kept elsewhere (history, reports):
//! [`verify_dir_against`].

use std::path::{Path, PathBuf};

use candor_os::{Message, ToMessage};
use serde::{Deserialize, Serialize};

use super::file_sink::{audit_file_names, complete_lines};
use super::{AuditError, AuditHash, AuditReceipt, AuditRecord};

/// What kind of break a line shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[non_exhaustive]
pub enum AuditProblemKind {
    /// The line is not a valid record.
    Unparsable,
    /// The sequence number is not the expected one (a record was deleted, inserted or moved).
    SequenceBreak {
        /// The expected sequence number.
        expected: u64,
        /// The one found.
        found: u64,
    },
    /// `prev_hash` does not match the previous line (the previous record was edited).
    HashMismatch {
        /// The sequence number of the record whose `prev_hash` is wrong.
        seq: u64,
    },
    /// The last line has no line break (a write was cut short).
    TornLastLine,
    /// The newest record is not the head kept elsewhere (the end of the log was edited or
    /// removed).
    HeadMismatch,
} // End of enum AuditProblemKind.

/// One break found by verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditProblem {
    /// The file.
    pub path: PathBuf,
    /// The 1-based line number in that file (0 for a whole-log problem).
    pub line: u64,
    /// What is wrong.
    pub kind: AuditProblemKind,
} // End of struct AuditProblem.

impl ToMessage for AuditProblem {
    fn to_message(&self) -> Message {
        let path: String = self.path.display().to_string();
        let message: Message = match self.kind {
            AuditProblemKind::Unparsable => Message::new("records-audit-problem-unparsable"),
            AuditProblemKind::SequenceBreak { expected, found } => {
                Message::new("records-audit-problem-sequence")
                    .with_arg("expected", expected)
                    .with_arg("found", found)
            }
            AuditProblemKind::HashMismatch { seq } => {
                Message::new("records-audit-problem-hash").with_arg("seq", seq)
            }
            AuditProblemKind::TornLastLine => Message::new("records-audit-problem-torn"),
            AuditProblemKind::HeadMismatch => Message::new("records-audit-problem-head"),
        }; // End of match kind.

        message.with_arg("path", path).with_arg("line", self.line)
    } // End of fn to_message.
} // End of impl ToMessage for AuditProblem.

/// The result of verifying an audit folder.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditVerifyReport {
    /// The files checked, oldest first.
    pub files: Vec<PathBuf>,
    /// Complete lines checked.
    pub records: u64,
    /// The newest record's receipt.
    pub head: Option<AuditReceipt>,
    /// Every break found, in log order.
    pub problems: Vec<AuditProblem>,
    /// The receipt of every complete line, in log order (to find a head kept elsewhere).
    #[serde(default, skip_serializing)]
    pub receipts: Vec<AuditReceipt>,
} // End of struct AuditVerifyReport.

impl AuditVerifyReport {
    /// True when no break was found.
    #[must_use]
    pub fn is_intact(&self) -> bool {
        self.problems.is_empty()
    } // End of fn is_intact.

    /// How many records follow the record whose hash is `hash`; `None` when no record has it.
    #[must_use]
    pub fn records_after(&self, hash: &AuditHash) -> Option<u64> {
        let position: usize = self
            .receipts
            .iter()
            .rposition(|receipt| receipt.hash == *hash)?;
        let after: usize = self
            .receipts
            .len()
            .saturating_sub(position.saturating_add(1));

        Some(u64::try_from(after).unwrap_or(u64::MAX))
    } // End of fn records_after.

    /// The summary message (`records-audit-verify-ok` or `-broken`).
    #[must_use]
    pub fn summary_message(&self) -> Message {
        let records: u64 = self.records;
        let problems: u64 = u64::try_from(self.problems.len()).unwrap_or(u64::MAX);

        if self.is_intact() {
            Message::new("records-audit-verify-ok").with_arg("records", records)
        } else {
            Message::new("records-audit-verify-broken")
                .with_arg("records", records)
                .with_arg("problems", problems)
        } // End of if is_intact.
    } // End of fn summary_message.
} // End of impl AuditVerifyReport.

/// The chain state carried from line to line and file to file.
#[derive(Debug, Clone, Copy)]
struct ChainCursor {
    expected_seq: u64,
    prev_hash: AuditHash,
} // End of struct ChainCursor.

/// Verifies every audit file in `dir` (a missing folder is an empty, intact log).
///
/// # Errors
///
/// [`AuditError::Io`] when the folder or a file cannot be read.
pub fn verify_dir(dir: &Path) -> Result<AuditVerifyReport, AuditError> {
    let is_missing = !dir.exists();

    if is_missing {
        return Ok(AuditVerifyReport::default());
    } // End of if is_missing.

    let mut report = AuditVerifyReport::default();
    let mut cursor = ChainCursor {
        expected_seq: 1,
        prev_hash: AuditHash::default(),
    };

    for name in audit_file_names(dir)? {
        let path: PathBuf = dir.join(name);

        cursor = verify_file(&path, cursor, &mut report)?;
        report.files.push(path);
    } // End of for name.

    Ok(report)
} // End of fn verify_dir.

/// Verifies `dir` and also compares its newest record with `known_head` (kept by history and
/// reports), which finds an edited or removed end of the log.
///
/// # Errors
///
/// [`AuditError::Io`] when the folder or a file cannot be read.
pub fn verify_dir_against(
    dir: &Path,
    known_head: Option<AuditReceipt>,
) -> Result<AuditVerifyReport, AuditError> {
    let mut report: AuditVerifyReport = verify_dir(dir)?;
    let is_same_head = report.head == known_head;

    if !is_same_head {
        let path: PathBuf = report
            .files
            .last()
            .cloned()
            .unwrap_or_else(|| dir.to_path_buf());

        report.problems.push(AuditProblem {
            path,
            line: 0,
            kind: AuditProblemKind::HeadMismatch,
        });
    } // End of if not is_same_head.

    Ok(report)
} // End of fn verify_dir_against.

/// Checks one file's lines, continuing the chain from `cursor`.
fn verify_file(
    path: &Path,
    mut cursor: ChainCursor,
    report: &mut AuditVerifyReport,
) -> Result<ChainCursor, AuditError> {
    let bytes: Vec<u8> = std::fs::read(path).map_err(|source| AuditError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let lines: Vec<&[u8]> = complete_lines(&bytes);
    let has_torn_tail = bytes.last().is_some_and(|byte| *byte != b'\n');

    for (index, line) in lines.iter().enumerate() {
        let number: u64 = u64::try_from(index).unwrap_or(u64::MAX).saturating_add(1);

        cursor = check_line(path, number, line, cursor, report);
    } // End of for line.

    if has_torn_tail {
        let number: u64 = u64::try_from(lines.len())
            .unwrap_or(u64::MAX)
            .saturating_add(1);

        report.problems.push(AuditProblem {
            path: path.to_path_buf(),
            line: number,
            kind: AuditProblemKind::TornLastLine,
        });
    } // End of if has_torn_tail.

    Ok(cursor)
} // End of fn verify_file.

/// Checks one line and returns the cursor for the next (resynchronised on the line found, so
/// one break is reported once).
fn check_line(
    path: &Path,
    number: u64,
    line: &[u8],
    cursor: ChainCursor,
    report: &mut AuditVerifyReport,
) -> ChainCursor {
    let hash: AuditHash = AuditHash::of_line(line);
    let parsed: Option<AuditRecord> = serde_json::from_slice(line).ok();
    let kind: Option<AuditProblemKind> = match &parsed {
        Some(record) => record_problem(record, cursor),
        None => Some(AuditProblemKind::Unparsable),
    }; // End of match parsed.
    let found_seq: u64 = parsed
        .as_ref()
        .map_or(cursor.expected_seq, |record| record.seq);

    if let Some(kind) = kind {
        report.problems.push(AuditProblem {
            path: path.to_path_buf(),
            line: number,
            kind,
        });
    } // End of if let kind.

    let receipt = AuditReceipt {
        seq: found_seq,
        hash,
    };

    report.records = report.records.saturating_add(1);
    report.receipts.push(receipt);
    report.head = Some(receipt);

    ChainCursor {
        expected_seq: found_seq.saturating_add(1),
        prev_hash: hash,
    }
} // End of fn check_line.

/// The break a parsed record shows against the cursor, if any (sequence first).
fn record_problem(record: &AuditRecord, cursor: ChainCursor) -> Option<AuditProblemKind> {
    let is_in_sequence = record.seq == cursor.expected_seq;
    let is_chained = record.prev_hash == cursor.prev_hash;

    if !is_in_sequence {
        Some(AuditProblemKind::SequenceBreak {
            expected: cursor.expected_seq,
            found: record.seq,
        })
    } else if !is_chained {
        Some(AuditProblemKind::HashMismatch { seq: record.seq })
    } else {
        None
    } // End of if not is_in_sequence.
} // End of fn record_problem.
