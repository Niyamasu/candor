//! The write-ahead journal of one quarantine session; it is also the session's manifest
//! (`manifest.jsonl`).
//!
//! Every record is one JSON line, written, flushed and synced before the step it announces
//! (or after the step it confirms) runs. Record order: `intent` (the confirmed items for this
//! volume), then per item `moving` (with the full manifest line and per-file digests), the
//! rename, `moved`; then `committed`. Later operations add `restoring` / `restored`,
//! `purging` / `purged`, `cancelled` (a pending step that did not happen) and `rolled-back`.
//!
//! A reader accepts a torn last line (a write cut by a crash: it is dropped and truncated
//! before the next append) and refuses damage anywhere else.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use candor_os::{FileKey, FileTime};
use serde::{Deserialize, Serialize};

use super::content::FileDigest;
use super::entry::{QuarantineEntry, SessionId};
use super::error::QuarantineError;
use super::io::QuarantineIo;
use super::purge::PurgeHash;
use crate::cleaning::{ItemId, ItemKind, PlanHash, PlanId, RuleRef};

/// The journal file name inside a session folder.
pub const JOURNAL_FILE_NAME: &str = "manifest.jsonl";

/// Where a restore puts the item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RestoreMode {
    /// Rename back to the original path; the item leaves the store.
    Original,
    /// Copy to a new path; the item stays in the store.
    Copy,
} // End of enum RestoreMode.

/// One item the session may move (a confirmed Quarantine item on this volume).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntentItem {
    /// The plan item.
    pub item: ItemId,
    /// The path as planned.
    #[serde(with = "crate::cleaning::wide_path")]
    pub path: PathBuf,
    /// The file key as planned.
    pub file_key: FileKey,
    /// File or folder.
    pub kind: ItemKind,
    /// Hard links as planned.
    pub link_count: u32,
    /// The rule behind it.
    pub rule: RuleRef,
} // End of struct IntentItem.

/// The first record of a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntentRecord {
    /// The session.
    pub session: SessionId,
    /// The confirmed plan's id.
    pub plan_id: PlanId,
    /// The confirmed plan's hash.
    pub plan_hash: PlanHash,
    /// The store's volume root.
    #[serde(with = "crate::cleaning::wide_path")]
    pub volume_root: PathBuf,
    /// When the session began.
    pub at: FileTime,
    /// Every item the session may move.
    pub items: Vec<IntentItem>,
} // End of struct IntentRecord.

/// One journal line: `{"<kind>": {...}}` (externally tagged, because file keys are 128-bit
/// numbers, which serde's buffered internal tagging cannot read back).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum JournalRecord {
    /// The session's plan for this volume.
    Intent(IntentRecord),
    /// An item is about to be renamed into the store; holds its full manifest line.
    Moving {
        /// The manifest line (metadata captured before the move).
        entry: Box<QuarantineEntry>,
        /// Per-file digests (a folder's files; empty for a file).
        files: Vec<FileDigest>,
    },
    /// The rename into the store is done.
    Moved {
        /// The manifest line.
        entry: Box<QuarantineEntry>,
    },
    /// Every item of the session was handled.
    Committed {
        /// When.
        at: FileTime,
    },
    /// An item is about to be restored.
    Restoring {
        /// The item.
        item: ItemId,
        /// Where it goes.
        #[serde(with = "crate::cleaning::wide_path")]
        target: PathBuf,
        /// Rename back or copy.
        mode: RestoreMode,
        /// When.
        at: FileTime,
    },
    /// The restore is done (the item is at `target`).
    Restored {
        /// The item.
        item: ItemId,
        /// Where it went.
        #[serde(with = "crate::cleaning::wide_path")]
        target: PathBuf,
        /// Rename back or copy.
        mode: RestoreMode,
        /// True when the re-hash matched the manifest.
        verified: bool,
        /// When.
        at: FileTime,
    },
    /// Items are about to be deleted permanently (a confirmed purge).
    Purging {
        /// The confirmed purge plan's hash.
        purge_hash: PurgeHash,
        /// The items.
        items: Vec<ItemId>,
        /// When.
        at: FileTime,
    },
    /// One item was deleted permanently.
    Purged {
        /// The item.
        item: ItemId,
        /// When.
        at: FileTime,
    },
    /// The item's pending step did not happen (or was undone); it is back where it was.
    Cancelled {
        /// The item.
        item: ItemId,
        /// When.
        at: FileTime,
    },
    /// The session was rolled back: every moved item was put back where possible.
    RolledBack {
        /// When.
        at: FileTime,
    },
} // End of enum JournalRecord.

/// A point the observer is told about.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum Checkpoint<'r> {
    /// A record is durable.
    Recorded(&'r JournalRecord),
    /// A side effect on an item finished (rename, copy or delete), before its record.
    Acted(ItemId),
} // End of enum Checkpoint.

/// Watches journal progress; tests stop the process at a chosen checkpoint.
pub trait JournalObserver: Send + Sync {
    /// Called after every durable record and every side effect.
    fn checkpoint(&self, point: Checkpoint<'_>);
} // End of trait JournalObserver.

/// An observer that does nothing (production).
#[derive(Debug, Clone, Copy, Default)]
pub struct NoObserver;

impl JournalObserver for NoObserver {
    fn checkpoint(&self, _point: Checkpoint<'_>) {}
} // End of impl JournalObserver for NoObserver.

/// Durable storage of journal files.
pub trait JournalStore: Send + Sync {
    /// Appends `line` (one record plus `\n`) and makes it durable before returning.
    ///
    /// # Errors
    ///
    /// The I/O error.
    fn append(&self, path: &Path, line: &[u8]) -> io::Result<()>;

    /// The whole file, or `None` when it does not exist.
    ///
    /// # Errors
    ///
    /// The I/O error.
    fn read(&self, path: &Path) -> io::Result<Option<Vec<u8>>>;

    /// Cuts the file to `len` bytes (drops a torn last line) and makes that durable.
    ///
    /// # Errors
    ///
    /// The I/O error.
    fn truncate(&self, path: &Path, len: u64) -> io::Result<()>;
} // End of trait JournalStore.

/// Journal files on disk: append, flush and `sync_all` per record.
#[derive(Debug, Clone, Copy, Default)]
pub struct FsJournal;

impl JournalStore for FsJournal {
    fn append(&self, path: &Path, line: &[u8]) -> io::Result<()> {
        let mut file: fs::File = OpenOptions::new().create(true).append(true).open(path)?;

        file.write_all(line)?;
        file.flush()?;
        file.sync_all()
    } // End of fn append.

    fn read(&self, path: &Path) -> io::Result<Option<Vec<u8>>> {
        match fs::read(path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        } // End of match read.
    } // End of fn read.

    fn truncate(&self, path: &Path, len: u64) -> io::Result<()> {
        let file: fs::File = OpenOptions::new().write(true).open(path)?;

        file.set_len(len)?;
        file.sync_all()
    } // End of fn truncate.
} // End of impl JournalStore for FsJournal.

/// Journal files in memory (tests with the in-memory file system).
#[derive(Debug, Default)]
pub struct MemoryJournal {
    files: Mutex<BTreeMap<PathBuf, Vec<u8>>>,
} // End of struct MemoryJournal.

impl MemoryJournal {
    /// Locks the map, keeping the data after a panic elsewhere (plain bytes stay meaningful).
    fn files(&self) -> MutexGuard<'_, BTreeMap<PathBuf, Vec<u8>>> {
        self.files.lock().unwrap_or_else(PoisonError::into_inner)
    } // End of fn files.

    /// The bytes of `path`, when it exists.
    #[must_use]
    pub fn contents(&self, path: &Path) -> Option<Vec<u8>> {
        self.files().get(path).cloned()
    } // End of fn contents.

    /// Replaces the bytes of `path` (tests write torn or damaged journals with it).
    pub fn set_contents(&self, path: &Path, bytes: Vec<u8>) {
        self.files().insert(path.to_path_buf(), bytes);
    } // End of fn set_contents.
} // End of impl MemoryJournal.

impl JournalStore for MemoryJournal {
    fn append(&self, path: &Path, line: &[u8]) -> io::Result<()> {
        self.files()
            .entry(path.to_path_buf())
            .or_default()
            .extend_from_slice(line);
        Ok(())
    } // End of fn append.

    fn read(&self, path: &Path) -> io::Result<Option<Vec<u8>>> {
        Ok(self.contents(path))
    } // End of fn read.

    fn truncate(&self, path: &Path, len: u64) -> io::Result<()> {
        let new_len: usize = usize::try_from(len).map_err(io::Error::other)?;
        let mut files = self.files();
        let bytes: &mut Vec<u8> = files
            .get_mut(path)
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;

        bytes.truncate(new_len);
        Ok(())
    } // End of fn truncate.
} // End of impl JournalStore for MemoryJournal.

/// A journal as read: its records with their 1-based line numbers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalContents {
    /// The records in order, each with its line number.
    pub records: Vec<(u64, JournalRecord)>,
    /// Bytes covered by complete records.
    pub valid_len: u64,
    /// True when an incomplete last line was dropped.
    pub torn_tail: bool,
} // End of struct JournalContents.

/// Parses journal bytes.
///
/// # Errors
///
/// [`QuarantineError::CorruptJournal`] for a damaged line that is not the torn last one.
pub fn parse_journal(path: &Path, bytes: &[u8]) -> Result<JournalContents, QuarantineError> {
    let mut contents = JournalContents {
        records: Vec::new(),
        valid_len: 0,
        torn_tail: false,
    };
    let mut rest: &[u8] = bytes;
    let mut line_number: u64 = 0;

    while let Some(newline) = rest.iter().position(|byte| *byte == b'\n') {
        let (line, after) = rest.split_at(newline);

        line_number = line_number.saturating_add(1);
        contents
            .records
            .push((line_number, parse_line(path, line, line_number)?));
        contents.valid_len = contents.valid_len.saturating_add(line_len(line));
        rest = after.get(1..).unwrap_or_default();
    } // End of while let newline.

    contents.torn_tail = !rest.is_empty();
    Ok(contents)
} // End of fn parse_journal.

/// The length of a line plus its `\n`.
fn line_len(line: &[u8]) -> u64 {
    let len: u64 = u64::try_from(line.len()).unwrap_or(u64::MAX);

    len.saturating_add(1)
} // End of fn line_len.

/// Parses one complete line.
fn parse_line(path: &Path, line: &[u8], number: u64) -> Result<JournalRecord, QuarantineError> {
    serde_json::from_slice(line).map_err(|_parse_error| QuarantineError::CorruptJournal {
        path: path.to_path_buf(),
        line: number,
    })
} // End of fn parse_line.

/// Reads and parses the journal at `path`; `None` when it does not exist.
///
/// # Errors
///
/// [`QuarantineError::Journal`] or [`QuarantineError::CorruptJournal`].
pub fn read_journal(
    store: &dyn JournalStore,
    path: &Path,
) -> Result<Option<JournalContents>, QuarantineError> {
    let bytes: Option<Vec<u8>> = store
        .read(path)
        .map_err(|source| QuarantineError::journal(path, source))?;

    bytes.map(|found| parse_journal(path, &found)).transpose()
} // End of fn read_journal.

/// Appends records to one session's journal.
#[derive(Debug, Clone)]
pub(crate) struct JournalWriter<'a> {
    io: QuarantineIo<'a>,
    path: PathBuf,
} // End of struct JournalWriter.

impl<'a> JournalWriter<'a> {
    /// A writer for `path`.
    pub(crate) fn new(io: QuarantineIo<'a>, path: PathBuf) -> Self {
        Self { io, path }
    } // End of fn new.

    /// Drops a torn last line so the next record starts on a line of its own.
    pub(crate) fn drop_torn_tail(&self, contents: &JournalContents) -> Result<(), QuarantineError> {
        let is_torn = contents.torn_tail;

        if is_torn {
            self.io
                .journal
                .truncate(&self.path, contents.valid_len)
                .map_err(|source| QuarantineError::journal(&self.path, source))?;
        } // End of if is_torn.

        Ok(())
    } // End of fn drop_torn_tail.

    /// Writes `record` durably, then tells the observer.
    pub(crate) fn append(&self, record: &JournalRecord) -> Result<(), QuarantineError> {
        let mut line: Vec<u8> =
            serde_json::to_vec(record).map_err(|source| QuarantineError::Encode {
                path: self.path.clone(),
                source,
            })?;

        line.push(b'\n');
        self.io
            .journal
            .append(&self.path, &line)
            .map_err(|source| QuarantineError::journal(&self.path, source))?;
        self.io.observer.checkpoint(Checkpoint::Recorded(record));
        Ok(())
    } // End of fn append.

    /// Tells the observer a side effect on `item` finished.
    pub(crate) fn acted(&self, item: ItemId) {
        self.io.observer.checkpoint(Checkpoint::Acted(item));
    } // End of fn acted.

    /// The current time from the injected clock.
    pub(crate) fn now(&self) -> FileTime {
        self.io.clock.now()
    } // End of fn now.
} // End of impl JournalWriter.

#[cfg(test)]
mod tests {
    use super::*;

    fn committed(at: u64) -> Vec<u8> {
        let record = JournalRecord::Committed { at: FileTime(at) };
        let mut line: Vec<u8> = serde_json::to_vec(&record).unwrap();

        line.push(b'\n');
        line
    }

    #[test]
    fn reads_complete_lines_in_order() {
        let mut bytes: Vec<u8> = committed(1);

        bytes.extend(committed(2));

        let contents = parse_journal(Path::new("j"), &bytes).unwrap();

        assert_eq!(contents.records.len(), 2);
        assert_eq!(contents.records[1].0, 2);
        assert_eq!(contents.valid_len, bytes.len() as u64);
        assert!(!contents.torn_tail);
    }

    #[test]
    fn tolerates_a_torn_last_line() {
        let mut bytes: Vec<u8> = committed(1);
        let whole_len = bytes.len() as u64;

        bytes.extend_from_slice(br#"{"commi"#);

        let contents = parse_journal(Path::new("j"), &bytes).unwrap();

        assert_eq!(contents.records.len(), 1);
        assert_eq!(contents.valid_len, whole_len);
        assert!(contents.torn_tail);
    }

    #[test]
    fn a_complete_record_without_newline_is_still_torn() {
        let mut bytes: Vec<u8> = committed(1);

        bytes.pop();

        let contents = parse_journal(Path::new("j"), &bytes).unwrap();

        assert!(contents.records.is_empty());
        assert!(contents.torn_tail);
    }

    #[test]
    fn refuses_damage_before_the_last_line() {
        let mut bytes: Vec<u8> = b"{not json}\n".to_vec();

        bytes.extend(committed(2));

        let refused = parse_journal(Path::new("j"), &bytes);

        assert!(matches!(
            refused,
            Err(QuarantineError::CorruptJournal { line: 1, .. })
        ));
    }

    #[test]
    fn refuses_an_empty_line_in_the_middle() {
        let mut bytes: Vec<u8> = committed(1);

        bytes.push(b'\n');
        bytes.extend(committed(2));

        let refused = parse_journal(Path::new("j"), &bytes);

        assert!(matches!(
            refused,
            Err(QuarantineError::CorruptJournal { line: 2, .. })
        ));
    }

    #[test]
    fn memory_journal_truncates_a_torn_tail() {
        let journal = MemoryJournal::default();
        let path = Path::new("m");

        journal.append(path, &committed(1)).unwrap();
        journal.append(path, b"{\"comm").unwrap();

        let contents = read_journal(&journal, path).unwrap().unwrap();

        journal.truncate(path, contents.valid_len).unwrap();
        assert_eq!(journal.contents(path).unwrap(), committed(1));
    }
}
