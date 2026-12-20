//! A session's state, rebuilt by replaying its journal.
//!
//! Each item is in exactly one state; the record that moves it out of a state must match it,
//! otherwise the journal is refused as corrupt (a record out of order is never guessed around).

use std::collections::BTreeMap;
use std::path::PathBuf;

use super::content::{FileDigest, ItemDigest};
use super::entry::QuarantineEntry;
use super::error::QuarantineError;
use super::io::QuarantineIo;
use super::journal::{
    IntentItem, IntentRecord, JournalContents, JournalRecord, JournalWriter, RestoreMode,
    read_journal,
};
use super::layout::Session;
use crate::cleaning::ItemId;

/// An item's manifest line plus its per-file digests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prepared {
    /// The manifest line.
    pub entry: QuarantineEntry,
    /// A folder's entries (empty for a file).
    pub files: Vec<FileDigest>,
} // End of struct Prepared.

impl Prepared {
    /// The content the manifest recorded.
    #[must_use]
    pub fn digest(&self) -> ItemDigest {
        ItemDigest {
            sha256: self.entry.content_sha256.clone(),
            files: self.files.clone(),
        }
    } // End of fn digest.

    /// Bytes the item holds in the store: a file's allocated size (its logical size when
    /// unknown), or the logical sizes of a folder's files.
    #[must_use]
    pub fn stored_bytes(&self) -> u64 {
        let identity = &self.entry.metadata.identity;
        let is_folder = identity.attributes.is_directory();

        if is_folder {
            self.files
                .iter()
                .fold(0_u64, |total, file| total.saturating_add(file.size))
        } else {
            identity.allocated_size.unwrap_or(identity.logical_size)
        } // End of if is_folder.
    } // End of fn stored_bytes.
} // End of impl Prepared.

/// Where one item is, as the journal says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ItemState {
    /// At its original path (never moved, or a move that did not happen).
    Original,
    /// Pending: `moving` written, `moved` not yet.
    Moving(Box<Prepared>),
    /// In the store.
    Stored(Box<Prepared>),
    /// Pending: `restoring` written, `restored` not yet.
    Restoring {
        /// The manifest line.
        prepared: Box<Prepared>,
        /// Where it goes.
        target: PathBuf,
        /// Rename back or copy.
        mode: RestoreMode,
    },
    /// Pending: in a confirmed purge, `purged` not yet.
    Purging(Box<Prepared>),
    /// Renamed back out of the store.
    Restored {
        /// Where it went.
        target: PathBuf,
    },
    /// Deleted permanently.
    Purged,
} // End of enum ItemState.

impl ItemState {
    /// True while a step is half done.
    #[must_use]
    pub fn is_pending(&self) -> bool {
        matches!(
            self,
            Self::Moving(_) | Self::Restoring { .. } | Self::Purging(_)
        )
    } // End of fn is_pending.

    /// The manifest line while the item is in the store, else `None`.
    #[must_use]
    pub fn stored(&self) -> Option<&Prepared> {
        match self {
            Self::Stored(prepared) => Some(prepared),
            Self::Original
            | Self::Moving(_)
            | Self::Restoring { .. }
            | Self::Purging(_)
            | Self::Restored { .. }
            | Self::Purged => None,
        } // End of match self.
    } // End of fn stored.
} // End of impl ItemState.

/// The session as a whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionPhase {
    /// Items may still be moved in.
    Open,
    /// Every item was handled.
    Committed,
    /// Rolled back.
    RolledBack,
} // End of enum SessionPhase.

/// A session rebuilt from its journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionState {
    /// The session.
    pub session: Session,
    /// The `intent` record.
    pub intent: IntentRecord,
    /// Every intent item's state.
    pub items: BTreeMap<ItemId, ItemState>,
    /// The session phase.
    pub phase: SessionPhase,
    /// The journal as read (for dropping a torn tail before appending).
    contents_len: u64,
    torn_tail: bool,
} // End of struct SessionState.

impl SessionState {
    /// Reads and replays the journal of `session`.
    ///
    /// # Errors
    ///
    /// [`QuarantineError::UnknownSession`] when there is no journal,
    /// [`QuarantineError::CorruptJournal`] for a damaged or out-of-order record, and
    /// [`QuarantineError::Journal`] for read failures.
    pub fn load(io: &QuarantineIo<'_>, session: &Session) -> Result<Self, QuarantineError> {
        let path: PathBuf = session.journal_path();
        let contents: JournalContents = read_journal(io.journal, &path)?
            .ok_or_else(|| QuarantineError::UnknownSession(session.id().clone()))?;

        replay(session, &path, contents)
    } // End of fn load.

    /// The state of a session this process just began (its `intent` is durable).
    pub(crate) fn begun(session: Session, intent: IntentRecord) -> Self {
        let items: BTreeMap<ItemId, ItemState> = intent
            .items
            .iter()
            .map(|line| (line.item, ItemState::Original))
            .collect();

        Self {
            session,
            intent,
            items,
            phase: SessionPhase::Open,
            contents_len: 0,
            torn_tail: false,
        }
    } // End of fn begun.

    /// True when the session is open or any item has a half-done step.
    #[must_use]
    pub fn is_unfinished(&self) -> bool {
        let is_open = self.phase == SessionPhase::Open;
        let has_pending = self.items.values().any(ItemState::is_pending);

        is_open || has_pending
    } // End of fn is_unfinished.

    /// The state of `item`.
    ///
    /// # Errors
    ///
    /// [`QuarantineError::NotInSession`] when the item is not in the intent.
    pub fn item(&self, item: ItemId) -> Result<&ItemState, QuarantineError> {
        self.items
            .get(&item)
            .ok_or_else(|| QuarantineError::NotInSession {
                session: self.session.id().clone(),
                item,
            })
    } // End of fn item.

    /// The manifest line of an item that is in the store now.
    ///
    /// # Errors
    ///
    /// [`QuarantineError::NotInSession`] or [`QuarantineError::NotQuarantined`].
    pub fn stored_item(&self, item: ItemId) -> Result<&Prepared, QuarantineError> {
        self.item(item)?
            .stored()
            .ok_or_else(|| QuarantineError::NotQuarantined {
                session: self.session.id().clone(),
                item,
            })
    } // End of fn stored_item.

    /// The intent line of `item`.
    #[must_use]
    pub fn intent_item(&self, item: ItemId) -> Option<&IntentItem> {
        self.intent.items.iter().find(|line| line.item == item)
    } // End of fn intent_item.

    /// A writer for this journal, after dropping a torn last line.
    pub(crate) fn writer<'a>(
        &self,
        io: QuarantineIo<'a>,
    ) -> Result<JournalWriter<'a>, QuarantineError> {
        let writer = JournalWriter::new(io, self.session.journal_path());
        let contents = JournalContents {
            records: Vec::new(),
            valid_len: self.contents_len,
            torn_tail: self.torn_tail,
        };

        writer.drop_torn_tail(&contents)?;
        Ok(writer)
    } // End of fn writer.

    /// Applies a record this process just wrote, keeping the state in step with the journal.
    pub(crate) fn record(&mut self, record: &JournalRecord) -> Result<(), QuarantineError> {
        let path: PathBuf = self.session.journal_path();

        apply(self, record).ok_or(QuarantineError::CorruptJournal { path, line: 0 })
    } // End of fn record.
} // End of impl SessionState.

/// Replays `contents` into a state.
fn replay(
    session: &Session,
    path: &std::path::Path,
    contents: JournalContents,
) -> Result<SessionState, QuarantineError> {
    let corrupt = |line: u64| QuarantineError::CorruptJournal {
        path: path.to_path_buf(),
        line,
    };
    let mut records = contents.records.into_iter();
    let Some((first_line, JournalRecord::Intent(intent))) = records.next() else {
        return Err(corrupt(1));
    }; // End of let-else intent.
    let is_this_session = intent.session == *session.id();

    if !is_this_session {
        return Err(corrupt(first_line));
    } // End of if not is_this_session.

    let mut state = SessionState::begun(session.clone(), intent);

    state.contents_len = contents.valid_len;
    state.torn_tail = contents.torn_tail;

    for (line, record) in records {
        apply(&mut state, &record).ok_or_else(|| corrupt(line))?;
    } // End of for record.

    Ok(state)
} // End of fn replay.

/// Applies one record; `None` when it does not fit the current state.
fn apply(state: &mut SessionState, record: &JournalRecord) -> Option<()> {
    match record {
        JournalRecord::Intent(_) => None,
        JournalRecord::Moving { entry, files } => apply_moving(state, entry, files),
        JournalRecord::Moved { entry } => transition(state, entry.item, |current| match current {
            ItemState::Moving(prepared) if prepared.entry == **entry => {
                Some(ItemState::Stored(prepared))
            }
            _ => None,
        }),
        JournalRecord::Committed { .. } => set_phase(state, SessionPhase::Committed),
        JournalRecord::RolledBack { .. } => set_phase(state, SessionPhase::RolledBack),
        JournalRecord::Restoring {
            item, target, mode, ..
        } => transition(state, *item, |current| match current {
            ItemState::Stored(prepared) => Some(ItemState::Restoring {
                prepared,
                target: target.clone(),
                mode: *mode,
            }),
            _ => None,
        }),
        JournalRecord::Restored { item, .. } => transition(state, *item, finish_restore),
        JournalRecord::Purging { items, .. } => {
            for item in items {
                transition(state, *item, |current| match current {
                    ItemState::Stored(prepared) => Some(ItemState::Purging(prepared)),
                    _ => None,
                })?;
            } // End of for item.

            Some(())
        }
        JournalRecord::Purged { item, .. } => transition(state, *item, |current| match current {
            ItemState::Purging(_) => Some(ItemState::Purged),
            _ => None,
        }),
        JournalRecord::Cancelled { item, .. } => transition(state, *item, cancel_pending),
    } // End of match record.
} // End of fn apply.

/// `moving`: only while the session is open, for an intent item still at its original path.
fn apply_moving(
    state: &mut SessionState,
    entry: &QuarantineEntry,
    files: &[FileDigest],
) -> Option<()> {
    let is_open = state.phase == SessionPhase::Open;
    let is_this_session = entry.session == *state.session.id();
    let is_own_slot = entry.stored_path == state.session.stored_path(entry.item);
    let is_planned_path = state
        .intent_item(entry.item)
        .is_some_and(|line| line.path == entry.original_path);

    // A manifest line pointing outside its own slot or away from the planned path is refused,
    // so restore and purge never act on a path the journal was edited to name.
    if !(is_open && is_this_session && is_own_slot && is_planned_path) {
        return None;
    } // End of if not a valid moving record.

    transition(state, entry.item, |current| match current {
        ItemState::Original => Some(ItemState::Moving(Box::new(Prepared {
            entry: entry.clone(),
            files: files.to_vec(),
        }))),
        _ => None,
    })
} // End of fn apply_moving.

/// `restored`: a rename leaves the store, a copy keeps the item stored.
fn finish_restore(current: ItemState) -> Option<ItemState> {
    match current {
        ItemState::Restoring {
            prepared,
            target,
            mode,
        } => match mode {
            RestoreMode::Original => Some(ItemState::Restored { target }),
            RestoreMode::Copy => Some(ItemState::Stored(prepared)),
        },
        _ => None,
    } // End of match current.
} // End of fn finish_restore.

/// `cancelled`: a pending step returns the item to where it was before the step.
fn cancel_pending(current: ItemState) -> Option<ItemState> {
    match current {
        ItemState::Moving(_) => Some(ItemState::Original),
        ItemState::Restoring { prepared, .. } | ItemState::Purging(prepared) => {
            Some(ItemState::Stored(prepared))
        }
        _ => None,
    } // End of match current.
} // End of fn cancel_pending.

/// Moves the session from `Open` to `phase`.
fn set_phase(state: &mut SessionState, phase: SessionPhase) -> Option<()> {
    let is_open = state.phase == SessionPhase::Open;

    is_open.then(|| state.phase = phase)
} // End of fn set_phase.

/// Replaces `item`'s state through `step`; `None` for an unknown item or a refused step.
fn transition(
    state: &mut SessionState,
    item: ItemId,
    step: impl FnOnce(ItemState) -> Option<ItemState>,
) -> Option<()> {
    let slot: &mut ItemState = state.items.get_mut(&item)?;
    let current: ItemState = std::mem::replace(slot, ItemState::Original);
    let next: ItemState = step(current)?;

    *slot = next;
    Some(())
} // End of fn transition.
