//! Finishing or undoing a session a crash interrupted.
//!
//! At start, [`unfinished_sessions`] lists sessions that are still open or have a half-done
//! step. The user picks [`resume`] (finish: complete pending steps, move the items the run
//! never reached when the caller's checks still allow it, then commit) or [`roll_back`]
//! (undo: cancel pending steps and put every moved item back). For a half-done step the file
//! system decides: the code checks which copy exists. A rename that already happened is
//! completed, never reversed blindly; a copy that cannot be proven complete is left in place and
//! reported, never deleted.

use std::path::{Path, PathBuf};

use candor_os::{FileIdentityInfo, Message, ToMessage, VolumeSerial};

use super::content::matches_manifest;
use super::entry::SessionId;
use super::error::QuarantineError;
use super::io::QuarantineIo;
use super::journal::{IntentItem, JournalRecord, JournalWriter, RestoreMode};
use super::layout::{Session, list_sessions};
use super::purge::{delete_stored, mark_purged};
use super::restore::{cancel, finish_restore, restore_to_original};
use super::state::{ItemState, Prepared, SessionPhase, SessionState};
use super::store::{Mover, volume_serial};
use crate::cleaning::ItemId;

/// The caller's re-checks before resume moves an item the interrupted run never reached
/// (the executor's checks: in use, exclusions, protected paths, cloud state).
pub trait ResumeCheck: Send + Sync {
    /// True when `item`, whose identity was just read as `identity`, may still be moved.
    fn may_move(&self, item: &IntentItem, identity: &FileIdentityInfo) -> bool;
} // End of trait ResumeCheck.

/// What recovery did with one item.
#[derive(Debug)]
#[non_exhaustive]
pub enum RecoveryNote {
    /// The move into the store was finished.
    Moved(ItemId),
    /// The item stays at its original path.
    LeftInPlace(ItemId),
    /// The item was put back (restore finished or roll back).
    Restored(ItemId),
    /// The item stays in the store.
    KeptInStore(ItemId),
    /// The purge of the item was finished.
    Purged(ItemId),
    /// Neither the original nor the stored copy exists.
    Missing {
        /// The item.
        item: ItemId,
        /// Its original path.
        path: PathBuf,
    },
    /// An unfinished "restore as copy" left a file that does not match; it was not deleted.
    PartialCopyLeft {
        /// The item.
        item: ItemId,
        /// The copy.
        path: PathBuf,
    },
    /// A step failed; the journal says where the item is.
    Failed {
        /// The item.
        item: ItemId,
        /// Why.
        error: QuarantineError,
    },
} // End of enum RecoveryNote.

impl ToMessage for RecoveryNote {
    fn to_message(&self) -> Message {
        match self {
            Self::Moved(item) => item_message("quarantine-recovery-moved", *item),
            Self::LeftInPlace(item) => item_message("quarantine-recovery-left-in-place", *item),
            Self::Restored(item) => item_message("quarantine-recovery-restored", *item),
            Self::KeptInStore(item) => item_message("quarantine-recovery-kept-in-store", *item),
            Self::Purged(item) => item_message("quarantine-recovery-purged", *item),
            Self::Missing { item, path } => item_message("quarantine-recovery-missing", *item)
                .with_arg("path", path.display().to_string()),
            Self::PartialCopyLeft { item, path } => {
                item_message("quarantine-recovery-partial-copy", *item)
                    .with_arg("path", path.display().to_string())
            }
            Self::Failed { item, error } => item_message("quarantine-recovery-failed", *item)
                .with_arg("reason", error.to_message().id().to_owned()),
        } // End of match self.
    } // End of fn to_message.
} // End of impl ToMessage for RecoveryNote.

/// A message with an `item` argument.
fn item_message(id: &'static str, item: ItemId) -> Message {
    Message::new(id).with_arg("item", u64::from(item.0))
} // End of fn item_message.

/// What [`resume`] or [`roll_back`] did.
#[derive(Debug)]
pub struct RecoveryReport {
    /// The session.
    pub session: SessionId,
    /// One note per item acted on.
    pub notes: Vec<RecoveryNote>,
} // End of struct RecoveryReport.

/// Which way recovery goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    /// Finish the session.
    Resume,
    /// Undo the session.
    RollBack,
} // End of enum Direction.

/// Sessions of `volume_root` that are open or have a half-done step.
///
/// # Errors
///
/// Listing and journal errors (a corrupt journal is reported, never guessed around).
pub fn unfinished_sessions(
    io: &QuarantineIo<'_>,
    volume_root: &Path,
) -> Result<Vec<Session>, QuarantineError> {
    let mut unfinished: Vec<Session> = Vec::new();

    for session in list_sessions(io, volume_root)? {
        let state: SessionState = SessionState::load(io, &session)?;

        if state.is_unfinished() {
            unfinished.push(session);
        } // End of if is_unfinished.
    } // End of for session.

    Ok(unfinished)
} // End of fn unfinished_sessions.

/// Finishes `session`: completes pending steps, moves items the run never reached when
/// `check` allows (and their key is unchanged), then commits an open session.
///
/// # Errors
///
/// Journal errors; per-item failures are [`RecoveryNote::Failed`].
pub fn resume(
    io: &QuarantineIo<'_>,
    session: &Session,
    check: &dyn ResumeCheck,
) -> Result<RecoveryReport, QuarantineError> {
    let mut run: Recovery<'_, '_> = Recovery::start(io, session)?;

    run.settle_pending(Direction::Resume)?;

    let is_open = run.state.phase == SessionPhase::Open;

    if is_open {
        run.move_unreached(check)?;
        run.close(JournalRecord::Committed { at: io.clock.now() })?;
    } // End of if is_open.

    Ok(run.report())
} // End of fn resume.

/// Undoes `session`: cancels pending steps, puts every moved item of an open session back,
/// and marks it rolled back. For a committed session only pending steps are undone.
///
/// # Errors
///
/// Journal errors; per-item failures are [`RecoveryNote::Failed`].
pub fn roll_back(
    io: &QuarantineIo<'_>,
    session: &Session,
) -> Result<RecoveryReport, QuarantineError> {
    let mut run: Recovery<'_, '_> = Recovery::start(io, session)?;

    run.settle_pending(Direction::RollBack)?;

    let is_open = run.state.phase == SessionPhase::Open;

    if is_open {
        run.restore_stored()?;
        run.close(JournalRecord::RolledBack { at: io.clock.now() })?;
    } // End of if is_open.

    Ok(run.report())
} // End of fn roll_back.

/// One recovery run.
struct Recovery<'r, 'a> {
    io: &'r QuarantineIo<'a>,
    state: SessionState,
    writer: JournalWriter<'a>,
    volume: VolumeSerial,
    notes: Vec<RecoveryNote>,
} // End of struct Recovery.

impl<'r, 'a> Recovery<'r, 'a> {
    /// Loads the session and prepares its writer.
    fn start(io: &'r QuarantineIo<'a>, session: &Session) -> Result<Self, QuarantineError> {
        let state: SessionState = SessionState::load(io, session)?;
        let writer: JournalWriter<'a> = state.writer(*io)?;
        let volume: VolumeSerial = volume_serial(io, session.volume_root())?;

        Ok(Self {
            io,
            state,
            writer,
            volume,
            notes: Vec::new(),
        })
    } // End of fn start.

    /// The report.
    fn report(self) -> RecoveryReport {
        RecoveryReport {
            session: self.state.session.id().clone(),
            notes: self.notes,
        }
    } // End of fn report.

    /// Writes the session's closing record.
    fn close(&mut self, record: JournalRecord) -> Result<(), QuarantineError> {
        self.writer.append(&record)?;
        self.state.record(&record)
    } // End of fn close.

    /// Settles every item with a half-done step.
    fn settle_pending(&mut self, direction: Direction) -> Result<(), QuarantineError> {
        let pending: Vec<(ItemId, ItemState)> = self
            .state
            .items
            .iter()
            .filter(|(_, item_state)| item_state.is_pending())
            .map(|(item, item_state)| (*item, item_state.clone()))
            .collect();

        for (item, item_state) in pending {
            let settled: Result<RecoveryNote, QuarantineError> =
                self.settle_item(item, item_state, direction);

            self.keep_note(item, settled)?;
        } // End of for item.

        Ok(())
    } // End of fn settle_pending.

    /// Stores a per-item result; journal errors stop the run.
    fn keep_note(
        &mut self,
        item: ItemId,
        settled: Result<RecoveryNote, QuarantineError>,
    ) -> Result<(), QuarantineError> {
        let note: RecoveryNote = match settled {
            Ok(note) => note,
            Err(error) if is_journal_error(&error) => return Err(error),
            Err(error) => RecoveryNote::Failed { item, error },
        }; // End of match settled.

        self.notes.push(note);
        Ok(())
    } // End of fn keep_note.

    /// Settles one pending item.
    fn settle_item(
        &mut self,
        item: ItemId,
        item_state: ItemState,
        direction: Direction,
    ) -> Result<RecoveryNote, QuarantineError> {
        match item_state {
            ItemState::Moving(prepared) => self.settle_moving(&prepared, direction),
            ItemState::Restoring {
                prepared,
                target,
                mode,
            } => match mode {
                RestoreMode::Original => self.settle_restoring(&prepared, &target, direction),
                RestoreMode::Copy => self.settle_copy(&prepared, &target),
            },
            ItemState::Purging(prepared) => self.settle_purging(&prepared, direction),
            ItemState::Original
            | ItemState::Stored(_)
            | ItemState::Restored { .. }
            | ItemState::Purged => Ok(RecoveryNote::LeftInPlace(item)),
        } // End of match item_state.
    } // End of fn settle_item.

    /// `moving` without `moved`: which copy exists decides.
    fn settle_moving(
        &mut self,
        prepared: &Prepared,
        direction: Direction,
    ) -> Result<RecoveryNote, QuarantineError> {
        let entry = &prepared.entry;
        let item: ItemId = entry.item;
        let at_source = self.io.exists(&entry.original_path)?;
        let in_store = self.io.exists(&entry.stored_path)?;
        let only_in_store = in_store && !at_source;

        if only_in_store {
            return self.finish_or_undo_move(prepared, direction);
        } // End of if only_in_store.

        cancel(&self.writer, &mut self.state, item)?;

        let note: RecoveryNote = if at_source {
            RecoveryNote::LeftInPlace(item)
        } else {
            RecoveryNote::Missing {
                item,
                path: entry.original_path.clone(),
            }
        }; // End of if at_source.

        Ok(note)
    } // End of fn settle_moving.

    /// The rename into the store happened: record it, or rename back and cancel.
    fn finish_or_undo_move(
        &mut self,
        prepared: &Prepared,
        direction: Direction,
    ) -> Result<RecoveryNote, QuarantineError> {
        let entry = &prepared.entry;

        match direction {
            Direction::Resume => {
                let moved = JournalRecord::Moved {
                    entry: Box::new(entry.clone()),
                };

                self.writer.append(&moved)?;
                self.state.record(&moved)?;
                Ok(RecoveryNote::Moved(entry.item))
            }
            Direction::RollBack => {
                self.io
                    .files
                    .rename_same_volume(&entry.stored_path, &entry.original_path)?;
                self.writer.acted(entry.item);
                cancel(&self.writer, &mut self.state, entry.item)?;
                Ok(RecoveryNote::LeftInPlace(entry.item))
            }
        } // End of match direction.
    } // End of fn finish_or_undo_move.

    /// `restoring` (rename back) without `restored`.
    fn settle_restoring(
        &mut self,
        prepared: &Prepared,
        target: &Path,
        direction: Direction,
    ) -> Result<RecoveryNote, QuarantineError> {
        let item: ItemId = prepared.entry.item;
        let at_target = self.io.exists(target)?;
        let in_store = self.io.exists(&prepared.entry.stored_path)?;
        let was_renamed = at_target && !in_store;
        let should_redo = in_store && !at_target && direction == Direction::Resume;

        if was_renamed {
            finish_restore(
                self.io,
                &self.writer,
                &mut self.state,
                prepared,
                target,
                RestoreMode::Original,
            )?;
            return Ok(RecoveryNote::Restored(item));
        } // End of if was_renamed.

        cancel(&self.writer, &mut self.state, item)?;

        if should_redo {
            restore_to_original(self.io, &self.writer, &mut self.state, item)?;
            return Ok(RecoveryNote::Restored(item));
        } // End of if should_redo.

        Ok(self.store_note(prepared, in_store))
    } // End of fn settle_restoring.

    /// `restoring` as a copy without `restored`: keep a proven copy, never delete a doubtful
    /// one.
    fn settle_copy(
        &mut self,
        prepared: &Prepared,
        target: &Path,
    ) -> Result<RecoveryNote, QuarantineError> {
        let item: ItemId = prepared.entry.item;
        let is_complete = matches_manifest(self.io, target, &prepared.digest())?;

        if is_complete {
            finish_restore(
                self.io,
                &self.writer,
                &mut self.state,
                prepared,
                target,
                RestoreMode::Copy,
            )?;
            return Ok(RecoveryNote::KeptInStore(item));
        } // End of if is_complete.

        cancel(&self.writer, &mut self.state, item)?;

        let has_partial_copy = self.io.exists(target)?;
        let note: RecoveryNote = if has_partial_copy {
            RecoveryNote::PartialCopyLeft {
                item,
                path: target.to_path_buf(),
            }
        } else {
            RecoveryNote::KeptInStore(item)
        }; // End of if has_partial_copy.

        Ok(note)
    } // End of fn settle_copy.

    /// `purging` without `purged`: a confirmed purge is finished on resume, kept on roll back.
    fn settle_purging(
        &mut self,
        prepared: &Prepared,
        direction: Direction,
    ) -> Result<RecoveryNote, QuarantineError> {
        let item: ItemId = prepared.entry.item;
        let in_store = self.io.exists(&prepared.entry.stored_path)?;
        let should_delete = in_store && direction == Direction::Resume;
        let is_gone = !in_store;

        if should_delete {
            delete_stored(self.io, &prepared.entry.stored_path)?;
            self.writer.acted(item);
        } // End of if should_delete.

        if should_delete || is_gone {
            mark_purged(&self.writer, &mut self.state, item)?;
            return Ok(RecoveryNote::Purged(item));
        } // End of if purged.

        cancel(&self.writer, &mut self.state, item)?;
        Ok(RecoveryNote::KeptInStore(item))
    } // End of fn settle_purging.

    /// The note for an item whose pending step was cancelled back into the store.
    fn store_note(&self, prepared: &Prepared, in_store: bool) -> RecoveryNote {
        let item: ItemId = prepared.entry.item;

        if in_store {
            RecoveryNote::KeptInStore(item)
        } else {
            RecoveryNote::Missing {
                item,
                path: prepared.entry.original_path.clone(),
            }
        } // End of if in_store.
    } // End of fn store_note.

    /// Resume: moves the intent items still at their source when `check` allows.
    fn move_unreached(&mut self, check: &dyn ResumeCheck) -> Result<(), QuarantineError> {
        let unreached: Vec<IntentItem> = self
            .state
            .intent
            .items
            .iter()
            .filter(|line| self.state.items.get(&line.item) == Some(&ItemState::Original))
            .cloned()
            .collect();

        for line in unreached {
            let moved: Result<RecoveryNote, QuarantineError> = self.move_one(&line, check);

            self.keep_note(line.item, moved)?;
        } // End of for line.

        Ok(())
    } // End of fn move_unreached.

    /// Moves one unreached item, or leaves it.
    fn move_one(
        &mut self,
        line: &IntentItem,
        check: &dyn ResumeCheck,
    ) -> Result<RecoveryNote, QuarantineError> {
        let Some(identity) = self.io.probe(&line.path)? else {
            return Ok(RecoveryNote::Missing {
                item: line.item,
                path: line.path.clone(),
            });
        }; // End of let-else identity.
        let is_same_key = identity.key == line.file_key;
        let may_move = is_same_key && check.may_move(line, &identity);

        if !may_move {
            return Ok(RecoveryNote::LeftInPlace(line.item));
        } // End of if not may_move.

        let mover = Mover {
            io: *self.io,
            writer: &self.writer,
            volume: self.volume,
        };

        mover.move_item(&mut self.state, line.item, Some(&identity))?;
        Ok(RecoveryNote::Moved(line.item))
    } // End of fn move_one.

    /// Roll back: puts every stored item of the session back.
    fn restore_stored(&mut self) -> Result<(), QuarantineError> {
        let stored: Vec<ItemId> = self
            .state
            .items
            .iter()
            .filter(|(_, item_state)| item_state.stored().is_some())
            .map(|(item, _)| *item)
            .collect();

        for item in stored {
            let restored: Result<RecoveryNote, QuarantineError> =
                restore_to_original(self.io, &self.writer, &mut self.state, item)
                    .map(|_done| RecoveryNote::Restored(item));

            self.keep_note(item, restored)?;
        } // End of for item.

        Ok(())
    } // End of fn restore_stored.
} // End of impl Recovery.

/// True for errors after which the journal can no longer be trusted.
fn is_journal_error(error: &QuarantineError) -> bool {
    matches!(
        error,
        QuarantineError::Journal { .. }
            | QuarantineError::Encode { .. }
            | QuarantineError::CorruptJournal { .. }
    )
} // End of fn is_journal_error.
