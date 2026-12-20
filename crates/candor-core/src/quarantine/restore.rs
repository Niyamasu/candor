//! Restore (undo, H.1): put quarantined items back and prove they are the same.
//!
//! Steps per item: refuse when the original path is taken (offer "restore as copy"), write
//! `restoring`, rename back, write back times, attributes and DACL, re-hash and compare with
//! the manifest, write `restored`. An owner or SACL the user may not set becomes a
//! [`ElevatedOperation::RestoreSecurity`] request in the result: this module never elevates;
//! the caller shows the reason and decides.

use std::path::{Path, PathBuf};

use candor_os::{Message, MetadataApplied};

use super::content::{DigestKind, matches_manifest};
use super::error::QuarantineError;
use super::io::{QuarantineIo, check_placement, check_plain_absolute};
use super::journal::{JournalRecord, JournalWriter, RestoreMode};
use super::layout::Session;
use super::state::{Prepared, SessionState};
use crate::cleaning::ItemId;
use crate::elevation::protocol::ElevatedOperation;

/// One item put back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoredItem {
    /// The item.
    pub item: ItemId,
    /// Where it is now.
    pub target: PathBuf,
    /// Renamed back or copied.
    pub mode: RestoreMode,
    /// Which metadata was written back.
    pub applied: MetadataApplied,
    /// Owner or SACL writes that need privileges; empty when everything was restored.
    pub security_requests: Vec<ElevatedOperation>,
} // End of struct RestoredItem.

impl RestoredItem {
    /// The reason shown before any [`RestoredItem::security_requests`] is sent to the elevated
    /// helper; `None` when nothing needs administrator rights.
    #[must_use]
    pub fn security_reason(&self) -> Option<Message> {
        let needs_admin = !self.security_requests.is_empty();

        needs_admin.then(|| {
            Message::new("quarantine-restore-needs-admin")
                .with_arg("path", self.target.display().to_string())
        })
    } // End of fn security_reason.
} // End of impl RestoredItem.

/// What happened to one requested item.
#[derive(Debug)]
#[non_exhaustive]
pub enum RestoreOutcome {
    /// Restored and verified.
    Restored(RestoredItem),
    /// Not restored, or restored but [`QuarantineError::VerifyFailed`]; the error says which.
    Refused {
        /// The item.
        item: ItemId,
        /// Why.
        error: QuarantineError,
    },
} // End of enum RestoreOutcome.

/// The result of [`restore`].
#[derive(Debug, Default)]
pub struct RestoreReport {
    /// One outcome per requested item, in request order.
    pub outcomes: Vec<RestoreOutcome>,
} // End of struct RestoreReport.

/// Restores `items` of `session` to their original paths.
///
/// # Errors
///
/// [`QuarantineError::UnknownSession`], a journal error (reading, or writing a record, which
/// stops the run; every item done so far is recorded). Per-item refusals, such as
/// [`QuarantineError::OriginalTaken`], are outcomes, not errors.
pub fn restore(
    io: &QuarantineIo<'_>,
    session: &Session,
    items: &[ItemId],
) -> Result<RestoreReport, QuarantineError> {
    let mut state: SessionState = SessionState::load(io, session)?;
    let writer: JournalWriter<'_> = state.writer(*io)?;
    let mut report = RestoreReport::default();

    for item in items {
        let restored: Result<RestoredItem, QuarantineError> =
            restore_to_original(io, &writer, &mut state, *item);
        let outcome: RestoreOutcome = match restored {
            Ok(done) => RestoreOutcome::Restored(done),
            Err(error) if stops_the_run(&error) => return Err(error),
            Err(error) => RestoreOutcome::Refused { item: *item, error },
        }; // End of match restored.

        report.outcomes.push(outcome);
    } // End of for item.

    Ok(report)
} // End of fn restore.

/// Copies one stored file to the new path `target`; the item stays in the store.
///
/// # Errors
///
/// [`QuarantineError::TargetTaken`], [`QuarantineError::FolderCopyUnsupported`],
/// [`QuarantineError::NotQuarantined`], [`QuarantineError::VerifyFailed`] (the copy exists but
/// differs), [`QuarantineError::Os`] and journal errors.
pub fn restore_as_copy(
    io: &QuarantineIo<'_>,
    session: &Session,
    item: ItemId,
    target: &Path,
) -> Result<RestoredItem, QuarantineError> {
    let mut state: SessionState = SessionState::load(io, session)?;
    let writer: JournalWriter<'_> = state.writer(*io)?;
    let prepared: Prepared = state.stored_item(item)?.clone();

    check_copy_target(io, &prepared, target)?;
    begin_restore(&writer, &mut state, item, target, RestoreMode::Copy)?;

    let copied = io.files.copy_new(&prepared.entry.stored_path, target);

    if let Err(error) = copied {
        cancel(&writer, &mut state, item)?;
        return Err(QuarantineError::Os(error));
    } // End of if let error.

    writer.acted(item);
    finish_restore(
        io,
        &writer,
        &mut state,
        &prepared,
        target,
        RestoreMode::Copy,
    )
} // End of fn restore_as_copy.

/// True for errors that stop a multi-item run (the journal can no longer be trusted).
fn stops_the_run(error: &QuarantineError) -> bool {
    matches!(
        error,
        QuarantineError::Journal { .. }
            | QuarantineError::Encode { .. }
            | QuarantineError::CorruptJournal { .. }
            | QuarantineError::UnknownSession(_)
    )
} // End of fn stops_the_run.

/// Refuses a copy target that is taken, relative, or a folder item.
fn check_copy_target(
    io: &QuarantineIo<'_>,
    prepared: &Prepared,
    target: &Path,
) -> Result<(), QuarantineError> {
    let is_folder = prepared.entry.metadata.identity.attributes.is_directory()
        || prepared
            .files
            .iter()
            .any(|file| file.kind == DigestKind::Directory);

    check_plain_absolute(target)?;

    if is_folder {
        return Err(QuarantineError::FolderCopyUnsupported(
            prepared.entry.original_path.clone(),
        ));
    } // End of if is_folder.

    let is_taken = io.exists(target)?;

    if is_taken {
        return Err(QuarantineError::TargetTaken(target.to_path_buf()));
    } // End of if is_taken.

    Ok(())
} // End of fn check_copy_target.

/// Renames one stored item back to its original path (restore and roll back).
pub(crate) fn restore_to_original(
    io: &QuarantineIo<'_>,
    writer: &JournalWriter<'_>,
    state: &mut SessionState,
    item: ItemId,
) -> Result<RestoredItem, QuarantineError> {
    let prepared: Prepared = state.stored_item(item)?.clone();
    let original: PathBuf = prepared.entry.original_path.clone();

    check_plain_absolute(&original)?;

    let is_taken = io.exists(&original)?;

    if is_taken {
        return Err(QuarantineError::OriginalTaken(original));
    } // End of if is_taken.

    check_resolved_parent(io, state, &original)?;
    begin_restore(writer, state, item, &original, RestoreMode::Original)?;

    let renamed = io
        .files
        .rename_same_volume(&prepared.entry.stored_path, &original);

    if let Err(error) = renamed {
        cancel(writer, state, item)?;
        return Err(QuarantineError::Os(error));
    } // End of if let error.

    writer.acted(item);
    finish_restore(
        io,
        writer,
        state,
        &prepared,
        &original,
        RestoreMode::Original,
    )
} // End of fn restore_to_original.

/// Refuses a restore whose parent folder now resolves (through a junction or link) to a place
/// off the store's volume or inside the store, so a swapped parent cannot redirect the rename.
fn check_resolved_parent(
    io: &QuarantineIo<'_>,
    state: &SessionState,
    original: &Path,
) -> Result<(), QuarantineError> {
    let Some(parent) = original.parent() else {
        return Err(QuarantineError::UnsupportedPath(original.to_path_buf()));
    }; // End of let-else parent.
    let resolved: PathBuf = io.identity.identify(parent)?.final_path;
    let volume_root: &Path = state.session.volume_root();

    check_placement(&resolved, volume_root, &state.session.store_root())
} // End of fn check_resolved_parent.

/// Writes `restoring`.
fn begin_restore(
    writer: &JournalWriter<'_>,
    state: &mut SessionState,
    item: ItemId,
    target: &Path,
    mode: RestoreMode,
) -> Result<(), QuarantineError> {
    let record = JournalRecord::Restoring {
        item,
        target: target.to_path_buf(),
        mode,
        at: writer.now(),
    };

    writer.append(&record)?;
    state.record(&record)
} // End of fn begin_restore.

/// Writes `cancelled` for a step that did not happen.
pub(crate) fn cancel(
    writer: &JournalWriter<'_>,
    state: &mut SessionState,
    item: ItemId,
) -> Result<(), QuarantineError> {
    let record = JournalRecord::Cancelled {
        item,
        at: writer.now(),
    };

    writer.append(&record)?;
    state.record(&record)
} // End of fn cancel.

/// The item is at `target`: write back metadata, verify, record `restored`.
pub(crate) fn finish_restore(
    io: &QuarantineIo<'_>,
    writer: &JournalWriter<'_>,
    state: &mut SessionState,
    prepared: &Prepared,
    target: &Path,
    mode: RestoreMode,
) -> Result<RestoredItem, QuarantineError> {
    let item: ItemId = prepared.entry.item;
    let applied = io.files.apply_metadata(target, &prepared.entry.metadata);
    let verified: Result<bool, QuarantineError> = matches_manifest(io, target, &prepared.digest());
    let is_verified = verified.as_ref().is_ok_and(|matched| *matched);
    let record = JournalRecord::Restored {
        item,
        target: target.to_path_buf(),
        mode,
        verified: is_verified,
        at: writer.now(),
    };

    writer.append(&record)?;
    state.record(&record)?;

    let applied: MetadataApplied = applied?;

    if !verified? {
        return Err(QuarantineError::VerifyFailed(target.to_path_buf()));
    } // End of if not verified.

    Ok(RestoredItem {
        item,
        target: target.to_path_buf(),
        mode,
        applied,
        security_requests: security_requests(prepared, target, applied),
    })
} // End of fn finish_restore.

/// The privileged security writes still missing after `applied`.
fn security_requests(
    prepared: &Prepared,
    target: &Path,
    applied: MetadataApplied,
) -> Vec<ElevatedOperation> {
    let metadata = &prepared.entry.metadata;
    let Some(sddl) = &metadata.sddl else {
        return Vec::new();
    }; // End of let-else sddl.
    let misses_owner = has_sddl_section(sddl, 'O') && !applied.owner;
    let misses_dacl = has_sddl_section(sddl, 'D') && !applied.dacl;
    let needs_privilege = misses_owner || misses_dacl || metadata.sacl_captured;

    if !needs_privilege {
        return Vec::new();
    } // End of if not needs_privilege.

    vec![ElevatedOperation::RestoreSecurity {
        path: target.to_path_buf(),
        file_key: metadata.identity.key,
        sddl: sddl.clone(),
    }]
} // End of fn security_requests.

/// True when `sddl` has a top-level `<letter>:` section (outside ACE parentheses).
fn has_sddl_section(sddl: &str, letter: char) -> bool {
    let mut depth: u32 = 0;
    let mut previous: Option<char> = None;

    for character in sddl.chars() {
        match character {
            '(' => depth = depth.saturating_add(1),
            ')' => depth = depth.saturating_sub(1),
            ':' if is_section_start(depth, previous, letter) => return true,
            _ => {}
        } // End of match character.

        previous = Some(character);
    } // End of for character.

    false
} // End of fn has_sddl_section.

/// True when a `:` at `depth` after `previous` starts section `letter`.
fn is_section_start(depth: u32, previous: Option<char>, letter: char) -> bool {
    depth == 0 && previous == Some(letter)
} // End of fn is_section_start.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_top_level_sddl_sections_only() {
        let sddl = "O:S-1-5-21-1G:S-1-5-21-2D:(A;;FA;;;S-1-5-21-1)";

        assert!(has_sddl_section(sddl, 'O'));
        assert!(has_sddl_section(sddl, 'D'));
        assert!(!has_sddl_section(sddl, 'S'));
        assert!(!has_sddl_section("D:(XA;;FX;;;WD;(Q:x))", 'Q'));
    }
}
