//! The quarantine store of one volume: the executor's [`QuarantineRoute`].
//!
//! Each item is checked again right before it moves (placement on this volume and outside the
//! store, file key, hard links, cloud state), its metadata captured and content hashed, then
//! `moving` (with the full manifest line), the same-volume rename, `moved`. Moving in frees
//! nothing: **items quarantined on the same disk free no space until the quarantine is
//! purged** (spec rule 6), so every receipt says so.

use std::path::{Path, PathBuf};

use candor_os::{CapturedMetadata, FileIdentityInfo, FileKey, VolumeSerial};

use super::content::{ItemDigest, digest_item};
use super::entry::{QuarantineEntry, SessionId};
use super::error::QuarantineError;
use super::io::{QuarantineIo, check_placement, check_plain_absolute};
use super::journal::{IntentItem, IntentRecord, JournalRecord, JournalWriter};
use super::layout::{Session, store_root};
use super::state::SessionState;
use crate::cleaning::path_compare::ComparablePath;
use crate::cleaning::{ConfirmedPlan, ItemId, PlanAction, PlanItem};
use crate::execute::routes::{QuarantineReceipt, QuarantineRoute, VerifiedItem};

/// How many session folder names are tried before giving up (names hold the time, so a clash
/// needs many sessions in one 100-ns tick).
const MAX_SESSION_NAME_TRIES: u32 = 1000;

/// The session a store is filling.
#[derive(Debug)]
struct OpenSession<'a> {
    state: SessionState,
    writer: JournalWriter<'a>,
    needs_recovery: bool,
} // End of struct OpenSession.

/// The quarantine store of one volume.
#[derive(Debug)]
pub struct QuarantineStore<'a> {
    io: QuarantineIo<'a>,
    volume_root: PathBuf,
    volume: VolumeSerial,
    open: Option<OpenSession<'a>>,
} // End of struct QuarantineStore.

impl<'a> QuarantineStore<'a> {
    /// Opens the store of the volume whose root is `volume_root` (nothing is created until a
    /// session begins).
    ///
    /// # Errors
    ///
    /// [`QuarantineError::UnsupportedPath`] for a relative root, [`QuarantineError::Os`] when
    /// the root cannot be identified.
    pub fn open(volume_root: &Path, io: QuarantineIo<'a>) -> Result<Self, QuarantineError> {
        check_plain_absolute(volume_root)?;

        let volume: VolumeSerial = volume_serial(&io, volume_root)?;

        Ok(Self {
            io,
            volume_root: volume_root.to_path_buf(),
            volume,
            open: None,
        })
    } // End of fn open.

    /// The volume root.
    #[must_use]
    pub fn volume_root(&self) -> &Path {
        &self.volume_root
    } // End of fn volume_root.

    /// The session being filled, if any.
    #[must_use]
    pub fn session(&self) -> Option<&Session> {
        self.open.as_ref().map(|open| &open.state.session)
    } // End of fn session.

    /// The open session, refusing when there is none or it needs recovery.
    fn open_session(&mut self) -> Result<&mut OpenSession<'a>, QuarantineError> {
        let open: &mut OpenSession<'a> =
            self.open.as_mut().ok_or(QuarantineError::NoOpenSession)?;

        if open.needs_recovery {
            return Err(QuarantineError::NeedsRecovery(
                open.state.session.id().clone(),
            ));
        } // End of if needs_recovery.

        Ok(open)
    } // End of fn open_session.
} // End of impl QuarantineStore.

impl QuarantineRoute for QuarantineStore<'_> {
    fn begin(&mut self, plan: &ConfirmedPlan) -> Result<SessionId, QuarantineError> {
        if let Some(open) = &self.open {
            return Err(QuarantineError::NeedsRecovery(
                open.state.session.id().clone(),
            ));
        } // End of if let open.

        let session: Session = self.new_session(plan)?;
        let intent = IntentRecord {
            session: session.id().clone(),
            plan_id: plan.plan().id.clone(),
            plan_hash: plan.hash(),
            volume_root: self.volume_root.clone(),
            at: self.io.clock.now(),
            items: intent_items(plan, &self.volume_root),
        };

        self.io.files.create_private_dir(session.dir())?;

        let writer = JournalWriter::new(self.io, session.journal_path());

        writer.append(&JournalRecord::Intent(intent.clone()))?;

        let id: SessionId = session.id().clone();

        self.open = Some(OpenSession {
            state: SessionState::begun(session, intent),
            writer,
            needs_recovery: false,
        });
        Ok(id)
    } // End of fn begin.

    fn quarantine(
        &mut self,
        item: &VerifiedItem<'_>,
    ) -> Result<QuarantineReceipt, QuarantineError> {
        let io: QuarantineIo<'_> = self.io;
        let volume = self.volume;
        let open: &mut OpenSession<'_> = self.open_session()?;
        let mover = Mover {
            io,
            writer: &open.writer,
            volume,
        };
        let moved: Result<QuarantineEntry, QuarantineError> =
            mover.move_item(&mut open.state, item.item.id, Some(item.identity));

        if let Err(QuarantineError::NeedsRecovery(_)) = &moved {
            open.needs_recovery = true;
        } // End of if let NeedsRecovery.

        let entry: QuarantineEntry = moved?;

        Ok(QuarantineReceipt {
            entry,
            frees_nothing_until_purge: true,
        })
    } // End of fn quarantine.

    fn commit(&mut self) -> Result<(), QuarantineError> {
        let open: &mut OpenSession<'_> = self.open_session()?;
        let record = JournalRecord::Committed {
            at: open.writer.now(),
        };

        open.writer.append(&record)?;
        open.state.record(&record)?;
        self.open = None;
        Ok(())
    } // End of fn commit.

    fn store_path(&self) -> Option<PathBuf> {
        self.session().map(|session| session.dir().to_path_buf())
    } // End of fn store_path.
} // End of impl QuarantineRoute for QuarantineStore.

impl QuarantineStore<'_> {
    /// Picks a fresh session folder name: time stamp plus the plan hash's first digits.
    fn new_session(&self, plan: &ConfirmedPlan) -> Result<Session, QuarantineError> {
        let hash_text: String = plan.hash().to_string();
        let hash_prefix: &str = hash_text.get(..12).unwrap_or(&hash_text);
        let base: String = format!("{:016x}-{hash_prefix}", self.io.clock.now().0);

        for attempt in 0..MAX_SESSION_NAME_TRIES {
            let name: String = session_name(&base, attempt);
            let session = Session::new(&self.volume_root, SessionId(name))?;
            let is_taken = self.io.exists(session.dir())?;

            if !is_taken {
                return Ok(session);
            } // End of if not is_taken.
        } // End of for attempt.

        Err(QuarantineError::Journal {
            path: store_root(&self.volume_root),
            source: std::io::Error::from(std::io::ErrorKind::AlreadyExists),
        })
    } // End of fn new_session.
} // End of impl QuarantineStore.

/// The folder name for try number `attempt`.
fn session_name(base: &str, attempt: u32) -> String {
    let is_first = attempt == 0;

    if is_first {
        base.to_owned()
    } else {
        format!("{base}-{attempt}")
    } // End of if is_first.
} // End of fn session_name.

/// The confirmed Quarantine items whose path is on `volume_root`.
fn intent_items(plan: &ConfirmedPlan, volume_root: &Path) -> Vec<IntentItem> {
    let root = ComparablePath::new(volume_root);

    plan.selected_items()
        .filter(|item| matches!(item.action, PlanAction::Quarantine))
        .filter(|item| ComparablePath::new(&item.path).is_within(&root))
        .filter_map(intent_item)
        .collect()
} // End of fn intent_items.

/// The intent line of one plan item; `None` without a file key (a mechanism).
fn intent_item(item: &PlanItem) -> Option<IntentItem> {
    let file_key: FileKey = item.file_key?;

    Some(IntentItem {
        item: item.id,
        path: item.path.clone(),
        file_key,
        kind: item.kind,
        link_count: item.link_count,
        rule: item.rule.clone(),
    })
} // End of fn intent_item.

/// The volume serial of `volume_root`.
pub(crate) fn volume_serial(
    io: &QuarantineIo<'_>,
    volume_root: &Path,
) -> Result<VolumeSerial, QuarantineError> {
    let root: FileIdentityInfo = io.identity.identify(volume_root)?;

    Ok(root.key.volume)
} // End of fn volume_serial.

/// Moves intent items into a session folder (used by the store and by resume).
#[derive(Debug)]
pub(crate) struct Mover<'w, 'a> {
    /// The services.
    pub(crate) io: QuarantineIo<'a>,
    /// The session's journal.
    pub(crate) writer: &'w JournalWriter<'a>,
    /// The store's volume.
    pub(crate) volume: VolumeSerial,
} // End of struct Mover.

impl Mover<'_, '_> {
    /// Checks, captures, hashes and moves one item; `expected` is the identity the executor
    /// just verified, when there is one.
    pub(crate) fn move_item(
        &self,
        state: &mut SessionState,
        item: ItemId,
        expected: Option<&FileIdentityInfo>,
    ) -> Result<QuarantineEntry, QuarantineError> {
        let intent: IntentItem =
            state
                .intent_item(item)
                .cloned()
                .ok_or_else(|| QuarantineError::NotInSession {
                    session: state.session.id().clone(),
                    item,
                })?;
        let metadata: CapturedMetadata = self.capture_checked(state, &intent, expected)?;
        let digest: ItemDigest = digest_item(&self.io, &intent.path, &metadata.identity)?;
        let entry: QuarantineEntry = self.entry(state, &intent, metadata, &digest);
        let moving = JournalRecord::Moving {
            entry: Box::new(entry.clone()),
            files: digest.files,
        };

        self.writer.append(&moving)?;
        state.record(&moving)?;
        self.rename_in(state, &intent, &entry)?;
        self.confirm_moved(state, &entry)?;
        Ok(entry)
    } // End of fn move_item.

    /// Captures the metadata and refuses anything that fails a placement or identity check.
    fn capture_checked(
        &self,
        state: &SessionState,
        intent: &IntentItem,
        expected: Option<&FileIdentityInfo>,
    ) -> Result<CapturedMetadata, QuarantineError> {
        let volume_root: &Path = state.session.volume_root();
        let store: PathBuf = state.session.store_root();

        check_placement(&intent.path, volume_root, &store)?;

        let metadata: CapturedMetadata = self.io.files.capture(&intent.path)?;
        let identity: &FileIdentityInfo = &metadata.identity;

        check_placement(&identity.final_path, volume_root, &store)?;
        self.check_identity(state, intent, identity, expected)?;
        Ok(metadata)
    } // End of fn capture_checked.

    /// Refuses a changed key, another volume or hard links outside the plan.
    fn check_identity(
        &self,
        state: &SessionState,
        intent: &IntentItem,
        identity: &FileIdentityInfo,
        expected: Option<&FileIdentityInfo>,
    ) -> Result<(), QuarantineError> {
        let path: PathBuf = intent.path.clone();
        let is_planned_key = identity.key == intent.file_key;
        let is_expected_key = expected.is_none_or(|verified| verified.key == identity.key);
        let is_this_volume = identity.key.volume == self.volume;
        let has_links = identity.link_count > 1;
        let has_extra_links = has_links
            && identity.link_count > count_links_in_plan(&state.intent.items, &identity.key);

        if !(is_planned_key && is_expected_key) {
            return Err(QuarantineError::Changed(path));
        } // End of if key changed.

        if !is_this_volume {
            return Err(QuarantineError::CrossVolume(path));
        } // End of if not is_this_volume.

        if has_extra_links {
            return Err(QuarantineError::ExtraHardLinks(path));
        } // End of if has_extra_links.

        Ok(())
    } // End of fn check_identity.

    /// The manifest line of `intent`.
    fn entry(
        &self,
        state: &SessionState,
        intent: &IntentItem,
        metadata: CapturedMetadata,
        digest: &ItemDigest,
    ) -> QuarantineEntry {
        QuarantineEntry {
            session: state.session.id().clone(),
            item: intent.item,
            plan_hash: state.intent.plan_hash,
            rule: intent.rule.clone(),
            original_path: intent.path.clone(),
            stored_path: state.session.stored_path(intent.item),
            metadata,
            content_sha256: digest.sha256.clone(),
            quarantined_at: self.writer.now(),
        }
    } // End of fn entry.

    /// Re-checks the key right before the rename, renames, and cancels the step on failure.
    fn rename_in(
        &self,
        state: &mut SessionState,
        intent: &IntentItem,
        entry: &QuarantineEntry,
    ) -> Result<(), QuarantineError> {
        let renamed: Result<(), QuarantineError> = self.recheck_and_rename(intent, entry);

        if let Err(error) = renamed {
            self.cancel(state, intent.item)?;
            return Err(error);
        } // End of if let error.

        self.writer.acted(intent.item);
        Ok(())
    } // End of fn rename_in.

    /// The last check (same key, size and last-write time at the path, so the manifest hash
    /// taken before still describes the content) and the rename itself.
    fn recheck_and_rename(
        &self,
        intent: &IntentItem,
        entry: &QuarantineEntry,
    ) -> Result<(), QuarantineError> {
        let now: FileIdentityInfo = self.io.identity.identify(&intent.path)?;
        let is_same = is_unchanged_since_hash(&entry.metadata.identity, &now);

        if !is_same {
            return Err(QuarantineError::Changed(intent.path.clone()));
        } // End of if not is_same.

        self.io
            .files
            .rename_same_volume(&entry.original_path, &entry.stored_path)?;
        Ok(())
    } // End of fn recheck_and_rename.

    /// Writes `moved`; when that fails, moves the item back so the journal stays true.
    fn confirm_moved(
        &self,
        state: &mut SessionState,
        entry: &QuarantineEntry,
    ) -> Result<(), QuarantineError> {
        let moved = JournalRecord::Moved {
            entry: Box::new(entry.clone()),
        };
        let Err(error) = self.writer.append(&moved) else {
            return state.record(&moved);
        }; // End of let-else error.
        let undone = self
            .io
            .files
            .rename_same_volume(&entry.stored_path, &entry.original_path);

        match undone {
            Ok(()) => {
                // The journal could not be written; a `cancelled` record may fail the same way,
                // and recovery reaches the same answer from `moving` (the item is at its source).
                drop(self.cancel(state, entry.item));
                Err(error)
            }
            Err(_) => Err(QuarantineError::NeedsRecovery(state.session.id().clone())),
        } // End of match undone.
    } // End of fn confirm_moved.

    /// Writes `cancelled` for `item`.
    pub(crate) fn cancel(
        &self,
        state: &mut SessionState,
        item: ItemId,
    ) -> Result<(), QuarantineError> {
        let record = JournalRecord::Cancelled {
            item,
            at: self.writer.now(),
        };

        self.writer.append(&record)?;
        state.record(&record)
    } // End of fn cancel.
} // End of impl Mover.

/// How many intent lines share `key` (every hard link must be in the plan).
fn count_links_in_plan(items: &[IntentItem], key: &FileKey) -> u32 {
    let count: usize = items.iter().filter(|line| line.file_key == *key).count();

    u32::try_from(count).unwrap_or(u32::MAX)
} // End of fn count_links_in_plan.

/// True when `now` still matches the identity captured before hashing: the same key and,
/// for a file, the same size and last-write time (a folder's content is hashed per file and
/// checked again on restore).
fn is_unchanged_since_hash(captured: &FileIdentityInfo, now: &FileIdentityInfo) -> bool {
    let is_same_key = now.key == captured.key;
    let is_folder = captured.attributes.is_directory();
    let is_same_size = is_folder || now.logical_size == captured.logical_size;
    let is_same_write = is_folder || now.times.last_write == captured.times.last_write;

    is_same_key && is_same_size && is_same_write
} // End of fn is_unchanged_since_hash.

#[cfg(test)]
mod tests {
    use candor_os::{FileAttributes, FileId, FileKey, FileTime, Timestamps, VolumeSerial};

    use super::*;

    fn identity(size: u64, write: u64, attributes: u32) -> FileIdentityInfo {
        FileIdentityInfo {
            key: FileKey {
                volume: VolumeSerial(7),
                file: FileId(1),
            },
            final_path: std::path::PathBuf::from(r"D:\t\a.bin"),
            link_count: 1,
            attributes: FileAttributes(attributes),
            reparse_tag: None,
            logical_size: size,
            allocated_size: Some(size),
            times: Timestamps {
                created: Some(FileTime(1)),
                last_write: Some(FileTime(write)),
                last_access: Some(FileTime(1)),
            },
        }
    }

    #[test]
    fn rename_recheck_accepts_an_untouched_file_and_refuses_a_rewritten_one() {
        let captured = identity(10, 5, FileAttributes::ARCHIVE);

        assert!(is_unchanged_since_hash(&captured, &captured.clone()));
        assert!(!is_unchanged_since_hash(
            &captured,
            &identity(11, 5, FileAttributes::ARCHIVE)
        ));
        assert!(!is_unchanged_since_hash(
            &captured,
            &identity(10, 6, FileAttributes::ARCHIVE)
        ));
    }

    #[test]
    fn rename_recheck_compares_only_the_key_of_a_folder() {
        let captured = identity(0, 5, FileAttributes::DIRECTORY);

        assert!(is_unchanged_since_hash(
            &captured,
            &identity(0, 9, FileAttributes::DIRECTORY)
        ));
    }
}
