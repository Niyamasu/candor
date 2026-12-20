//! The file routes: Recycle Bin, and permanent deletion (only when the user chose it).
//!
//! The Recycle Bin route never falls back to deletion: a volume without a Recycle Bin skips
//! the item. A folder chosen for permanent deletion is walked first (never through a reparse
//! point; links are deleted as themselves), every entry is checked against the exclusions and
//! the protected-path policy, and nothing is deleted unless the whole walk is clean; then the
//! entries go bottom-up and the folder last.

use std::path::{Path, PathBuf};

use candor_os::{
    Cancelled, DirListing, EntryKind, EntryMetadata, FileIdentityInfo, FileOperations, OsError,
    OsErrorKind, RecycleBin, VolumeSource,
};

use super::guards::{GuardDeps, in_use_refusal, path_refusal};
use super::step::StepOutcome;
use crate::cleaning::{ItemKind, PlanItem, SkipReason};

/// Sends the verified object to the Recycle Bin.
pub(crate) fn recycle(bin: &dyn RecycleBin, identity: &FileIdentityInfo) -> StepOutcome {
    match bin.recycle(&identity.final_path) {
        Ok(()) => StepOutcome::done(None),
        Err(error) => recycle_failure(&error),
    } // End of match recycle.
} // End of fn recycle.

/// A volume with no Recycle Bin skips the item; any other failure is reported.
fn recycle_failure(error: &OsError) -> StepOutcome {
    let has_no_bin = error.kind() == OsErrorKind::Unsupported;

    if has_no_bin {
        StepOutcome::skipped(SkipReason::NoRecycleBin)
    } else {
        StepOutcome::failed(error)
    } // End of if has_no_bin.
} // End of fn recycle_failure.

/// What permanent deletion reads and calls.
pub(crate) struct DeleteDeps<'a> {
    /// The guards, re-applied to every entry under a folder.
    pub guards: &'a GuardDeps<'a>,
    /// Lists folders (read-only, never following reparse points).
    pub volume: &'a dyn VolumeSource,
    /// Deletes one file or empty folder.
    pub file_ops: &'a dyn FileOperations,
} // End of struct DeleteDeps.

/// Deletes the verified object permanently; a folder goes bottom-up from its own walk.
///
/// # Errors
///
/// [`Cancelled`] when listing a folder was cancelled (nothing was deleted then).
pub(crate) fn delete_permanently(
    deps: &DeleteDeps<'_>,
    item: &PlanItem,
    identity: &FileIdentityInfo,
) -> Result<StepOutcome, Cancelled> {
    let is_folder = matches!(item.kind, ItemKind::Directory);

    if !is_folder {
        return Ok(delete_all(
            deps.file_ops,
            std::slice::from_ref(&identity.final_path),
        ));
    } // End of if not is_folder.

    let walk: FolderWalk = walk_folder(deps, item, &identity.final_path)?;
    let outcome: StepOutcome = match walk {
        FolderWalk::Ready(bottom_up) => delete_all(deps.file_ops, &bottom_up),
        FolderWalk::Refused(reason) => StepOutcome::skipped(reason),
    }; // End of match walk.

    Ok(outcome)
} // End of fn delete_permanently.

/// The result of walking a folder before deleting it.
enum FolderWalk {
    /// Every path to delete, children before their folder, the root last.
    Ready(Vec<PathBuf>),
    /// Something inside must not be deleted, so nothing is.
    Refused(SkipReason),
} // End of enum FolderWalk.

/// Walks `root` depth-first without following reparse points; any entry refused by the
/// exclusions, the protected-path policy or the files-in-use probe refuses the whole folder.
fn walk_folder(
    deps: &DeleteDeps<'_>,
    item: &PlanItem,
    root: &Path,
) -> Result<FolderWalk, Cancelled> {
    // Pre-order: a folder is listed before everything inside it, so the reversed list deletes
    // children first and each folder once it is empty.
    let mut pre_order: Vec<PathBuf> = vec![root.to_path_buf()];
    let mut pending: Vec<PathBuf> = vec![root.to_path_buf()];

    while let Some(folder) = pending.pop() {
        let listing: DirListing = match list_folder(deps, &folder)? {
            Ok(listing) => listing,
            Err(reason) => return Ok(FolderWalk::Refused(reason)),
        }; // End of match list_folder.

        for entry in &listing.entries {
            let path: PathBuf = folder.join(&entry.name);

            if let Some(reason) = entry_refusal(deps, item, &path, entry) {
                return Ok(FolderWalk::Refused(reason));
            } // End of if let entry_refusal.

            let is_plain_folder = matches!(entry.kind(), EntryKind::Directory);

            if is_plain_folder {
                pending.push(path.clone());
            } else if let Some(reason) = in_use_refusal(deps.guards, &path)? {
                // Checked per file: the folder-level probe does not see files open inside.
                return Ok(FolderWalk::Refused(reason));
            } // End of if is_plain_folder.

            pre_order.push(path);
        } // End of for entry.
    } // End of while let folder.

    pre_order.reverse();
    Ok(FolderWalk::Ready(pre_order))
} // End of fn walk_folder.

/// Lists one folder; an unreadable entry or folder refuses the whole item.
fn list_folder(
    deps: &DeleteDeps<'_>,
    folder: &Path,
) -> Result<Result<DirListing, SkipReason>, Cancelled> {
    match deps.volume.read_dir(folder, deps.guards.cancel) {
        Ok(listing) => {
            let has_issues = !listing.issues.is_empty();

            if has_issues {
                Ok(Err(SkipReason::Unreadable))
            } else {
                Ok(Ok(listing))
            } // End of if has_issues.
        }
        Err(error) if error.is_cancelled() => Err(Cancelled),
        Err(_) => Ok(Err(SkipReason::Unreadable)),
    } // End of match read_dir.
} // End of fn list_folder.

/// Why one entry inside the folder must not be deleted, if any.
fn entry_refusal(
    deps: &DeleteDeps<'_>,
    item: &PlanItem,
    path: &Path,
    entry: &EntryMetadata,
) -> Option<SkipReason> {
    let is_cloud = matches!(entry.kind(), EntryKind::CloudPlaceholder);

    if is_cloud {
        // Deleting a synced placeholder deletes the file in the cloud too.
        Some(SkipReason::CloudPlaceholder)
    } else {
        path_refusal(deps.guards, path, entry.file_key, &item.rule.rule_id)
    } // End of if is_cloud.
} // End of fn entry_refusal.

/// Deletes `paths` in order and stops at the first failure.
fn delete_all(file_ops: &dyn FileOperations, paths: &[PathBuf]) -> StepOutcome {
    'done: {
        for path in paths {
            if let Err(error) = file_ops.delete_permanently(path) {
                break 'done StepOutcome::failed(&error);
            } // End of if let Err delete_permanently.
        } // End of for path.

        StepOutcome::done(None)
    } // End of block 'done.
} // End of fn delete_all.
