//! The re-checks that run right before each side effect.
//!
//! A file or folder item is identified again by handle (never following a reparse point), then
//! checked against the exclusion list on the plan path AND the resolved final path, the
//! protected-path policy on both, the cloud and link attributes, the plan's file key, size,
//! last-write time and link count, and the files-in-use probe. A folder is walked again (never
//! through a reparse point): its newest last-write time and logical size must equal the plan's,
//! nothing inside may be a link or placeholder, and every file inside goes through the
//! files-in-use probe. The first failed check names the skip reason; nothing is acted on
//! unless every check passed.

use std::path::Path;

use candor_os::{
    CancelToken, Cancelled, FileIdentity, FileIdentityInfo, InUseProbe, OsError, OsErrorKind,
    ProcessUse, VolumeSource,
};
use candor_rules::RiskLevel;

use crate::cleaning::matcher::{FolderContent, measure_folder_now};
use crate::cleaning::{
    ExclusionList, ExclusionQuery, ItemKind, PlanItem, ProtectedPaths, SkipReason,
};

/// What the re-checks read from.
pub(crate) struct GuardDeps<'a> {
    /// Identity by handle.
    pub identity: &'a dyn FileIdentity,
    /// Files in use.
    pub in_use: &'a dyn InUseProbe,
    /// Lists folders again (read-only, never following reparse points).
    pub volume: &'a dyn VolumeSource,
    /// The exclusion list, reloaded by the caller just before the run.
    pub exclusions: &'a ExclusionList,
    /// The protected-path policy.
    pub protected: &'a ProtectedPaths,
    /// Cancellation.
    pub cancel: &'a CancelToken,
} // End of struct GuardDeps.

/// The verdict on one file or folder item.
#[derive(Debug)]
pub(crate) enum FileVerdict {
    /// Every check passed; act on this identity.
    Verified(FileIdentityInfo),
    /// Leave the item alone.
    Skip {
        /// Why.
        reason: SkipReason,
        /// The identity, when it was read.
        identity: Option<FileIdentityInfo>,
    },
} // End of enum FileVerdict.

impl FileVerdict {
    /// A skip with no identity read.
    fn skip(reason: SkipReason) -> Self {
        Self::Skip {
            reason,
            identity: None,
        }
    } // End of fn skip.
} // End of impl FileVerdict.

/// Re-checks a file or folder item right before its side effect.
///
/// # Errors
///
/// [`Cancelled`] when a probe was cancelled; the run stops.
pub(crate) fn recheck_file(
    deps: &GuardDeps<'_>,
    item: &PlanItem,
) -> Result<FileVerdict, Cancelled> {
    'done: {
        let is_advanced = matches!(item.risk, RiskLevel::Advanced);

        if is_advanced {
            // Advanced items change system data only through OS mechanisms, never by file.
            break 'done Ok(FileVerdict::skip(SkipReason::Protected));
        } // End of if is_advanced.

        if let Some(reason) = path_refusal(deps, &item.path, item.file_key, &item.rule.rule_id) {
            break 'done Ok(FileVerdict::skip(reason));
        } // End of if let path_refusal plan path.

        let identity: FileIdentityInfo = match identify(deps.identity, &item.path)? {
            Ok(identity) => identity,
            Err(reason) => break 'done Ok(FileVerdict::skip(reason)),
        }; // End of match identify.

        match check_identity(deps, item, &identity)? {
            Some(reason) => Ok(FileVerdict::Skip {
                reason,
                identity: Some(identity),
            }),
            None => Ok(FileVerdict::Verified(identity)),
        } // End of match check_identity.
    } // End of block 'done.
} // End of fn recheck_file.

/// Re-checks an OS-mechanism item: only the exclusion list applies (the mechanism is the OS's
/// own and may reach protected areas).
pub(crate) fn recheck_mechanism(exclusions: &ExclusionList, item: &PlanItem) -> Option<SkipReason> {
    let query = ExclusionQuery {
        path: &item.path,
        file_key: item.file_key,
        rule_id: &item.rule.rule_id,
    };
    let is_excluded = exclusions.excludes(&query);

    is_excluded.then_some(SkipReason::Excluded)
} // End of fn recheck_mechanism.

/// The exclusion and protected-path refusal for one path, if any.
pub(crate) fn path_refusal(
    deps: &GuardDeps<'_>,
    path: &Path,
    file_key: Option<candor_os::FileKey>,
    rule_id: &str,
) -> Option<SkipReason> {
    let query = ExclusionQuery {
        path,
        file_key,
        rule_id,
    };
    let is_excluded = deps.exclusions.excludes(&query);
    let is_protected = deps.protected.check(path).is_err();

    if is_excluded {
        Some(SkipReason::Excluded)
    } else if is_protected {
        Some(SkipReason::Protected)
    } else {
        None
    } // End of if is_excluded.
} // End of fn path_refusal.

/// Identifies `path` by handle; a vanished path changed since the plan, an unreadable one is
/// skipped.
fn identify(
    identity: &dyn FileIdentity,
    path: &Path,
) -> Result<Result<FileIdentityInfo, SkipReason>, Cancelled> {
    match identity.identify(path) {
        Ok(info) => Ok(Ok(info)),
        Err(error) => skip_for_error(&error).map(Err),
    } // End of match identify.
} // End of fn identify.

/// The skip reason for a failed identification, or [`Cancelled`].
fn skip_for_error(error: &OsError) -> Result<SkipReason, Cancelled> {
    match error.kind() {
        OsErrorKind::Cancelled => Err(Cancelled),
        OsErrorKind::NotFound => Ok(SkipReason::ChangedSincePlan),
        _ => Ok(SkipReason::Unreadable),
    } // End of match kind.
} // End of fn skip_for_error.

/// Every check on the identity just read, in order; the first failure wins.
fn check_identity(
    deps: &GuardDeps<'_>,
    item: &PlanItem,
    identity: &FileIdentityInfo,
) -> Result<Option<SkipReason>, Cancelled> {
    'done: {
        let final_refusal: Option<SkipReason> = path_refusal(
            deps,
            &identity.final_path,
            Some(identity.key),
            &item.rule.rule_id,
        );

        if final_refusal.is_some() {
            break 'done Ok(final_refusal);
        } // End of if final_refusal.

        if is_cloud(identity) {
            break 'done Ok(Some(SkipReason::CloudPlaceholder));
        } // End of if is_cloud.

        if is_link(identity) {
            break 'done Ok(Some(SkipReason::ReparsePoint));
        } // End of if is_link.

        let is_unchanged = matches_plan(item, identity);

        if !is_unchanged {
            break 'done Ok(Some(SkipReason::ChangedSincePlan));
        } // End of if not is_unchanged.

        let is_folder = matches!(item.kind, ItemKind::Directory);

        if is_folder {
            break 'done folder_refusal(deps, item, identity);
        } // End of if is_folder.

        in_use_refusal(deps, &identity.final_path)
    } // End of block 'done.
} // End of fn check_identity.

/// True when the object is a cloud placeholder or not fully present (never hydrated).
fn is_cloud(identity: &FileIdentityInfo) -> bool {
    let has_cloud_attributes = identity.attributes.is_cloud_only();
    let has_cloud_tag = identity.reparse_tag.is_some_and(|tag| tag.is_cloud());

    has_cloud_attributes || has_cloud_tag
} // End of fn is_cloud.

/// True when the object is a symbolic link, junction or other name-surrogate reparse point.
fn is_link(identity: &FileIdentityInfo) -> bool {
    identity
        .reparse_tag
        .is_some_and(|tag| tag.is_name_surrogate())
} // End of fn is_link.

/// True when the file key, size, last-write time and link count equal the plan's.
///
/// A folder's plan size and last-write time describe its whole content, so only its key is
/// compared here; [`folder_refusal`] compares the rest after walking it again.
fn matches_plan(item: &PlanItem, identity: &FileIdentityInfo) -> bool {
    let is_same_key = item.file_key == Some(identity.key);
    let is_file = matches!(item.kind, ItemKind::File);
    let is_same_write =
        !is_file || item.last_write.is_none() || item.last_write == identity.times.last_write;
    let is_same_size = !is_file || item.logical_size == identity.logical_size;
    let is_same_links = !is_file || item.link_count == identity.link_count;

    is_same_key && is_same_write && is_same_size && is_same_links
} // End of fn matches_plan.

/// Walks a folder item again: a blocker inside, an excluded or protected file inside, a changed
/// newest last-write time or logical size, or any file inside in use refuses it.
fn folder_refusal(
    deps: &GuardDeps<'_>,
    item: &PlanItem,
    identity: &FileIdentityInfo,
) -> Result<Option<SkipReason>, Cancelled> {
    'done: {
        let content: FolderContent = measure_folder_now(
            deps.volume,
            &identity.final_path,
            identity.times.last_write,
            deps.cancel,
        )?;

        if content.blocked.is_some() {
            break 'done Ok(content.blocked);
        } // End of if blocked.

        // Moving or recycling the folder moves everything inside, so every file must pass the
        // exclusion list and the protected-path policy too.
        let file_refusal: Option<SkipReason> = content
            .files
            .iter()
            .find_map(|file| path_refusal(deps, file, None, &item.rule.rule_id));

        if file_refusal.is_some() {
            break 'done Ok(file_refusal);
        } // End of if file_refusal.

        let is_unchanged = folder_matches_plan(item, &content);

        if !is_unchanged {
            break 'done Ok(Some(SkipReason::ChangedSincePlan));
        } // End of if not is_unchanged.

        for file in &content.files {
            let refusal: Option<SkipReason> = in_use_refusal(deps, file)?;

            if refusal.is_some() {
                break 'done Ok(refusal);
            } // End of if refusal.
        } // End of for file.

        // The probe takes files only (Restart Manager does not register folders), and every
        // file inside was just checked.
        Ok(None)
    } // End of block 'done.
} // End of fn folder_refusal.

/// True when the folder's newest last-write time and logical size equal the plan's.
fn folder_matches_plan(item: &PlanItem, content: &FolderContent) -> bool {
    let is_same_write = item.last_write.is_none() || item.last_write == content.newest;
    let is_same_size = item.logical_size == content.logical;

    is_same_write && is_same_size
} // End of fn folder_matches_plan.

/// [`SkipReason::InUse`] when a process holds the path; a failed probe skips the item too,
/// since "not in use" could not be shown.
pub(crate) fn in_use_refusal(
    deps: &GuardDeps<'_>,
    path: &Path,
) -> Result<Option<SkipReason>, Cancelled> {
    match deps.in_use.users_of(path, deps.cancel) {
        Ok(users) => Ok(in_use_reason(&users)),
        Err(error) => skip_for_error(&error).map(|_| Some(SkipReason::Unreadable)),
    } // End of match users_of.
} // End of fn in_use_refusal.

/// [`SkipReason::InUse`] when the list of users is not empty.
fn in_use_reason(users: &[ProcessUse]) -> Option<SkipReason> {
    let is_held = !users.is_empty();

    is_held.then_some(SkipReason::InUse)
} // End of fn in_use_reason.
