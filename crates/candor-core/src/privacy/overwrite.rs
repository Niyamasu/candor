//! Secure overwrite, offered only on hard disks, with its limits stated.
//!
//! On SSDs wear levelling keeps old cells the program cannot reach (NIST SP 800-88 Rev. 1), so
//! overwrite is refused there and on drives of unknown media; the interface recommends
//! full-disk encryption or the drive's sanitize command instead. Even on a hard disk, shadow
//! copies may keep older blocks. The path is checked against the protected-path policy and the
//! exclusion list right before the OS call, which itself refuses reparse points, cloud
//! placeholders, files in use and paths reached through a junction.

use std::path::Path;

use candor_os::{CancelToken, DriveMedia, Message, OverwriteReport, SecureOverwriter};

use super::{PrivacyError, is_overwrite_offered};
use crate::cleaning::path_compare::ComparablePath;
use crate::cleaning::{ExclusionList, ExclusionQuery, ProtectedPaths};

/// The rule id recorded for exclusion checks of an overwrite (no cleaning rule is involved).
const OVERWRITE_RULE_ID: &str = "privacy.overwrite";

/// The guards an overwrite is checked against right before the OS call.
#[derive(Debug, Clone, Copy)]
pub struct OverwriteGuards<'a> {
    /// The protected-path policy.
    pub protected: &'a ProtectedPaths,
    /// The exclusion list, reloaded by the caller just before the call.
    pub exclusions: &'a ExclusionList,
} // End of struct OverwriteGuards.

/// The text shown with the overwrite choice for a drive of `media`: what it does on a hard
/// disk, or why it is not offered on an SSD or a drive of unknown media.
#[must_use]
pub fn overwrite_limit_message(media: Option<DriveMedia>) -> Message {
    let id: &'static str = match media {
        Some(DriveMedia::Hdd) => "privacy-overwrite-hdd",
        Some(DriveMedia::Ssd) => "privacy-overwrite-ssd",
        None => "privacy-overwrite-unknown-media",
    }; // End of match media.

    Message::new(id)
} // End of fn overwrite_limit_message.

/// Overwrites the file at `path` once, in place, when its drive is a hard disk.
///
/// # Errors
///
/// [`PrivacyError::OverwriteNotOffered`] unless `media` is a hard disk;
/// [`PrivacyError::Protected`] for a protected, device or relative path;
/// [`PrivacyError::Excluded`] for an excluded path; else the overwriter's
/// [`candor_os::OsError`] (reparse point, cloud placeholder, sharing violation, cancelled).
pub fn overwrite_file(
    overwriter: &dyn SecureOverwriter,
    guards: OverwriteGuards<'_>,
    media: Option<DriveMedia>,
    path: &Path,
    cancel: &CancelToken,
) -> Result<OverwriteReport, PrivacyError> {
    let is_offered = is_overwrite_offered(media);

    if !is_offered {
        return Err(PrivacyError::OverwriteNotOffered);
    } // End of if not is_offered.

    check_guards(guards, path)?;

    let report: OverwriteReport = overwriter.overwrite(path, cancel)?;

    Ok(report)
} // End of fn overwrite_file.

/// Refuses device, relative, protected and excluded paths.
fn check_guards(guards: OverwriteGuards<'_>, path: &Path) -> Result<(), PrivacyError> {
    let comparable: ComparablePath = ComparablePath::new(path);
    let is_unplaceable = comparable.is_device() || comparable.is_relative();
    let is_protected = is_unplaceable || guards.protected.check(path).is_err();
    let query = ExclusionQuery {
        path,
        file_key: None,
        rule_id: OVERWRITE_RULE_ID,
    };
    let is_excluded = guards.exclusions.excludes(&query);

    if is_protected {
        return Err(PrivacyError::Protected {
            path: path.to_path_buf(),
        });
    } // End of if is_protected.

    if is_excluded {
        return Err(PrivacyError::Excluded {
            path: path.to_path_buf(),
        });
    } // End of if is_excluded.

    Ok(())
} // End of fn check_guards.
