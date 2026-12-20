//! `WindowsPathProbe`: attribute-only existence checks for shortcut targets, with the
//! volume's media kind so only misses on mounted, fixed, local volumes count as broken.
//!
//! The probe never opens the target: it reads the drive type of the target's volume and then
//! the target's attributes (`GetFileAttributesW`, which neither recalls cloud content nor
//! changes any time).

use std::path::Path;

use candor_os::{FileAttributes, MediaKind, OsError, OsOperation, PathProbe, PathState};
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND};

use crate::volumes::{DriveState, drive_state};
use crate::walker::attributes_of;

/// The Windows path probe.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsPathProbe;

impl WindowsPathProbe {
    /// A path probe.
    #[must_use]
    pub fn new() -> Self {
        Self
    } // End of fn new.
} // End of impl WindowsPathProbe.

impl PathProbe for WindowsPathProbe {
    fn path_state(&self, path: &Path) -> Result<PathState, OsError> {
        let drive: DriveState = drive_state(path)?;

        match drive {
            DriveState::NotMounted => Ok(PathState::VolumeNotMounted),
            DriveState::Mounted(MediaKind::Fixed) => probe_attributes(path),
            DriveState::Mounted(media) => Ok(PathState::NotFixedLocal(media)),
        } // End of match drive.
    } // End of fn path_state.
} // End of impl PathProbe for WindowsPathProbe.

/// Present with its attributes, or Missing for "file / path not found"; other failures
/// (access denied on a parent) cannot decide the state and are returned.
fn probe_attributes(path: &Path) -> Result<PathState, OsError> {
    match attributes_of(path, OsOperation::ProbePath) {
        Ok(attributes) => Ok(PathState::Present(FileAttributes(attributes))),
        Err(error) if is_not_found_code(error.code()) => Ok(PathState::Missing),
        Err(error) => Err(error),
    } // End of match attributes_of.
} // End of fn probe_attributes.

/// True for the two Win32 codes that mean the path does not exist.
fn is_not_found_code(code: Option<i32>) -> bool {
    let file_missing = i32::try_from(ERROR_FILE_NOT_FOUND.0).ok();
    let path_missing = i32::try_from(ERROR_PATH_NOT_FOUND.0).ok();
    let is_known = code.is_some();

    is_known && (code == file_missing || code == path_missing)
} // End of fn is_not_found_code.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_file_and_path_not_found_mean_missing() {
        assert!(is_not_found_code(Some(2)));
        assert!(is_not_found_code(Some(3)));
        assert!(!is_not_found_code(Some(5)));
        assert!(!is_not_found_code(None));
    } // End of fn only_file_and_path_not_found_mean_missing.
} // End of mod tests.
