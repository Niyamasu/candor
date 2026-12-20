//! `WindowsFreeSpace`: free space of the volume holding a path (spec rule 10), through
//! `GetVolumePathNameW` and `GetDiskFreeSpaceExW`. `free_bytes` is `lpTotalNumberOfFreeBytes`;
//! the caller's value (lower under quotas) is kept apart.

use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use candor_os::{FileTime, FreeSpace, FreeSpaceProbe, OsError, OsErrorKind, OsOperation};
use windows::Win32::Storage::FileSystem::{GetDiskFreeSpaceExW, GetVolumePathNameW};
use windows::core::PCWSTR;

use crate::error::from_windows;
use crate::walker::path_target;
use crate::wide::to_verbatim_wide;

/// Smallest buffer for a volume path (`MAX_PATH`), in UTF-16 units.
const MIN_VOLUME_PATH_UNITS: usize = 261;

/// The verbatim prefix `\\?\` in UTF-16 units.
const VERBATIM_UNITS: [u16; 4] = [0x5C, 0x5C, 0x3F, 0x5C];

/// The verbatim UNC prefix `\\?\UNC\` in UTF-16 units.
const VERBATIM_UNC_UNITS: [u16; 8] = [0x5C, 0x5C, 0x3F, 0x5C, 0x55, 0x4E, 0x43, 0x5C];

/// The UTF-16 colon.
const COLON: u16 = 0x3A;

/// The UTF-16 backslash.
const BACKSLASH: u16 = 0x5C;

/// Reads free space per volume.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsFreeSpace;

impl WindowsFreeSpace {
    /// Creates the probe.
    #[must_use]
    pub fn new() -> Self {
        Self
    } // End of fn new.
} // End of impl WindowsFreeSpace.

impl FreeSpaceProbe for WindowsFreeSpace {
    fn free_space(&self, path: &Path) -> Result<FreeSpace, OsError> {
        let to_error = |error: windows::core::Error| {
            from_windows(OsOperation::QueryFreeSpace, path_target(path), &error)
        };
        let root_units: Vec<u16> = volume_path_units(path).map_err(to_error)?;
        let mut caller_free_bytes: u64 = 0;
        let mut total_bytes: u64 = 0;
        let mut free_bytes: u64 = 0;
        // SAFETY: `root_units` is a NUL-terminated volume root that outlives the call; the
        // three outputs are locals the call writes once each.
        unsafe {
            GetDiskFreeSpaceExW(
                PCWSTR(root_units.as_ptr()),
                Some(&raw mut caller_free_bytes),
                Some(&raw mut total_bytes),
                Some(&raw mut free_bytes),
            )
        }
        .map_err(to_error)?;
        let taken_at: FileTime =
            FileTime::from_system_time(SystemTime::now()).ok_or_else(|| {
                OsError::new(
                    OsOperation::QueryFreeSpace,
                    path_target(path),
                    OsErrorKind::InvalidData,
                )
            })?;

        Ok(FreeSpace {
            volume_root: display_root(&root_units),
            free_bytes,
            caller_free_bytes,
            total_bytes,
            taken_at,
        })
    } // End of fn free_space.
} // End of impl FreeSpaceProbe for WindowsFreeSpace.

/// The NUL-terminated volume root (mount point) holding `path`, in `\\?\` form.
fn volume_path_units(path: &Path) -> windows::core::Result<Vec<u16>> {
    let wide: Vec<u16> = to_verbatim_wide(path);
    let mut root: Vec<u16> = vec![0; wide.len().max(MIN_VOLUME_PATH_UNITS)];
    // SAFETY: `wide` is NUL-terminated and outlives the call; `root` is a writable slice at
    // least as long as the input, which bounds the volume path the call writes.
    unsafe { GetVolumePathNameW(PCWSTR(wide.as_ptr()), &mut root) }?;

    Ok(root)
} // End of fn volume_path_units.

/// The volume root for display (see [`without_verbatim_prefix`]).
fn display_root(units: &[u16]) -> PathBuf {
    let end: usize = units
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(units.len());
    let text: &[u16] = units.get(..end).unwrap_or(units);

    PathBuf::from(OsString::from_wide(&without_verbatim_prefix(text)))
} // End of fn display_root.

/// `text` (no NUL) in ordinary form: `\\?\D:\x` becomes `D:\x` and `\\?\UNC\host\share\x`
/// becomes `\\host\share\x`; every other form (volume GUID paths included) is returned as is.
/// Units are kept losslessly.
pub(crate) fn without_verbatim_prefix(text: &[u16]) -> Vec<u16> {
    let is_unc = text.starts_with(&VERBATIM_UNC_UNITS);
    let is_verbatim_drive =
        text.starts_with(&VERBATIM_UNITS) && text.get(VERBATIM_UNITS.len() + 1) == Some(&COLON);

    if is_unc {
        let rest: &[u16] = text.get(VERBATIM_UNC_UNITS.len()..).unwrap_or_default();

        [BACKSLASH, BACKSLASH].iter().chain(rest).copied().collect()
    } else if is_verbatim_drive {
        text.get(VERBATIM_UNITS.len()..)
            .unwrap_or_default()
            .to_vec()
    } else {
        text.to_vec()
    } // End of if is_unc.
} // End of fn without_verbatim_prefix.

#[cfg(test)]
mod tests {
    use super::*;

    fn units(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    } // End of fn units.

    #[test]
    fn free_space_root_drops_the_verbatim_prefix() {
        assert_eq!(display_root(&units(r"\\?\D:\")), PathBuf::from(r"D:\"));
        assert_eq!(
            display_root(&units(r"\\?\UNC\host\share\")),
            PathBuf::from(r"\\host\share\")
        );
        assert_eq!(
            display_root(&units(r"\\?\Volume{1}\")),
            PathBuf::from(r"\\?\Volume{1}\")
        );
    } // End of fn free_space_root_drops_the_verbatim_prefix.
} // End of mod tests.
