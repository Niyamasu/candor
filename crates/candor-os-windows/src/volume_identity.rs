//! `VolumeIdentityProbe`: `GetVolumePathNameW`, `GetVolumeNameForVolumeMountPointW` and
//! `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS` (no admin).
//!
//! A path is resolved before it is identified: its nearest existing ancestor is canonicalized,
//! so junctions, symbolic links, `\\?\` and `\\.\` spellings all land on the volume that really
//! holds it. A network path (`\\host\share`, including administrative shares such as
//! `\\host\C$`) has no local volume GUID and fails to identify, so a caller that requires an
//! identity refuses it instead of guessing.

use std::ffi::OsString;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use candor_os::WideText;
use candor_os::{OsError, OsErrorKind, OsOperation, OsTarget, VolumeIdentity, VolumeIdentityProbe};
use windows::Win32::Foundation::{ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED};
use windows::Win32::Storage::FileSystem::{
    FILE_ACCESS_RIGHTS, FILE_FLAGS_AND_ATTRIBUTES, GetVolumeNameForVolumeMountPointW,
    GetVolumePathNameW, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
};
use windows::core::PCWSTR;

use crate::drives::{device_query, disk_numbers_from_extents};
use crate::error::{from_windows, win32_from_hresult};
use crate::handle::OwnedHandle;
use crate::walker::open_handle;
use crate::wide::{from_wide_nul, to_wide_nul};

/// The longest volume path or volume GUID path returned, in UTF-16 units (with the NUL).
const MAX_VOLUME_NAME_UNITS: usize = 1024;

/// The disk-extents reply buffer: the header plus 32 extents of 24 bytes.
const EXTENTS_REPLY_BYTES: usize = 8 + 32 * 24;

/// UTF-16 backslash.
const BACKSLASH: u16 = 0x5C;

/// The `\\.\` device prefix.
const DEVICE_PREFIX: &str = r"\\.\";

/// Identifies volumes through the Win32 volume management functions.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsVolumeIdentity;

impl WindowsVolumeIdentity {
    /// A probe.
    #[must_use]
    pub fn new() -> Self {
        Self
    } // End of fn new.
} // End of impl WindowsVolumeIdentity.

impl VolumeIdentityProbe for WindowsVolumeIdentity {
    fn identify_path(&self, path: &Path) -> Result<VolumeIdentity, OsError> {
        let target: OsTarget = OsTarget::Path(path.to_path_buf());
        let resolved: PathBuf = resolve_nearest_existing(path, &target)?;
        let mount_point: Vec<u16> = volume_path_name(&resolved, &target)?;

        identity_of_mount_point(&mount_point, &target)
    } // End of fn identify_path.

    fn identify_volume(&self, volume: &WideText) -> Result<VolumeIdentity, OsError> {
        let target: OsTarget = OsTarget::Volume(volume.to_string_lossy());
        let mount_point: Vec<u16> = mount_point_units(volume);

        identity_of_mount_point(&mount_point, &target)
    } // End of fn identify_volume.
} // End of impl VolumeIdentityProbe for WindowsVolumeIdentity.

/// The volume GUID path and disk numbers of a mount point (`X:\`, a mounted folder or a
/// volume GUID path, with its trailing backslash), NUL-terminated.
fn identity_of_mount_point(
    mount_point: &[u16],
    target: &OsTarget,
) -> Result<VolumeIdentity, OsError> {
    let guid_path: Vec<u16> = volume_guid_path(mount_point, target)?;
    let disk_numbers: Vec<u32> = disk_numbers(&guid_path, target)?;

    Ok(VolumeIdentity {
        volume_guid_path: WideText::from_units(guid_path),
        disk_numbers,
    })
} // End of fn identity_of_mount_point.

/// The canonical form of `path`'s nearest existing ancestor (the path itself when it exists),
/// with every link resolved.
fn resolve_nearest_existing(path: &Path, target: &OsTarget) -> Result<PathBuf, OsError> {
    let existing: &Path = path
        .ancestors()
        .find(|ancestor| ancestor.try_exists().unwrap_or(false))
        .ok_or_else(|| identity_error(target, OsErrorKind::NotFound))?;

    std::fs::canonicalize(existing).map_err(|error| io_identity_error(target, error))
} // End of fn resolve_nearest_existing.

/// `GetVolumePathNameW`: the mount point holding `path`, NUL-terminated.
fn volume_path_name(path: &Path, target: &OsTarget) -> Result<Vec<u16>, OsError> {
    let wide: Vec<u16> = to_wide_nul(path.as_os_str());
    let mut buffer: Vec<u16> = vec![0; MAX_VOLUME_NAME_UNITS];
    // SAFETY: `wide` is NUL-terminated and outlives the call; `buffer` is a live slice whose
    // length the binding passes.
    unsafe { GetVolumePathNameW(PCWSTR(wide.as_ptr()), &mut buffer) }
        .map_err(|error| from_windows(OsOperation::QueryVolumeIdentity, target.clone(), &error))?;

    Ok(nul_terminated(&buffer))
} // End of fn volume_path_name.

/// `GetVolumeNameForVolumeMountPointW`: the `\\?\Volume{...}\` path of a mount point, without
/// its NUL.
fn volume_guid_path(mount_point: &[u16], target: &OsTarget) -> Result<Vec<u16>, OsError> {
    let mut buffer: Vec<u16> = vec![0; MAX_VOLUME_NAME_UNITS];
    // SAFETY: `mount_point` is NUL-terminated and outlives the call; `buffer` is a live slice
    // whose length the binding passes.
    unsafe { GetVolumeNameForVolumeMountPointW(PCWSTR(mount_point.as_ptr()), &mut buffer) }
        .map_err(|error| from_windows(OsOperation::QueryVolumeIdentity, target.clone(), &error))?;

    let text: OsString = from_wide_nul(&buffer);

    Ok(text.encode_wide().collect())
} // End of fn volume_guid_path.

/// The disk numbers of the volume's extents; empty when the volume type has no extents to
/// report (`ERROR_INVALID_FUNCTION` or `ERROR_NOT_SUPPORTED`, for example a RAM disk).
fn disk_numbers(guid_path: &[u16], target: &OsTarget) -> Result<Vec<u32>, OsError> {
    let device: PathBuf = device_of_guid_path(guid_path);
    let handle: OwnedHandle =
        open_handle(&device, FILE_ACCESS_RIGHTS(0), FILE_FLAGS_AND_ATTRIBUTES(0)).map_err(
            |error| from_windows(OsOperation::QueryVolumeIdentity, target.clone(), &error),
        )?;
    let mut reply: Vec<u8> = vec![0; EXTENTS_REPLY_BYTES];
    let result = device_query(
        &handle,
        IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
        &[],
        &mut reply,
    );

    match result {
        Ok(returned) => Ok(disk_numbers_from_extents(
            reply.get(..returned).unwrap_or(&reply),
        )),
        Err(error) if has_no_extents(&error) => Ok(Vec::new()),
        Err(error) => Err(from_windows(
            OsOperation::QueryVolumeIdentity,
            target.clone(),
            &error,
        )),
    } // End of match result.
} // End of fn disk_numbers.

/// True when the failure means "this volume reports no disk extents".
fn has_no_extents(error: &windows::core::Error) -> bool {
    let code: Option<u32> = win32_from_hresult(error.code().0);

    code.is_some_and(|value| value == ERROR_INVALID_FUNCTION.0 || value == ERROR_NOT_SUPPORTED.0)
} // End of fn has_no_extents.

/// The volume device (`\\?\Volume{...}` without the trailing backslash) of a GUID path.
fn device_of_guid_path(guid_path: &[u16]) -> PathBuf {
    let trimmed: &[u16] = guid_path.strip_suffix(&[BACKSLASH]).unwrap_or(guid_path);
    let text: OsString = std::os::windows::ffi::OsStringExt::from_wide(trimmed);

    PathBuf::from(text)
} // End of fn device_of_guid_path.

/// The NUL-terminated mount point of a volume name: `\\.\X:` becomes `X:\`, and a trailing
/// backslash is added when missing.
fn mount_point_units(volume: &WideText) -> Vec<u16> {
    let units: &[u16] = volume.units();
    let device_prefix: Vec<u16> = DEVICE_PREFIX.encode_utf16().collect();
    let body: &[u16] = units
        .strip_prefix(device_prefix.as_slice())
        .unwrap_or(units);
    let has_trailing_slash = body.last() == Some(&BACKSLASH);
    let mut mount: Vec<u16> = Vec::with_capacity(body.len() + 2);

    mount.extend_from_slice(body);

    if !has_trailing_slash {
        mount.push(BACKSLASH);
    } // End of if not has_trailing_slash.

    mount.push(0);
    mount
} // End of fn mount_point_units.

/// The units of `buffer` up to and including its first NUL.
fn nul_terminated(buffer: &[u16]) -> Vec<u16> {
    let end: usize = buffer
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(buffer.len());
    let mut units: Vec<u16> = buffer.get(..end).unwrap_or(buffer).to_vec();

    units.push(0);
    units
} // End of fn nul_terminated.

/// A `QueryVolumeIdentity` error.
fn identity_error(target: &OsTarget, kind: OsErrorKind) -> OsError {
    OsError::new(OsOperation::QueryVolumeIdentity, target.clone(), kind)
} // End of fn identity_error.

/// A `QueryVolumeIdentity` error from an I/O failure.
fn io_identity_error(target: &OsTarget, error: std::io::Error) -> OsError {
    let kind: OsErrorKind = error
        .raw_os_error()
        .and_then(|code| u32::try_from(code).ok())
        .map_or(OsErrorKind::Other, crate::error::kind_from_win32);

    identity_error(target, kind).with_source(error)
} // End of fn io_identity_error.

#[cfg(test)]
mod tests {
    use super::*;

    fn text(units: &[u16]) -> String {
        String::from_utf16_lossy(units)
    } // End of fn text.

    #[test]
    fn device_drive_paths_become_root_mount_points() {
        let device = mount_point_units(&WideText::from_str_units(r"\\.\D:"));
        let root = mount_point_units(&WideText::from_str_units(r"D:\"));
        let guid = mount_point_units(&WideText::from_str_units(r"\\?\Volume{1}"));

        assert_eq!(text(&device), "D:\\\0");
        assert_eq!(text(&root), "D:\\\0");
        assert_eq!(text(&guid), "\\\\?\\Volume{1}\\\0");
    } // End of fn device_drive_paths_become_root_mount_points.

    #[test]
    fn the_guid_device_drops_the_trailing_backslash() {
        let units: Vec<u16> = r"\\?\Volume{1}\".encode_utf16().collect();

        assert_eq!(device_of_guid_path(&units), PathBuf::from(r"\\?\Volume{1}"));
    } // End of fn the_guid_device_drops_the_trailing_backslash.
} // End of mod tests.
