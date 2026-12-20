//! `WindowsFileIdentity`: a path's identity read by handle, never following a reparse point
//! and never opening content.
//!
//! A cloud-only placeholder (`FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS` and friends) is refused
//! from its attributes alone (`GetFileAttributesW`), before any handle exists. Otherwise the
//! path is opened with `FILE_READ_ATTRIBUTES` and `FILE_FLAG_OPEN_REPARSE_POINT |
//! FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_NO_RECALL`; the handle also asks for
//! `FILE_WRITE_ATTRIBUTES` only to call `SetFileTime(0xFFFFFFFF)`, which freezes the
//! last-access time (the one write-class access the approved plan allows; nothing is
//! written). `GetFileInformationByHandleEx` gives the file id, sizes, times, attributes and
//! reparse tag; `GetFinalPathNameByHandleW` gives the final path with parent junctions resolved.

use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};

use candor_os::{
    FileAttributes, FileId, FileIdentity, FileIdentityInfo, FileKey, FileTime, OsError,
    OsErrorKind, OsOperation, ReparseTag, Timestamps, VolumeSerial,
};
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_TAG_INFO, FILE_BASIC_INFO, FILE_ID_INFO, FILE_NAME_NORMALIZED,
    FILE_READ_ATTRIBUTES, FILE_STANDARD_INFO, GETFINALPATHNAMEBYHANDLE_FLAGS,
    GetFinalPathNameByHandleW, VOLUME_NAME_DOS,
};

use windows::Win32::Foundation::HANDLE;

use crate::error::{from_win32, from_windows};
use crate::handle::OwnedHandle;
use crate::walker::{
    METADATA_FLAGS, attributes_of, compressed_size, last_error_code, open_preserving_access_time,
    path_target, query_info,
};

/// First buffer size for `GetFinalPathNameByHandleW`, in UTF-16 units.
const FIRST_PATH_UNITS: usize = 512;

/// The longest path Windows returns (`UNICODE_STRING` limit), in UTF-16 units.
const MAX_PATH_UNITS: usize = 32_768;

/// Reads identities by handle.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsFileIdentity;

impl WindowsFileIdentity {
    /// Creates the reader.
    #[must_use]
    pub fn new() -> Self {
        Self
    } // End of fn new.
} // End of impl WindowsFileIdentity.

impl FileIdentity for WindowsFileIdentity {
    fn identify(&self, path: &Path) -> Result<FileIdentityInfo, OsError> {
        identify_as(path, OsOperation::IdentifyFile)
    } // End of fn identify.
} // End of impl FileIdentity for WindowsFileIdentity.

/// Identifies `path`, reporting failures under `operation`.
///
/// # Errors
///
/// [`OsError`] with `operation`: `CloudNotExpanded` for a cloud-only placeholder, or the
/// Win32 failure of the open or a query.
pub(crate) fn identify_as(
    path: &Path,
    operation: OsOperation,
) -> Result<FileIdentityInfo, OsError> {
    refuse_cloud_only(path, operation)?;

    let guarded = open_preserving_access_time(path, FILE_READ_ATTRIBUTES, METADATA_FLAGS)
        .map_err(|error| from_windows(operation, path_target(path), &error))?;

    identity_from_handle(path, &guarded.handle, operation)
} // End of fn identify_as.

/// Fails with `CloudNotExpanded` when `path`'s attributes say its content is not local.
///
/// # Errors
///
/// [`OsError`] with `operation` when the attributes cannot be read or say cloud-only.
pub(crate) fn refuse_cloud_only(path: &Path, operation: OsOperation) -> Result<(), OsError> {
    let attributes = FileAttributes(attributes_of(path, operation)?);
    let is_cloud_only = attributes.is_cloud_only();

    if is_cloud_only {
        return Err(OsError::new(
            operation,
            path_target(path),
            OsErrorKind::CloudNotExpanded,
        ));
    } // End of if is_cloud_only.

    Ok(())
} // End of fn refuse_cloud_only.

/// Builds the identity from an open attribute handle on `path`.
fn identity_from_handle(
    path: &Path,
    handle: &OwnedHandle,
    operation: OsOperation,
) -> Result<FileIdentityInfo, OsError> {
    let to_error = |error: windows::core::Error| from_windows(operation, path_target(path), &error);
    let id_info: FILE_ID_INFO = query_info(handle).map_err(to_error)?;
    let basic: FILE_BASIC_INFO = query_info(handle).map_err(to_error)?;
    let standard: FILE_STANDARD_INFO = query_info(handle).map_err(to_error)?;
    let tag_info: FILE_ATTRIBUTE_TAG_INFO = query_info(handle).map_err(to_error)?;
    let attributes = FileAttributes(basic.FileAttributes);
    let is_reparse = attributes.is_reparse_point();
    let reparse_tag: Option<ReparseTag> = is_reparse.then_some(ReparseTag(tag_info.ReparseTag));
    let final_path: PathBuf = final_path_of(handle, path, operation)?;
    let logical_size: u64 = u64::try_from(standard.EndOfFile).unwrap_or(0);
    let allocated_size: Option<u64> = true_allocated_size(path, attributes, &standard);

    Ok(FileIdentityInfo {
        key: file_key_of(&id_info),
        final_path,
        link_count: standard.NumberOfLinks,
        attributes,
        reparse_tag,
        logical_size,
        allocated_size,
        times: Timestamps {
            created: to_file_time(basic.CreationTime),
            last_write: to_file_time(basic.LastWriteTime),
            last_access: to_file_time(basic.LastAccessTime),
        },
    })
} // End of fn identity_from_handle.

/// The allocation, asking `GetCompressedFileSizeW` for compressed or sparse files (which the
/// handle's `AllocationSize` overstates); never for reparse points, which it would follow.
fn true_allocated_size(
    path: &Path,
    attributes: FileAttributes,
    standard: &FILE_STANDARD_INFO,
) -> Option<u64> {
    let is_packed = attributes.contains(FileAttributes::COMPRESSED)
        || attributes.contains(FileAttributes::SPARSE_FILE);
    let is_plain_file = !attributes.is_directory() && !attributes.is_reparse_point();
    let wants_true_size = is_packed && is_plain_file;

    if wants_true_size {
        // An unreadable true size stays unknown (charged the logical size by the planner).
        compressed_size(path).ok()
    } else {
        u64::try_from(standard.AllocationSize).ok()
    }
} // End of fn true_allocated_size.

/// The file key from a `FILE_ID_INFO`.
fn file_key_of(info: &FILE_ID_INFO) -> FileKey {
    FileKey {
        volume: VolumeSerial(info.VolumeSerialNumber),
        file: FileId(u128::from_le_bytes(info.FileId.Identifier)),
    }
} // End of fn file_key_of.

/// A raw FILETIME as [`FileTime`]; `None` for zero (not set) or negative values.
fn to_file_time(raw: i64) -> Option<FileTime> {
    u64::try_from(raw)
        .ok()
        .filter(|ticks| *ticks != 0)
        .map(FileTime)
} // End of fn to_file_time.

/// The normalized final path of the object behind `handle` (`\\?\` form, losslessly).
///
/// # Errors
///
/// [`OsError`] with `operation` when `GetFinalPathNameByHandleW` fails or the path does not
/// fit the longest Windows path.
pub(crate) fn final_path_of(
    handle: &OwnedHandle,
    path: &Path,
    operation: OsOperation,
) -> Result<PathBuf, OsError> {
    final_path_in(handle.raw(), path, operation, VOLUME_NAME_DOS)
} // End of fn final_path_of.

/// The normalized final path of the object behind the open handle `raw`, with the volume
/// written as `volume` asks (`VOLUME_NAME_DOS` or `VOLUME_NAME_NT`).
///
/// # Errors
///
/// [`OsError`] with `operation` when `GetFinalPathNameByHandleW` fails or the path does not
/// fit the longest Windows path.
pub(crate) fn final_path_in(
    raw: HANDLE,
    path: &Path,
    operation: OsOperation,
    volume: GETFINALPATHNAMEBYHANDLE_FLAGS,
) -> Result<PathBuf, OsError> {
    let flags = GETFINALPATHNAMEBYHANDLE_FLAGS(FILE_NAME_NORMALIZED.0 | volume.0);
    let mut buffer: Vec<u16> = vec![0; FIRST_PATH_UNITS];

    // Two passes at most: the first reports the size needed when the buffer is too small.
    for _attempt in 0..2 {
        // SAFETY: `buffer` is a writable slice the call fills at most to its length; `raw` is
        // only passed by value (a closed or wrong handle makes the call fail, it reads no
        // memory through it).
        let written: u32 = unsafe { GetFinalPathNameByHandleW(raw, &mut buffer, flags) };
        let written_units = usize::try_from(written).unwrap_or(usize::MAX);
        let is_failure = written == 0;
        let fits = written_units < buffer.len();

        if is_failure {
            return Err(from_win32(operation, path_target(path), last_error_code()));
        } // End of if is_failure.

        if fits {
            let units: &[u16] = buffer.get(..written_units).unwrap_or(&buffer);

            return Ok(PathBuf::from(OsString::from_wide(units)));
        } // End of if fits.

        let needed: usize = written_units.min(MAX_PATH_UNITS);

        buffer.resize(needed.max(buffer.len() + 1), 0);
    } // End of for _attempt.

    Err(OsError::new(
        operation,
        path_target(path),
        OsErrorKind::PathTooLong,
    ))
} // End of fn final_path_in.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_zero_and_negative_times_are_unset() {
        assert_eq!(to_file_time(0), None);
        assert_eq!(to_file_time(-5), None);
        assert_eq!(to_file_time(7), Some(FileTime(7)));
    } // End of fn identity_zero_and_negative_times_are_unset.

    #[test]
    fn identity_file_key_reads_the_little_endian_id() {
        let mut info = FILE_ID_INFO {
            VolumeSerialNumber: 9,
            ..FILE_ID_INFO::default()
        };
        info.FileId.Identifier = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

        let key: FileKey = file_key_of(&info);

        assert_eq!(key.volume, VolumeSerial(9));
        assert_eq!(key.file, FileId(1 | (2_u128 << 120)));
    } // End of fn identity_file_key_reads_the_little_endian_id.
} // End of mod tests.
