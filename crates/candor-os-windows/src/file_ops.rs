//! `WindowsFileOperations`: the side effects of quarantine, restore and purge.
//!
//! - `capture`: identity by handle ([`crate::identity`]), owner/group/DACL as SDDL
//!   ([`crate::security`]) and alternate streams ([`crate::streams`]); no content is read.
//! - `rename_same_volume`: refuses different volumes first (volume serial of the source by
//!   handle against the destination folder's), then `MoveFileExW` with
//!   `MOVEFILE_WRITE_THROUGH` and never `MOVEFILE_COPY_ALLOWED` or `MOVEFILE_REPLACE_EXISTING`.
//! - `copy_new`: `CopyFileExW` with `COPY_FILE_FAIL_IF_EXISTS | COPY_FILE_COPY_SYMLINK`.
//! - `apply_metadata`: `SetFileTime` on a handle opened with `FILE_WRITE_ATTRIBUTES` and
//!   `FILE_FLAG_OPEN_REPARSE_POINT`, then `SetFileAttributesW`, then `SetNamedSecurityInfoW`
//!   (the owner when the OS allows it, then the DACL), reporting which parts were applied.
//! - `create_private_dir`: `CreateDirectoryW` with an explicit protected DACL (current user and
//!   SYSTEM, full control) for the folder and each missing parent, refusing a reparse point or
//!   a foreign owner anywhere below the volume root, then `FILE_ATTRIBUTE_HIDDEN`
//!   (`private_dir`).
//! - `delete_permanently`: `DeleteFileW` / `RemoveDirectoryW` on the path itself (a link is
//!   removed as itself, never its target).
//!
//! Links (name-surrogate reparse points) never go through a by-path call that would follow
//! them: their security goes through a handle and their attributes through
//! `SetFileInformationByHandle` on the link's own handle.

use std::path::Path;

use candor_os::{
    CapturedMetadata, FileAttributes, FileIdentityInfo, FileOperations, FileTime, Limitation,
    LimitationSeverity, Message, MetadataApplied, OsError, OsErrorKind, OsOperation, StreamInfo,
    VolumeSerial,
};
use windows::Win32::Foundation::{ERROR_NOT_SAME_DEVICE, FILETIME};

use windows::Win32::Storage::FileSystem::{
    COPY_FILE_COPY_SYMLINK, COPY_FILE_FAIL_IF_EXISTS, COPYFILE_FLAGS, CopyFileExW, DeleteFileW,
    FILE_ACCESS_RIGHTS, FILE_ATTRIBUTE_NORMAL, FILE_BASIC_INFO, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAGS_AND_ATTRIBUTES, FILE_ID_INFO, FILE_READ_ATTRIBUTES, FILE_WRITE_ATTRIBUTES,
    FileBasicInfo, MOVEFILE_WRITE_THROUGH, MoveFileExW, READ_CONTROL, RemoveDirectoryW,
    SetFileAttributesW, SetFileInformationByHandle, SetFileTime, WRITE_DAC, WRITE_OWNER,
};
use windows::core::PCWSTR;

use crate::error::{from_windows, win32_from_hresult};
use crate::handle::OwnedHandle;
use crate::identity::{identify_as, refuse_cloud_only};
use crate::private_dir;
use crate::security::{ParsedDescriptor, SecurityTarget, apply_dacl, apply_owner, read_sddl};
use crate::streams::list_streams;
use crate::walker::{METADATA_FLAGS, attributes_of, open_handle, path_target, query_info};
use crate::wide::to_verbatim_wide;

/// The attribute bits `SetFileAttributesW` can set; the others (directory, reparse point,
/// compression, sparse, encryption, cloud state) belong to the file system.
const SETTABLE_ATTRIBUTES: u32 = FileAttributes::READONLY
    | FileAttributes::HIDDEN
    | FileAttributes::SYSTEM
    | FileAttributes::ARCHIVE
    | FileAttributes::TEMPORARY
    | FileAttributes::OFFLINE
    | NOT_CONTENT_INDEXED;

/// `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED`.
const NOT_CONTENT_INDEXED: u32 = 0x0000_2000;

/// Message id: the owner could not be restored.
const OWNER_NOT_RESTORED_WHAT: &str = "os-clean-owner-not-restored";
/// Message id: why the owner could not be restored.
const OWNER_NOT_RESTORED_WHY: &str = "os-clean-owner-needs-privilege";
/// Message id: how to restore the owner.
const OWNER_NOT_RESTORED_HOW: &str = "os-clean-owner-restore-elevated";
/// Message id: the DACL was not restored.
const DACL_NOT_RESTORED_WHAT: &str = "os-clean-dacl-not-restored";
/// Message id: why the DACL was not restored.
const DACL_NOT_RESTORED_WHY: &str = "os-clean-dacl-not-captured";

/// The Windows file operations behind quarantine, restore and purge.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsFileOperations;

impl WindowsFileOperations {
    /// Creates the operations.
    #[must_use]
    pub fn new() -> Self {
        Self
    } // End of fn new.
} // End of impl WindowsFileOperations.

impl FileOperations for WindowsFileOperations {
    fn capture(&self, path: &Path) -> Result<CapturedMetadata, OsError> {
        let operation = OsOperation::CaptureMetadata;
        let to_error =
            |error: windows::core::Error| from_windows(operation, path_target(path), &error);
        let identity: FileIdentityInfo = identify_as(path, operation)?;
        let is_link = is_link(&identity);
        let sddl: Option<String> = if is_link {
            let handle = open_link_handle(path, READ_CONTROL).map_err(to_error)?;

            read_sddl(SecurityTarget::Handle(&handle)).map_err(to_error)?
        } else {
            read_sddl(SecurityTarget::Named(path)).map_err(to_error)?
        }; // End of if is_link.
        // A link's own streams cannot be listed without following it; links carry none here.
        let streams: Vec<StreamInfo> = if is_link {
            Vec::new()
        } else {
            list_streams(path).map_err(to_error)?
        }; // End of if is_link.

        Ok(CapturedMetadata {
            identity,
            sddl,
            sacl_captured: false,
            streams,
        })
    } // End of fn capture.

    fn rename_same_volume(&self, from: &Path, to: &Path) -> Result<(), OsError> {
        let operation = OsOperation::MoveFile;
        let source_volume: VolumeSerial = identify_as(from, operation)?.key.volume;
        let target_volume: VolumeSerial = destination_volume(to, operation)?;
        let is_other_volume = source_volume != target_volume;

        if is_other_volume {
            return Err(OsError::new(
                operation,
                path_target(to),
                OsErrorKind::Unsupported,
            ));
        } // End of if is_other_volume.

        move_write_through(from, to).map_err(|error| move_error(to, &error))
    } // End of fn rename_same_volume.

    fn copy_new(&self, from: &Path, to: &Path) -> Result<(), OsError> {
        let operation = OsOperation::CopyFile;

        refuse_cloud_only(from, operation)?;

        let from_wide: Vec<u16> = to_verbatim_wide(from);
        let to_wide: Vec<u16> = to_verbatim_wide(to);
        let flags = COPYFILE_FLAGS(COPY_FILE_FAIL_IF_EXISTS.0 | COPY_FILE_COPY_SYMLINK.0);
        // SAFETY: both paths are NUL-terminated and outlive the call; no progress routine,
        // context or cancel flag; FAIL_IF_EXISTS never overwrites.
        unsafe {
            CopyFileExW(
                PCWSTR(from_wide.as_ptr()),
                PCWSTR(to_wide.as_ptr()),
                None,
                None,
                None,
                flags,
            )
        }
        .map_err(|error| from_windows(operation, path_target(to), &error))
    } // End of fn copy_new.

    fn apply_metadata(
        &self,
        path: &Path,
        metadata: &CapturedMetadata,
    ) -> Result<MetadataApplied, OsError> {
        let to_error = |error: windows::core::Error| {
            from_windows(OsOperation::ApplyMetadata, path_target(path), &error)
        };
        let is_link = is_link(&metadata.identity);

        apply_times(path, &metadata.identity).map_err(to_error)?;
        apply_attributes(path, metadata.identity.attributes, is_link).map_err(to_error)?;

        let (dacl, owner) = match metadata.sddl.as_deref() {
            Some(sddl) => apply_security(path, sddl, is_link).map_err(to_error)?,
            None => (false, false),
        }; // End of match metadata.sddl.

        Ok(MetadataApplied {
            times: true,
            attributes: true,
            dacl,
            owner,
        })
    } // End of fn apply_metadata.

    fn create_private_dir(&self, path: &Path) -> Result<(), OsError> {
        private_dir::create_private_dir(path)
    } // End of fn create_private_dir.

    fn delete_permanently(&self, path: &Path) -> Result<(), OsError> {
        let operation = OsOperation::DeleteFile;
        let attributes = FileAttributes(attributes_of(path, operation)?);
        let wide: Vec<u16> = to_verbatim_wide(path);
        let is_directory = attributes.is_directory();
        let to_error =
            |error: windows::core::Error| from_windows(operation, path_target(path), &error);

        if is_directory {
            // SAFETY: `wide` is a NUL-terminated path that outlives the call; a folder link is
            // removed as itself and a real folder only when empty.
            return unsafe { RemoveDirectoryW(PCWSTR(wide.as_ptr())) }.map_err(to_error);
        } // End of if is_directory.

        clear_read_only(&wide, attributes).map_err(to_error)?;

        // SAFETY: `wide` is a NUL-terminated path that outlives the call; a file link is
        // deleted as itself, never its target.
        unsafe { DeleteFileW(PCWSTR(wide.as_ptr())) }.map_err(to_error)
    } // End of fn delete_permanently.
} // End of impl FileOperations for WindowsFileOperations.

/// The limitations a restore reports for the parts of `applied` that were not written back.
#[must_use]
pub fn metadata_limitations(applied: &MetadataApplied) -> Vec<Limitation> {
    let mut limitations: Vec<Limitation> = Vec::new();
    let is_owner_missing = !applied.owner;
    let is_dacl_missing = !applied.dacl;

    if is_owner_missing {
        let owner = Limitation::new(
            Message::new(OWNER_NOT_RESTORED_WHAT),
            Message::new(OWNER_NOT_RESTORED_WHY),
            LimitationSeverity::Partial,
        )
        .with_how_to_enable(Message::new(OWNER_NOT_RESTORED_HOW));

        limitations.push(owner);
    } // End of if is_owner_missing.

    if is_dacl_missing {
        limitations.push(Limitation::new(
            Message::new(DACL_NOT_RESTORED_WHAT),
            Message::new(DACL_NOT_RESTORED_WHY),
            LimitationSeverity::Partial,
        ));
    } // End of if is_dacl_missing.

    limitations
} // End of fn metadata_limitations.

/// True when the identity is a link (a name-surrogate reparse point).
fn is_link(identity: &FileIdentityInfo) -> bool {
    identity
        .reparse_tag
        .is_some_and(candor_os::ReparseTag::is_name_surrogate)
} // End of fn is_link.

/// Opens a link itself (never its target) with `access` plus attribute reads.
fn open_link_handle(
    path: &Path,
    access: windows::Win32::Storage::FileSystem::FILE_ACCESS_RIGHTS,
) -> windows::core::Result<OwnedHandle> {
    open_handle(path, access | FILE_READ_ATTRIBUTES, METADATA_FLAGS)
} // End of fn open_link_handle.

/// The volume serial of the folder that will hold `to` (opened by handle, following links in
/// its own path as the move would).
fn destination_volume(to: &Path, operation: OsOperation) -> Result<VolumeSerial, OsError> {
    let to_error = |error: windows::core::Error| from_windows(operation, path_target(to), &error);
    let Some(parent) = to.parent() else {
        return Err(OsError::new(
            operation,
            path_target(to),
            OsErrorKind::NotFound,
        ));
    }; // End of let-else parent.
    let handle =
        open_handle(parent, FILE_READ_ATTRIBUTES, FILE_FLAG_BACKUP_SEMANTICS).map_err(to_error)?;
    let info: FILE_ID_INFO = query_info(&handle).map_err(to_error)?;

    Ok(VolumeSerial(info.VolumeSerialNumber))
} // End of fn destination_volume.

/// One same-volume `MoveFileExW`, written through, never copying or replacing.
fn move_write_through(from: &Path, to: &Path) -> windows::core::Result<()> {
    let from_wide: Vec<u16> = to_verbatim_wide(from);
    let to_wide: Vec<u16> = to_verbatim_wide(to);

    // SAFETY: both paths are NUL-terminated and outlive the call; WRITE_THROUGH without
    // COPY_ALLOWED or REPLACE_EXISTING only renames and fails when `to` exists.
    unsafe {
        MoveFileExW(
            PCWSTR(from_wide.as_ptr()),
            PCWSTR(to_wide.as_ptr()),
            MOVEFILE_WRITE_THROUGH,
        )
    }
} // End of fn move_write_through.

/// A move failure; "not the same device" is reported as `Unsupported`.
fn move_error(to: &Path, error: &windows::core::Error) -> OsError {
    let code: Option<u32> = win32_from_hresult(error.code().0);
    let is_cross_volume = code == Some(ERROR_NOT_SAME_DEVICE.0);

    if is_cross_volume {
        OsError::new(
            OsOperation::MoveFile,
            path_target(to),
            OsErrorKind::Unsupported,
        )
    } else {
        from_windows(OsOperation::MoveFile, path_target(to), error)
    }
} // End of fn move_error.

/// A [`FileTime`] as a Win32 `FILETIME`.
fn to_filetime(time: FileTime) -> FILETIME {
    let ticks: u64 = time.0;
    let low: u32 = u32::try_from(ticks & u64::from(u32::MAX)).unwrap_or(u32::MAX);
    let high: u32 = u32::try_from(ticks >> 32).unwrap_or(u32::MAX);

    FILETIME {
        dwLowDateTime: low,
        dwHighDateTime: high,
    }
} // End of fn to_filetime.

/// Writes the captured times through a handle on the object itself; unset times are left.
fn apply_times(path: &Path, identity: &FileIdentityInfo) -> windows::core::Result<()> {
    let handle = open_handle(path, FILE_WRITE_ATTRIBUTES, METADATA_FLAGS)?;
    let created: Option<FILETIME> = identity.times.created.map(to_filetime);
    let accessed: Option<FILETIME> = identity.times.last_access.map(to_filetime);
    let written: Option<FILETIME> = identity.times.last_write.map(to_filetime);
    let created_pointer: Option<*const FILETIME> = created.as_ref().map(std::ptr::from_ref);
    let accessed_pointer: Option<*const FILETIME> = accessed.as_ref().map(std::ptr::from_ref);
    let written_pointer: Option<*const FILETIME> = written.as_ref().map(std::ptr::from_ref);

    // SAFETY: the handle is open with FILE_WRITE_ATTRIBUTES; each pointer is null or points
    // to a local FILETIME that outlives the call.
    unsafe {
        SetFileTime(
            handle.raw(),
            created_pointer,
            accessed_pointer,
            written_pointer,
        )
    }
} // End of fn apply_times.

/// The settable part of `attributes`, or `FILE_ATTRIBUTE_NORMAL` when none is set.
fn settable_attributes(attributes: FileAttributes) -> u32 {
    let settable: u32 = attributes.0 & SETTABLE_ATTRIBUTES;
    let is_plain = settable == 0;

    if is_plain {
        FILE_ATTRIBUTE_NORMAL.0
    } else {
        settable
    }
} // End of fn settable_attributes.

/// Writes the settable attributes: `SetFileAttributesW` for ordinary objects, the link's own
/// handle (`FileBasicInfo`, times left unchanged) for links.
fn apply_attributes(
    path: &Path,
    attributes: FileAttributes,
    is_link: bool,
) -> windows::core::Result<()> {
    let value: u32 = settable_attributes(attributes);

    if is_link {
        return set_link_attributes(path, value);
    } // End of if is_link.

    let wide: Vec<u16> = to_verbatim_wide(path);

    // SAFETY: `wide` is a NUL-terminated path that outlives the call.
    unsafe { SetFileAttributesW(PCWSTR(wide.as_ptr()), FILE_FLAGS_AND_ATTRIBUTES(value)) }
} // End of fn apply_attributes.

/// Sets a link's own attributes through its handle.
fn set_link_attributes(path: &Path, value: u32) -> windows::core::Result<()> {
    let handle = open_handle(path, FILE_WRITE_ATTRIBUTES, METADATA_FLAGS)?;

    set_attributes_by_handle(&handle, FileAttributes(value))
} // End of fn set_link_attributes.

/// Sets the settable bits of `attributes` on the object behind `handle` (opened with
/// `FILE_WRITE_ATTRIBUTES`); zero times mean "leave unchanged".
///
/// # Errors
///
/// The `windows` error of `SetFileInformationByHandle`.
pub(crate) fn set_attributes_by_handle(
    handle: &OwnedHandle,
    attributes: FileAttributes,
) -> windows::core::Result<()> {
    let info = FILE_BASIC_INFO {
        FileAttributes: settable_attributes(attributes),
        ..FILE_BASIC_INFO::default()
    };
    let size = u32::try_from(size_of::<FILE_BASIC_INFO>()).unwrap_or(u32::MAX);

    // SAFETY: the caller opened the handle with FILE_WRITE_ATTRIBUTES; `info` is a local
    // FILE_BASIC_INFO of `size` bytes, the layout FileBasicInfo expects.
    unsafe {
        SetFileInformationByHandle(handle.raw(), FileBasicInfo, (&raw const info).cast(), size)
    }
} // End of fn set_attributes_by_handle.

/// Writes, when allowed, the owner and then the DACL from `sddl`; returns (dacl, owner)
/// applied.
fn apply_security(path: &Path, sddl: &str, is_link: bool) -> windows::core::Result<(bool, bool)> {
    let parsed = ParsedDescriptor::parse(sddl)?;

    if is_link {
        let access = link_security_access(sddl);
        let handle = open_link_handle(path, access)?;

        return write_owner_then_dacl(SecurityTarget::Handle(&handle), &parsed);
    } // End of if is_link.

    write_owner_then_dacl(SecurityTarget::Named(path), &parsed)
} // End of fn apply_security.

/// The rights a link's security write needs: `WRITE_OWNER` only when the SDDL names an owner.
fn link_security_access(sddl: &str) -> FILE_ACCESS_RIGHTS {
    let names_owner = sddl.starts_with("O:");

    if names_owner {
        READ_CONTROL | WRITE_DAC | WRITE_OWNER
    } else {
        READ_CONTROL | WRITE_DAC
    } // End of if names_owner.
} // End of fn link_security_access.

/// Writes the owner first, then the DACL: a restored DACL that leaves the current user out
/// would otherwise deny the later owner write and report a spurious "owner not restored".
fn write_owner_then_dacl(
    target: SecurityTarget<'_>,
    parsed: &ParsedDescriptor,
) -> windows::core::Result<(bool, bool)> {
    let owner: bool = apply_owner(target, parsed)?;
    let dacl: bool = apply_dacl(target, parsed)?;

    Ok((dacl, owner))
} // End of fn write_owner_then_dacl.

/// Clears the read-only bit of an ordinary file before its deletion.
fn clear_read_only(wide: &[u16], attributes: FileAttributes) -> windows::core::Result<()> {
    let is_read_only = attributes.contains(FileAttributes::READONLY);
    let is_reparse = attributes.is_reparse_point();
    let can_delete_as_is = !is_read_only || is_reparse;

    if can_delete_as_is {
        return Ok(());
    } // End of if can_delete_as_is.

    let cleared: u32 =
        settable_attributes(FileAttributes(attributes.0 & !FileAttributes::READONLY));

    // SAFETY: `wide` is a NUL-terminated path that outlives the call.
    unsafe { SetFileAttributesW(PCWSTR(wide.as_ptr()), FILE_FLAGS_AND_ATTRIBUTES(cleared)) }
} // End of fn clear_read_only.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_ops_settable_attributes_drop_file_system_bits() {
        let attributes = FileAttributes(
            FileAttributes::READONLY
                | FileAttributes::ARCHIVE
                | FileAttributes::DIRECTORY
                | FileAttributes::COMPRESSED,
        );

        assert_eq!(
            settable_attributes(attributes),
            FileAttributes::READONLY | FileAttributes::ARCHIVE
        );
        assert_eq!(
            settable_attributes(FileAttributes(FileAttributes::DIRECTORY)),
            FILE_ATTRIBUTE_NORMAL.0
        );
    } // End of fn file_ops_settable_attributes_drop_file_system_bits.

    #[test]
    fn file_ops_filetime_splits_into_halves() {
        let converted: FILETIME = to_filetime(FileTime(0x0000_0001_0000_0002));

        assert_eq!(converted.dwHighDateTime, 1);
        assert_eq!(converted.dwLowDateTime, 2);
    } // End of fn file_ops_filetime_splits_into_halves.

    #[test]
    fn file_ops_limitations_list_only_missing_parts() {
        let all = MetadataApplied {
            times: true,
            attributes: true,
            dacl: true,
            owner: true,
        };
        let no_owner = MetadataApplied {
            owner: false,
            ..all
        };

        assert!(metadata_limitations(&all).is_empty());

        let limitations: Vec<Limitation> = metadata_limitations(&no_owner);

        assert_eq!(limitations.len(), 1);
        assert_eq!(limitations[0].what().id(), OWNER_NOT_RESTORED_WHAT);
    } // End of fn file_ops_limitations_list_only_missing_parts.

    #[test]
    fn file_ops_cross_volume_move_error_is_unsupported() {
        let error = windows::core::Error::from(ERROR_NOT_SAME_DEVICE);
        let mapped: OsError = move_error(Path::new(r"E:\x"), &error);

        assert_eq!(mapped.kind(), OsErrorKind::Unsupported);
    } // End of fn file_ops_cross_volume_move_error_is_unsupported.
} // End of mod tests.
