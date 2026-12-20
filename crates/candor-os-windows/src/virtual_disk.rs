//! Read-only VHD/VHDX attach (`AttachVirtualDisk` with `READ_ONLY | NO_DRIVE_LETTER`) for the
//! elevated helper; detached when dropped.
//!
//! Attaching needs `SE_MANAGE_VOLUME_PRIVILEGE` (an administrator), so only `candor-elevated`
//! calls [`attach_read_only`]. The disk gets no drive letter, so nothing else on the machine
//! starts using it, and it is attached read-only, so the image file is never changed. The
//! attachment lasts while the returned value lives (no permanent lifetime flag).
//!
//! Limit (VM-only, unverified): the attached disk is served whole as `\\.\PhysicalDriveN`,
//! partition table included. The recovery scanners expect a volume boot sector at offset 0,
//! so a VHDX with an MBR or GPT (every Windows-made one) is not detected until a partition
//! offset is applied; no CLI path builds this source yet. Results on such images stay listed
//! for the opt-in VM job.

use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use candor_os::{OsError, OsErrorKind, OsOperation, OsTarget, WideText};
use windows::Win32::Foundation::{HANDLE, WIN32_ERROR};
use windows::Win32::Storage::Vhd::{
    ATTACH_VIRTUAL_DISK_FLAG_NO_DRIVE_LETTER, ATTACH_VIRTUAL_DISK_FLAG_READ_ONLY,
    AttachVirtualDisk, DETACH_VIRTUAL_DISK_FLAG_NONE, DetachVirtualDisk,
    GetVirtualDiskPhysicalPath, OPEN_VIRTUAL_DISK_FLAG_NONE, OpenVirtualDisk,
    VIRTUAL_DISK_ACCESS_ATTACH_RO, VIRTUAL_DISK_ACCESS_GET_INFO, VIRTUAL_STORAGE_TYPE,
    VIRTUAL_STORAGE_TYPE_DEVICE_UNKNOWN, VIRTUAL_STORAGE_TYPE_VENDOR_UNKNOWN,
};
use windows::core::{PCWSTR, PWSTR};

use crate::error::from_win32;
use crate::handle::OwnedHandle;
use crate::wide::{from_wide_nul, to_verbatim_wide};

/// The physical path buffer, in UTF-16 units (`\\.\PhysicalDriveN` is far shorter).
const PHYSICAL_PATH_UNITS: usize = 260;

/// A virtual disk attached read-only without a drive letter; detached on drop.
#[derive(Debug)]
pub struct AttachedVirtualDisk {
    /// The virtual disk handle (attach-read-only and get-info access).
    handle: OwnedHandle,
    /// The attached disk's device path (`\\.\PhysicalDriveN`).
    physical_path: WideText,
} // End of struct AttachedVirtualDisk.

impl AttachedVirtualDisk {
    /// The attached disk's device path, to open with `raw_volume::open_volume`.
    #[must_use]
    pub fn physical_path(&self) -> &WideText {
        &self.physical_path
    } // End of fn physical_path.
} // End of impl AttachedVirtualDisk.

/// Opens the VHD or VHDX at `path` and attaches it read-only without a drive letter.
///
/// # Errors
///
/// [`OsError`] with operation `AttachVirtualDisk`; kind `NeedsElevation` without the
/// privilege.
pub fn attach_read_only(path: &Path) -> Result<AttachedVirtualDisk, OsError> {
    let target: OsTarget = OsTarget::Path(path.to_path_buf());
    let handle: OwnedHandle = open_virtual_disk(path, &target)?;

    attach(&handle, &target)?;

    // From here the value's `Drop` detaches, also when the path query below fails.
    let mut attached = AttachedVirtualDisk {
        handle,
        physical_path: WideText::default(),
    };

    attached.physical_path = physical_path(&attached.handle, &target)?;
    Ok(attached)
} // End of fn attach_read_only.

impl Drop for AttachedVirtualDisk {
    fn drop(&mut self) {
        // Drop cannot report an error, so the status is not read: closing the handle also
        // ends a non-permanent attachment, so the disk is released either way.
        // SAFETY: the handle is the open virtual disk `attach_read_only` attached; no provider
        // flags. The handle itself closes afterwards, when the field drops.
        let _detached: WIN32_ERROR =
            unsafe { DetachVirtualDisk(self.handle.raw(), DETACH_VIRTUAL_DISK_FLAG_NONE, 0) };
    } // End of fn drop.
} // End of impl Drop for AttachedVirtualDisk.

/// `OpenVirtualDisk` with attach-read-only and get-info access; the type comes from the file.
fn open_virtual_disk(path: &Path, target: &OsTarget) -> Result<OwnedHandle, OsError> {
    let wide: Vec<u16> = to_verbatim_wide(path);
    let storage_type = VIRTUAL_STORAGE_TYPE {
        DeviceId: VIRTUAL_STORAGE_TYPE_DEVICE_UNKNOWN,
        VendorId: VIRTUAL_STORAGE_TYPE_VENDOR_UNKNOWN,
    };
    let mut raw: HANDLE = HANDLE::default();
    // SAFETY: `storage_type`, `wide` (NUL-terminated) and `raw` outlive the call; no
    // parameters block is passed, so version-1 defaults apply.
    let status: WIN32_ERROR = unsafe {
        OpenVirtualDisk(
            &raw const storage_type,
            PCWSTR(wide.as_ptr()),
            VIRTUAL_DISK_ACCESS_ATTACH_RO | VIRTUAL_DISK_ACCESS_GET_INFO,
            OPEN_VIRTUAL_DISK_FLAG_NONE,
            None,
            &raw mut raw,
        )
    };

    check(status, target)?;

    // SAFETY: `raw` was just returned by OpenVirtualDisk and nothing else holds or closes it.
    let owned: Option<OwnedHandle> = unsafe { OwnedHandle::new(raw) };

    owned.ok_or_else(|| attach_error(target, OsErrorKind::Other))
} // End of fn open_virtual_disk.

/// `AttachVirtualDisk` read-only, without a drive letter, for this handle's lifetime.
fn attach(handle: &OwnedHandle, target: &OsTarget) -> Result<(), OsError> {
    // SAFETY: the handle is an open virtual disk; no security descriptor, parameters or
    // overlapped structure are passed (synchronous call with defaults).
    let status: WIN32_ERROR = unsafe {
        AttachVirtualDisk(
            handle.raw(),
            None,
            ATTACH_VIRTUAL_DISK_FLAG_READ_ONLY | ATTACH_VIRTUAL_DISK_FLAG_NO_DRIVE_LETTER,
            0,
            None,
            None,
        )
    };

    check(status, target)
} // End of fn attach.

/// `GetVirtualDiskPhysicalPath`: the attached disk's `\\.\PhysicalDriveN` path.
fn physical_path(handle: &OwnedHandle, target: &OsTarget) -> Result<WideText, OsError> {
    let mut buffer: Vec<u16> = vec![0; PHYSICAL_PATH_UNITS];
    let mut size_bytes: u32 = u32::try_from(PHYSICAL_PATH_UNITS * 2).unwrap_or(0);
    // SAFETY: `buffer` holds `size_bytes` bytes and outlives the call, as does `size_bytes`.
    let status: WIN32_ERROR = unsafe {
        GetVirtualDiskPhysicalPath(
            handle.raw(),
            &raw mut size_bytes,
            PWSTR(buffer.as_mut_ptr()),
        )
    };

    check(status, target)?;

    let text: std::ffi::OsString = from_wide_nul(&buffer);
    let units: Vec<u16> = text.encode_wide().collect();

    Ok(WideText::from_units(units))
} // End of fn physical_path.

/// `Ok` for `ERROR_SUCCESS`, else the mapped error (`ERROR_PRIVILEGE_NOT_HELD` and access
/// denied read as `NeedsElevation`).
fn check(status: WIN32_ERROR, target: &OsTarget) -> Result<(), OsError> {
    let is_success = status.is_ok();

    if is_success {
        return Ok(());
    } // End of if is_success.

    let mapped: OsError = from_win32(OsOperation::AttachVirtualDisk, target.clone(), status.0);
    let is_denied = mapped.kind() == OsErrorKind::AccessDenied;

    if is_denied {
        let code: i32 = i32::try_from(status.0).unwrap_or(i32::MAX);

        Err(attach_error(target, OsErrorKind::NeedsElevation).with_code(code))
    } else {
        Err(mapped)
    } // End of if is_denied.
} // End of fn check.

/// An `AttachVirtualDisk` error.
fn attach_error(target: &OsTarget, kind: OsErrorKind) -> OsError {
    OsError::new(OsOperation::AttachVirtualDisk, target.clone(), kind)
} // End of fn attach_error.
