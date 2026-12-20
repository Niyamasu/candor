//! What the unelevated caller may read, checked by the elevated helper before it copies a
//! snapshot file out (part H.2.2).
//!
//! The helper reads snapshot files with admin rights and writes a copy the user can read, so
//! without a check it would hand out files the user could never open (a snapshot's
//! `System32\config\SAM`, the "HiveNightmare" case). Two checks run on the opened source:
//! its final path (`GetFinalPathNameByHandleW(VOLUME_NAME_NT)`) must lie inside the snapshot
//! device, which rules out a junction in a middle component whose absolute target resolves to
//! the live volume; and `AccessCheck(FILE_READ_DATA)` on the file's own security descriptor
//! against the caller's token (the pipe server's process token, duplicated at identification
//! level) must grant read access.

use std::fs::File;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};

use candor_os::{OsError, OsErrorKind, OsOperation, OsTarget, WideText};
use windows::Win32::Foundation::{HANDLE, WIN32_ERROR};
use windows::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows::Win32::Security::{
    AccessCheck, DACL_SECURITY_INFORMATION, DuplicateToken, GENERIC_MAPPING,
    GROUP_SECURITY_INFORMATION, OBJECT_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
    PRIVILEGE_SET, PSECURITY_DESCRIPTOR, SecurityIdentification, TOKEN_DUPLICATE, TOKEN_QUERY,
};
use windows::Win32::Storage::FileSystem::{
    FILE_ALL_ACCESS, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_DATA,
    VOLUME_NAME_NT,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::core::BOOL;

use crate::error::from_windows;
use crate::handle::OwnedHandle;
use crate::identity::final_path_in;
use crate::security::LocalMemory;

/// The `\\?\GLOBALROOT` prefix a snapshot device object carries before its NT name.
const GLOBALROOT_PREFIX: &str = r"\\?\GLOBALROOT";

/// Room for the privilege set `AccessCheck` may return, in 8-byte units.
const PRIVILEGE_SET_UNITS: usize = 32;

/// The security descriptor parts `AccessCheck` needs.
const CHECK_PARTS: OBJECT_SECURITY_INFORMATION = OBJECT_SECURITY_INFORMATION(
    OWNER_SECURITY_INFORMATION.0 | GROUP_SECURITY_INFORMATION.0 | DACL_SECURITY_INFORMATION.0,
);

/// The caller's token, duplicated at identification level for access checks only.
#[derive(Debug)]
pub struct CallerToken {
    /// The identification-level impersonation token.
    token: OwnedHandle,
} // End of struct CallerToken.

impl CallerToken {
    /// The token of process `pid` (the unelevated Candor process serving the pipe).
    ///
    /// # Errors
    ///
    /// [`OsError`] (`CopyFromShadowCopy`) when the process or its token cannot be opened or
    /// duplicated.
    pub fn of_process(pid: u32) -> Result<Self, OsError> {
        let operation = OsOperation::CopyFromShadowCopy;
        let to_error =
            |error: windows::core::Error| from_windows(operation, OsTarget::System, &error);
        // SAFETY: OpenProcess takes plain values; the returned handle is owned below.
        let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
            .map_err(to_error)?;
        // SAFETY: `raw` was just returned by OpenProcess and nothing else owns it.
        let process: OwnedHandle = unsafe { OwnedHandle::new(raw) }.ok_or_else(gone)?;

        Self::of_process_handle(process.raw())
    } // End of fn of_process.

    /// The token of this process (tests and diagnostics).
    ///
    /// # Errors
    ///
    /// [`OsError`] (`CopyFromShadowCopy`) when the token cannot be opened or duplicated.
    pub fn of_current_process() -> Result<Self, OsError> {
        // SAFETY: GetCurrentProcess returns a pseudo-handle that needs no closing.
        let process: HANDLE = unsafe { GetCurrentProcess() };

        Self::of_process_handle(process)
    } // End of fn of_current_process.

    /// Opens and duplicates the primary token of `process`.
    fn of_process_handle(process: HANDLE) -> Result<Self, OsError> {
        let to_error = |error: windows::core::Error| {
            from_windows(OsOperation::CopyFromShadowCopy, OsTarget::System, &error)
        };
        let mut primary = HANDLE::default();

        // SAFETY: `process` is an open process handle or the current-process pseudo-handle;
        // `primary` is a local out-pointer the call fills with a new handle.
        unsafe { OpenProcessToken(process, TOKEN_DUPLICATE | TOKEN_QUERY, &raw mut primary) }
            .map_err(to_error)?;

        // SAFETY: `primary` was just returned by OpenProcessToken and nothing else owns it.
        let primary_owned: OwnedHandle = unsafe { OwnedHandle::new(primary) }.ok_or_else(gone)?;
        let mut duplicate = HANDLE::default();

        // SAFETY: the source token is open with TOKEN_DUPLICATE; `duplicate` is a local
        // out-pointer the call fills with a new handle.
        unsafe {
            DuplicateToken(
                primary_owned.raw(),
                SecurityIdentification,
                &raw mut duplicate,
            )
        }
        .map_err(to_error)?;

        // SAFETY: `duplicate` was just returned by DuplicateToken and nothing else owns it.
        let token: OwnedHandle = unsafe { OwnedHandle::new(duplicate) }.ok_or_else(gone)?;

        Ok(Self { token })
    } // End of fn of_process_handle.

    /// True when this token is granted `FILE_READ_DATA` on the open file `file`.
    ///
    /// # Errors
    ///
    /// [`OsError`] (`CopyFromShadowCopy`) when the descriptor cannot be read or the check
    /// fails to run.
    pub fn can_read(&self, file: &File, path: &Path) -> Result<bool, OsError> {
        let to_error = |error: windows::core::Error| {
            from_windows(
                OsOperation::CopyFromShadowCopy,
                OsTarget::Path(path.to_path_buf()),
                &error,
            )
        };
        let descriptor: LocalMemory = descriptor_of(file).map_err(to_error)?;

        access_granted(&descriptor, &self.token).map_err(to_error)
    } // End of fn can_read.
} // End of impl CallerToken.

/// The error for a handle the OS returned unusable.
fn gone() -> OsError {
    OsError::new(
        OsOperation::CopyFromShadowCopy,
        OsTarget::System,
        OsErrorKind::ProcessGone,
    )
} // End of fn gone.

/// The owner, group and DACL of the open file (owned, freed on drop).
fn descriptor_of(file: &File) -> windows::core::Result<LocalMemory> {
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    let raw = HANDLE(file.as_raw_handle());
    // SAFETY: the file is open with READ_CONTROL (GENERIC_READ); the part pointers are null;
    // `descriptor` is a local the call fills with a `LocalAlloc` block.
    let status: WIN32_ERROR = unsafe {
        GetSecurityInfo(
            raw,
            SE_FILE_OBJECT,
            CHECK_PARTS,
            None,
            None,
            None,
            None,
            Some(&raw mut descriptor),
        )
    };

    status.ok()?;

    // SAFETY: on success the descriptor was allocated with `LocalAlloc` for the caller, who
    // now owns it.
    let owned: Option<LocalMemory> = unsafe { LocalMemory::new(descriptor.0) };

    owned.ok_or_else(|| windows::core::Error::from(windows::Win32::Foundation::E_POINTER))
} // End of fn descriptor_of.

/// `AccessCheck(FILE_READ_DATA)` of `token` against `descriptor`.
fn access_granted(descriptor: &LocalMemory, token: &OwnedHandle) -> windows::core::Result<bool> {
    let mapping = GENERIC_MAPPING {
        GenericRead: FILE_GENERIC_READ.0,
        GenericWrite: FILE_GENERIC_WRITE.0,
        GenericExecute: FILE_GENERIC_EXECUTE.0,
        GenericAll: FILE_ALL_ACCESS.0,
    };
    let mut privileges: [u64; PRIVILEGE_SET_UNITS] = [0; PRIVILEGE_SET_UNITS];
    let mut privileges_length: u32 =
        u32::try_from(size_of::<[u64; PRIVILEGE_SET_UNITS]>()).unwrap_or(0);
    let mut granted: u32 = 0;
    let mut status = BOOL(0);

    // SAFETY: the descriptor is a valid self-relative descriptor owned by `descriptor`; the
    // token is an identification-level impersonation token; `privileges` is an 8-byte aligned
    // writable buffer of `privileges_length` bytes (room for a PRIVILEGE_SET); every other
    // pointer is a local out-value.
    unsafe {
        AccessCheck(
            descriptor.as_descriptor(),
            token.raw(),
            FILE_READ_DATA.0,
            &raw const mapping,
            Some(privileges.as_mut_ptr().cast::<PRIVILEGE_SET>()),
            &raw mut privileges_length,
            &raw mut granted,
            &raw mut status,
        )
    }?;

    let is_granted = status.as_bool() && granted & FILE_READ_DATA.0 != 0;

    Ok(is_granted)
} // End of fn access_granted.

/// The NT path (`\Device\...\file`) of the open file.
///
/// # Errors
///
/// [`OsError`] (`CopyFromShadowCopy`) when the final path cannot be read.
pub fn nt_path_of(file: &File, path: &Path) -> Result<PathBuf, OsError> {
    let raw = HANDLE(file.as_raw_handle());

    final_path_in(raw, path, OsOperation::CopyFromShadowCopy, VOLUME_NAME_NT)
} // End of fn nt_path_of.

/// True when the NT path `final_nt` lies inside the snapshot device `device`
/// (`\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN`), ASCII case ignored.
#[must_use]
pub fn is_inside_snapshot(final_nt: &Path, device: &WideText) -> bool {
    'done: {
        let Some(device_text) = device.to_string_exact() else {
            break 'done false;
        }; // End of let-else device_text.
        let Some(nt_device) = device_text.strip_prefix(GLOBALROOT_PREFIX) else {
            break 'done false;
        }; // End of let-else nt_device.
        let Some(final_text) = final_nt.to_str() else {
            break 'done false;
        }; // End of let-else final_text.
        let prefix: String = format!("{}\\", nt_device.trim_end_matches('\\'));
        let Some(head) = final_text.get(..prefix.len()) else {
            break 'done false;
        }; // End of let-else head.
        let has_device = !nt_device.trim_end_matches('\\').is_empty();
        let has_rest = final_text.len() > prefix.len();

        has_device && has_rest && head.eq_ignore_ascii_case(&prefix)
    } // End of block 'done.
} // End of fn is_inside_snapshot.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::{ParsedDescriptor, SecurityTarget, apply_dacl};

    fn sandbox(name: &str) -> Option<candor_testkit::Sandbox> {
        match candor_testkit::Sandbox::new(name) {
            Ok(created) => Some(created),
            Err(candor_testkit::SandboxError::RootNotSet) => {
                eprintln!("skipped: CANDOR_TEST_ROOT is not set");
                None
            }
            Err(other) => panic!("sandbox: {other}"),
        }
    }

    #[test]
    fn a_path_inside_the_snapshot_device_is_accepted() {
        let device = WideText::from(r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3");

        assert!(is_inside_snapshot(
            Path::new(r"\Device\HarddiskVolumeShadowCopy3\Users\me\a.txt"),
            &device
        ));
        assert!(is_inside_snapshot(
            Path::new(r"\device\harddiskvolumeshadowcopy3\a.txt"),
            &device
        ));
    }

    #[test]
    fn a_path_that_left_the_snapshot_is_refused() {
        let device = WideText::from(r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3");

        for outside in [
            r"\Device\HarddiskVolume3\Windows\System32\config\SAM",
            r"\Device\HarddiskVolumeShadowCopy31\a.txt",
            r"\Device\HarddiskVolumeShadowCopy3",
            r"\Device\HarddiskVolumeShadowCopy3\",
            "",
        ] {
            assert!(
                !is_inside_snapshot(Path::new(outside), &device),
                "{outside}"
            );
        }
        assert!(!is_inside_snapshot(
            Path::new(r"\Device\X\a"),
            &WideText::from(r"\Device\X")
        ));
    }

    #[test]
    fn the_caller_can_read_its_own_file() {
        let Some(sandbox) = sandbox("caller-access-own") else {
            return;
        };
        let path = sandbox.path().join("mine.bin");

        std::fs::write(&path, b"data").unwrap();

        let file = File::open(&path).unwrap();
        let caller = CallerToken::of_current_process().unwrap();

        assert!(caller.can_read(&file, &path).unwrap());
    }

    #[test]
    fn a_file_the_caller_may_not_read_is_refused() {
        let Some(sandbox) = sandbox("caller-access-denied") else {
            return;
        };
        let path = sandbox.path().join("secret.bin");

        std::fs::write(&path, b"data").unwrap();

        let file = File::open(&path).unwrap();
        // Everyone is denied FILE_READ_DATA but keeps every other right, so the sandbox can
        // still delete the file afterwards.
        let parsed = ParsedDescriptor::parse("D:P(D;;0x1;;;WD)(A;;FA;;;WD)").unwrap();

        apply_dacl(SecurityTarget::Named(&path), &parsed).unwrap();

        let caller = CallerToken::of_current_process().unwrap();

        assert!(!caller.can_read(&file, &path).unwrap());
    }
} // End of mod tests.
