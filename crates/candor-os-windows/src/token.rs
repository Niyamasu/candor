//! The current process token: elevation state, the user's SID and a scoped
//! `SeRestorePrivilege`, plus the `LocalFree` owner the security calls share.

use core::ffi::c_void;

use candor_os::{OsError, OsErrorKind, OsOperation, OsTarget};
use windows::Win32::Foundation::{
    ERROR_NOT_ALL_ASSIGNED, GetLastError, HANDLE, HLOCAL, LUID, LocalFree,
};
use windows::Win32::Security::{
    AdjustTokenPrivileges, GetTokenInformation, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW,
    SE_PRIVILEGE_ENABLED, SE_RESTORE_NAME, TOKEN_ACCESS_MASK, TOKEN_ADJUST_PRIVILEGES,
    TOKEN_ELEVATION, TOKEN_PRIVILEGES, TOKEN_QUERY, TokenElevation,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::error::from_windows;
use crate::handle::OwnedHandle;

/// Memory returned by a Win32 call that the caller frees with `LocalFree`; freed on drop.
#[derive(Debug)]
pub(crate) struct LocalMemory(*mut c_void);

impl LocalMemory {
    /// Takes ownership of `pointer`; `None` for a null pointer.
    ///
    /// # Safety
    ///
    /// `pointer` must come from a call documented to allocate it with `LocalAlloc` (for example
    /// `ConvertSidToStringSidW` or `GetSecurityInfo`), and nothing else may free it.
    pub(crate) unsafe fn new(pointer: *mut c_void) -> Option<Self> {
        let is_null = pointer.is_null();

        if is_null { None } else { Some(Self(pointer)) } // End of if is_null.
    } // End of fn new.

    /// The pointer, still owned by `self`.
    pub(crate) fn as_ptr(&self) -> *mut c_void {
        self.0
    } // End of fn as_ptr.
} // End of impl LocalMemory.

impl Drop for LocalMemory {
    fn drop(&mut self) {
        // SAFETY: the pointer came from LocalAlloc (see `new`) and is freed only here, once.
        //
        // A non-null return means the free failed; drop cannot report it and nothing else holds
        // the memory, so the result is deliberately ignored.
        let _: HLOCAL = unsafe { LocalFree(Some(HLOCAL(self.0))) };
    } // End of fn drop.
} // End of impl Drop for LocalMemory.

/// True when the current process runs elevated (`TokenElevation`).
///
/// # Errors
///
/// [`OsError`] with operation `Elevate` when the token cannot be read.
pub fn is_elevated() -> Result<bool, OsError> {
    let token: OwnedHandle = open_process_token(TOKEN_QUERY)?;
    let mut elevation = TOKEN_ELEVATION::default();
    let size: u32 = size_of_u32::<TOKEN_ELEVATION>();
    let mut returned: u32 = 0;
    let buffer: *mut c_void = (&raw mut elevation).cast();

    // SAFETY: `buffer` points to a live TOKEN_ELEVATION of `size` bytes, the class that fills
    // exactly that struct; `returned` is a valid out pointer.
    let read = unsafe {
        GetTokenInformation(
            token.raw(),
            TokenElevation,
            Some(buffer),
            size,
            &raw mut returned,
        )
    };

    read.map_err(|error| from_windows(OsOperation::Elevate, OsTarget::System, &error))?;
    Ok(elevation.TokenIsElevated != 0)
} // End of fn is_elevated.

/// The current user's SID in string form (`S-1-5-21-...`).
///
/// # Errors
///
/// [`OsError`] with operation `Elevate` when the token or the SID cannot be read.
pub fn current_user_sid_string() -> Result<String, OsError> {
    crate::security::current_user_sid()
        .map_err(|error| from_windows(OsOperation::Elevate, OsTarget::System, &error))
} // End of fn current_user_sid_string.

/// `SeRestorePrivilege` enabled on the process token while the guard lives (when the token
/// holds it, which only an elevated token does); the previous state comes back on drop.
///
/// With it, a handle opened with backup semantics gets `WRITE_DAC` and `WRITE_OWNER` whatever
/// the DACL says, and any SID can be written as the owner, which an elevated owner restore
/// needs. Without it (an unelevated token) nothing changes and the guard does nothing.
#[derive(Debug)]
pub(crate) struct RestorePrivilege {
    /// The token, opened for adjusting and querying privileges.
    token: OwnedHandle,
    /// The privilege's state before the guard, restored on drop.
    previous: TOKEN_PRIVILEGES,
    /// True when the guard changed the token and must restore it.
    must_restore: bool,
} // End of struct RestorePrivilege.

impl RestorePrivilege {
    /// Enables `SeRestorePrivilege` on the process token when the token holds it.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `Elevate` when the token cannot be opened or adjusted.
    pub(crate) fn enable() -> Result<Self, OsError> {
        let token: OwnedHandle = open_process_token(TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY)?;
        let wanted = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: restore_privilege_id()?,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        let mut previous = TOKEN_PRIVILEGES::default();
        let mut returned: u32 = 0;

        // SAFETY: the token is open with TOKEN_ADJUST_PRIVILEGES; `wanted` and `previous` are
        // live locals of the size passed, and `returned` is a valid out pointer.
        let adjusted = unsafe {
            AdjustTokenPrivileges(
                token.raw(),
                false,
                Some(&raw const wanted),
                size_of_u32::<TOKEN_PRIVILEGES>(),
                Some(&raw mut previous),
                Some(&raw mut returned),
            )
        };

        adjusted.map_err(|error| from_windows(OsOperation::Elevate, OsTarget::System, &error))?;

        // SAFETY: GetLastError has no preconditions; it is read right after the call above,
        // which reports "not held" only through it.
        let is_not_held = unsafe { GetLastError() } == ERROR_NOT_ALL_ASSIGNED;

        Ok(Self {
            token,
            previous,
            must_restore: !is_not_held,
        })
    } // End of fn enable.
} // End of impl RestorePrivilege.

impl Drop for RestorePrivilege {
    fn drop(&mut self) {
        let must_restore = self.must_restore;

        if must_restore {
            // SAFETY: the token is still open with TOKEN_ADJUST_PRIVILEGES; `previous` is the
            // state the enabling call returned; no new previous state is asked for.
            //
            // Drop cannot report a failure; the privilege then stays enabled only until this
            // short-lived helper process exits, so the result is deliberately ignored.
            let _: windows::core::Result<()> = unsafe {
                AdjustTokenPrivileges(
                    self.token.raw(),
                    false,
                    Some(&raw const self.previous),
                    0,
                    None,
                    None,
                )
            };
        } // End of if must_restore.
    } // End of fn drop.
} // End of impl Drop for RestorePrivilege.

/// The local id of `SeRestorePrivilege`.
fn restore_privilege_id() -> Result<LUID, OsError> {
    let mut luid = LUID::default();

    // SAFETY: a null system name means the local system; the name is a static wide string;
    // `luid` is a valid out pointer.
    let found = unsafe { LookupPrivilegeValueW(None, SE_RESTORE_NAME, &raw mut luid) };

    found.map_err(|error| from_windows(OsOperation::Elevate, OsTarget::System, &error))?;
    Ok(luid)
} // End of fn restore_privilege_id.

/// Opens the current process token with `access`.
fn open_process_token(access: TOKEN_ACCESS_MASK) -> Result<OwnedHandle, OsError> {
    let mut raw = HANDLE::default();

    // SAFETY: GetCurrentProcess has no preconditions and returns a pseudo-handle.
    let process: HANDLE = unsafe { GetCurrentProcess() };

    // SAFETY: `process` is the current-process pseudo-handle; `raw` is a valid out pointer.
    let opened = unsafe { OpenProcessToken(process, access, &raw mut raw) };

    opened.map_err(|error| from_windows(OsOperation::Elevate, OsTarget::System, &error))?;

    // SAFETY: OpenProcessToken just returned this handle to us; nothing else owns it.
    let owned: Option<OwnedHandle> = unsafe { OwnedHandle::new(raw) };

    owned.ok_or_else(invalid_token)
} // End of fn open_process_token.

/// The size of `T` as the `u32` Win32 length parameters take.
fn size_of_u32<T>() -> u32 {
    u32::try_from(size_of::<T>()).unwrap_or(u32::MAX)
} // End of fn size_of_u32.

/// The error for a token answer that does not have the expected shape.
fn invalid_token() -> OsError {
    OsError::new(
        OsOperation::Elevate,
        OsTarget::System,
        OsErrorKind::InvalidData,
    )
} // End of fn invalid_token.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_privilege_guard_enables_only_when_held_and_drops_cleanly() {
        let elevated: bool = is_elevated().unwrap();
        let guard: RestorePrivilege = RestorePrivilege::enable().unwrap();

        let is_unelevated = !elevated;

        if is_unelevated {
            assert!(!guard.must_restore);
        } // End of if is_unelevated.

        drop(guard);
    } // End of fn restore_privilege_guard_enables_only_when_held_and_drops_cleanly.

    #[test]
    fn current_user_sid_has_the_string_form() {
        let sid: String = current_user_sid_string().unwrap();

        assert!(sid.starts_with("S-1-"), "{sid}");
    } // End of fn current_user_sid_has_the_string_form.
} // End of mod tests.
