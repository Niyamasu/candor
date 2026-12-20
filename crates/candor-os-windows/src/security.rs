//! Security descriptors for quarantine and restore: owner, group and DACL captured as SDDL
//! (`GetNamedSecurityInfoW` then `ConvertSecurityDescriptorToStringSecurityDescriptorW`) and
//! written back (`SetNamedSecurityInfoW`), plus the private DACL of the quarantine store.
//!
//! A link (name-surrogate reparse point) is read and written through a handle opened with
//! `FILE_FLAG_OPEN_REPARSE_POINT` (`GetSecurityInfo` / `SetSecurityInfo`), because the named
//! functions would act on the link's target. Every `LocalAlloc` result is owned by
//! `LocalMemory` and freed with `LocalFree` in `Drop`. The SACL is never read or written here
//! (it needs `SE_SECURITY_NAME`; elevated restores go through `candor-elevated`).

use std::ffi::c_void;
use std::path::Path;

use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_OWNER, ERROR_NOT_SUPPORTED,
    ERROR_PRIVILEGE_NOT_HELD, HLOCAL, LocalFree, WIN32_ERROR,
};
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW, GetSecurityInfo,
    SDDL_REVISION_1, SE_FILE_OBJECT, SetNamedSecurityInfoW, SetSecurityInfo,
};
use windows::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION, GetSecurityDescriptorControl,
    GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, GetTokenInformation,
    OBJECT_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED, TOKEN_QUERY, TOKEN_USER, TokenUser,
    UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::{BOOL, PCWSTR, PWSTR};

use crate::error::win32_from_hresult;
use crate::handle::OwnedHandle;
use crate::wide::to_verbatim_wide;

/// The parts captured and restored: owner, group and DACL (never the SACL).
const CAPTURED_PARTS: OBJECT_SECURITY_INFORMATION = OBJECT_SECURITY_INFORMATION(
    OWNER_SECURITY_INFORMATION.0 | GROUP_SECURITY_INFORMATION.0 | DACL_SECURITY_INFORMATION.0,
);

/// Owns memory returned by `LocalAlloc` (a security descriptor, an SDDL string, a SID string)
/// and frees it with `LocalFree` exactly once.
#[derive(Debug)]
pub(crate) struct LocalMemory(*mut c_void);

impl LocalMemory {
    /// Takes ownership of `pointer`; `None` for null.
    ///
    /// # Safety
    ///
    /// `pointer` must be null or memory allocated with `LocalAlloc` (as the security and SDDL
    /// functions return it) that nothing else frees or uses after this value drops.
    pub(crate) unsafe fn new(pointer: *mut c_void) -> Option<Self> {
        let is_null = pointer.is_null();

        if is_null { None } else { Some(Self(pointer)) }
    } // End of fn new.

    /// The memory as a security descriptor pointer (valid while `self` lives).
    pub(crate) fn as_descriptor(&self) -> PSECURITY_DESCRIPTOR {
        PSECURITY_DESCRIPTOR(self.0)
    } // End of fn as_descriptor.

    /// The memory read as a NUL-terminated UTF-16 string, decoded strictly.
    ///
    /// # Safety
    ///
    /// The memory must hold a NUL-terminated UTF-16 string.
    unsafe fn to_text(&self) -> windows::core::Result<String> {
        let text = PWSTR(self.0.cast::<u16>());

        // SAFETY: the caller guarantees a NUL-terminated UTF-16 string that lives as long as
        // `self`; the slice ends before `self` drops.
        let units: &[u16] = unsafe { text.as_wide() };

        String::from_utf16(units).map_err(|_| windows::core::Error::from(ERROR_NOT_SUPPORTED))
    } // End of fn to_text.
} // End of impl LocalMemory.

impl Drop for LocalMemory {
    fn drop(&mut self) {
        // SAFETY: the pointer came from `LocalAlloc` and is owned only here (the `new`
        // contract); `drop` runs once.
        let left: HLOCAL = unsafe { LocalFree(Some(HLOCAL(self.0))) };
        // A failed free returns the pointer; nothing more can be done in `drop`.
        let _ignored_failed_free: HLOCAL = left;
    } // End of fn drop.
} // End of impl Drop for LocalMemory.

/// Where a security descriptor is read from or written to.
#[derive(Debug, Clone, Copy)]
pub(crate) enum SecurityTarget<'a> {
    /// By path (`GetNamedSecurityInfoW` / `SetNamedSecurityInfoW`); for objects that are not
    /// links.
    Named(&'a Path),
    /// By a handle opened on a link itself (`GetSecurityInfo` / `SetSecurityInfo`).
    Handle(&'a OwnedHandle),
} // End of enum SecurityTarget.

/// The owner, group and DACL of `target` as SDDL; `None` when the file system keeps no
/// security.
///
/// # Errors
///
/// The `windows` error of the query or the conversion.
pub(crate) fn read_sddl(target: SecurityTarget<'_>) -> windows::core::Result<Option<String>> {
    let descriptor: Option<LocalMemory> = match query_descriptor(target, CAPTURED_PARTS) {
        Ok(found) => found,
        Err(error) if is_not_supported(&error) => None,
        Err(error) => return Err(error),
    }; // End of match query_descriptor.

    descriptor
        .map(|owned| descriptor_to_sddl(&owned))
        .transpose()
} // End of fn read_sddl.

/// True when an error says the object has no security to read.
fn is_not_supported(error: &windows::core::Error) -> bool {
    win32_from_hresult(error.code().0) == Some(ERROR_NOT_SUPPORTED.0)
} // End of fn is_not_supported.

/// Reads `parts` of `target`'s security descriptor (self-relative, owned).
fn query_descriptor(
    target: SecurityTarget<'_>,
    parts: OBJECT_SECURITY_INFORMATION,
) -> windows::core::Result<Option<LocalMemory>> {
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    let status: WIN32_ERROR = match target {
        SecurityTarget::Named(path) => {
            let wide: Vec<u16> = to_verbatim_wide(path);

            // SAFETY: `wide` is a NUL-terminated path that outlives the call; the part
            // pointers are null (they would point into the descriptor); `descriptor` is a
            // local the call fills with a `LocalAlloc` block.
            unsafe {
                GetNamedSecurityInfoW(
                    PCWSTR(wide.as_ptr()),
                    SE_FILE_OBJECT,
                    parts,
                    None,
                    None,
                    None,
                    None,
                    &raw mut descriptor,
                )
            }
        }
        SecurityTarget::Handle(handle) => {
            // SAFETY: the handle is open with `READ_CONTROL`; the part pointers are null;
            // `descriptor` is a local the call fills with a `LocalAlloc` block.
            unsafe {
                GetSecurityInfo(
                    handle.raw(),
                    SE_FILE_OBJECT,
                    parts,
                    None,
                    None,
                    None,
                    None,
                    Some(&raw mut descriptor),
                )
            }
        }
    }; // End of match target.

    status.ok()?;

    // SAFETY: on success the descriptor was allocated with `LocalAlloc` for the caller, who
    // now owns it.
    let owned: Option<LocalMemory> = unsafe { LocalMemory::new(descriptor.0) };

    Ok(owned)
} // End of fn query_descriptor.

/// Converts an owned descriptor to SDDL (owner, group and DACL).
fn descriptor_to_sddl(descriptor: &LocalMemory) -> windows::core::Result<String> {
    let mut text = PWSTR::null();
    // SAFETY: the descriptor is valid while `descriptor` lives; `text` is a local the call
    // fills with a `LocalAlloc` string; the length output is not needed.
    unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor.as_descriptor(),
            SDDL_REVISION_1,
            CAPTURED_PARTS,
            &raw mut text,
            None,
        )
    }?;
    // SAFETY: the string was just allocated with `LocalAlloc` for the caller.
    let owned: Option<LocalMemory> = unsafe { LocalMemory::new(text.0.cast::<c_void>()) };
    let owned = owned.ok_or_else(|| windows::core::Error::from(ERROR_NOT_SUPPORTED))?;

    // SAFETY: the conversion returns a NUL-terminated UTF-16 string.
    unsafe { owned.to_text() }
} // End of fn descriptor_to_sddl.

/// A security descriptor parsed from SDDL, owned.
#[derive(Debug)]
pub(crate) struct ParsedDescriptor {
    /// The self-relative descriptor.
    memory: LocalMemory,
} // End of struct ParsedDescriptor.

impl ParsedDescriptor {
    /// Parses `sddl`.
    ///
    /// # Errors
    ///
    /// The `windows` error of `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
    pub(crate) fn parse(sddl: &str) -> windows::core::Result<Self> {
        let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `wide` is NUL-terminated and outlives the call; `descriptor` is a local
        // the call fills with a `LocalAlloc` block; the size output is not needed.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(wide.as_ptr()),
                SDDL_REVISION_1,
                &raw mut descriptor,
                None,
            )
        }?;
        // SAFETY: the descriptor was just allocated with `LocalAlloc` for the caller.
        let owned: Option<LocalMemory> = unsafe { LocalMemory::new(descriptor.0) };
        let memory = owned.ok_or_else(|| windows::core::Error::from(ERROR_NOT_SUPPORTED))?;

        Ok(Self { memory })
    } // End of fn parse.

    /// The descriptor pointer, valid while `self` lives (for `SECURITY_ATTRIBUTES`).
    pub(crate) fn descriptor_pointer(&self) -> *mut c_void {
        self.memory.0
    } // End of fn descriptor_pointer.

    /// The DACL, or `None` when the descriptor has none.
    fn dacl(&self) -> windows::core::Result<Option<*const ACL>> {
        let mut present = BOOL::default();
        let mut defaulted = BOOL::default();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        // SAFETY: the descriptor is valid while `self` lives; the outputs are locals.
        unsafe {
            GetSecurityDescriptorDacl(
                self.memory.as_descriptor(),
                &raw mut present,
                &raw mut dacl,
                &raw mut defaulted,
            )
        }?;
        let has_dacl = present.as_bool();

        Ok(has_dacl.then_some(dacl.cast_const()))
    } // End of fn dacl.

    /// The owner SID, or `None` when the descriptor names none.
    fn owner(&self) -> windows::core::Result<Option<PSID>> {
        let mut owner = PSID::default();
        let mut defaulted = BOOL::default();
        // SAFETY: the descriptor is valid while `self` lives; the outputs are locals.
        unsafe {
            GetSecurityDescriptorOwner(
                self.memory.as_descriptor(),
                &raw mut owner,
                &raw mut defaulted,
            )
        }?;
        let has_owner = !owner.0.is_null();

        Ok(has_owner.then_some(owner))
    } // End of fn owner.

    /// True when the DACL is protected from inheritance (`D:P`).
    fn is_dacl_protected(&self) -> windows::core::Result<bool> {
        let mut control: u16 = 0;
        let mut revision: u32 = 0;
        // SAFETY: the descriptor is valid while `self` lives; the outputs are locals.
        unsafe {
            GetSecurityDescriptorControl(
                self.memory.as_descriptor(),
                &raw mut control,
                &raw mut revision,
            )
        }?;

        Ok(control & SE_DACL_PROTECTED.0 != 0)
    } // End of fn is_dacl_protected.
} // End of impl ParsedDescriptor.

/// Writes the DACL of `parsed` to `target`, keeping its protection flag; `false` when the
/// descriptor has no DACL.
///
/// # Errors
///
/// The `windows` error of the write.
pub(crate) fn apply_dacl(
    target: SecurityTarget<'_>,
    parsed: &ParsedDescriptor,
) -> windows::core::Result<bool> {
    let Some(dacl) = parsed.dacl()? else {
        return Ok(false);
    }; // End of let-else dacl.
    let protection = if parsed.is_dacl_protected()? {
        PROTECTED_DACL_SECURITY_INFORMATION
    } else {
        UNPROTECTED_DACL_SECURITY_INFORMATION
    }; // End of if is_dacl_protected.
    let parts = OBJECT_SECURITY_INFORMATION(DACL_SECURITY_INFORMATION.0 | protection.0);

    write_security(target, parts, None, Some(dacl))?;
    Ok(true)
} // End of fn apply_dacl.

/// Writes the owner of `parsed` to `target` when the OS allows it; `false` when it refuses
/// (the owner SID is not in the caller's token and no privilege is held) or none is named.
///
/// # Errors
///
/// The `windows` error of the write, other than a refusal.
pub(crate) fn apply_owner(
    target: SecurityTarget<'_>,
    parsed: &ParsedDescriptor,
) -> windows::core::Result<bool> {
    let Some(owner) = parsed.owner()? else {
        return Ok(false);
    }; // End of let-else owner.

    match write_security(target, OWNER_SECURITY_INFORMATION, Some(owner), None) {
        Ok(()) => Ok(true),
        Err(error) if is_owner_refusal(&error) => Ok(false),
        Err(error) => Err(error),
    } // End of match write_security.
} // End of fn apply_owner.

/// True when an owner write failed only for lack of rights.
fn is_owner_refusal(error: &windows::core::Error) -> bool {
    let code: Option<u32> = win32_from_hresult(error.code().0);
    let refusals: [u32; 3] = [
        ERROR_ACCESS_DENIED.0,
        ERROR_INVALID_OWNER.0,
        ERROR_PRIVILEGE_NOT_HELD.0,
    ];

    code.is_some_and(|value| refusals.contains(&value))
} // End of fn is_owner_refusal.

/// One `SetNamedSecurityInfoW` / `SetSecurityInfo` call.
fn write_security(
    target: SecurityTarget<'_>,
    parts: OBJECT_SECURITY_INFORMATION,
    owner: Option<PSID>,
    dacl: Option<*const ACL>,
) -> windows::core::Result<()> {
    let status: WIN32_ERROR = match target {
        SecurityTarget::Named(path) => {
            let wide: Vec<u16> = to_verbatim_wide(path);

            // SAFETY: `wide` is a NUL-terminated path that outlives the call; `owner` and
            // `dacl` point into a parsed descriptor the caller keeps alive; no group or SACL.
            unsafe {
                SetNamedSecurityInfoW(
                    PCWSTR(wide.as_ptr()),
                    SE_FILE_OBJECT,
                    parts,
                    owner,
                    None,
                    dacl,
                    None,
                )
            }
        }
        SecurityTarget::Handle(handle) => {
            // SAFETY: the handle is open with the needed write rights; `owner` and `dacl`
            // point into a parsed descriptor the caller keeps alive; no group or SACL.
            unsafe { SetSecurityInfo(handle.raw(), SE_FILE_OBJECT, parts, owner, None, dacl, None) }
        }
    }; // End of match target.

    status.ok()
} // End of fn write_security.

/// The SDDL of the quarantine store's DACL: protected, full control for the current user and
/// SYSTEM only, inherited by files and folders inside.
///
/// # Errors
///
/// The `windows` error of reading the current user's SID.
pub(crate) fn private_dacl_sddl() -> windows::core::Result<String> {
    let user_sid: String = current_user_sid()?;

    Ok(format!("D:P(A;OICI;FA;;;{user_sid})(A;OICI;FA;;;SY)"))
} // End of fn private_dacl_sddl.

/// The current process user's SID as a string (`S-1-5-21-...`).
///
/// # Errors
///
/// The `windows` error of the token query or the conversion.
pub fn current_user_sid() -> windows::core::Result<String> {
    let token: OwnedHandle = open_own_token()?;
    let buffer: Vec<u64> = token_user_buffer(&token)?;
    let header = buffer.as_ptr().cast::<TOKEN_USER>();
    // SAFETY: `buffer` holds a TOKEN_USER written by GetTokenInformation, is 8-byte aligned
    // (a `u64` vector) and outlives this read; only the SID pointer is copied out.
    let sid: PSID = unsafe { (*header).User.Sid };

    // SAFETY: `sid` points into `buffer`, which stays alive for the whole call.
    unsafe { sid_to_text(sid) }
} // End of fn current_user_sid.

/// The owner SID of the object behind `handle` as a string (`S-1-5-...`, never an SDDL
/// alias); `None` when the file system keeps no security.
///
/// # Errors
///
/// The `windows` error of `GetSecurityInfo` or of the conversion.
pub(crate) fn owner_sid_of(handle: &OwnedHandle) -> windows::core::Result<Option<String>> {
    let mut owner = PSID::default();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: the handle is open with `READ_CONTROL`; `owner` and `descriptor` are locals the
    // call fills; the owner pointer points into the descriptor block.
    let status: WIN32_ERROR = unsafe {
        GetSecurityInfo(
            handle.raw(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&raw mut owner),
            None,
            None,
            None,
            Some(&raw mut descriptor),
        )
    };
    let result: windows::core::Result<()> = status.ok();

    if let Err(error) = result {
        let has_no_security = is_not_supported(&error);

        return if has_no_security {
            Ok(None)
        } else {
            Err(error)
        };
    } // End of if let Err error.

    // SAFETY: on success the descriptor was allocated with `LocalAlloc` for the caller, who
    // now owns it; `owner` points into it.
    let block: Option<LocalMemory> = unsafe { LocalMemory::new(descriptor.0) };
    let has_no_owner = block.is_none() || owner.0.is_null();

    if has_no_owner {
        return Ok(None);
    } // End of if has_no_owner.

    // SAFETY: `owner` points into `block`, which is alive until the end of this function.
    let text: String = unsafe { sid_to_text(owner) }?;

    drop(block);
    Ok(Some(text))
} // End of fn owner_sid_of.

/// The string form of `sid` (`S-1-5-...`).
///
/// # Safety
///
/// `sid` must point to a valid SID that stays alive for the whole call.
unsafe fn sid_to_text(sid: PSID) -> windows::core::Result<String> {
    let mut text = PWSTR::null();
    // SAFETY: the caller guarantees a valid, live SID; `text` is a local the call fills with
    // a `LocalAlloc` string.
    unsafe { ConvertSidToStringSidW(sid, &raw mut text) }?;
    // SAFETY: the string was just allocated with `LocalAlloc` for the caller.
    let owned: Option<LocalMemory> = unsafe { LocalMemory::new(text.0.cast::<c_void>()) };
    let owned = owned.ok_or_else(|| windows::core::Error::from(ERROR_NOT_SUPPORTED))?;

    // SAFETY: `ConvertSidToStringSidW` returns a NUL-terminated UTF-16 string.
    unsafe { owned.to_text() }
} // End of fn sid_to_text.

/// Opens the current process token for queries.
fn open_own_token() -> windows::core::Result<OwnedHandle> {
    let mut raw = windows::Win32::Foundation::HANDLE::default();
    // SAFETY: GetCurrentProcess returns a pseudo-handle that needs no closing.
    let process = unsafe { GetCurrentProcess() };
    // SAFETY: `process` is the current-process pseudo-handle; `raw` is a local output.
    unsafe { OpenProcessToken(process, TOKEN_QUERY, &raw mut raw) }?;
    // SAFETY: `raw` was just opened by OpenProcessToken and is owned by nothing else.
    let owned: Option<OwnedHandle> = unsafe { OwnedHandle::new(raw) };

    owned.ok_or_else(|| windows::core::Error::from(ERROR_NOT_SUPPORTED))
} // End of fn open_own_token.

/// Reads the token's `TokenUser` information into an 8-byte aligned buffer.
fn token_user_buffer(token: &OwnedHandle) -> windows::core::Result<Vec<u64>> {
    let mut needed: u32 = 0;
    // SAFETY: a null buffer of length 0 asks only for the size, written to a local.
    let sized = unsafe { GetTokenInformation(token.raw(), TokenUser, None, 0, &raw mut needed) };
    let is_size_answer = sized
        .as_ref()
        .err()
        .and_then(|error| win32_from_hresult(error.code().0))
        == Some(ERROR_INSUFFICIENT_BUFFER.0);

    let is_other_failure = !is_size_answer;

    if is_other_failure {
        sized?;
    } // End of if is_other_failure.

    let bytes =
        usize::try_from(needed).map_err(|_| windows::core::Error::from(ERROR_NOT_SUPPORTED))?;
    let mut buffer: Vec<u64> = vec![0; bytes.div_ceil(8)];
    let capacity = u32::try_from(buffer.len() * 8)
        .map_err(|_| windows::core::Error::from(ERROR_NOT_SUPPORTED))?;
    // SAFETY: `buffer` is writable for `capacity` bytes and outlives the call; `needed` is a
    // local output.
    unsafe {
        GetTokenInformation(
            token.raw(),
            TokenUser,
            Some(buffer.as_mut_ptr().cast::<c_void>()),
            capacity,
            &raw mut needed,
        )
    }?;

    Ok(buffer)
} // End of fn token_user_buffer.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn security_current_user_sid_is_a_sid_string() {
        let sid: String = current_user_sid().unwrap();

        assert!(sid.starts_with("S-1-"), "{sid}");
    } // End of fn security_current_user_sid_is_a_sid_string.

    #[test]
    fn security_private_dacl_parses_as_protected() {
        let sddl: String = private_dacl_sddl().unwrap();
        let parsed = ParsedDescriptor::parse(&sddl).unwrap();

        assert!(parsed.is_dacl_protected().unwrap());
        assert!(parsed.dacl().unwrap().is_some());
        assert!(parsed.owner().unwrap().is_none());
    } // End of fn security_private_dacl_parses_as_protected.

    #[test]
    fn security_bad_sddl_is_refused() {
        assert!(ParsedDescriptor::parse("not sddl").is_err());
    } // End of fn security_bad_sddl_is_refused.
} // End of mod tests.
