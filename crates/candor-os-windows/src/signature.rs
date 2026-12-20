//! [`WindowsSignatureVerifier`]: `WinVerifyTrust` with `WINTRUST_ACTION_GENERIC_VERIFY_V2`,
//! revocation off so no network call is made; catalog signatures through the `CryptCATAdmin`
//! functions; the signer name from the signer certificate (`WTHelperProvDataFromStateData`,
//! `WTHelperGetProvSignerFromChain`, `WTHelperGetProvCertFromChain`, `CertGetNameStringW`
//! with `CERT_NAME_SIMPLE_DISPLAY_TYPE`).
//!
//! Exact `WINTRUST_DATA` settings (this resolves the PLAN.md D.4 "(unverified)" flags note;
//! every value is a documented `WINTRUST_DATA` member value):
//! - `dwUIChoice = WTD_UI_NONE` (2): never show UI; `hwnd = INVALID_HANDLE_VALUE` (no
//!   interactive user).
//! - `fdwRevocationChecks = WTD_REVOKE_NONE` (0): no additional revocation checking.
//! - `dwProvFlags = WTD_REVOCATION_CHECK_NONE (0x10) | WTD_CACHE_ONLY_URL_RETRIEVAL (0x1000)`:
//!   no revocation checks on the chain, and URL retrieval only from the local cache, so no
//!   CRL, OCSP or AIA fetch goes to the network. `WTD_SAFER_FLAG` is not set (it is for the
//!   SAFER policy, not needed here).
//! - `dwStateAction = WTD_STATEACTION_VERIFY` (1), then always a second call with
//!   `WTD_STATEACTION_CLOSE` (2) on the same data to release the state, on every path.
//! - Embedded signatures: `dwUnionChoice = WTD_CHOICE_FILE` with the open file handle.
//!   Catalog signatures: `WTD_CHOICE_CATALOG` with `WINTRUST_CATALOG_INFO` (catalog path from
//!   `CryptCATCatalogInfoFromContext`, member tag = the file hash in upper-case hex).
//!
//! The file is opened by handle with `FILE_FLAG_OPEN_NO_RECALL` after a cloud-only check, so a
//! placeholder is never hydrated, and its last-access time is frozen on that handle
//! (`FILE_WRITE_ATTRIBUTES` + `SetFileTime(0xFFFFFFFF)`, the scan's one write-class access).
//! Limit: when the attribute-write right is refused, the file is still read and Windows may
//! update its last-access time; [`SignatureInfo`] has no field to report that. No embedded signature (`TRUST_E_NOSIGNATURE`,
//! `TRUST_E_SUBJECT_FORM_UNKNOWN`, `TRUST_E_PROVIDER_UNKNOWN`) falls back to catalogs, first
//! with a SHA-256 catalog admin context, then SHA-1; no catalog means
//! [`SignatureStatus::Unsigned`]. Limit: that no packet leaves the machine is the documented
//! behaviour of these flags, not a measured one (no network monitor was run).

use std::path::Path;

use candor_os::{
    CancelToken, OsError, OsErrorKind, OsOperation, OsTarget, RevocationCheck, SignatureInfo,
    SignatureStatus, SignatureVerifier,
};
use windows::Win32::Foundation::{
    HANDLE, HWND, INVALID_HANDLE_VALUE, TRUST_E_NOSIGNATURE, TRUST_E_PROVIDER_UNKNOWN,
    TRUST_E_SUBJECT_FORM_UNKNOWN,
};
use windows::Win32::Security::Cryptography::Catalog::{
    CATALOG_INFO, CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext,
};
use windows::Win32::Security::Cryptography::{
    BCRYPT_SHA256_ALGORITHM, CERT_CONTEXT, CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW,
};
use windows::Win32::Security::WinTrust::{
    DRIVER_ACTION_VERIFY, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA,
    WINTRUST_DATA_0, WINTRUST_DATA_PROVIDER_FLAGS, WINTRUST_DATA_UNION_CHOICE, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE,
    WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData,
    WinVerifyTrust,
};
use windows::Win32::Storage::FileSystem::{
    FILE_FLAG_OPEN_NO_RECALL, FILE_FLAG_SEQUENTIAL_SCAN, FILE_GENERIC_READ,
};
use windows::core::{BOOL, GUID, PCWSTR};

use crate::error::from_windows;
use crate::handle::OwnedHandle;
use crate::identity::refuse_cloud_only;
use crate::walker::{GuardedHandle, open_preserving_access_time};
use crate::wide::to_verbatim_wide;

/// The provider flags: no revocation check, cache-only URL retrieval.
const PROVIDER_FLAGS: WINTRUST_DATA_PROVIDER_FLAGS =
    WINTRUST_DATA_PROVIDER_FLAGS(WTD_REVOCATION_CHECK_NONE.0 | WTD_CACHE_ONLY_URL_RETRIEVAL.0);

/// The largest file hash a catalog admin context computes (SHA-512 would be 64 bytes).
const MAX_HASH_BYTES: usize = 64;

/// The longest signer name read, in UTF-16 units.
const MAX_NAME_UNITS: usize = 4_096;

/// The Windows signature verifier.
#[derive(Debug, Clone, Default)]
pub struct WindowsSignatureVerifier;

impl WindowsSignatureVerifier {
    /// A verifier with revocation checks off.
    #[must_use]
    pub fn new() -> Self {
        Self
    } // End of fn new.
} // End of impl WindowsSignatureVerifier.

/// One `WinVerifyTrust` verdict and the signer name read before the state was closed.
#[derive(Debug)]
struct TrustOutcome {
    code: i32,
    signer: Option<String>,
} // End of struct TrustOutcome.

impl SignatureVerifier for WindowsSignatureVerifier {
    fn verify(&self, file: &Path, cancel: &CancelToken) -> Result<SignatureInfo, OsError> {
        check_cancel(cancel, file)?;
        refuse_cloud_only(file, OsOperation::VerifySignature)?;

        let path_wide: Vec<u16> = to_verbatim_wide(file);
        let handle: OwnedHandle = open_for_verify(file)?;
        let embedded: TrustOutcome = verify_embedded(&path_wide, &handle);
        let has_no_embedded = has_no_embedded_signature(embedded.code);

        if !has_no_embedded {
            return Ok(signature_info(embedded, false));
        } // End of if has_no_embedded.

        check_cancel(cancel, file)?;

        let catalog: Option<TrustOutcome> = verify_catalog(file, &path_wide, &handle)?;
        let info: SignatureInfo = match catalog {
            Some(outcome) => signature_info(outcome, true),
            None => unsigned(),
        }; // End of match catalog.

        Ok(info)
    } // End of fn verify.
} // End of impl SignatureVerifier for WindowsSignatureVerifier.

/// Fails with `Cancelled` when `cancel` is set.
fn check_cancel(cancel: &CancelToken, file: &Path) -> Result<(), OsError> {
    cancel
        .check()
        .map_err(|_cancelled| OsError::cancelled(OsOperation::VerifySignature, path_target(file)))
} // End of fn check_cancel.

/// Opens the file for reading content, never recalling a cloud placeholder, with the
/// last-access time frozen as the other scan reads do (`FILE_WRITE_ATTRIBUTES` +
/// `SetFileTime(0xFFFFFFFF)`; when that right is refused the read goes on unfrozen).
fn open_for_verify(file: &Path) -> Result<OwnedHandle, OsError> {
    let flags = FILE_FLAG_OPEN_NO_RECALL | FILE_FLAG_SEQUENTIAL_SCAN;
    let guarded: GuardedHandle = open_preserving_access_time(file, FILE_GENERIC_READ, flags)
        .map_err(|error| from_windows(OsOperation::VerifySignature, path_target(file), &error))?;

    Ok(guarded.handle)
} // End of fn open_for_verify.

/// True for the results that mean "no embedded signature", which fall back to catalogs.
fn has_no_embedded_signature(code: i32) -> bool {
    code == TRUST_E_NOSIGNATURE.0
        || code == TRUST_E_SUBJECT_FORM_UNKNOWN.0
        || code == TRUST_E_PROVIDER_UNKNOWN.0
} // End of fn has_no_embedded_signature.

/// The portable result for a verdict.
fn signature_info(outcome: TrustOutcome, catalog_signed: bool) -> SignatureInfo {
    let is_trusted = outcome.code == 0;
    let status: SignatureStatus = if is_trusted {
        SignatureStatus::Trusted
    } else {
        SignatureStatus::Untrusted { code: outcome.code }
    }; // End of if is_trusted.

    SignatureInfo {
        status,
        signer: outcome.signer,
        catalog_signed,
        revocation: RevocationCheck::NotChecked,
    }
} // End of fn signature_info.

/// The result for a file with no embedded or catalog signature.
fn unsigned() -> SignatureInfo {
    SignatureInfo {
        status: SignatureStatus::Unsigned,
        signer: None,
        catalog_signed: false,
        revocation: RevocationCheck::NotChecked,
    }
} // End of fn unsigned.

/// Verifies the signature embedded in the file.
fn verify_embedded(path_wide: &[u16], handle: &OwnedHandle) -> TrustOutcome {
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: struct_size::<WINTRUST_FILE_INFO>(),
        pcwszFilePath: PCWSTR(path_wide.as_ptr()),
        hFile: handle.raw(),
        pgKnownSubject: std::ptr::null_mut(),
    };
    let subject = WINTRUST_DATA_0 {
        pFile: &raw mut file_info,
    };
    let mut data: WINTRUST_DATA = trust_data(WTD_CHOICE_FILE, subject);

    run_trust(&mut data)
} // End of fn verify_embedded.

/// `WINTRUST_DATA` with the module's fixed flags for one subject.
fn trust_data(choice: WINTRUST_DATA_UNION_CHOICE, subject: WINTRUST_DATA_0) -> WINTRUST_DATA {
    WINTRUST_DATA {
        cbStruct: struct_size::<WINTRUST_DATA>(),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: choice,
        Anonymous: subject,
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: PROVIDER_FLAGS,
        ..WINTRUST_DATA::default()
    }
} // End of fn trust_data.

/// The size of `T` as the `cbStruct` value.
fn struct_size<T>() -> u32 {
    u32::try_from(size_of::<T>()).unwrap_or(u32::MAX)
} // End of fn struct_size.

/// The window handle meaning "no interactive user".
fn no_ui_window() -> HWND {
    HWND(INVALID_HANDLE_VALUE.0)
} // End of fn no_ui_window.

/// Runs `WinVerifyTrust` (verify), reads the signer, then always closes the state.
fn run_trust(data: &mut WINTRUST_DATA) -> TrustOutcome {
    let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: `data` is a fully initialized WINTRUST_DATA whose subject pointers (file or
    // catalog info and the strings they hold) outlive this function; `action` is valid.
    let code: i32 = unsafe {
        WinVerifyTrust(
            no_ui_window(),
            &raw mut action,
            std::ptr::from_mut(data).cast(),
        )
    };
    let signer: Option<String> = signer_name(data.hWVTStateData);

    data.dwStateAction = WTD_STATEACTION_CLOSE;

    // SAFETY: the same data, now with WTD_STATEACTION_CLOSE, releases the state that the
    // verify call stored in `hWVTStateData`; the subject pointers are still valid.
    // Closing carries no verdict, so its result is not used.
    let _closed: i32 = unsafe {
        WinVerifyTrust(
            no_ui_window(),
            &raw mut action,
            std::ptr::from_mut(data).cast(),
        )
    };

    TrustOutcome { code, signer }
} // End of fn run_trust.

/// `Some(pointer)` when it is not null.
fn non_null<T>(pointer: *mut T) -> Option<*mut T> {
    let is_null = pointer.is_null();

    if is_null { None } else { Some(pointer) }
} // End of fn non_null.

/// The simple display name of the first signer's certificate, while the state is open.
fn signer_name(state: HANDLE) -> Option<String> {
    let state: HANDLE = HANDLE(non_null(state.0)?);
    // SAFETY: `state` came from a WinVerifyTrust verify call that is not closed yet.
    let provider = non_null(unsafe { WTHelperProvDataFromStateData(state) })?;
    // SAFETY: `provider` is the non-null provider data owned by the open state.
    let signer = non_null(unsafe { WTHelperGetProvSignerFromChain(provider, 0, false, 0) })?;
    // SAFETY: `signer` is a non-null signer record owned by the open state.
    let certificate = non_null(unsafe { WTHelperGetProvCertFromChain(signer, 0) })?;
    // SAFETY: `certificate` is a non-null CRYPT_PROVIDER_CERT owned by the open state.
    let context: *const CERT_CONTEXT = unsafe { (*certificate).pCert };
    let is_missing = context.is_null();

    if is_missing {
        return None;
    } // End of if is_missing.

    certificate_simple_name(context)
} // End of fn signer_name.

/// `CertGetNameStringW(CERT_NAME_SIMPLE_DISPLAY_TYPE)` for a valid certificate context.
fn certificate_simple_name(context: *const CERT_CONTEXT) -> Option<String> {
    // SAFETY: `context` is a valid certificate context; no buffer asks for the length in units
    // including the terminating NUL.
    let length: u32 =
        unsafe { CertGetNameStringW(context, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, None) };
    let units: usize = usize::try_from(length).ok()?;
    let is_usable = units > 1 && units <= MAX_NAME_UNITS;

    if !is_usable {
        return None;
    } // End of if is_usable.

    let mut buffer: Vec<u16> = vec![0; units];
    // SAFETY: `context` is valid and `buffer` is writable for its length.
    let written: u32 = unsafe {
        CertGetNameStringW(
            context,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            None,
            Some(&mut buffer),
        )
    };
    let text_units: usize = usize::try_from(written).ok()?.saturating_sub(1);
    let text: &[u16] = buffer.get(..text_units)?;

    Some(String::from_utf16_lossy(text))
} // End of fn certificate_simple_name.

/// A catalog admin context, released in `Drop`.
#[derive(Debug)]
struct CatAdmin(isize);

impl CatAdmin {
    /// Takes ownership of a catalog admin context; `None` for 0.
    ///
    /// # Safety
    ///
    /// `handle` must come from `CryptCATAdminAcquireContext2` and be released by nothing
    /// else: the value releases it on drop.
    pub(crate) unsafe fn from_raw(handle: isize) -> Option<Self> {
        let is_null = handle == 0;

        if is_null { None } else { Some(Self(handle)) }
    } // End of fn from_raw.
} // End of impl CatAdmin.

impl Drop for CatAdmin {
    fn drop(&mut self) {
        // SAFETY: the context is owned by this value and released once, here.
        // Drop cannot report a failure, so the result is not used.
        let _released: BOOL = unsafe { CryptCATAdminReleaseContext(self.0, 0) };
    } // End of fn drop.
} // End of impl Drop for CatAdmin.

/// A catalog context found for a hash, released (before its admin context) in `Drop`.
#[derive(Debug)]
struct CatInfo<'admin> {
    admin: &'admin CatAdmin,
    info: isize,
} // End of struct CatInfo.

impl<'admin> CatInfo<'admin> {
    /// Takes ownership of a catalog context; `None` for 0 (no catalog holds the hash).
    ///
    /// # Safety
    ///
    /// `info` must come from `CryptCATAdminEnumCatalogFromHash` on `admin` and be released by
    /// nothing else: the value releases it on drop.
    pub(crate) unsafe fn from_raw(admin: &'admin CatAdmin, info: isize) -> Option<Self> {
        let is_null = info == 0;

        if is_null {
            None
        } else {
            Some(Self { admin, info })
        } // End of if is_null.
    } // End of fn from_raw.
} // End of impl CatInfo.

impl Drop for CatInfo<'_> {
    fn drop(&mut self) {
        // SAFETY: the catalog context is owned by this value and belongs to `admin`, which the
        // borrow keeps alive; it is released once, here.
        // Drop cannot report a failure, so the result is not used.
        let _released: BOOL =
            unsafe { CryptCATAdminReleaseCatalogContext(self.admin.0, self.info, 0) };
    } // End of fn drop.
} // End of impl Drop for CatInfo.

/// Looks the file up in the system catalogs (SHA-256 first, then SHA-1) and verifies it
/// against the first catalog that holds its hash; `None` when no catalog does.
fn verify_catalog(
    file: &Path,
    path_wide: &[u16],
    handle: &OwnedHandle,
) -> Result<Option<TrustOutcome>, OsError> {
    let algorithms: [PCWSTR; 2] = [BCRYPT_SHA256_ALGORITHM, PCWSTR::null()];

    for algorithm in algorithms {
        let admin: CatAdmin = acquire_admin(file, algorithm)?;
        let mut hash: Vec<u8> = file_hash(file, &admin, handle)?;
        let Some(catalog) = catalog_for(&admin, &hash) else {
            continue;
        }; // End of let-else catalog.
        let catalog_path: Vec<u16> = catalog_file(file, &catalog)?;
        let member = CatalogMember {
            path_wide,
            handle,
            catalog_path: &catalog_path,
        };
        let outcome: TrustOutcome = verify_member(&admin, &member, &mut hash);

        return Ok(Some(outcome));
    } // End of for algorithms.

    Ok(None)
} // End of fn verify_catalog.

/// `CryptCATAdminAcquireContext2` for driver-verify catalogs with `algorithm` (null = SHA-1).
fn acquire_admin(file: &Path, algorithm: PCWSTR) -> Result<CatAdmin, OsError> {
    let mut admin_handle: isize = 0;
    let subsystem: GUID = DRIVER_ACTION_VERIFY;
    // SAFETY: `admin_handle` is a valid out pointer, `subsystem` a valid GUID, and `algorithm` a static
    // string or null.
    let acquired = unsafe {
        CryptCATAdminAcquireContext2(
            &raw mut admin_handle,
            Some(&raw const subsystem),
            algorithm,
            None,
            None,
        )
    };

    acquired.map_err(|error| verify_error(file, &error))?;

    // SAFETY: `admin_handle` was just returned by CryptCATAdminAcquireContext2 and nothing
    // else owns it.
    let admin: Option<CatAdmin> = unsafe { CatAdmin::from_raw(admin_handle) };

    admin.ok_or_else(|| invalid(file))
} // End of fn acquire_admin.

/// The file's catalog hash for `admin`'s algorithm.
fn file_hash(file: &Path, admin: &CatAdmin, handle: &OwnedHandle) -> Result<Vec<u8>, OsError> {
    let mut hash: [u8; MAX_HASH_BYTES] = [0; MAX_HASH_BYTES];
    let mut size: u32 = struct_size::<[u8; MAX_HASH_BYTES]>();
    // SAFETY: `hash` is writable for `size` bytes, `size` is a valid in/out pointer, and the
    // handle is open for reading.
    let calculated = unsafe {
        CryptCATAdminCalcHashFromFileHandle2(
            admin.0,
            handle.raw(),
            &raw mut size,
            Some(hash.as_mut_ptr()),
            None,
        )
    };

    calculated.map_err(|error| verify_error(file, &error))?;

    let length: usize = usize::try_from(size).map_err(|_| invalid(file))?;
    let bytes: &[u8] = hash.get(..length).ok_or_else(|| invalid(file))?;

    Ok(bytes.to_vec())
} // End of fn file_hash.

/// The first catalog holding `hash`, if any.
fn catalog_for<'admin>(admin: &'admin CatAdmin, hash: &[u8]) -> Option<CatInfo<'admin>> {
    // SAFETY: `hash` is a valid byte slice; no previous catalog context is passed.
    let info: isize = unsafe { CryptCATAdminEnumCatalogFromHash(admin.0, hash, None, None) };

    // SAFETY: `info` was just returned for `admin` (or is 0), and nothing else owns it.
    unsafe { CatInfo::from_raw(admin, info) }
} // End of fn catalog_for.

/// The catalog file path of a catalog context, NUL-terminated.
fn catalog_file(file: &Path, catalog: &CatInfo<'_>) -> Result<Vec<u16>, OsError> {
    let mut info = CATALOG_INFO {
        cbStruct: struct_size::<CATALOG_INFO>(),
        ..CATALOG_INFO::default()
    };
    // SAFETY: the catalog context is open and `info` is a valid, sized out structure.
    let read = unsafe { CryptCATCatalogInfoFromContext(catalog.info, &raw mut info, 0) };

    read.map_err(|error| verify_error(file, &error))?;

    let length: usize = info
        .wszCatalogFile
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(info.wszCatalogFile.len());
    let units: &[u16] = info.wszCatalogFile.get(..length).unwrap_or_default();
    let path: Vec<u16> = units.iter().copied().chain(std::iter::once(0)).collect();

    Ok(path)
} // End of fn catalog_file.

/// The file a catalog verification is about.
#[derive(Debug)]
struct CatalogMember<'a> {
    path_wide: &'a [u16],
    handle: &'a OwnedHandle,
    catalog_path: &'a [u16],
} // End of struct CatalogMember.

/// Verifies the file as a member of its catalog.
fn verify_member(admin: &CatAdmin, member: &CatalogMember<'_>, hash: &mut [u8]) -> TrustOutcome {
    let member_tag: Vec<u16> = hex_upper_nul(hash);
    let mut catalog_info = WINTRUST_CATALOG_INFO {
        cbStruct: struct_size::<WINTRUST_CATALOG_INFO>(),
        dwCatalogVersion: 0,
        pcwszCatalogFilePath: PCWSTR(member.catalog_path.as_ptr()),
        pcwszMemberTag: PCWSTR(member_tag.as_ptr()),
        pcwszMemberFilePath: PCWSTR(member.path_wide.as_ptr()),
        hMemberFile: member.handle.raw(),
        pbCalculatedFileHash: hash.as_mut_ptr(),
        cbCalculatedFileHash: u32::try_from(hash.len()).unwrap_or(0),
        pcCatalogContext: std::ptr::null_mut(),
        hCatAdmin: admin.0,
    };
    let subject = WINTRUST_DATA_0 {
        pCatalog: &raw mut catalog_info,
    };
    let mut data: WINTRUST_DATA = trust_data(WTD_CHOICE_CATALOG, subject);

    run_trust(&mut data)
} // End of fn verify_member.

/// The hash as upper-case hexadecimal UTF-16 with a terminating NUL (the catalog member tag).
fn hex_upper_nul(hash: &[u8]) -> Vec<u16> {
    let text: String = hash.iter().map(|byte| format!("{byte:02X}")).collect();

    text.encode_utf16().chain(std::iter::once(0)).collect()
} // End of fn hex_upper_nul.

/// The error target for the verified file.
fn path_target(file: &Path) -> OsTarget {
    OsTarget::Path(file.to_path_buf())
} // End of fn path_target.

/// Maps a catalog API failure.
fn verify_error(file: &Path, error: &windows::core::Error) -> OsError {
    from_windows(OsOperation::VerifySignature, path_target(file), error)
} // End of fn verify_error.

/// An `InvalidData` error for the verified file.
fn invalid(file: &Path) -> OsError {
    OsError::new(
        OsOperation::VerifySignature,
        path_target(file),
        OsErrorKind::InvalidData,
    )
} // End of fn invalid.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn member_tags_are_upper_case_hex_with_a_nul() {
        let tag: Vec<u16> = hex_upper_nul(&[0x0A, 0xBC, 0xFF]);

        assert_eq!(String::from_utf16_lossy(&tag), "0ABCFF\0");
    } // End of fn member_tags_are_upper_case_hex_with_a_nul.

    #[test]
    fn only_the_no_signature_results_fall_back_to_catalogs() {
        assert!(has_no_embedded_signature(TRUST_E_NOSIGNATURE.0));
        assert!(has_no_embedded_signature(TRUST_E_SUBJECT_FORM_UNKNOWN.0));
        assert!(has_no_embedded_signature(TRUST_E_PROVIDER_UNKNOWN.0));
        assert!(!has_no_embedded_signature(0));
        assert!(!has_no_embedded_signature(
            windows::Win32::Foundation::TRUST_E_BAD_DIGEST.0
        ));
    } // End of fn only_the_no_signature_results_fall_back_to_catalogs.

    #[test]
    fn verdicts_map_to_trusted_or_untrusted_without_revocation() {
        let trusted = signature_info(
            TrustOutcome {
                code: 0,
                signer: Some("Signer".to_owned()),
            },
            true,
        );
        let untrusted = signature_info(
            TrustOutcome {
                code: -5,
                signer: None,
            },
            false,
        );

        assert_eq!(trusted.status, SignatureStatus::Trusted);
        assert!(trusted.catalog_signed);
        assert_eq!(untrusted.status, SignatureStatus::Untrusted { code: -5 });
        assert_eq!(untrusted.revocation, RevocationCheck::NotChecked);
        assert_eq!(unsigned().status, SignatureStatus::Unsigned);
    } // End of fn verdicts_map_to_trusted_or_untrusted_without_revocation.

    #[test]
    fn the_provider_flags_are_exactly_the_documented_pair() {
        assert_eq!(PROVIDER_FLAGS.0, 0x10 | 0x1000);
    } // End of fn the_provider_flags_are_exactly_the_documented_pair.
} // End of mod tests.
