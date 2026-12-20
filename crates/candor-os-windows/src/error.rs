//! Converts Win32 errors and `windows` crate errors into [`OsError`] values.

use candor_os::{OsError, OsErrorKind, OsOperation, OsTarget};

/// `ERROR_FILE_NOT_FOUND`.
const ERROR_FILE_NOT_FOUND: u32 = 2;
/// `ERROR_PATH_NOT_FOUND`.
const ERROR_PATH_NOT_FOUND: u32 = 3;
/// `ERROR_ACCESS_DENIED`.
const ERROR_ACCESS_DENIED: u32 = 5;
/// `ERROR_SHARING_VIOLATION`.
const ERROR_SHARING_VIOLATION: u32 = 32;
/// `ERROR_LOCK_VIOLATION`.
const ERROR_LOCK_VIOLATION: u32 = 33;
/// `ERROR_NOT_SUPPORTED`.
const ERROR_NOT_SUPPORTED: u32 = 50;
/// `ERROR_FILENAME_EXCED_RANGE`.
const ERROR_FILENAME_EXCED_RANGE: u32 = 206;
/// `ERROR_ELEVATION_REQUIRED`.
const ERROR_ELEVATION_REQUIRED: u32 = 740;
/// `ERROR_OPERATION_ABORTED`.
const ERROR_OPERATION_ABORTED: u32 = 995;
/// `ERROR_NOT_FOUND`.
const ERROR_NOT_FOUND: u32 = 1168;
/// `ERROR_CANCELLED`.
const ERROR_CANCELLED: u32 = 1223;
/// `ERROR_PRIVILEGE_NOT_HELD`.
const ERROR_PRIVILEGE_NOT_HELD: u32 = 1314;
/// `ERROR_CANT_ACCESS_FILE`.
const ERROR_CANT_ACCESS_FILE: u32 = 1920;

/// The facility bits of an HRESULT that wraps a Win32 error (`0x8007xxxx`).
const HRESULT_WIN32_PREFIX: u32 = 0x8007_0000;

/// The mask selecting the severity and facility bits of an HRESULT.
const HRESULT_FACILITY_MASK: u32 = 0xFFFF_0000;

/// Maps a Win32 error code to the portable failure class.
///
/// Context-dependent codes (for example `ERROR_INVALID_PARAMETER` from `OpenProcess` when the
/// process exited) map to [`OsErrorKind::Other`]; the caller refines them where it knows more.
#[must_use]
pub fn kind_from_win32(code: u32) -> OsErrorKind {
    match code {
        ERROR_ACCESS_DENIED | ERROR_CANT_ACCESS_FILE => OsErrorKind::AccessDenied,
        ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION => OsErrorKind::SharingViolation,
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND | ERROR_NOT_FOUND => OsErrorKind::NotFound,
        ERROR_FILENAME_EXCED_RANGE => OsErrorKind::PathTooLong,
        ERROR_NOT_SUPPORTED => OsErrorKind::Unsupported,
        ERROR_ELEVATION_REQUIRED | ERROR_PRIVILEGE_NOT_HELD => OsErrorKind::NeedsElevation,
        ERROR_OPERATION_ABORTED | ERROR_CANCELLED => OsErrorKind::Cancelled,
        _ => OsErrorKind::Other,
    } // End of match code.
} // End of fn kind_from_win32.

/// The Win32 code inside an HRESULT, when the HRESULT wraps one.
#[must_use]
pub fn win32_from_hresult(hresult: i32) -> Option<u32> {
    let bits: u32 = u32::from_ne_bytes(hresult.to_ne_bytes());
    let is_win32 = bits & HRESULT_FACILITY_MASK == HRESULT_WIN32_PREFIX;

    if is_win32 {
        Some(bits & !HRESULT_FACILITY_MASK)
    } else {
        None
    }
} // End of fn win32_from_hresult.

/// Builds an [`OsError`] from a Win32 error code (as returned by `GetLastError`).
#[must_use]
pub fn from_win32(operation: OsOperation, target: OsTarget, code: u32) -> OsError {
    let kind: OsErrorKind = kind_from_win32(code);
    // Win32 codes are below 2^16 in practice; a larger value keeps the HRESULT-style bits.
    let raw: i32 = i32::from_ne_bytes(code.to_ne_bytes());
    let source = std::io::Error::from_raw_os_error(raw);

    OsError::new(operation, target, kind).with_source(source)
} // End of fn from_win32.

/// Builds an [`OsError`] from a `windows` crate error, keeping the Win32 code when the HRESULT
/// wraps one and the HRESULT itself otherwise.
#[must_use]
pub fn from_windows(
    operation: OsOperation,
    target: OsTarget,
    error: &windows::core::Error,
) -> OsError {
    let hresult: i32 = error.code().0;

    match win32_from_hresult(hresult) {
        Some(code) => from_win32(operation, target, code),
        None => OsError::new(operation, target, OsErrorKind::Other).with_code(hresult),
    } // End of match win32_from_hresult.
} // End of fn from_windows.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_denied_hresult_maps_to_its_kind_and_code() {
        let error =
            windows::core::Error::from_hresult(windows::core::HRESULT(0x8007_0005_u32 as i32));

        let mapped: OsError = from_windows(OsOperation::ReadDirectory, OsTarget::System, &error);

        assert_eq!(mapped.kind(), OsErrorKind::AccessDenied);
        assert_eq!(mapped.code(), Some(5));
    } // End of fn access_denied_hresult_maps_to_its_kind_and_code.

    #[test]
    fn non_win32_hresult_keeps_the_hresult() {
        let error =
            windows::core::Error::from_hresult(windows::core::HRESULT(0x8000_4005_u32 as i32));

        let mapped: OsError = from_windows(OsOperation::ReadGpuCounters, OsTarget::System, &error);

        assert_eq!(mapped.kind(), OsErrorKind::Other);
        assert_eq!(mapped.code(), Some(0x8000_4005_u32 as i32));
    } // End of fn non_win32_hresult_keeps_the_hresult.

    #[test]
    fn common_codes_map_to_portable_kinds() {
        assert_eq!(kind_from_win32(32), OsErrorKind::SharingViolation);
        assert_eq!(kind_from_win32(3), OsErrorKind::NotFound);
        assert_eq!(kind_from_win32(206), OsErrorKind::PathTooLong);
        assert_eq!(kind_from_win32(1314), OsErrorKind::NeedsElevation);
        assert_eq!(kind_from_win32(87), OsErrorKind::Other);
    } // End of fn common_codes_map_to_portable_kinds.
} // End of mod tests.
