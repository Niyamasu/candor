//! Services and their host process ids, for grouping shared service hosts.
//!
//! `EnumServicesStatusExW` at level `SC_ENUM_PROCESS_INFO` returns, for every Win32 service,
//! the same `SERVICE_STATUS_PROCESS` that `QueryServiceStatusEx` returns for one service,
//! including `dwProcessId`, so one enumeration replaces a query per service. The service
//! control manager is opened with `SC_MANAGER_ENUMERATE_SERVICE` only, which standard users
//! hold. A shared host (`SERVICE_WIN32_SHARE_PROCESS`, such as `svchost.exe`) runs several
//! services in one process; no API splits its memory per service.

use std::mem::size_of;

use candor_os::{OsError, OsErrorKind, OsOperation, OsTarget, ServiceInfo};
use windows::Win32::Foundation::ERROR_MORE_DATA;
use windows::Win32::System::Services::{
    CloseServiceHandle, ENUM_SERVICE_STATUS_PROCESSW, EnumServicesStatusExW, OpenSCManagerW,
    SC_ENUM_PROCESS_INFO, SC_HANDLE, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_STATE_ALL,
    SERVICE_WIN32, SERVICE_WIN32_SHARE_PROCESS,
};
use windows::core::{PCWSTR, PWSTR};

use crate::error::{from_windows, win32_from_hresult};

/// Bytes per enumeration call: the documented maximum buffer size (256 KiB).
const ENUM_BUFFER_BYTES: usize = 256 * 1024;

/// Upper bound on enumeration calls, so a changing service list cannot loop forever.
const MAX_ENUM_CALLS: usize = 64;

/// An open service control manager handle, closed in `Drop`.
#[derive(Debug)]
struct ScManager(SC_HANDLE);

impl ScManager {
    /// Opens the local service control manager for enumeration only.
    fn open() -> Result<Self, OsError> {
        // SAFETY: null machine and database names select the local active database; the
        // returned handle is owned by the value built below.
        let opened =
            unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ENUMERATE_SERVICE) };
        let handle: SC_HANDLE = opened.map_err(|error| services_error(&error))?;

        Ok(Self(handle))
    } // End of fn open.
} // End of impl ScManager.

impl Drop for ScManager {
    fn drop(&mut self) {
        // SAFETY: the handle came from OpenSCManagerW and is closed exactly once here.
        let closed = unsafe { CloseServiceHandle(self.0) };

        // A failed close cannot be acted on in Drop; the result is dropped on purpose.
        drop(closed);
    } // End of fn drop.
} // End of impl Drop for ScManager.

/// The result of one enumeration call.
#[derive(Debug)]
struct EnumBatch {
    services: Vec<ServiceInfo>,
    has_more: bool,
} // End of struct EnumBatch.

/// Lists every Win32 service (running or not) with its host process id.
///
/// # Errors
///
/// [`OsError`] with operation `ListServices` when the service control manager cannot be
/// opened or enumerated.
pub fn list_services() -> Result<Vec<ServiceInfo>, OsError> {
    let manager = ScManager::open()?;
    let mut buffer: Vec<u64> = vec![0; ENUM_BUFFER_BYTES / size_of::<u64>()];
    let mut resume: u32 = 0;
    let mut services: Vec<ServiceInfo> = Vec::new();

    for _call in 0..MAX_ENUM_CALLS {
        let batch: EnumBatch = enumerate_batch(&manager, &mut buffer, &mut resume)?;

        services.extend(batch.services);

        if !batch.has_more {
            return Ok(services);
        } // End of if has_more.
    } // End of for _call.

    Err(OsError::new(
        OsOperation::ListServices,
        OsTarget::System,
        OsErrorKind::InvalidData,
    ))
} // End of fn list_services.

/// True when the service control manager can be opened for enumeration here.
#[must_use]
pub fn can_enumerate_services() -> bool {
    ScManager::open().is_ok()
} // End of fn can_enumerate_services.

/// One `EnumServicesStatusExW` call continuing from `resume`.
fn enumerate_batch(
    manager: &ScManager,
    buffer: &mut [u64],
    resume: &mut u32,
) -> Result<EnumBatch, OsError> {
    let byte_len: usize = buffer.len().saturating_mul(size_of::<u64>());
    // SAFETY: the u64 buffer is valid for `byte_len` bytes, and u8 has no alignment needs; the
    // byte view is the only live borrow of the buffer while the call writes it.
    let bytes: &mut [u8] =
        unsafe { std::slice::from_raw_parts_mut(buffer.as_mut_ptr().cast::<u8>(), byte_len) };
    let mut needed: u32 = 0;
    let mut returned: u32 = 0;
    // SAFETY: `bytes` is writable for its length, the out pointers are valid locals, `resume`
    // is a valid in/out pointer and a null group name selects every service.
    let called = unsafe {
        EnumServicesStatusExW(
            manager.0,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_STATE_ALL,
            Some(bytes),
            &raw mut needed,
            &raw mut returned,
            Some(&raw mut *resume),
            PCWSTR::null(),
        )
    };
    let has_more: bool = more_or_error(called)?;
    let services: Vec<ServiceInfo> = copy_services(buffer, returned)?;

    Ok(EnumBatch { services, has_more })
} // End of fn enumerate_batch.

/// True when the call succeeded but more services remain; any other failure is an error.
fn more_or_error(called: windows::core::Result<()>) -> Result<bool, OsError> {
    let Err(error) = called else {
        return Ok(false);
    }; // End of let-else error.
    let code: Option<u32> = win32_from_hresult(error.code().0);
    let has_more = code == Some(ERROR_MORE_DATA.0);

    if has_more {
        Ok(true)
    } else {
        Err(services_error(&error))
    } // End of if has_more.
} // End of fn more_or_error.

/// Copies the `returned` records at the start of the buffer into owned values.
fn copy_services(buffer: &[u64], returned: u32) -> Result<Vec<ServiceInfo>, OsError> {
    let count: usize = usize::try_from(returned).map_err(|_| invalid_batch())?;
    let needed_bytes: Option<usize> = count.checked_mul(size_of::<ENUM_SERVICE_STATUS_PROCESSW>());
    let buffer_bytes: usize = buffer.len().saturating_mul(size_of::<u64>());
    let fits = needed_bytes.is_some_and(|needed| needed <= buffer_bytes);

    if !fits {
        return Err(invalid_batch());
    } // End of if fits.

    // SAFETY: the buffer is 8-byte aligned (the record's alignment), holds at least `count`
    // records (checked above), and the service control manager wrote exactly those records at
    // its start.
    let records: &[ENUM_SERVICE_STATUS_PROCESSW] = unsafe {
        std::slice::from_raw_parts(
            buffer.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(),
            count,
        )
    };
    let services: Vec<ServiceInfo> = records.iter().map(service_from_record).collect();

    Ok(services)
} // End of fn copy_services.

/// Copies one record's names and host process.
fn service_from_record(record: &ENUM_SERVICE_STATUS_PROCESSW) -> ServiceInfo {
    let status = record.ServiceStatusProcess;
    let shared_process: bool = status.dwServiceType.0 & SERVICE_WIN32_SHARE_PROCESS.0 != 0;

    ServiceInfo {
        name: wide_text(record.lpServiceName),
        display_name: wide_text(record.lpDisplayName),
        pid: status.dwProcessId,
        shared_process,
    }
} // End of fn service_from_record.

/// Copies a nul-terminated string the service control manager wrote into the same buffer.
fn wide_text(text: PWSTR) -> String {
    let is_null = text.is_null();

    if is_null {
        String::new()
    } else {
        // SAFETY: the pointer targets a nul-terminated string inside the enumeration buffer,
        // which the caller keeps alive while the record is borrowed.
        let units: &[u16] = unsafe { text.as_wide() };

        String::from_utf16_lossy(units)
    } // End of if is_null.
} // End of fn wide_text.

/// The error for a record count that does not fit the buffer.
fn invalid_batch() -> OsError {
    OsError::new(
        OsOperation::ListServices,
        OsTarget::System,
        OsErrorKind::InvalidData,
    )
} // End of fn invalid_batch.

/// Maps a service control manager failure.
fn services_error(error: &windows::core::Error) -> OsError {
    from_windows(OsOperation::ListServices, OsTarget::System, error)
} // End of fn services_error.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn services_are_listed_with_names_and_some_shared_hosts() {
        let services = list_services().unwrap();
        let has_unnamed = services.iter().any(|service| service.name.is_empty());
        let has_running_shared = services
            .iter()
            .any(|service| service.shared_process && service.pid != 0);

        assert!(!services.is_empty());
        assert!(!has_unnamed);
        assert!(
            has_running_shared,
            "expected at least one running svchost service"
        );
    } // End of fn services_are_listed_with_names_and_some_shared_hosts.

    #[test]
    fn a_count_beyond_the_buffer_is_refused() {
        let buffer: Vec<u64> = vec![0; 4];

        assert!(copy_services(&buffer, 1_000).is_err());
        assert!(copy_services(&buffer, 0).unwrap().is_empty());
    } // End of fn a_count_beyond_the_buffer_is_refused.
} // End of mod tests.
