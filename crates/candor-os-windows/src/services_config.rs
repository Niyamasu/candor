//! [`WindowsServiceStore`]: services and their start configuration through the SCM
//! (`EnumServicesStatusExW`, `QueryServiceConfigW`, `QueryServiceConfig2W` for the delayed
//! flag; `ChangeServiceConfigW` and `ChangeServiceConfig2W` to change them, admin only).
//!
//! Listing opens the SCM with `SC_MANAGER_ENUMERATE_SERVICE` and each service with
//! `SERVICE_QUERY_CONFIG`; a change opens the one service with `SERVICE_CHANGE_CONFIG` and
//! `SERVICE_QUERY_CONFIG` only.
//! A service whose configuration cannot be read goes into
//! [`ServiceListing::config_unreadable`], and every listing is marked
//! [`ServiceListing::possibly_incomplete`]: the SCM silently omits services that refuse
//! `SERVICE_QUERY_STATUS`.
//!
//! A change writes the start type first (`ChangeServiceConfigW`, every other field
//! `SERVICE_NO_CHANGE`), then the delayed flag (`ChangeServiceConfig2W`, which Windows ignores
//! unless the service is auto-start). When the second call fails the start type is put back;
//! if that also fails, the caller's read-back (`start_config`) sees it. `ERROR_ACCESS_DENIED` on
//! a change is [`OsErrorKind::NeedsElevation`]: `SERVICE_CHANGE_CONFIG` is granted only to
//! Administrators. Boot and system start types (drivers only) are refused before any call.
//!
//! A change opens the service with `SERVICE_CHANGE_CONFIG | SERVICE_QUERY_CONFIG` and reads its
//! service type and current start type on that same handle just before writing: anything but a
//! Win32 service whose current start type is Auto, Demand or Disabled is refused
//! (`Unsupported`), so a kernel or boot driver is never changed. When the delayed flag cannot
//! be written after the start type was, the start type read before the change is put back.

use std::mem::size_of;

use candor_os::{
    CancelToken, OsError, OsErrorKind, OsOperation, OsTarget, ServiceEntry, ServiceListing,
    ServiceRunState, ServiceStartConfig, ServiceStartType, ServiceStore, WideText,
};
use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA};
use windows::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ENUM_SERVICE_STATUS_PROCESSW,
    ENUM_SERVICE_TYPE, EnumServicesStatusExW, OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW,
    QueryServiceConfig2W, QueryServiceConfigW, SC_ENUM_PROCESS_INFO, SC_HANDLE, SC_MANAGER_CONNECT,
    SC_MANAGER_ENUMERATE_SERVICE, SERVICE_CHANGE_CONFIG, SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
    SERVICE_DELAYED_AUTO_START_INFO, SERVICE_DRIVER, SERVICE_ERROR, SERVICE_NO_CHANGE,
    SERVICE_QUERY_CONFIG, SERVICE_RUNNING, SERVICE_START_TYPE, SERVICE_STATE_ALL,
    SERVICE_STATUS_CURRENT_STATE, SERVICE_STOPPED, SERVICE_WIN32,
};
use windows::core::{BOOL, PCWSTR, PWSTR};

use crate::error::{from_windows, win32_from_hresult};

/// Bytes per enumeration call: the documented maximum buffer size (256 KiB).
const ENUM_BUFFER_BYTES: usize = 256 * 1024;

/// Upper bound on enumeration calls, so a changing service list cannot loop forever.
const MAX_ENUM_CALLS: usize = 64;

/// The documented maximum size of a `QUERY_SERVICE_CONFIGW` result (8 KiB).
const CONFIG_BUFFER_BYTES: usize = 8 * 1024;

/// The largest configuration buffer a retry may ask for.
const MAX_CONFIG_BUFFER_BYTES: usize = 64 * 1024;

/// An open service control manager or service handle, closed in `Drop`.
#[derive(Debug)]
struct ScHandle(SC_HANDLE);

impl ScHandle {
    /// Takes ownership of `handle`; `None` for a null handle.
    ///
    /// # Safety
    ///
    /// `handle` must be an SCM or service handle the caller owns (just returned by
    /// `OpenSCManagerW` or `OpenServiceW`) that nothing else closes: the value closes it on drop.
    pub(crate) unsafe fn from_raw(handle: SC_HANDLE) -> Option<Self> {
        let is_null = handle.0.is_null();

        if is_null { None } else { Some(Self(handle)) }
    } // End of fn from_raw.
} // End of impl ScHandle.

impl Drop for ScHandle {
    fn drop(&mut self) {
        // SAFETY: the handle is owned by this value (see `from_raw`) and `drop` runs once.
        let closed = unsafe { CloseServiceHandle(self.0) };

        // A failed close cannot be acted on in Drop; the result is dropped on purpose.
        drop(closed);
    } // End of fn drop.
} // End of impl Drop for ScHandle.

/// One service as enumerated, before its configuration is read.
#[derive(Debug)]
struct ListedService {
    name: WideText,
    display_name: WideText,
    state: ServiceRunState,
} // End of struct ListedService.

/// The configuration fields Candor reads.
#[derive(Debug)]
struct ServiceConfig {
    start: ServiceStartConfig,
    binary_path: Option<WideText>,
} // End of struct ServiceConfig.

/// The raw `QUERY_SERVICE_CONFIGW` fields Candor reads.
#[derive(Debug)]
struct RawConfig {
    service_type: u32,
    start_type: u32,
    binary_path: Option<WideText>,
} // End of struct RawConfig.

/// The result of one enumeration call.
#[derive(Debug)]
struct EnumBatch {
    services: Vec<ListedService>,
    has_more: bool,
} // End of struct EnumBatch.

/// The Windows service store.
#[derive(Debug, Clone, Default)]
pub struct WindowsServiceStore;

impl WindowsServiceStore {
    /// A store over the local service control manager.
    #[must_use]
    pub fn new() -> Self {
        Self
    } // End of fn new.
} // End of impl WindowsServiceStore.

impl ServiceStore for WindowsServiceStore {
    fn services(&self, cancel: &CancelToken) -> Result<ServiceListing, OsError> {
        let manager: ScHandle =
            open_manager(SC_MANAGER_ENUMERATE_SERVICE, OsOperation::ListServices)?;
        let listed: Vec<ListedService> = enumerate_services(&manager, cancel)?;
        let mut listing = ServiceListing {
            services: Vec::with_capacity(listed.len()),
            config_unreadable: Vec::new(),
            possibly_incomplete: true,
        };

        for service in listed {
            check_cancel(cancel, OsOperation::ListServices)?;
            add_to_listing(&manager, service, &mut listing);
        } // End of for listed.

        Ok(listing)
    } // End of fn services.

    fn start_config(&self, name: &WideText) -> Result<ServiceStartConfig, OsError> {
        let operation = OsOperation::ReadServiceConfig;
        let manager: ScHandle = open_manager(SC_MANAGER_CONNECT, operation)?;
        let config: ServiceConfig = read_config(&manager, name)?;

        Ok(config.start)
    } // End of fn start_config.

    fn set_start_config(&self, name: &WideText, config: ServiceStartConfig) -> Result<(), OsError> {
        let operation = OsOperation::ChangeServiceConfig;

        refuse_driver_start_type(name, config.start_type)?;

        let manager: ScHandle = open_manager(SC_MANAGER_CONNECT, operation)?;
        let access: u32 = SERVICE_CHANGE_CONFIG | SERVICE_QUERY_CONFIG;
        let service: ScHandle = open_service(&manager, name, access, operation)?;
        let current: RawConfig = query_config(&service, name)?;
        let previous: ServiceStartType = changeable_start_type(name, &current)?;

        apply_change(&service, name, previous, config)
    } // End of fn set_start_config.
} // End of impl ServiceStore for WindowsServiceStore.

/// Reads one listed service's configuration into the listing, or records it as unreadable.
fn add_to_listing(manager: &ScHandle, service: ListedService, listing: &mut ServiceListing) {
    match read_config(manager, &service.name) {
        Ok(config) => listing.services.push(ServiceEntry {
            name: service.name,
            display_name: service.display_name,
            binary_path: config.binary_path,
            start: config.start,
            state: service.state,
        }),
        // The reason is not kept: the listing only says which configurations were unreadable.
        Err(_unreadable) => listing.config_unreadable.push(service.name),
    } // End of match read_config.
} // End of fn add_to_listing.

/// Fails with `Cancelled` when `cancel` is set.
fn check_cancel(cancel: &CancelToken, operation: OsOperation) -> Result<(), OsError> {
    cancel
        .check()
        .map_err(|_cancelled| OsError::cancelled(operation, OsTarget::System))
} // End of fn check_cancel.

/// Opens the local service control manager with `access`.
fn open_manager(access: u32, operation: OsOperation) -> Result<ScHandle, OsError> {
    // SAFETY: null machine and database names select the local active database.
    let opened = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), access) };
    let raw: SC_HANDLE =
        opened.map_err(|error| from_windows(operation, OsTarget::System, &error))?;
    // SAFETY: `raw` was just returned by OpenSCManagerW and nothing else owns it.
    let handle: Option<ScHandle> = unsafe { ScHandle::from_raw(raw) };

    handle.ok_or_else(|| OsError::new(operation, OsTarget::System, OsErrorKind::InvalidData))
} // End of fn open_manager.

/// Opens one service by key name with `access`.
fn open_service(
    manager: &ScHandle,
    name: &WideText,
    access: u32,
    operation: OsOperation,
) -> Result<ScHandle, OsError> {
    let name_nul: Vec<u16> = nul_terminated(name, operation)?;
    // SAFETY: `name_nul` is a nul-terminated UTF-16 string that outlives the call, and the
    // manager handle is open.
    let opened = unsafe { OpenServiceW(manager.0, PCWSTR(name_nul.as_ptr()), access) };
    let raw: SC_HANDLE = opened.map_err(|error| service_error(operation, name, &error))?;
    // SAFETY: `raw` was just returned by OpenServiceW and nothing else owns it.
    let handle: Option<ScHandle> = unsafe { ScHandle::from_raw(raw) };

    handle.ok_or_else(|| invalid_data(operation, name))
} // End of fn open_service.

/// The name with a terminating NUL; a name holding a NUL is refused (it would be cut short).
fn nul_terminated(name: &WideText, operation: OsOperation) -> Result<Vec<u16>, OsError> {
    let units: &[u16] = name.units();
    let has_inner_nul = units.contains(&0);

    if has_inner_nul {
        return Err(invalid_data(operation, name));
    } // End of if has_inner_nul.

    let with_nul: Vec<u16> = units.iter().copied().chain(std::iter::once(0)).collect();

    Ok(with_nul)
} // End of fn nul_terminated.

/// Lists every Win32 service with its names and run state, in bounded calls.
fn enumerate_services(
    manager: &ScHandle,
    cancel: &CancelToken,
) -> Result<Vec<ListedService>, OsError> {
    let mut buffer: Vec<u64> = vec![0; ENUM_BUFFER_BYTES / size_of::<u64>()];
    let mut resume: u32 = 0;
    let mut services: Vec<ListedService> = Vec::new();

    for _call in 0..MAX_ENUM_CALLS {
        check_cancel(cancel, OsOperation::ListServices)?;

        let batch: EnumBatch = enumerate_batch(manager, &mut buffer, &mut resume)?;
        let made_progress = !batch.services.is_empty();

        services.extend(batch.services);

        if !batch.has_more {
            return Ok(services);
        } // End of if has_more.

        if !made_progress {
            // More data but nothing returned: the resume handle did not advance.
            return Err(list_error());
        } // End of if made_progress.
    } // End of for _call.

    Err(list_error())
} // End of fn enumerate_services.

/// One `EnumServicesStatusExW` call continuing from `resume` (the API advances it).
fn enumerate_batch(
    manager: &ScHandle,
    buffer: &mut [u64],
    resume: &mut u32,
) -> Result<EnumBatch, OsError> {
    let mut needed: u32 = 0;
    let mut returned: u32 = 0;
    let bytes: &mut [u8] = byte_view(buffer);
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
    let services: Vec<ListedService> = copy_listed(buffer, returned)?;

    Ok(EnumBatch { services, has_more })
} // End of fn enumerate_batch.

/// A byte view of a `u64` buffer, for Win32 calls that fill an 8-byte-aligned buffer.
fn byte_view(buffer: &mut [u64]) -> &mut [u8] {
    let byte_len: usize = buffer.len().saturating_mul(size_of::<u64>());

    // SAFETY: the u64 buffer is valid for `byte_len` bytes, u8 has no alignment needs, and the
    // returned view borrows the buffer mutably, so it is the only live access.
    unsafe { std::slice::from_raw_parts_mut(buffer.as_mut_ptr().cast::<u8>(), byte_len) }
} // End of fn byte_view.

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
        Err(from_windows(
            OsOperation::ListServices,
            OsTarget::System,
            &error,
        ))
    } // End of if has_more.
} // End of fn more_or_error.

/// Copies the `returned` records at the start of the buffer into owned values.
fn copy_listed(buffer: &[u64], returned: u32) -> Result<Vec<ListedService>, OsError> {
    let count: usize = usize::try_from(returned).map_err(|_| list_error())?;
    let needed_bytes: Option<usize> = count.checked_mul(size_of::<ENUM_SERVICE_STATUS_PROCESSW>());
    let buffer_bytes: usize = buffer.len().saturating_mul(size_of::<u64>());
    let fits = needed_bytes.is_some_and(|needed| needed <= buffer_bytes);

    if !fits {
        return Err(list_error());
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
    let services: Vec<ListedService> = records.iter().map(listed_from_record).collect();

    Ok(services)
} // End of fn copy_listed.

/// Copies one record's names and run state.
fn listed_from_record(record: &ENUM_SERVICE_STATUS_PROCESSW) -> ListedService {
    ListedService {
        name: wide_text(record.lpServiceName),
        display_name: wide_text(record.lpDisplayName),
        state: run_state(record.ServiceStatusProcess.dwCurrentState),
    }
} // End of fn listed_from_record.

/// Maps `dwCurrentState` to the portable run state.
fn run_state(state: SERVICE_STATUS_CURRENT_STATE) -> ServiceRunState {
    match state {
        SERVICE_STOPPED => ServiceRunState::Stopped,
        SERVICE_RUNNING => ServiceRunState::Running,
        _ => ServiceRunState::Other,
    } // End of match state.
} // End of fn run_state.

/// Copies a nul-terminated string the SCM wrote into a caller buffer, exactly.
fn wide_text(text: PWSTR) -> WideText {
    let is_null = text.is_null();

    if is_null {
        WideText::from_units(Vec::new())
    } else {
        // SAFETY: the pointer targets a nul-terminated string inside the SCM-filled buffer,
        // which the caller keeps alive while the record is borrowed.
        let units: &[u16] = unsafe { text.as_wide() };

        WideText::from_units(units.to_vec())
    } // End of if is_null.
} // End of fn wide_text.

/// Opens `name` for `SERVICE_QUERY_CONFIG` and reads its start type, delayed flag and path.
fn read_config(manager: &ScHandle, name: &WideText) -> Result<ServiceConfig, OsError> {
    let operation = OsOperation::ReadServiceConfig;
    let service: ScHandle = open_service(manager, name, SERVICE_QUERY_CONFIG, operation)?;
    let raw: RawConfig = query_config(&service, name)?;
    let start_type: ServiceStartType =
        ServiceStartType::from_raw(raw.start_type).ok_or_else(|| invalid_data(operation, name))?;
    let delayed_auto_start: bool = query_delayed_flag(&service, name)?;
    let config = ServiceConfig {
        start: ServiceStartConfig {
            start_type,
            delayed_auto_start,
        },
        binary_path: raw.binary_path,
    };

    Ok(config)
} // End of fn read_config.

/// `QueryServiceConfigW`: the raw service type, start type and binary path, retrying once with
/// the size Windows asks for (bounded by [`MAX_CONFIG_BUFFER_BYTES`]).
fn query_config(service: &ScHandle, name: &WideText) -> Result<RawConfig, OsError> {
    let mut buffer: Vec<u64> = vec![0; CONFIG_BUFFER_BYTES / size_of::<u64>()];
    let first: Result<(), u32> = query_config_into(service, &mut buffer, name)?;

    if let Err(needed) = first {
        let words: usize = config_words(needed).ok_or_else(|| config_error(name))?;

        buffer = vec![0; words];

        let second: Result<(), u32> = query_config_into(service, &mut buffer, name)?;

        second.map_err(|_needed| config_error(name))?;
    } // End of if let first.

    read_config_record(&buffer, name)
} // End of fn query_config.

/// The `u64` words a retry needs for `needed` bytes; `None` above the cap.
fn config_words(needed: u32) -> Option<usize> {
    let bytes: usize = usize::try_from(needed).ok()?;
    let is_within_cap = bytes <= MAX_CONFIG_BUFFER_BYTES;

    is_within_cap.then(|| bytes.div_ceil(size_of::<u64>()).max(1))
} // End of fn config_words.

/// One `QueryServiceConfigW` call: `Ok(Ok(()))` when filled, `Ok(Err(needed))` when the
/// buffer is too small, `Err` for any other failure.
fn query_config_into(
    service: &ScHandle,
    buffer: &mut [u64],
    name: &WideText,
) -> Result<Result<(), u32>, OsError> {
    let mut needed: u32 = 0;
    let byte_len: u32 = u32::try_from(buffer.len().saturating_mul(size_of::<u64>()))
        .map_err(|_| config_error(name))?;
    let record: *mut QUERY_SERVICE_CONFIGW = buffer.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
    // SAFETY: `record` points to a writable, 8-byte-aligned buffer of `byte_len` bytes, and
    // `needed` is a valid out pointer.
    let called = unsafe { QueryServiceConfigW(service.0, Some(record), byte_len, &raw mut needed) };
    let Err(error) = called else {
        return Ok(Ok(()));
    }; // End of let-else error.
    let code: Option<u32> = win32_from_hresult(error.code().0);
    let is_too_small = code == Some(ERROR_INSUFFICIENT_BUFFER.0);

    if is_too_small {
        Ok(Err(needed))
    } else {
        Err(service_error(OsOperation::ReadServiceConfig, name, &error))
    } // End of if is_too_small.
} // End of fn query_config_into.

/// Reads the service type, start type and binary path out of a filled `QUERY_SERVICE_CONFIGW`
/// buffer.
fn read_config_record(buffer: &[u64], name: &WideText) -> Result<RawConfig, OsError> {
    let buffer_bytes: usize = buffer.len().saturating_mul(size_of::<u64>());
    let fits = buffer_bytes >= size_of::<QUERY_SERVICE_CONFIGW>();

    if !fits {
        return Err(config_error(name));
    } // End of if fits.

    // SAFETY: the buffer is 8-byte aligned (the record's alignment), large enough (checked
    // above), and QueryServiceConfigW succeeded, so it wrote the record at the start.
    let record: &QUERY_SERVICE_CONFIGW =
        unsafe { &*buffer.as_ptr().cast::<QUERY_SERVICE_CONFIGW>() };
    let path: WideText = wide_text(record.lpBinaryPathName);
    let has_path = !path.is_empty();
    let binary_path: Option<WideText> = has_path.then_some(path);
    let raw = RawConfig {
        service_type: record.dwServiceType.0,
        start_type: record.dwStartType.0,
        binary_path,
    };

    Ok(raw)
} // End of fn read_config_record.

/// `QueryServiceConfig2W(SERVICE_CONFIG_DELAYED_AUTO_START_INFO)`: the delayed flag.
fn query_delayed_flag(service: &ScHandle, name: &WideText) -> Result<bool, OsError> {
    let mut buffer: [u64; 1] = [0];
    let mut needed: u32 = 0;
    let bytes: &mut [u8] = byte_view(&mut buffer);
    // SAFETY: `bytes` is writable for 8 bytes, at least the 4 bytes of
    // SERVICE_DELAYED_AUTO_START_INFO, and `needed` is a valid out pointer.
    let called = unsafe {
        QueryServiceConfig2W(
            service.0,
            SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
            Some(bytes),
            &raw mut needed,
        )
    };

    called.map_err(|error| service_error(OsOperation::ReadServiceConfig, name, &error))?;

    let [word] = buffer;
    let [b0, b1, b2, b3, ..] = word.to_ne_bytes();
    let flag: i32 = i32::from_ne_bytes([b0, b1, b2, b3]);

    Ok(flag != 0)
} // End of fn query_delayed_flag.

/// Refuses the driver-only start types before any call (Candor changes Win32 services only).
fn refuse_driver_start_type(name: &WideText, start_type: ServiceStartType) -> Result<(), OsError> {
    match start_type {
        ServiceStartType::Auto | ServiceStartType::Demand | ServiceStartType::Disabled => Ok(()),
        ServiceStartType::Boot | ServiceStartType::System => Err(OsError::new(
            OsOperation::ChangeServiceConfig,
            service_target(name),
            OsErrorKind::Unsupported,
        )),
    } // End of match start_type.
} // End of fn refuse_driver_start_type.

/// The service's current start type when it may be changed: a Win32 service (no driver bit)
/// whose current start type is neither Boot nor System. Anything else is `Unsupported`, so a
/// kernel or boot driver is never touched whatever start type the request names.
fn changeable_start_type(
    name: &WideText,
    current: &RawConfig,
) -> Result<ServiceStartType, OsError> {
    let operation = OsOperation::ChangeServiceConfig;
    let start_type: ServiceStartType = ServiceStartType::from_raw(current.start_type)
        .ok_or_else(|| invalid_data(operation, name))?;
    let is_changeable: bool = is_changeable_service(current.service_type, start_type);

    if is_changeable {
        Ok(start_type)
    } else {
        Err(OsError::new(
            operation,
            service_target(name),
            OsErrorKind::Unsupported,
        ))
    } // End of if is_changeable.
} // End of fn changeable_start_type.

/// True for a Win32 service with no driver bit whose start type is not Boot or System.
fn is_changeable_service(service_type: u32, start_type: ServiceStartType) -> bool {
    let has_win32_bits = service_type & SERVICE_WIN32.0 != 0;
    let has_driver_bits = service_type & SERVICE_DRIVER.0 != 0;
    let is_driver_start = matches!(
        start_type,
        ServiceStartType::Boot | ServiceStartType::System
    );

    has_win32_bits && !has_driver_bits && !is_driver_start
} // End of fn is_changeable_service.

/// Writes the start type, then the delayed flag. When the flag cannot be written, the start
/// type read before the change is put back, so the service is not left half-changed.
fn apply_change(
    service: &ScHandle,
    name: &WideText,
    previous: ServiceStartType,
    config: ServiceStartConfig,
) -> Result<(), OsError> {
    change_start_type(service, name, config.start_type)?;

    let delayed: Result<(), OsError> =
        change_delayed_flag(service, name, config.delayed_auto_start);
    let Err(error) = delayed else {
        return Ok(());
    }; // End of let-else error.
    let restored: Result<(), OsError> = change_start_type(service, name, previous);

    // The flag error is the one reported; if the restore also failed, the caller's read-back
    // (drift check) sees the start type that stayed.
    drop(restored);

    Err(error)
} // End of fn apply_change.

/// `ChangeServiceConfigW` with only the start type changed.
fn change_start_type(
    service: &ScHandle,
    name: &WideText,
    start_type: ServiceStartType,
) -> Result<(), OsError> {
    // SAFETY: the service handle is open with SERVICE_CHANGE_CONFIG; SERVICE_NO_CHANGE and
    // null pointers leave every other field as it is.
    let changed = unsafe {
        ChangeServiceConfigW(
            service.0,
            ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE),
            SERVICE_START_TYPE(start_type.raw()),
            SERVICE_ERROR(SERVICE_NO_CHANGE),
            PCWSTR::null(),
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
        )
    };

    changed.map_err(|error| service_error(OsOperation::ChangeServiceConfig, name, &error))
} // End of fn change_start_type.

/// `ChangeServiceConfig2W(SERVICE_CONFIG_DELAYED_AUTO_START_INFO)`.
fn change_delayed_flag(service: &ScHandle, name: &WideText, delayed: bool) -> Result<(), OsError> {
    let info = SERVICE_DELAYED_AUTO_START_INFO {
        fDelayedAutostart: BOOL::from(delayed),
    };
    let info_pointer: *const core::ffi::c_void = std::ptr::from_ref(&info).cast();
    // SAFETY: the service handle is open with SERVICE_CHANGE_CONFIG and `info` is a valid
    // SERVICE_DELAYED_AUTO_START_INFO that outlives the call.
    let changed = unsafe {
        ChangeServiceConfig2W(
            service.0,
            SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
            Some(info_pointer),
        )
    };

    changed.map_err(|error| service_error(OsOperation::ChangeServiceConfig, name, &error))
} // End of fn change_delayed_flag.

/// Maps a service call failure; access denied on a change is `NeedsElevation`.
fn service_error(operation: OsOperation, name: &WideText, error: &windows::core::Error) -> OsError {
    let hresult: i32 = error.code().0;
    let is_denied = win32_from_hresult(hresult) == Some(ERROR_ACCESS_DENIED.0);
    let is_change = operation == OsOperation::ChangeServiceConfig;
    let needs_elevation = is_denied && is_change;

    if needs_elevation {
        OsError::new(operation, service_target(name), OsErrorKind::NeedsElevation)
            .with_code(hresult)
    } else {
        from_windows(operation, service_target(name), error)
    } // End of if needs_elevation.
} // End of fn service_error.

/// The error target naming a service (display text only).
fn service_target(name: &WideText) -> OsTarget {
    OsTarget::Service(name.to_string_lossy())
} // End of fn service_target.

/// An `InvalidData` error about one service.
fn invalid_data(operation: OsOperation, name: &WideText) -> OsError {
    OsError::new(operation, service_target(name), OsErrorKind::InvalidData)
} // End of fn invalid_data.

/// The error for a configuration that cannot be read into a bounded buffer.
fn config_error(name: &WideText) -> OsError {
    invalid_data(OsOperation::ReadServiceConfig, name)
} // End of fn config_error.

/// The error for an enumeration that did not complete.
fn list_error() -> OsError {
    OsError::new(
        OsOperation::ListServices,
        OsTarget::System,
        OsErrorKind::InvalidData,
    )
} // End of fn list_error.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn driver_start_types_are_refused_before_any_call() {
        let name = WideText::from_str_units("NoSuchCandorService");

        for start_type in [ServiceStartType::Boot, ServiceStartType::System] {
            let error = refuse_driver_start_type(&name, start_type).unwrap_err();

            assert_eq!(error.kind(), OsErrorKind::Unsupported);
        } // End of for start_type.

        assert!(refuse_driver_start_type(&name, ServiceStartType::Demand).is_ok());
    } // End of fn driver_start_types_are_refused_before_any_call.

    #[test]
    fn a_driver_or_a_boot_or_system_service_is_never_changeable() {
        let own_process: u32 = 0x10;
        let kernel_driver: u32 = 0x1;
        let file_system_driver: u32 = 0x2;

        assert!(!is_changeable_service(
            own_process,
            ServiceStartType::System
        ));
        assert!(!is_changeable_service(own_process, ServiceStartType::Boot));
        assert!(!is_changeable_service(
            kernel_driver,
            ServiceStartType::Demand
        ));
        assert!(!is_changeable_service(
            file_system_driver,
            ServiceStartType::Disabled
        ));
        assert!(!is_changeable_service(
            own_process | kernel_driver,
            ServiceStartType::Auto
        ));
    } // End of fn a_driver_or_a_boot_or_system_service_is_never_changeable.

    #[test]
    fn a_win32_service_with_a_normal_start_type_is_changeable() {
        let own_process: u32 = 0x10;
        let share_process: u32 = 0x20;
        let user_own_process: u32 = 0x50;

        assert!(is_changeable_service(own_process, ServiceStartType::Auto));
        assert!(is_changeable_service(
            share_process,
            ServiceStartType::Demand
        ));
        assert!(is_changeable_service(
            user_own_process,
            ServiceStartType::Disabled
        ));
    } // End of fn a_win32_service_with_a_normal_start_type_is_changeable.

    #[test]
    fn the_current_start_type_comes_back_only_when_changeable() {
        let name = WideText::from_str_units("NoSuchCandorService");
        let disk_driver = RawConfig {
            service_type: 0x1,
            start_type: ServiceStartType::Boot.raw(),
            binary_path: None,
        };
        let manual_service = RawConfig {
            service_type: 0x10,
            start_type: ServiceStartType::Demand.raw(),
            binary_path: None,
        };
        let refused = changeable_start_type(&name, &disk_driver).unwrap_err();

        assert_eq!(refused.kind(), OsErrorKind::Unsupported);
        assert_eq!(
            changeable_start_type(&name, &manual_service).unwrap(),
            ServiceStartType::Demand
        );
    } // End of fn the_current_start_type_comes_back_only_when_changeable.

    #[test]
    fn a_name_with_an_inner_nul_is_refused() {
        let name = WideText::from_units(vec![0x41, 0, 0x42]);
        let error = nul_terminated(&name, OsOperation::ReadServiceConfig).unwrap_err();

        assert_eq!(error.kind(), OsErrorKind::InvalidData);
        assert_eq!(
            nul_terminated(
                &WideText::from_str_units("AB"),
                OsOperation::ReadServiceConfig
            )
            .unwrap(),
            vec![0x41, 0x42, 0]
        );
    } // End of fn a_name_with_an_inner_nul_is_refused.

    #[test]
    fn config_retry_sizes_are_bounded() {
        assert_eq!(config_words(9), Some(2));
        assert_eq!(config_words(0), Some(1));
        assert_eq!(config_words(u32::MAX), None);
    } // End of fn config_retry_sizes_are_bounded.

    #[test]
    fn a_count_beyond_the_buffer_is_refused() {
        let buffer: Vec<u64> = vec![0; 4];

        assert!(copy_listed(&buffer, 1_000).is_err());
        assert!(copy_listed(&buffer, 0).unwrap().is_empty());
    } // End of fn a_count_beyond_the_buffer_is_refused.

    #[test]
    fn run_states_map_stopped_running_and_the_rest() {
        assert_eq!(run_state(SERVICE_STOPPED), ServiceRunState::Stopped);
        assert_eq!(run_state(SERVICE_RUNNING), ServiceRunState::Running);
        assert_eq!(
            run_state(SERVICE_STATUS_CURRENT_STATE(2)),
            ServiceRunState::Other
        );
    } // End of fn run_states_map_stopped_running_and_the_rest.
} // End of mod tests.
