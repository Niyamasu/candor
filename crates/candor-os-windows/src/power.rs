//! [`WindowsPowerSource`]: AC state from `GetSystemPowerStatus` and each battery's raw
//! `BATTERY_INFORMATION` through the battery device interface (`SetupDiGetClassDevsW` over
//! `GUID_DEVCLASS_BATTERY`, `IOCTL_BATTERY_QUERY_TAG`, `IOCTL_BATTERY_QUERY_INFORMATION`).
//! Read-only; no battery is an empty list.
//!
//! Each battery is opened with `GENERIC_READ` only (both IOCTLs are `FILE_READ_ACCESS`). A
//! battery slot whose tag is 0, or whose device went away between enumeration and the query,
//! is "no battery there", not an error.

use std::ffi::OsString;
use std::mem::{offset_of, size_of};
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};

use candor_os::{
    AcLine, BatteryReading, CancelToken, OsError, OsErrorKind, OsOperation, OsTarget, PowerSource,
    PowerState,
};
use windows::Win32::Devices::DeviceAndDriverInstallation::{
    DIGCF_DEVICEINTERFACE, DIGCF_PRESENT, GUID_DEVCLASS_BATTERY, HDEVINFO,
    SP_DEVICE_INTERFACE_DATA, SP_DEVICE_INTERFACE_DETAIL_DATA_W, SetupDiDestroyDeviceInfoList,
    SetupDiEnumDeviceInterfaces, SetupDiGetClassDevsW, SetupDiGetDeviceInterfaceDetailW,
};
use windows::Win32::Foundation::GENERIC_READ;
use windows::Win32::Storage::FileSystem::{FILE_ACCESS_RIGHTS, FILE_FLAGS_AND_ATTRIBUTES};
use windows::Win32::System::Power::{
    BATTERY_INFORMATION, BATTERY_QUERY_INFORMATION, BatteryInformation, GetSystemPowerStatus,
    IOCTL_BATTERY_QUERY_INFORMATION, IOCTL_BATTERY_QUERY_TAG, SYSTEM_POWER_STATUS,
};
use windows::core::{GUID, PCWSTR};

use crate::drives::{device_query, read_u32};
use crate::error::{from_windows, win32_from_hresult};
use crate::walker::open_handle;

/// The battery class GUID, as a static so its address is stable for the SetupDi calls.
static BATTERY_INTERFACE_CLASS: GUID = GUID_DEVCLASS_BATTERY;

/// The most battery interfaces enumerated.
const MAX_BATTERY_INTERFACES: u32 = 32;

/// The largest interface detail buffer accepted (the device path is far shorter).
const MAX_DETAIL_BYTES: u32 = 32 * 1024;

/// `ERROR_FILE_NOT_FOUND`: the battery device went away.
const ERROR_FILE_NOT_FOUND: u32 = 2;
/// `ERROR_INSUFFICIENT_BUFFER`: the expected answer to the detail size query.
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
/// `ERROR_NO_MORE_ITEMS`: the interface enumeration is complete.
const ERROR_NO_MORE_ITEMS: u32 = 259;
/// `ERROR_NO_SUCH_DEVICE`: the battery slot is empty.
const ERROR_NO_SUCH_DEVICE: u32 = 433;

/// `ACLineStatus` offline.
const AC_OFFLINE: u8 = 0;
/// `ACLineStatus` online.
const AC_ONLINE: u8 = 1;

/// The size of the raw `BATTERY_INFORMATION` structure.
pub const BATTERY_INFORMATION_BYTES: usize = size_of::<BATTERY_INFORMATION>();

/// The size of a `BATTERY_QUERY_INFORMATION` request.
const BATTERY_QUERY_BYTES: usize = size_of::<BATTERY_QUERY_INFORMATION>();

/// The Windows power source.
#[derive(Debug, Clone, Default)]
pub struct WindowsPowerSource;

impl WindowsPowerSource {
    /// A source over the local batteries.
    #[must_use]
    pub fn new() -> Self {
        Self
    } // End of fn new.
} // End of impl WindowsPowerSource.

impl PowerSource for WindowsPowerSource {
    fn power_state(&self, cancel: &CancelToken) -> Result<PowerState, OsError> {
        let ac_line: AcLine = read_ac_line()?;
        let batteries: Vec<BatteryReading> = read_batteries(cancel)?;

        Ok(PowerState { ac_line, batteries })
    } // End of fn power_state.
} // End of impl PowerSource for WindowsPowerSource.

/// The AC line state from `GetSystemPowerStatus`.
fn read_ac_line() -> Result<AcLine, OsError> {
    let mut status = SYSTEM_POWER_STATUS::default();
    // SAFETY: `status` is a live, writable SYSTEM_POWER_STATUS for the whole call.
    unsafe { GetSystemPowerStatus(&raw mut status) }.map_err(|error| battery_error(&error))?;

    Ok(ac_line_from_status(status.ACLineStatus))
} // End of fn read_ac_line.

/// Maps `ACLineStatus` (0 offline, 1 online, 255 unknown).
#[must_use]
pub fn ac_line_from_status(raw: u8) -> AcLine {
    match raw {
        AC_OFFLINE => AcLine::Offline,
        AC_ONLINE => AcLine::Online,
        _ => AcLine::Unknown,
    } // End of match raw.
} // End of fn ac_line_from_status.

/// Every present battery's raw information.
fn read_batteries(cancel: &CancelToken) -> Result<Vec<BatteryReading>, OsError> {
    let set: DeviceInfoSet = open_battery_set()?;
    let mut readings: Vec<BatteryReading> = Vec::new();

    for index in 0..MAX_BATTERY_INTERFACES {
        cancel
            .check()
            .map_err(|_| OsError::cancelled(OsOperation::QueryBattery, OsTarget::System))?;
        let Some(path) = set.interface_path(index)? else {
            break;
        }; // End of let-else path.
        let reading: Option<BatteryReading> = read_battery(&path, index)?;

        if let Some(reading) = reading {
            readings.push(reading);
        } // End of if let reading.
    } // End of for index.

    Ok(readings)
} // End of fn read_batteries.

/// Opens the present battery interfaces.
fn open_battery_set() -> Result<DeviceInfoSet, OsError> {
    let flags = DIGCF_PRESENT | DIGCF_DEVICEINTERFACE;
    // SAFETY: the class GUID is a static constant, the enumerator is null and no parent window
    // is given; the call only allocates a device information set.
    let raw: HDEVINFO = unsafe {
        SetupDiGetClassDevsW(
            Some(&raw const BATTERY_INTERFACE_CLASS),
            PCWSTR::null(),
            None,
            flags,
        )
    }
    .map_err(|error| battery_error(&error))?;
    // SAFETY: `raw` was just returned by SetupDiGetClassDevsW and is owned by nothing else.
    let owned: Option<DeviceInfoSet> = unsafe { DeviceInfoSet::new(raw) };

    owned.ok_or_else(|| {
        OsError::new(
            OsOperation::QueryBattery,
            OsTarget::System,
            OsErrorKind::InvalidData,
        )
    })
} // End of fn open_battery_set.

/// Reads one battery: `None` when the slot holds no battery.
fn read_battery(path: &Path, index: u32) -> Result<Option<BatteryReading>, OsError> {
    let opened = open_handle(
        path,
        FILE_ACCESS_RIGHTS(GENERIC_READ.0),
        FILE_FLAGS_AND_ATTRIBUTES(0),
    );
    let handle = match opened {
        Ok(handle) => handle,
        Err(error) if is_gone(&error) => return Ok(None),
        Err(error) => return Err(battery_error(&error)),
    }; // End of match opened.
    let tag: u32 = match query_tag(&handle) {
        Ok(tag) => tag,
        Err(error) if is_gone(&error) => return Ok(None),
        Err(error) => return Err(battery_error(&error)),
    }; // End of match query_tag.
    let is_empty_slot = tag == 0;

    if is_empty_slot {
        return Ok(None);
    } // End of if is_empty_slot.

    let information: Vec<u8> = query_information(&handle, tag)?;

    Ok(Some(BatteryReading { index, information }))
} // End of fn read_battery.

/// `IOCTL_BATTERY_QUERY_TAG` without waiting; 0 means no battery.
fn query_tag(handle: &crate::handle::OwnedHandle) -> windows::core::Result<u32> {
    let wait_milliseconds: [u8; 4] = 0_u32.to_le_bytes();
    let mut reply: [u8; 4] = [0; 4];
    let returned: usize = device_query(
        handle,
        IOCTL_BATTERY_QUERY_TAG,
        &wait_milliseconds,
        &mut reply,
    )?;
    let answered: &[u8] = reply.get(..returned).unwrap_or(&reply);

    Ok(read_u32(answered, 0).unwrap_or(0))
} // End of fn query_tag.

/// `IOCTL_BATTERY_QUERY_INFORMATION` at level `BatteryInformation`: the raw 36 bytes
/// (`size_of::<BATTERY_INFORMATION>()`; the contract's "32" would drop `CycleCount`).
fn query_information(handle: &crate::handle::OwnedHandle, tag: u32) -> Result<Vec<u8>, OsError> {
    let request: [u8; BATTERY_QUERY_BYTES] = battery_query_bytes(tag);
    let mut reply: [u8; BATTERY_INFORMATION_BYTES] = [0; BATTERY_INFORMATION_BYTES];
    let returned: usize = device_query(
        handle,
        IOCTL_BATTERY_QUERY_INFORMATION,
        &request,
        &mut reply,
    )
    .map_err(|error| battery_error(&error))?;
    let is_complete = returned == BATTERY_INFORMATION_BYTES;

    if is_complete {
        Ok(reply.to_vec())
    } else {
        Err(OsError::new(
            OsOperation::QueryBattery,
            OsTarget::System,
            OsErrorKind::InvalidData,
        ))
    }
} // End of fn query_information.

/// A `BATTERY_QUERY_INFORMATION` request for `tag` at level `BatteryInformation`.
#[must_use]
pub fn battery_query_bytes(tag: u32) -> [u8; BATTERY_QUERY_BYTES] {
    let mut request: [u8; BATTERY_QUERY_BYTES] = [0; BATTERY_QUERY_BYTES];
    let tag_offset: usize = offset_of!(BATTERY_QUERY_INFORMATION, BatteryTag);
    let level_offset: usize = offset_of!(BATTERY_QUERY_INFORMATION, InformationLevel);
    let level: [u8; 4] = BatteryInformation.0.to_le_bytes();

    put(&mut request, tag_offset, &tag.to_le_bytes());
    put(&mut request, level_offset, &level);

    request
} // End of fn battery_query_bytes.

/// Copies `bytes` into `buffer` at `offset` (the layouts fit their own buffers).
fn put(buffer: &mut [u8], offset: usize, bytes: &[u8]) {
    let slot: Option<&mut [u8]> = offset
        .checked_add(bytes.len())
        .and_then(|end| buffer.get_mut(offset..end));

    if let Some(slot) = slot {
        slot.copy_from_slice(bytes);
    } // End of if let slot.
} // End of fn put.

/// True when the battery device or slot went away.
fn is_gone(error: &windows::core::Error) -> bool {
    let code: Option<u32> = win32_from_hresult(error.code().0);

    code == Some(ERROR_FILE_NOT_FOUND) || code == Some(ERROR_NO_SUCH_DEVICE)
} // End of fn is_gone.

/// An [`OsError`] for the battery query.
fn battery_error(error: &windows::core::Error) -> OsError {
    from_windows(OsOperation::QueryBattery, OsTarget::System, error)
} // End of fn battery_error.

/// The device path held in an `SP_DEVICE_INTERFACE_DETAIL_DATA_W` buffer, up to its NUL.
#[must_use]
pub fn device_path_from_detail(detail: &[u32]) -> Vec<u16> {
    let path_offset: usize = offset_of!(SP_DEVICE_INTERFACE_DETAIL_DATA_W, DevicePath);
    let bytes: Vec<u8> = detail.iter().flat_map(|word| word.to_ne_bytes()).collect();
    let tail: &[u8] = bytes.get(path_offset..).unwrap_or(&[]);

    let (pairs, _) = tail.as_chunks::<2>();

    pairs
        .iter()
        .map(|pair| u16::from_ne_bytes(*pair))
        .take_while(|unit| *unit != 0)
        .collect()
} // End of fn device_path_from_detail.

/// An owned device information set, destroyed in `Drop`.
#[derive(Debug)]
struct DeviceInfoSet(HDEVINFO);

impl DeviceInfoSet {
    /// Takes ownership of `raw`; `None` for null or `INVALID_HANDLE_VALUE`.
    ///
    /// # Safety
    ///
    /// `raw` must be a device information set the caller owns (just returned by
    /// `SetupDiGetClassDevsW`) that nothing else destroys: the value destroys it on drop.
    pub(crate) unsafe fn new(raw: HDEVINFO) -> Option<Self> {
        let is_unusable = raw.0 == 0 || raw.0 == -1;

        if is_unusable { None } else { Some(Self(raw)) }
    } // End of fn new.

    /// The device path of interface `index`; `None` once the enumeration is complete.
    fn interface_path(&self, index: u32) -> Result<Option<PathBuf>, OsError> {
        let mut interface = SP_DEVICE_INTERFACE_DATA {
            cbSize: size_of::<SP_DEVICE_INTERFACE_DATA>() as u32,
            ..Default::default()
        };
        // SAFETY: `self.0` is a live set, the GUID is a static constant and `interface` is a
        // writable structure with its size set, all live for the call.
        let found = unsafe {
            SetupDiEnumDeviceInterfaces(
                self.0,
                None,
                &raw const BATTERY_INTERFACE_CLASS,
                index,
                &raw mut interface,
            )
        };

        match found {
            Ok(()) => self.detail_path(&interface).map(Some),
            Err(error) if win32_from_hresult(error.code().0) == Some(ERROR_NO_MORE_ITEMS) => {
                Ok(None)
            }
            Err(error) => Err(battery_error(&error)),
        } // End of match found.
    } // End of fn interface_path.

    /// Reads the interface detail (size query, then the bounded detail read).
    fn detail_path(&self, interface: &SP_DEVICE_INTERFACE_DATA) -> Result<PathBuf, OsError> {
        let required: u32 = self.detail_size(interface)?;
        let words: usize = usize::try_from(required.div_ceil(4)).unwrap_or(0).max(2);
        let mut detail: Vec<u32> = vec![0; words];
        let header_bytes: u32 = size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32;
        let capacity: u32 = u32::try_from(words * 4).unwrap_or(required);

        if let Some(first) = detail.first_mut() {
            *first = header_bytes;
        } // End of if let first.

        let pointer: *mut SP_DEVICE_INTERFACE_DETAIL_DATA_W = detail.as_mut_ptr().cast();
        // SAFETY: `detail` is a 4-byte-aligned, writable buffer of `capacity` bytes whose first
        // field (cbSize) holds the structure size; the set and `interface` are live.
        unsafe {
            SetupDiGetDeviceInterfaceDetailW(self.0, interface, Some(pointer), capacity, None, None)
        }
        .map_err(|error| battery_error(&error))?;
        let units: Vec<u16> = device_path_from_detail(&detail);

        Ok(PathBuf::from(OsString::from_wide(&units)))
    } // End of fn detail_path.

    /// The detail buffer size the interface needs, capped at `MAX_DETAIL_BYTES`.
    fn detail_size(&self, interface: &SP_DEVICE_INTERFACE_DATA) -> Result<u32, OsError> {
        let mut required: u32 = 0;
        // SAFETY: a size-only query: no detail buffer, `required` is writable and outlives the
        // call, and the set and `interface` are live.
        let sized = unsafe {
            SetupDiGetDeviceInterfaceDetailW(
                self.0,
                interface,
                None,
                0,
                Some(&raw mut required),
                None,
            )
        };
        let is_expected_refusal = match &sized {
            Ok(()) => true,
            Err(error) => win32_from_hresult(error.code().0) == Some(ERROR_INSUFFICIENT_BUFFER),
        }; // End of match sized.
        let is_within_cap = required > 0 && required <= MAX_DETAIL_BYTES;

        match (is_expected_refusal, is_within_cap) {
            (true, true) => Ok(required),
            (true, false) => Err(OsError::new(
                OsOperation::QueryBattery,
                OsTarget::System,
                OsErrorKind::InvalidData,
            )),
            (false, _) => Err(sized.err().map_or_else(
                || {
                    OsError::new(
                        OsOperation::QueryBattery,
                        OsTarget::System,
                        OsErrorKind::Other,
                    )
                },
                |error| battery_error(&error),
            )),
        } // End of match size checks.
    } // End of fn detail_size.
} // End of impl DeviceInfoSet.

impl Drop for DeviceInfoSet {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a live set owned only by this value (checked in `new`), and drop
        // runs once, so it is destroyed exactly once.
        let destroyed = unsafe { SetupDiDestroyDeviceInfoList(self.0) };

        // Drop cannot report an error; destroying an owned set fails only on a bug.
        drop(destroyed);
    } // End of fn drop.
} // End of impl Drop for DeviceInfoSet.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ac_line_values_map() {
        assert_eq!(ac_line_from_status(0), AcLine::Offline);
        assert_eq!(ac_line_from_status(1), AcLine::Online);
        assert_eq!(ac_line_from_status(255), AcLine::Unknown);
        assert_eq!(ac_line_from_status(7), AcLine::Unknown);
    }

    #[test]
    fn battery_information_is_36_bytes() {
        // The contract named 32 bytes; the structure's six trailing ULONGs make it 36.
        assert_eq!(BATTERY_INFORMATION_BYTES, 36);
    }

    #[test]
    fn battery_query_has_the_tag_and_the_information_level() {
        let request = battery_query_bytes(0xABCD_0001);
        assert_eq!(request.len(), 12);
        assert_eq!(read_u32(&request, 0), Some(0xABCD_0001));
        assert_eq!(read_u32(&request, 4), Some(0), "BatteryInformation");
        assert_eq!(read_u32(&request, 8), Some(0), "AtRate");
    }

    #[test]
    fn detail_path_stops_at_the_nul() {
        let mut bytes: Vec<u8> = 8_u32.to_ne_bytes().to_vec();
        for unit in r"\\?\acpi#pnp0c0a".encode_utf16().chain([0, 0x41]) {
            bytes.extend_from_slice(&unit.to_ne_bytes());
        }
        while !bytes.len().is_multiple_of(4) {
            bytes.push(0);
        }
        let words: Vec<u32> = bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|chunk| u32::from_ne_bytes(*chunk))
            .collect();
        let units = device_path_from_detail(&words);
        assert_eq!(String::from_utf16(&units).unwrap(), r"\\?\acpi#pnp0c0a");
        assert!(device_path_from_detail(&[8]).is_empty());
    }
} // End of mod tests.
