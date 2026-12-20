//! Read-only raw volume access (part H.2.5): `CreateFileW` with `GENERIC_READ` only,
//! `FILE_SHARE_READ | FILE_SHARE_WRITE`, `OPEN_EXISTING`; sector-aligned reads; the sector size
//! from `IOCTL_DISK_GET_DRIVE_GEOMETRY_EX` and the size from `IOCTL_DISK_GET_LENGTH_INFO`;
//! `FSCTL_ALLOW_EXTENDED_DASD_IO` so the last sectors can be read. This module never asks for
//! any write right (a CI check greps it for the write access constants).
//!
//! Opening a volume needs administrator rights: a standard user's access-denied failure is
//! reported as `NeedsElevation`, and the caller then asks the elevated helper to serve the
//! block reads over its pipe instead.

use std::mem::{offset_of, size_of};

use candor_os::{
    BlockError, BlockSource, MAX_BLOCK_READ_BYTES, OsError, OsErrorKind, OsOperation, OsTarget,
    WideText,
};
use windows::Win32::Foundation::GENERIC_READ;
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    ReadFile,
};
use windows::Win32::System::IO::{DeviceIoControl, OVERLAPPED};
use windows::Win32::System::Ioctl::{
    DISK_GEOMETRY, DISK_GEOMETRY_EX, FSCTL_ALLOW_EXTENDED_DASD_IO, GET_LENGTH_INFORMATION,
    IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, IOCTL_DISK_GET_LENGTH_INFO,
};
use windows::core::PCWSTR;

use crate::drives::device_query;
use crate::error::from_windows;
use crate::handle::OwnedHandle;

/// The smallest sector size accepted from the device.
const MIN_SECTOR_BYTES: u32 = 512;

/// The largest sector size accepted from the device.
const MAX_SECTOR_BYTES: u32 = 64 * 1024;

/// The geometry reply buffer (the structure plus room for its trailing detection data).
const GEOMETRY_REPLY_BYTES: usize = 256;

/// UTF-16 backslash.
const BACKSLASH: u16 = 0x5C;

/// `ERROR_ACCESS_DENIED`.
const ERROR_ACCESS_DENIED: i32 = 5;

/// An open read-only volume or physical drive; the handle closes on drop.
#[derive(Debug)]
pub struct RawVolume {
    /// The device handle (read access only).
    handle: OwnedHandle,
    /// The sector size every read aligns to (a power of two).
    sector_size: u32,
    /// The size in bytes.
    total_bytes: u64,
    /// A reused buffer for callers whose buffer is not sector-aligned in memory.
    scratch: Vec<u8>,
} // End of struct RawVolume.

impl BlockSource for RawVolume {
    fn sector_size(&self) -> u32 {
        self.sector_size
    } // End of fn sector_size.

    fn total_bytes(&self) -> u64 {
        self.total_bytes
    } // End of fn total_bytes.

    fn read_at(&mut self, offset: u64, buffer: &mut [u8]) -> Result<(), BlockError> {
        let is_empty = buffer.is_empty();

        if is_empty {
            return Ok(());
        } // End of if is_empty.

        check_aligned_range(offset, buffer.len(), self.sector_size, self.total_bytes)?;

        let alignment: usize = usize::try_from(self.sector_size).unwrap_or(usize::MAX);
        let is_memory_aligned = buffer.as_ptr().align_offset(alignment) == 0;

        if is_memory_aligned {
            read_exact_at(&self.handle, offset, buffer)
        } else {
            self.read_through_scratch(offset, buffer, alignment)
        } // End of if is_memory_aligned.
    } // End of fn read_at.
} // End of impl BlockSource for RawVolume.

impl RawVolume {
    /// Reads into the sector-aligned scratch buffer, then copies to `buffer`.
    fn read_through_scratch(
        &mut self,
        offset: u64,
        buffer: &mut [u8],
        alignment: usize,
    ) -> Result<(), BlockError> {
        let needed: usize = buffer.len().saturating_add(alignment);
        let is_too_small = self.scratch.len() < needed;

        if is_too_small {
            self.scratch.resize(needed, 0);
        } // End of if is_too_small.

        let start: usize = self.scratch.as_ptr().align_offset(alignment);
        let end: usize = start.saturating_add(buffer.len());
        let window: &mut [u8] = self
            .scratch
            .get_mut(start..end)
            .ok_or(BlockError::Device { os_code: None })?;

        read_exact_at(&self.handle, offset, window)?;
        buffer.copy_from_slice(window);
        Ok(())
    } // End of fn read_through_scratch.
} // End of impl RawVolume.

/// Opens `volume` (`\\?\Volume{...}`, `\\.\X:` or `\\.\PhysicalDriveN`; a trailing backslash
/// is dropped, so the volume itself is opened and not its root folder) read-only.
///
/// # Errors
///
/// [`OsError`] with operation `ReadRawVolume`; kind `NeedsElevation` without admin,
/// `InvalidData` when the device reports an unusable sector size.
pub fn open_volume(volume: &WideText) -> Result<RawVolume, OsError> {
    let target: OsTarget = OsTarget::Volume(volume.to_string_lossy());
    let handle: OwnedHandle = open_read_only(volume, &target)?;

    allow_extended_reads(&handle);

    let sector_size: u32 = query_sector_size(&handle, &target)?;
    let total_bytes: u64 = query_length(&handle, &target)?;

    Ok(RawVolume {
        handle,
        sector_size,
        total_bytes,
        scratch: Vec::new(),
    })
} // End of fn open_volume.

/// `CreateFileW` with read access only, sharing read and write, never creating anything.
fn open_read_only(volume: &WideText, target: &OsTarget) -> Result<OwnedHandle, OsError> {
    let wide: Vec<u16> = device_path_units(volume);
    // SAFETY: `wide` is a NUL-terminated UTF-16 device path that outlives the call; no
    // security attributes or template handle are passed; OPEN_EXISTING never creates anything
    // and the access mask is read only.
    let opened = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        )
    }
    .map_err(|error| open_error(target, &error))?;

    // SAFETY: `opened` was just returned by CreateFileW and nothing else holds or closes it.
    let owned: Option<OwnedHandle> = unsafe { OwnedHandle::new(opened) };

    owned.ok_or_else(|| raw_error(target, OsErrorKind::Other))
} // End of fn open_read_only.

/// The device path's UTF-16 units without a trailing backslash, NUL-terminated.
fn device_path_units(volume: &WideText) -> Vec<u16> {
    let units: &[u16] = volume.units();
    let trimmed: &[u16] = units.strip_suffix(&[BACKSLASH]).unwrap_or(units);
    let mut wide: Vec<u16> = Vec::with_capacity(trimmed.len() + 1);

    wide.extend_from_slice(trimmed);
    wide.push(0);
    wide
} // End of fn device_path_units.

/// Maps an open failure: access denied means the caller lacks admin rights.
fn open_error(target: &OsTarget, error: &windows::core::Error) -> OsError {
    let mapped: OsError = from_windows(OsOperation::ReadRawVolume, target.clone(), error);
    let is_denied = mapped.kind() == OsErrorKind::AccessDenied;

    if is_denied {
        raw_error(target, OsErrorKind::NeedsElevation).with_code(ERROR_ACCESS_DENIED)
    } else {
        mapped
    } // End of if is_denied.
} // End of fn open_error.

/// Asks the file system to allow reads up to the true end of the volume. A device that does
/// not support it (a physical drive) still reads; a failure only means the last sectors may
/// fail later with a device error, which the read reports.
fn allow_extended_reads(handle: &OwnedHandle) {
    let mut returned: u32 = 0;
    // SAFETY: the handle is open; the control code takes no input or output buffer;
    // `returned` outlives the synchronous call.
    let allowed = unsafe {
        DeviceIoControl(
            handle.raw(),
            FSCTL_ALLOW_EXTENDED_DASD_IO,
            None,
            0,
            None,
            0,
            Some(&raw mut returned),
            None,
        )
    };

    // Optional capability: see the function documentation for why a failure is not fatal.
    drop(allowed);
} // End of fn allow_extended_reads.

/// The bytes per sector from `IOCTL_DISK_GET_DRIVE_GEOMETRY_EX`, checked to be a power of two
/// between 512 bytes and 64 KiB.
fn query_sector_size(handle: &OwnedHandle, target: &OsTarget) -> Result<u32, OsError> {
    let mut reply: Vec<u8> = vec![0; GEOMETRY_REPLY_BYTES.max(size_of::<DISK_GEOMETRY_EX>())];
    let returned: usize =
        device_query(handle, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, &[], &mut reply)
            .map_err(|error| from_windows(OsOperation::ReadRawVolume, target.clone(), &error))?;
    let field: usize =
        offset_of!(DISK_GEOMETRY_EX, Geometry) + offset_of!(DISK_GEOMETRY, BytesPerSector);
    let sector: u32 = read_u32_le(reply.get(..returned).unwrap_or_default(), field)
        .ok_or_else(|| raw_error(target, OsErrorKind::InvalidData))?;

    validated_sector_size(sector).ok_or_else(|| raw_error(target, OsErrorKind::InvalidData))
} // End of fn query_sector_size.

/// The size in bytes from `IOCTL_DISK_GET_LENGTH_INFO` (works on volumes and drives).
fn query_length(handle: &OwnedHandle, target: &OsTarget) -> Result<u64, OsError> {
    let mut reply: Vec<u8> = vec![0; size_of::<GET_LENGTH_INFORMATION>()];
    let returned: usize = device_query(handle, IOCTL_DISK_GET_LENGTH_INFO, &[], &mut reply)
        .map_err(|error| from_windows(OsOperation::ReadRawVolume, target.clone(), &error))?;
    let field: usize = offset_of!(GET_LENGTH_INFORMATION, Length);
    let length: i64 = read_i64_le(reply.get(..returned).unwrap_or_default(), field)
        .ok_or_else(|| raw_error(target, OsErrorKind::InvalidData))?;

    u64::try_from(length).map_err(|_| raw_error(target, OsErrorKind::InvalidData))
} // End of fn query_length.

/// `sector` when it is a power of two within the accepted range.
fn validated_sector_size(sector: u32) -> Option<u32> {
    let is_in_range = (MIN_SECTOR_BYTES..=MAX_SECTOR_BYTES).contains(&sector);
    let is_valid = is_in_range && sector.is_power_of_two();

    is_valid.then_some(sector)
} // End of fn validated_sector_size.

/// Refuses a misaligned, oversized or out-of-range read before the device sees it.
fn check_aligned_range(
    offset: u64,
    length: usize,
    sector_size: u32,
    total: u64,
) -> Result<(), BlockError> {
    let length_bytes: u64 = u64::try_from(length).unwrap_or(u64::MAX);
    let sector: u64 = u64::from(sector_size.max(1));
    let is_too_large = length > MAX_BLOCK_READ_BYTES;
    let is_misaligned = !offset.is_multiple_of(sector) || !length_bytes.is_multiple_of(sector);
    let end: Option<u64> = offset.checked_add(length_bytes);
    let is_out_of_range = end.is_none_or(|last| last > total);

    if is_too_large {
        Err(BlockError::TooLarge {
            length: length_bytes,
        })
    } else if is_misaligned {
        Err(BlockError::Misaligned {
            offset,
            length: length_bytes,
            sector_size,
        })
    } else if is_out_of_range {
        Err(BlockError::OutOfRange {
            offset,
            length: length_bytes,
            total,
        })
    } else {
        Ok(())
    } // End of if is_too_large.
} // End of fn check_aligned_range.

/// One synchronous `ReadFile` of exactly `buffer.len()` bytes at `offset`.
fn read_exact_at(handle: &OwnedHandle, offset: u64, buffer: &mut [u8]) -> Result<(), BlockError> {
    let mut overlapped: OVERLAPPED = overlapped_at(offset);
    let mut read: u32 = 0;
    let wanted: usize = buffer.len();
    // SAFETY: the handle is open and synchronous, so the OVERLAPPED only carries the offset and
    // the call completes before returning; `buffer`, `read` and `overlapped` outlive it.
    let result = unsafe {
        ReadFile(
            handle.raw(),
            Some(buffer),
            Some(&raw mut read),
            Some(&raw mut overlapped),
        )
    };

    result.map_err(|error| device_error(&error))?;

    let is_complete = usize::try_from(read).is_ok_and(|count| count == wanted);

    if is_complete {
        Ok(())
    } else {
        Err(BlockError::Device { os_code: None })
    } // End of if is_complete.
} // End of fn read_exact_at.

/// An `OVERLAPPED` that positions a synchronous read at `offset`.
fn overlapped_at(offset: u64) -> OVERLAPPED {
    let low: u32 = u32::try_from(offset & u64::from(u32::MAX)).unwrap_or(0);
    let high: u32 = u32::try_from(offset >> 32).unwrap_or(0);
    let mut overlapped: OVERLAPPED = OVERLAPPED::default();

    overlapped.Anonymous.Anonymous.Offset = low;
    overlapped.Anonymous.Anonymous.OffsetHigh = high;
    overlapped
} // End of fn overlapped_at.

/// A device read failure with its Win32 code when the HRESULT carries one.
fn device_error(error: &windows::core::Error) -> BlockError {
    let hresult: i32 = error.code().0;
    let win32: Option<u32> = crate::error::win32_from_hresult(hresult);
    let code: i32 = win32
        .and_then(|value| i32::try_from(value).ok())
        .unwrap_or(hresult);
    let os_code: Option<i32> = Some(code);

    BlockError::Device { os_code }
} // End of fn device_error.

/// A `ReadRawVolume` error on `target`.
fn raw_error(target: &OsTarget, kind: OsErrorKind) -> OsError {
    OsError::new(OsOperation::ReadRawVolume, target.clone(), kind)
} // End of fn raw_error.

/// The little-endian `u32` at `at`.
fn read_u32_le(bytes: &[u8], at: usize) -> Option<u32> {
    let end: usize = at.checked_add(4)?;
    let slice: &[u8] = bytes.get(at..end)?;
    let array: [u8; 4] = <[u8; 4]>::try_from(slice).ok()?;

    Some(u32::from_le_bytes(array))
} // End of fn read_u32_le.

/// The little-endian `i64` at `at`.
fn read_i64_le(bytes: &[u8], at: usize) -> Option<i64> {
    let end: usize = at.checked_add(8)?;
    let slice: &[u8] = bytes.get(at..end)?;
    let array: [u8; 8] = <[u8; 8]>::try_from(slice).ok()?;

    Some(i64::from_le_bytes(array))
} // End of fn read_i64_le.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sector_sizes_outside_the_range_or_not_powers_of_two_are_refused() {
        assert_eq!(validated_sector_size(512), Some(512));
        assert_eq!(validated_sector_size(4096), Some(4096));
        assert_eq!(validated_sector_size(0), None);
        assert_eq!(validated_sector_size(256), None);
        assert_eq!(validated_sector_size(520), None);
        assert_eq!(validated_sector_size(128 * 1024), None);
    } // End of fn sector_sizes_outside_the_range_or_not_powers_of_two_are_refused.

    #[test]
    fn misaligned_oversized_and_out_of_range_reads_are_refused_before_the_device() {
        let misaligned = check_aligned_range(100, 512, 512, 1 << 20);
        let short = check_aligned_range(0, 100, 512, 1 << 20);
        let too_large = check_aligned_range(0, MAX_BLOCK_READ_BYTES + 512, 512, u64::MAX);
        let past_end = check_aligned_range(1024, 512, 512, 1024);
        let overflow = check_aligned_range(u64::MAX - 511, 512, 512, u64::MAX);

        assert!(matches!(misaligned, Err(BlockError::Misaligned { .. })));
        assert!(matches!(short, Err(BlockError::Misaligned { .. })));
        assert!(matches!(too_large, Err(BlockError::TooLarge { .. })));
        assert!(matches!(past_end, Err(BlockError::OutOfRange { .. })));
        assert!(matches!(overflow, Err(BlockError::OutOfRange { .. })));
        assert!(check_aligned_range(512, 1024, 512, 2048).is_ok());
    } // End of fn misaligned_oversized_and_out_of_range_reads_are_refused_before_the_device.

    #[test]
    fn a_trailing_backslash_is_dropped_from_the_device_path() {
        let with_slash = WideText::from_str_units(r"\\?\Volume{0}\");
        let units: Vec<u16> = device_path_units(&with_slash);
        let expected: Vec<u16> = r"\\?\Volume{0}".encode_utf16().chain([0]).collect();

        assert_eq!(units, expected);
    } // End of fn a_trailing_backslash_is_dropped_from_the_device_path.

    #[test]
    fn the_offset_is_split_into_low_and_high_words() {
        let overlapped = overlapped_at(0x0000_0001_0000_0200);
        // SAFETY: the union's offset fields were written by `overlapped_at`.
        let low: u32 = unsafe { overlapped.Anonymous.Anonymous.Offset };
        // SAFETY: as above.
        let high: u32 = unsafe { overlapped.Anonymous.Anonymous.OffsetHigh };

        assert_eq!((low, high), (0x200, 1));
    } // End of fn the_offset_is_split_into_low_and_high_words.
} // End of mod tests.
