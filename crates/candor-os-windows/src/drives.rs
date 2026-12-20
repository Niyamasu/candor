//! [`WindowsDriveHealth`]: physical drives through `IOCTL_STORAGE_QUERY_PROPERTY`
//! (`StorageDeviceProperty`, `StorageDeviceSeekPenaltyProperty`, `StorageDeviceTrimProperty`,
//! `StorageDeviceTemperatureProperty`, `StorageDeviceProtocolSpecificProperty` with
//! `NVMeDataTypeLogPage` / `NVME_LOG_PAGE_HEALTH_INFO`) on a zero-access handle, and
//! `IOCTL_ATA_PASS_THROUGH` S.M.A.R.T. reads, which need a read/write handle (admin).
//!
//! Query IOCTLs only: never `IOCTL_STORAGE_PROTOCOL_COMMAND`, Set Features or firmware IOCTLs.
//! Every reply is read as bytes at offsets taken from the `windows` crate's own structure
//! definitions (`offset_of!`), so no reply is ever reinterpreted as a Rust value.
//!
//! The NVMe health log is asked for with the device property first; when the driver refuses
//! that, the adapter property (`StorageAdapterProtocolSpecificProperty`) is tried once on the
//! same handle. Volume letters come from `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS` on each fixed
//! or removable volume (opened with zero access); a volume that does not answer (an empty card
//! reader, for example) contributes no letter.

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::mem::{offset_of, size_of};
use std::path::{Path, PathBuf};

use candor_os::{
    AtaSmartData, BusKind, CancelToken, DriveHealthSource, DriveMedia, DriveSummary, OsError,
    OsErrorKind, OsOperation, OsTarget, PhysicalDrive, QueryAnswer, TemperatureReading,
};
use windows::Win32::Foundation::{E_INVALIDARG, GENERIC_READ, GENERIC_WRITE};
use windows::Win32::Storage::FileSystem::{
    FILE_ACCESS_RIGHTS, FILE_FLAGS_AND_ATTRIBUTES, GetDriveTypeW, GetLogicalDrives,
    IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
};
use windows::Win32::Storage::IscsiDisc::{ATA_PASS_THROUGH_EX, IOCTL_ATA_PASS_THROUGH};
use windows::Win32::Storage::Nvme::NVME_LOG_PAGE_HEALTH_INFO;
use windows::Win32::System::IO::DeviceIoControl;
use windows::Win32::System::Ioctl::{
    DEVICE_SEEK_PENALTY_DESCRIPTOR, DEVICE_TRIM_DESCRIPTOR, DISK_EXTENT, DISK_GEOMETRY_EX,
    IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, IOCTL_STORAGE_QUERY_PROPERTY, NVMeDataTypeLogPage,
    PropertyStandardQuery, ProtocolTypeNvme, STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_ID,
    STORAGE_PROPERTY_QUERY, STORAGE_PROTOCOL_DATA_DESCRIPTOR, STORAGE_PROTOCOL_SPECIFIC_DATA,
    STORAGE_TEMPERATURE_DATA_DESCRIPTOR, STORAGE_TEMPERATURE_INFO,
    StorageAdapterProtocolSpecificProperty, StorageDeviceProperty,
    StorageDeviceProtocolSpecificProperty, StorageDeviceSeekPenaltyProperty,
    StorageDeviceTemperatureProperty, StorageDeviceTrimProperty, VOLUME_DISK_EXTENTS,
};
use windows::core::PCWSTR;

use crate::error::{from_windows, win32_from_hresult};
use crate::handle::OwnedHandle;
use crate::walker::open_handle;
use crate::wide::to_wide_nul;

/// The highest physical drive number tried (`\\.\PhysicalDrive0` to `...63`).
const MAX_PHYSICAL_DRIVES: u32 = 64;

/// Enumeration stops after this many drive numbers in a row do not exist.
const MAX_CONSECUTIVE_MISSING: u32 = 8;

/// `ERROR_INVALID_FUNCTION`: the driver does not implement the query.
const ERROR_INVALID_FUNCTION: u32 = 1;
/// `ERROR_FILE_NOT_FOUND`: no drive with that number.
const ERROR_FILE_NOT_FOUND: u32 = 2;
/// `ERROR_ACCESS_DENIED`: the read/write handle needs elevation.
const ERROR_ACCESS_DENIED: u32 = 5;
/// `ERROR_NOT_SUPPORTED`: the device does not support the query.
const ERROR_NOT_SUPPORTED: u32 = 50;
/// `ERROR_INVALID_PARAMETER`: what a USB bridge answered here to the temperature property
/// (probed 2026-12-19); the same request is answered by the NVMe drives, so it is a refusal.
const ERROR_INVALID_PARAMETER: u32 = 87;

/// The value a sensor reports for a threshold it does not have (observed on both NVMe
/// drives here for the under-temperature threshold, 2026-12-19).
const THRESHOLD_NOT_REPORTED: i16 = i16::MIN;

/// `GetDriveTypeW`: removable media.
const DRIVE_REMOVABLE: u32 = 2;
/// `GetDriveTypeW`: fixed disk.
const DRIVE_FIXED: u32 = 3;

/// `STORAGE_BUS_TYPE` values (ntddstor.h).
mod bus_type {
    /// `BusTypeScsi`.
    pub(super) const SCSI: u32 = 1;
    /// `BusTypeAta`.
    pub(super) const ATA: u32 = 3;
    /// `BusTypeUsb`.
    pub(super) const USB: u32 = 7;
    /// `BusTypeRAID`.
    pub(super) const RAID: u32 = 8;
    /// `BusTypeSas`.
    pub(super) const SAS: u32 = 10;
    /// `BusTypeSata`.
    pub(super) const SATA: u32 = 11;
    /// `BusTypeSd`.
    pub(super) const SD: u32 = 12;
    /// `BusTypeMmc`.
    pub(super) const MMC: u32 = 13;
    /// `BusTypeVirtual`.
    pub(super) const VIRTUAL: u32 = 14;
    /// `BusTypeFileBackedVirtual`.
    pub(super) const FILE_BACKED_VIRTUAL: u32 = 15;
    /// `BusTypeNvme`.
    pub(super) const NVME: u32 = 17;
} // End of mod bus_type.

/// Reply buffer for `StorageDeviceProperty` (strings follow the fixed part).
const DEVICE_DESCRIPTOR_REPLY_BYTES: usize = 4096;

/// Reply buffer for `StorageDeviceTemperatureProperty` (room for 60 sensors).
const TEMPERATURE_REPLY_BYTES: usize = 1024;

/// The NVMe SMART / health information log page size.
pub const NVME_HEALTH_LOG_BYTES: usize = 512;

/// One ATA sector (the S.M.A.R.T. data and threshold tables).
pub const SMART_SECTOR_BYTES: usize = 512;

/// The most extents read for one volume (a spanned volume lists one per disk).
const MAX_VOLUME_EXTENTS: usize = 32;

/// `STORAGE_PROPERTY_QUERY` size.
const PROPERTY_QUERY_BYTES: usize = size_of::<STORAGE_PROPERTY_QUERY>();

/// Where `STORAGE_PROPERTY_QUERY.AdditionalParameters` starts.
const QUERY_PARAMETERS_OFFSET: usize = offset_of!(STORAGE_PROPERTY_QUERY, AdditionalParameters);

/// `STORAGE_PROTOCOL_SPECIFIC_DATA` size.
const PROTOCOL_DATA_BYTES: usize = size_of::<STORAGE_PROTOCOL_SPECIFIC_DATA>();

/// The NVMe log request and reply buffer size (query header, protocol data, 512-byte log).
const NVME_REQUEST_BYTES: usize =
    QUERY_PARAMETERS_OFFSET + PROTOCOL_DATA_BYTES + NVME_HEALTH_LOG_BYTES;

/// `ATA_PASS_THROUGH_EX` size; the data buffer follows it.
const ATA_HEADER_BYTES: usize = size_of::<ATA_PASS_THROUGH_EX>();

/// `ATA_FLAGS_DRDY_REQUIRED | ATA_FLAGS_DATA_IN`.
const ATA_FLAGS_READ: u16 = 0x0001 | 0x0002;

/// The pass-through timeout in seconds.
const ATA_TIMEOUT_SECONDS: u32 = 10;

/// The ATA `SMART` command.
const ATA_SMART_COMMAND: u8 = 0xB0;

/// The `SMART` feature `READ DATA`.
pub const SMART_READ_DATA: u8 = 0xD0;

/// The `SMART` feature `READ THRESHOLDS`.
pub const SMART_READ_THRESHOLDS: u8 = 0xD1;

/// The `SMART` signature in the cylinder low register.
const SMART_CYLINDER_LOW: u8 = 0x4F;

/// The `SMART` signature in the cylinder high register.
const SMART_CYLINDER_HIGH: u8 = 0xC2;

/// The device/head register for the master device.
const ATA_DEVICE_HEAD: u8 = 0xA0;

/// The status register's error bit.
const ATA_STATUS_ERROR: u8 = 0x01;

/// The task-file index of the command (in) and status (out) register.
const TASK_FILE_COMMAND_INDEX: usize = 6;

/// The Windows drive-health source.
#[derive(Debug, Clone, Default)]
pub struct WindowsDriveHealth;

impl WindowsDriveHealth {
    /// A source over the local physical drives.
    #[must_use]
    pub fn new() -> Self {
        Self
    } // End of fn new.
} // End of impl WindowsDriveHealth.

impl DriveHealthSource for WindowsDriveHealth {
    fn drives(&self, cancel: &CancelToken) -> Result<Vec<DriveSummary>, OsError> {
        let letters: BTreeMap<u32, Vec<String>> = volume_letters_by_disk(cancel)?;

        list_drives(cancel, &letters)
    } // End of fn drives.

    fn nvme_health_log(&self, drive: PhysicalDrive) -> Result<QueryAnswer<Vec<u8>>, OsError> {
        let handle: OwnedHandle = open_drive_for(drive, DriveAccess::Query)?;
        let query = DriveQuery::new(drive, &handle);
        let identity: DriveIdentity = query.identity()?;
        let is_nvme = identity.bus == BusKind::Nvme;

        if is_nvme {
            query.nvme_health_log()
        } else {
            Ok(QueryAnswer::NotSupported { os_code: None })
        }
    } // End of fn nvme_health_log.

    fn temperatures(
        &self,
        drive: PhysicalDrive,
    ) -> Result<QueryAnswer<Vec<TemperatureReading>>, OsError> {
        let handle: OwnedHandle = open_drive_for(drive, DriveAccess::Query)?;
        let query = DriveQuery::new(drive, &handle);

        query.temperatures()
    } // End of fn temperatures.

    fn ata_smart(&self, drive: PhysicalDrive) -> Result<QueryAnswer<AtaSmartData>, OsError> {
        read_ata_smart(drive)
    } // End of fn ata_smart.
} // End of impl DriveHealthSource for WindowsDriveHealth.

/// The access a drive handle is opened with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DriveAccess {
    /// Zero access: enough for every storage property query.
    Query,
    /// `GENERIC_READ | GENERIC_WRITE`: what `IOCTL_ATA_PASS_THROUGH` needs (admin in practice).
    ReadWrite,
} // End of enum DriveAccess.

/// What the device descriptor says about a drive.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DriveIdentity {
    /// Vendor and product id, trimmed.
    model: Option<String>,
    /// The bus.
    bus: BusKind,
} // End of struct DriveIdentity.

/// Walks `\\.\PhysicalDrive0..63`, stopping after a run of missing numbers.
fn list_drives(
    cancel: &CancelToken,
    letters: &BTreeMap<u32, Vec<String>>,
) -> Result<Vec<DriveSummary>, OsError> {
    let mut summaries: Vec<DriveSummary> = Vec::new();
    let mut missing_in_a_row: u32 = 0;

    for number in 0..MAX_PHYSICAL_DRIVES {
        check_cancel(cancel, OsOperation::ListDrives)?;
        let has_given_up = missing_in_a_row >= MAX_CONSECUTIVE_MISSING;

        if has_given_up {
            break;
        } // End of if has_given_up.

        let drive = PhysicalDrive(number);

        match open_drive(drive, DriveAccess::Query) {
            Ok(handle) => {
                missing_in_a_row = 0;
                let summary: DriveSummary = summarize_drive(drive, &handle, letters)?;
                summaries.push(summary);
            }
            Err(error) if is_win32(&error, ERROR_FILE_NOT_FOUND) => {
                missing_in_a_row = missing_in_a_row.saturating_add(1);
            }
            Err(error) => {
                return Err(drive_error(OsOperation::ListDrives, drive, &error));
            }
        } // End of match open_drive.
    } // End of for number.

    Ok(summaries)
} // End of fn list_drives.

/// Reads one drive's identity, media, TRIM support, size and volume letters.
fn summarize_drive(
    drive: PhysicalDrive,
    handle: &OwnedHandle,
    letters: &BTreeMap<u32, Vec<String>>,
) -> Result<DriveSummary, OsError> {
    let query = DriveQuery::with_operation(drive, handle, OsOperation::ListDrives);
    let identity: DriveIdentity = query.identity()?;
    let media: QueryAnswer<DriveMedia> = query.media()?;
    let trim_supported: QueryAnswer<bool> = query.trim()?;
    let size_bytes: Option<u64> = query.size_bytes();
    let volume_letters: Vec<String> = letters.get(&drive.0).cloned().unwrap_or_default();

    Ok(DriveSummary {
        drive,
        model: identity.model,
        bus: identity.bus,
        media,
        trim_supported,
        size_bytes,
        volume_letters,
    })
} // End of fn summarize_drive.

/// Reads the raw S.M.A.R.T. tables of an ATA or SATA drive; other buses are not asked.
fn read_ata_smart(drive: PhysicalDrive) -> Result<QueryAnswer<AtaSmartData>, OsError> {
    let identity: DriveIdentity = {
        let handle: OwnedHandle = open_drive_for(drive, DriveAccess::Query)?;

        DriveQuery::new(drive, &handle).identity()?
    };
    let speaks_ata = matches!(identity.bus, BusKind::Ata | BusKind::Sata);

    if !speaks_ata {
        return Ok(QueryAnswer::NotSupported { os_code: None });
    } // End of if not speaks_ata.

    let handle: OwnedHandle = open_drive_for(drive, DriveAccess::ReadWrite)?;
    let query = DriveQuery::new(drive, &handle);
    let attributes: QueryAnswer<Vec<u8>> = query.smart_sector(SMART_READ_DATA)?;

    match attributes {
        QueryAnswer::Answered(attributes) => {
            let thresholds: Option<Vec<u8>> = match query.smart_sector(SMART_READ_THRESHOLDS)? {
                QueryAnswer::Answered(sector) => Some(sector),
                QueryAnswer::NotSupported { .. } => None,
            }; // End of match thresholds.

            Ok(QueryAnswer::Answered(AtaSmartData {
                attributes,
                thresholds,
            }))
        }
        QueryAnswer::NotSupported { os_code } => Ok(QueryAnswer::NotSupported { os_code }),
    } // End of match attributes.
} // End of fn read_ata_smart.

/// One drive's handle plus the operation and target its errors carry.
struct DriveQuery<'a> {
    /// The drive.
    drive: PhysicalDrive,
    /// Its open handle.
    handle: &'a OwnedHandle,
    /// The operation errors report.
    operation: OsOperation,
} // End of struct DriveQuery.

impl<'a> DriveQuery<'a> {
    /// A query reporting `QueryDriveHealth`.
    fn new(drive: PhysicalDrive, handle: &'a OwnedHandle) -> Self {
        Self::with_operation(drive, handle, OsOperation::QueryDriveHealth)
    } // End of fn new.

    /// A query reporting `operation`.
    fn with_operation(
        drive: PhysicalDrive,
        handle: &'a OwnedHandle,
        operation: OsOperation,
    ) -> Self {
        Self {
            drive,
            handle,
            operation,
        }
    } // End of fn with_operation.

    /// Vendor, product and bus from `StorageDeviceProperty`; a refusal gives no model and
    /// bus `Other(0)` (`BusTypeUnknown`).
    fn identity(&self) -> Result<DriveIdentity, OsError> {
        let mut reply: Vec<u8> = vec![0; DEVICE_DESCRIPTOR_REPLY_BYTES];
        let answer: QueryAnswer<usize> = self.property(StorageDeviceProperty, &mut reply)?;
        let identity: QueryAnswer<DriveIdentity> =
            self.parsed(answer, &reply, identity_from_reply)?;

        match identity {
            QueryAnswer::Answered(identity) => Ok(identity),
            QueryAnswer::NotSupported { .. } => Ok(DriveIdentity {
                model: None,
                bus: BusKind::Other(0),
            }),
        } // End of match identity.
    } // End of fn identity.

    /// SSD or HDD from `StorageDeviceSeekPenaltyProperty`.
    fn media(&self) -> Result<QueryAnswer<DriveMedia>, OsError> {
        let mut reply: [u8; size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>()] =
            [0; size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>()];
        let answer: QueryAnswer<usize> =
            self.property(StorageDeviceSeekPenaltyProperty, &mut reply)?;

        self.parsed(answer, &reply, media_from_reply)
    } // End of fn media.

    /// TRIM support from `StorageDeviceTrimProperty`.
    fn trim(&self) -> Result<QueryAnswer<bool>, OsError> {
        let mut reply: [u8; size_of::<DEVICE_TRIM_DESCRIPTOR>()] =
            [0; size_of::<DEVICE_TRIM_DESCRIPTOR>()];
        let answer: QueryAnswer<usize> = self.property(StorageDeviceTrimProperty, &mut reply)?;

        self.parsed(answer, &reply, trim_from_reply)
    } // End of fn trim.

    /// The drive size from `IOCTL_DISK_GET_DRIVE_GEOMETRY_EX` (any access); `None` when the
    /// driver does not answer, since the size is informative only.
    fn size_bytes(&self) -> Option<u64> {
        let mut reply: [u8; size_of::<DISK_GEOMETRY_EX>()] = [0; size_of::<DISK_GEOMETRY_EX>()];
        let returned: usize = device_query(
            self.handle,
            IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
            &[],
            &mut reply,
        )
        .ok()?;
        let answered: &[u8] = reply.get(..returned)?;

        disk_size_from_reply(answered)
    } // End of fn size_bytes.

    /// The temperature sensors from `StorageDeviceTemperatureProperty`.
    fn temperatures(&self) -> Result<QueryAnswer<Vec<TemperatureReading>>, OsError> {
        let mut reply: Vec<u8> = vec![0; TEMPERATURE_REPLY_BYTES];
        let answer: QueryAnswer<usize> =
            self.property(StorageDeviceTemperatureProperty, &mut reply)?;

        self.parsed(answer, &reply, temperatures_from_reply)
    } // End of fn temperatures.

    /// The NVMe health log through the device property, then once through the adapter
    /// property when the device form is refused.
    fn nvme_health_log(&self) -> Result<QueryAnswer<Vec<u8>>, OsError> {
        let device_answer: QueryAnswer<Vec<u8>> =
            self.nvme_log_through(StorageDeviceProtocolSpecificProperty)?;
        let is_answered = matches!(device_answer, QueryAnswer::Answered(_));

        if is_answered {
            return Ok(device_answer);
        } // End of if is_answered.

        let adapter_answer: QueryAnswer<Vec<u8>> =
            self.nvme_log_through(StorageAdapterProtocolSpecificProperty)?;

        match adapter_answer {
            QueryAnswer::Answered(log) => Ok(QueryAnswer::Answered(log)),
            QueryAnswer::NotSupported { .. } => Ok(device_answer),
        } // End of match adapter_answer.
    } // End of fn nvme_health_log.

    /// One protocol-specific log-page query.
    fn nvme_log_through(
        &self,
        property: STORAGE_PROPERTY_ID,
    ) -> Result<QueryAnswer<Vec<u8>>, OsError> {
        let mut buffer: Vec<u8> = nvme_log_request(property);
        let result = device_query_in_place(self.handle, IOCTL_STORAGE_QUERY_PROPERTY, &mut buffer);
        let answer: QueryAnswer<usize> = self.answer(result)?;

        self.parsed(answer, &buffer, nvme_log_from_reply)
    } // End of fn nvme_log_through.

    /// One `SMART` sector through `IOCTL_ATA_PASS_THROUGH`; a device error status is
    /// `NotSupported` without a code.
    fn smart_sector(&self, feature: u8) -> Result<QueryAnswer<Vec<u8>>, OsError> {
        let mut buffer: Vec<u8> = smart_request(feature);
        let result = device_query_in_place(self.handle, IOCTL_ATA_PASS_THROUGH, &mut buffer);
        let answer: QueryAnswer<usize> = self.answer(result)?;

        match answer {
            QueryAnswer::Answered(_) => {
                let sector: Option<Vec<u8>> = smart_sector_from_reply(&buffer);

                Ok(sector.map_or(
                    QueryAnswer::NotSupported { os_code: None },
                    QueryAnswer::Answered,
                ))
            }
            QueryAnswer::NotSupported { os_code } => Ok(QueryAnswer::NotSupported { os_code }),
        } // End of match answer.
    } // End of fn smart_sector.

    /// `IOCTL_STORAGE_QUERY_PROPERTY` for `property` into `reply`; the byte count on success.
    fn property(
        &self,
        property: STORAGE_PROPERTY_ID,
        reply: &mut [u8],
    ) -> Result<QueryAnswer<usize>, OsError> {
        let request: [u8; PROPERTY_QUERY_BYTES] = property_query_bytes(property);
        let result = device_query(self.handle, IOCTL_STORAGE_QUERY_PROPERTY, &request, reply);

        self.answer(result)
    } // End of fn property.

    /// Turns a driver refusal into `NotSupported` and any other failure into an error.
    fn answer<T>(&self, result: windows::core::Result<T>) -> Result<QueryAnswer<T>, OsError> {
        match result {
            Ok(value) => Ok(QueryAnswer::Answered(value)),
            Err(error) => match not_supported_code(&error) {
                Some(code) => Ok(QueryAnswer::NotSupported {
                    os_code: Some(code),
                }),
                None => Err(drive_error(self.operation, self.drive, &error)),
            }, // End of match not_supported_code.
        } // End of match result.
    } // End of fn answer.

    /// Parses the answered part of `reply`; a reply too short for its layout is an error.
    fn parsed<U>(
        &self,
        answer: QueryAnswer<usize>,
        reply: &[u8],
        parse: fn(&[u8]) -> Option<U>,
    ) -> Result<QueryAnswer<U>, OsError> {
        match answer {
            QueryAnswer::Answered(returned) => {
                let answered: &[u8] = reply.get(..returned).unwrap_or(reply);
                let value: Option<U> = parse(answered);

                value
                    .map(QueryAnswer::Answered)
                    .ok_or_else(|| self.invalid_reply())
            }
            QueryAnswer::NotSupported { os_code } => Ok(QueryAnswer::NotSupported { os_code }),
        } // End of match answer.
    } // End of fn parsed.

    /// The error for a reply that does not match its documented layout.
    fn invalid_reply(&self) -> OsError {
        OsError::new(
            self.operation,
            OsTarget::Drive(self.drive.0),
            OsErrorKind::InvalidData,
        )
    } // End of fn invalid_reply.
} // End of impl DriveQuery.

/// Opens a drive for one of the trait's single-drive methods; access denied on the
/// read/write handle is `NeedsElevation`.
fn open_drive_for(drive: PhysicalDrive, access: DriveAccess) -> Result<OwnedHandle, OsError> {
    open_drive(drive, access).map_err(|error| {
        let is_denied = is_win32(&error, ERROR_ACCESS_DENIED);
        let needs_elevation = is_denied && access == DriveAccess::ReadWrite;

        if needs_elevation {
            OsError::new(
                OsOperation::QueryDriveHealth,
                OsTarget::Drive(drive.0),
                OsErrorKind::NeedsElevation,
            )
            .with_code(5)
        } else {
            drive_error(OsOperation::QueryDriveHealth, drive, &error)
        }
    }) // End of closure open error.
} // End of fn open_drive_for.

/// Opens `\\.\PhysicalDriveN` with `access`, sharing everything.
fn open_drive(drive: PhysicalDrive, access: DriveAccess) -> windows::core::Result<OwnedHandle> {
    let path: PathBuf = drive_path(drive);
    let rights: FILE_ACCESS_RIGHTS = match access {
        DriveAccess::Query => FILE_ACCESS_RIGHTS(0),
        DriveAccess::ReadWrite => FILE_ACCESS_RIGHTS(GENERIC_READ.0 | GENERIC_WRITE.0),
    }; // End of match access.

    open_handle(&path, rights, FILE_FLAGS_AND_ATTRIBUTES(0))
} // End of fn open_drive.

/// `\\.\PhysicalDriveN`.
fn drive_path(drive: PhysicalDrive) -> PathBuf {
    let text: String = format!(r"\\.\PhysicalDrive{}", drive.0);

    PathBuf::from(text)
} // End of fn drive_path.

/// Maps the disk numbers behind every fixed or removable drive letter to those letters.
fn volume_letters_by_disk(cancel: &CancelToken) -> Result<BTreeMap<u32, Vec<String>>, OsError> {
    // SAFETY: GetLogicalDrives takes no arguments and only returns a bit mask.
    let mask: u32 = unsafe { GetLogicalDrives() };
    let mut letters: BTreeMap<u32, Vec<String>> = BTreeMap::new();

    for (bit, letter) in (b'A'..=b'Z').enumerate() {
        check_cancel(cancel, OsOperation::ListDrives)?;
        let is_present = mask & (1_u32 << bit) != 0;
        let is_local_disk = is_present && is_local_disk_letter(letter);

        if is_local_disk {
            let name: String = format!("{}:", char::from(letter));

            for disk in disks_of_volume(letter) {
                letters.entry(disk).or_default().push(name.clone());
            } // End of for disk.
        } // End of if is_local_disk.
    } // End of for letter.

    Ok(letters)
} // End of fn volume_letters_by_disk.

/// True for a fixed or removable drive letter (never a network, optical or RAM drive).
fn is_local_disk_letter(letter: u8) -> bool {
    let root: String = format!(r"{}:\", char::from(letter));
    let wide: Vec<u16> = to_wide_nul(root.as_ref());
    // SAFETY: `wide` is a NUL-terminated UTF-16 root path that outlives the call.
    let kind: u32 = unsafe { GetDriveTypeW(PCWSTR(wide.as_ptr())) };

    kind == DRIVE_FIXED || kind == DRIVE_REMOVABLE
} // End of fn is_local_disk_letter.

/// The disk numbers a volume lies on; empty when the volume does not answer.
fn disks_of_volume(letter: u8) -> Vec<u32> {
    let text: String = format!(r"\\.\{}:", char::from(letter));
    let Ok(handle) = open_handle(
        Path::new(&text),
        FILE_ACCESS_RIGHTS(0),
        FILE_FLAGS_AND_ATTRIBUTES(0),
    ) else {
        return Vec::new();
    }; // End of let-else handle.
    let mut reply: Vec<u8> = vec![0; extents_reply_bytes()];
    let result = device_query(
        &handle,
        IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
        &[],
        &mut reply,
    );

    match result {
        Ok(returned) => disk_numbers_from_extents(reply.get(..returned).unwrap_or(&reply)),
        Err(_) => Vec::new(),
    } // End of match result.
} // End of fn disks_of_volume.

/// The reply size for `MAX_VOLUME_EXTENTS` extents.
fn extents_reply_bytes() -> usize {
    offset_of!(VOLUME_DISK_EXTENTS, Extents) + MAX_VOLUME_EXTENTS * size_of::<DISK_EXTENT>()
} // End of fn extents_reply_bytes.

/// `DeviceIoControl` with separate input and output buffers; the byte count returned.
///
/// # Errors
///
/// The `windows` error of `DeviceIoControl`.
pub(crate) fn device_query(
    handle: &OwnedHandle,
    code: u32,
    input: &[u8],
    output: &mut [u8],
) -> windows::core::Result<usize> {
    let input_length: u32 = buffer_length(input.len())?;
    let output_length: u32 = buffer_length(output.len())?;
    let input_pointer: Option<*const c_void> = if input.is_empty() {
        None
    } else {
        Some(input.as_ptr().cast())
    }; // End of if input empty.
    let output_pointer: *mut c_void = output.as_mut_ptr().cast();
    let mut returned: u32 = 0;
    // SAFETY: `input` and `output` are live slices of the stated lengths for the whole
    // synchronous call (the handle is not overlapped); `returned` outlives the call.
    unsafe {
        DeviceIoControl(
            handle.raw(),
            code,
            input_pointer,
            input_length,
            Some(output_pointer),
            output_length,
            Some(&raw mut returned),
            None,
        )
    }?;

    Ok(returned_length(returned, output.len()))
} // End of fn device_query.

/// `DeviceIoControl` with one buffer used as input and output (`METHOD_BUFFERED` requests
/// such as the protocol-specific query and ATA pass-through); the byte count returned.
///
/// # Errors
///
/// The `windows` error of `DeviceIoControl`.
pub(crate) fn device_query_in_place(
    handle: &OwnedHandle,
    code: u32,
    buffer: &mut [u8],
) -> windows::core::Result<usize> {
    let length: u32 = buffer_length(buffer.len())?;
    let pointer: *mut c_void = buffer.as_mut_ptr().cast();
    let mut returned: u32 = 0;
    // SAFETY: `pointer` addresses `length` live bytes for the whole synchronous call; the
    // I/O manager copies the input out before writing the output, so one buffer may serve
    // as both; `returned` outlives the call.
    unsafe {
        DeviceIoControl(
            handle.raw(),
            code,
            Some(pointer.cast_const()),
            length,
            Some(pointer),
            length,
            Some(&raw mut returned),
            None,
        )
    }?;

    Ok(returned_length(returned, buffer.len()))
} // End of fn device_query_in_place.

/// A buffer length as the `u32` Win32 wants.
fn buffer_length(length: usize) -> windows::core::Result<u32> {
    u32::try_from(length).map_err(|_| windows::core::Error::from_hresult(E_INVALIDARG))
} // End of fn buffer_length.

/// The returned byte count, never more than the buffer.
fn returned_length(returned: u32, capacity: usize) -> usize {
    usize::try_from(returned).map_or(capacity, |length| length.min(capacity))
} // End of fn returned_length.

/// The OS code when `error` means "the driver does not support this query".
fn not_supported_code(error: &windows::core::Error) -> Option<i32> {
    let code: u32 = win32_from_hresult(error.code().0)?;
    let is_refusal = code == ERROR_INVALID_FUNCTION
        || code == ERROR_NOT_SUPPORTED
        || code == ERROR_INVALID_PARAMETER;

    if is_refusal {
        i32::try_from(code).ok()
    } else {
        None
    }
} // End of fn not_supported_code.

/// True when `error` wraps the Win32 `code`.
fn is_win32(error: &windows::core::Error, code: u32) -> bool {
    win32_from_hresult(error.code().0) == Some(code)
} // End of fn is_win32.

/// An [`OsError`] for `drive`.
fn drive_error(
    operation: OsOperation,
    drive: PhysicalDrive,
    error: &windows::core::Error,
) -> OsError {
    from_windows(operation, OsTarget::Drive(drive.0), error)
} // End of fn drive_error.

/// `Err(cancelled)` once `cancel` fired.
fn check_cancel(cancel: &CancelToken, operation: OsOperation) -> Result<(), OsError> {
    cancel
        .check()
        .map_err(|_| OsError::cancelled(operation, OsTarget::System))
} // End of fn check_cancel.

/// A `STORAGE_PROPERTY_QUERY` for `property` with `PropertyStandardQuery`.
#[must_use]
pub fn property_query_bytes(property: STORAGE_PROPERTY_ID) -> [u8; PROPERTY_QUERY_BYTES] {
    let mut request: [u8; PROPERTY_QUERY_BYTES] = [0; PROPERTY_QUERY_BYTES];
    let property_offset: usize = offset_of!(STORAGE_PROPERTY_QUERY, PropertyId);
    let query_offset: usize = offset_of!(STORAGE_PROPERTY_QUERY, QueryType);

    put_bytes(&mut request, property_offset, &property.0.to_le_bytes());
    put_bytes(
        &mut request,
        query_offset,
        &PropertyStandardQuery.0.to_le_bytes(),
    );

    request
} // End of fn property_query_bytes.

/// Vendor, product and bus from a `STORAGE_DEVICE_DESCRIPTOR` reply.
fn identity_from_reply(reply: &[u8]) -> Option<DriveIdentity> {
    let bus_raw: u32 = read_u32(reply, offset_of!(STORAGE_DEVICE_DESCRIPTOR, BusType))?;
    let vendor_offset: u32 =
        read_u32(reply, offset_of!(STORAGE_DEVICE_DESCRIPTOR, VendorIdOffset))?;
    let product_offset: u32 = read_u32(
        reply,
        offset_of!(STORAGE_DEVICE_DESCRIPTOR, ProductIdOffset),
    )?;
    let vendor: Option<String> = ascii_at(reply, vendor_offset);
    let product: Option<String> = ascii_at(reply, product_offset);
    let model: Option<String> = join_model(vendor, product);
    let bus: BusKind = bus_kind(bus_raw);

    Some(DriveIdentity { model, bus })
} // End of fn identity_from_reply.

/// "vendor product", or whichever of the two is present.
fn join_model(vendor: Option<String>, product: Option<String>) -> Option<String> {
    match (vendor, product) {
        (Some(vendor), Some(product)) => Some(format!("{vendor} {product}")),
        (Some(single), None) | (None, Some(single)) => Some(single),
        (None, None) => None,
    } // End of match parts.
} // End of fn join_model.

/// The NUL-terminated ASCII string at `offset`, trimmed; `None` for offset 0, an offset past
/// the reply or an empty string.
fn ascii_at(reply: &[u8], offset: u32) -> Option<String> {
    let start: usize = usize::try_from(offset).ok()?;
    let is_absent = start == 0;

    if is_absent {
        return None;
    } // End of if is_absent.

    let tail: &[u8] = reply.get(start..)?;
    let end: usize = tail
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(tail.len());
    let bytes: &[u8] = tail.get(..end)?;
    let text: String = String::from_utf8_lossy(bytes).trim().to_owned();
    let is_empty = text.is_empty();

    if is_empty { None } else { Some(text) }
} // End of fn ascii_at.

/// Maps a raw `STORAGE_BUS_TYPE` to [`BusKind`].
#[must_use]
pub fn bus_kind(raw: u32) -> BusKind {
    match raw {
        bus_type::NVME => BusKind::Nvme,
        bus_type::SATA => BusKind::Sata,
        bus_type::ATA => BusKind::Ata,
        bus_type::SCSI => BusKind::Scsi,
        bus_type::SAS => BusKind::Sas,
        bus_type::USB => BusKind::Usb,
        bus_type::RAID => BusKind::Raid,
        bus_type::SD | bus_type::MMC => BusKind::SdCard,
        bus_type::VIRTUAL | bus_type::FILE_BACKED_VIRTUAL => BusKind::Virtual,
        other => BusKind::Other(other),
    } // End of match raw.
} // End of fn bus_kind.

/// SSD or HDD from a `DEVICE_SEEK_PENALTY_DESCRIPTOR` reply.
fn media_from_reply(reply: &[u8]) -> Option<DriveMedia> {
    let offset: usize = offset_of!(DEVICE_SEEK_PENALTY_DESCRIPTOR, IncursSeekPenalty);
    let incurs_seek_penalty: bool = *reply.get(offset)? != 0;

    if incurs_seek_penalty {
        Some(DriveMedia::Hdd)
    } else {
        Some(DriveMedia::Ssd)
    }
} // End of fn media_from_reply.

/// TRIM support from a `DEVICE_TRIM_DESCRIPTOR` reply.
fn trim_from_reply(reply: &[u8]) -> Option<bool> {
    let offset: usize = offset_of!(DEVICE_TRIM_DESCRIPTOR, TrimEnabled);
    let flag: u8 = *reply.get(offset)?;

    Some(flag != 0)
} // End of fn trim_from_reply.

/// The disk size from a `DISK_GEOMETRY_EX` reply.
fn disk_size_from_reply(reply: &[u8]) -> Option<u64> {
    let size: i64 = read_i64(reply, offset_of!(DISK_GEOMETRY_EX, DiskSize))?;

    u64::try_from(size).ok()
} // End of fn disk_size_from_reply.

/// The sensors of a `STORAGE_TEMPERATURE_DATA_DESCRIPTOR` reply; a count past the reply
/// keeps only the sensors that fit.
#[must_use]
pub fn temperatures_from_reply(reply: &[u8]) -> Option<Vec<TemperatureReading>> {
    let count: u16 = read_u16(
        reply,
        offset_of!(STORAGE_TEMPERATURE_DATA_DESCRIPTOR, InfoCount),
    )?;
    let first: usize = offset_of!(STORAGE_TEMPERATURE_DATA_DESCRIPTOR, TemperatureInfo);
    let stride: usize = size_of::<STORAGE_TEMPERATURE_INFO>();
    let readings: Vec<TemperatureReading> = (0..usize::from(count))
        .map_while(|index| {
            let start: usize = first.checked_add(index.checked_mul(stride)?)?;
            let entry: &[u8] = reply.get(start..start.checked_add(stride)?)?;

            temperature_from_entry(entry)
        }) // End of closure sensor.
        .collect();

    Some(readings)
} // End of fn temperatures_from_reply.

/// One `STORAGE_TEMPERATURE_INFO` entry.
fn temperature_from_entry(entry: &[u8]) -> Option<TemperatureReading> {
    let index: u16 = read_u16(entry, offset_of!(STORAGE_TEMPERATURE_INFO, Index))?;
    let celsius: i16 = read_i16(entry, offset_of!(STORAGE_TEMPERATURE_INFO, Temperature))?;
    let over: i16 = read_i16(entry, offset_of!(STORAGE_TEMPERATURE_INFO, OverThreshold))?;
    let under: i16 = read_i16(entry, offset_of!(STORAGE_TEMPERATURE_INFO, UnderThreshold))?;

    Some(TemperatureReading {
        index,
        celsius,
        over_threshold_celsius: reported_threshold(over),
        under_threshold_celsius: reported_threshold(under),
    })
} // End of fn temperature_from_entry.

/// A threshold, or `None` for the "not reported" value.
fn reported_threshold(raw: i16) -> Option<i16> {
    let is_reported = raw != THRESHOLD_NOT_REPORTED;

    if is_reported { Some(raw) } else { None }
} // End of fn reported_threshold.

/// The `STORAGE_PROPERTY_QUERY` + `STORAGE_PROTOCOL_SPECIFIC_DATA` request for the NVMe
/// health log (log page 02h, 512 bytes), sized to hold the reply.
#[must_use]
pub fn nvme_log_request(property: STORAGE_PROPERTY_ID) -> Vec<u8> {
    let mut request: Vec<u8> = vec![0; NVME_REQUEST_BYTES];
    let query: [u8; PROPERTY_QUERY_BYTES] = property_query_bytes(property);
    let header: &[u8] = query.get(..QUERY_PARAMETERS_OFFSET).unwrap_or(&query);
    let data: usize = QUERY_PARAMETERS_OFFSET;
    let protocol_type: u32 = ProtocolTypeNvme.0.cast_unsigned();
    let data_type: u32 = NVMeDataTypeLogPage.0.cast_unsigned();
    let log_page: u32 = NVME_LOG_PAGE_HEALTH_INFO.0.cast_unsigned();
    let data_offset: u32 = PROTOCOL_DATA_BYTES as u32;
    let data_length: u32 = NVME_HEALTH_LOG_BYTES as u32;

    put_bytes(&mut request, 0, header);
    put_protocol_field(
        &mut request,
        data,
        offset_of!(STORAGE_PROTOCOL_SPECIFIC_DATA, ProtocolType),
        protocol_type,
    );
    put_protocol_field(
        &mut request,
        data,
        offset_of!(STORAGE_PROTOCOL_SPECIFIC_DATA, DataType),
        data_type,
    );
    put_protocol_field(
        &mut request,
        data,
        offset_of!(STORAGE_PROTOCOL_SPECIFIC_DATA, ProtocolDataRequestValue),
        log_page,
    );
    put_protocol_field(
        &mut request,
        data,
        offset_of!(STORAGE_PROTOCOL_SPECIFIC_DATA, ProtocolDataOffset),
        data_offset,
    );
    put_protocol_field(
        &mut request,
        data,
        offset_of!(STORAGE_PROTOCOL_SPECIFIC_DATA, ProtocolDataLength),
        data_length,
    );

    request
} // End of fn nvme_log_request.

/// Writes one `u32` field of the protocol data that starts at `data`.
fn put_protocol_field(request: &mut [u8], data: usize, field: usize, value: u32) {
    let offset: usize = data.saturating_add(field);

    put_bytes(request, offset, &value.to_le_bytes());
} // End of fn put_protocol_field.

/// The 512-byte log from a `STORAGE_PROTOCOL_DATA_DESCRIPTOR` reply, after checking the
/// descriptor version and size and that the driver returned at least 512 bytes.
#[must_use]
pub fn nvme_log_from_reply(reply: &[u8]) -> Option<Vec<u8>> {
    let descriptor_bytes: u32 =
        u32::try_from(size_of::<STORAGE_PROTOCOL_DATA_DESCRIPTOR>()).ok()?;
    let version: u32 = read_u32(reply, offset_of!(STORAGE_PROTOCOL_DATA_DESCRIPTOR, Version))?;
    let size: u32 = read_u32(reply, offset_of!(STORAGE_PROTOCOL_DATA_DESCRIPTOR, Size))?;
    let data: usize = offset_of!(STORAGE_PROTOCOL_DATA_DESCRIPTOR, ProtocolSpecificData);
    let data_offset: u32 = read_u32(
        reply,
        data + offset_of!(STORAGE_PROTOCOL_SPECIFIC_DATA, ProtocolDataOffset),
    )?;
    let data_length: u32 = read_u32(
        reply,
        data + offset_of!(STORAGE_PROTOCOL_SPECIFIC_DATA, ProtocolDataLength),
    )?;
    let is_descriptor_valid = version == descriptor_bytes && size == descriptor_bytes;
    let is_offset_valid =
        usize::try_from(data_offset).is_ok_and(|offset| offset >= PROTOCOL_DATA_BYTES);
    let is_length_valid =
        usize::try_from(data_length).is_ok_and(|length| length >= NVME_HEALTH_LOG_BYTES);
    let is_valid = is_descriptor_valid && is_offset_valid && is_length_valid;

    if !is_valid {
        return None;
    } // End of if not is_valid.

    let start: usize = data.checked_add(usize::try_from(data_offset).ok()?)?;
    let log: &[u8] = reply.get(start..start.checked_add(NVME_HEALTH_LOG_BYTES)?)?;

    Some(log.to_vec())
} // End of fn nvme_log_from_reply.

/// An `ATA_PASS_THROUGH_EX` request for one `SMART` feature (`READ DATA` or
/// `READ THRESHOLDS`) followed by its 512-byte data buffer.
#[must_use]
pub fn smart_request(feature: u8) -> Vec<u8> {
    let mut request: Vec<u8> = vec![0; ATA_HEADER_BYTES + SMART_SECTOR_BYTES];
    let header_length: u16 = ATA_HEADER_BYTES as u16;
    let data_length: u32 = SMART_SECTOR_BYTES as u32;
    let task_file: [u8; 8] = [
        feature,
        1,
        1,
        SMART_CYLINDER_LOW,
        SMART_CYLINDER_HIGH,
        ATA_DEVICE_HEAD,
        ATA_SMART_COMMAND,
        0,
    ];

    put_bytes(
        &mut request,
        offset_of!(ATA_PASS_THROUGH_EX, Length),
        &header_length.to_le_bytes(),
    );
    put_bytes(
        &mut request,
        offset_of!(ATA_PASS_THROUGH_EX, AtaFlags),
        &ATA_FLAGS_READ.to_le_bytes(),
    );
    put_bytes(
        &mut request,
        offset_of!(ATA_PASS_THROUGH_EX, DataTransferLength),
        &data_length.to_le_bytes(),
    );
    put_bytes(
        &mut request,
        offset_of!(ATA_PASS_THROUGH_EX, TimeOutValue),
        &ATA_TIMEOUT_SECONDS.to_le_bytes(),
    );
    put_bytes(
        &mut request,
        offset_of!(ATA_PASS_THROUGH_EX, DataBufferOffset),
        &ATA_HEADER_BYTES.to_le_bytes(),
    );
    put_bytes(
        &mut request,
        offset_of!(ATA_PASS_THROUGH_EX, CurrentTaskFile),
        &task_file,
    );

    request
} // End of fn smart_request.

/// The 512-byte sector of an answered `SMART` request; `None` when the status register
/// reports an error or the reply is short.
#[must_use]
pub fn smart_sector_from_reply(reply: &[u8]) -> Option<Vec<u8>> {
    let status_offset: usize =
        offset_of!(ATA_PASS_THROUGH_EX, CurrentTaskFile) + TASK_FILE_COMMAND_INDEX;
    let status: u8 = *reply.get(status_offset)?;
    let has_error = status & ATA_STATUS_ERROR != 0;

    if has_error {
        return None;
    } // End of if has_error.

    let sector: &[u8] = reply.get(ATA_HEADER_BYTES..ATA_HEADER_BYTES + SMART_SECTOR_BYTES)?;

    Some(sector.to_vec())
} // End of fn smart_sector_from_reply.

/// The disk numbers of a `VOLUME_DISK_EXTENTS` reply, without repeats; extents past the reply
/// are ignored.
#[must_use]
pub fn disk_numbers_from_extents(reply: &[u8]) -> Vec<u32> {
    let count: u32 =
        read_u32(reply, offset_of!(VOLUME_DISK_EXTENTS, NumberOfDiskExtents)).unwrap_or(0);
    let first: usize = offset_of!(VOLUME_DISK_EXTENTS, Extents);
    let stride: usize = size_of::<DISK_EXTENT>();
    let number_offset: usize = offset_of!(DISK_EXTENT, DiskNumber);
    let limit: usize = usize::try_from(count).unwrap_or(0).min(MAX_VOLUME_EXTENTS);
    let mut disks: Vec<u32> = Vec::with_capacity(limit);

    for index in 0..limit {
        let offset: usize = first + index * stride + number_offset;
        let Some(disk) = read_u32(reply, offset) else {
            break;
        }; // End of let-else disk.
        let is_new = !disks.contains(&disk);

        if is_new {
            disks.push(disk);
        } // End of if is_new.
    } // End of for index.

    disks
} // End of fn disk_numbers_from_extents.

/// Copies `bytes` into `buffer` at `offset`; the callers size their buffers from the same
/// layouts, so an out-of-range write never happens and is skipped if it did.
fn put_bytes(buffer: &mut [u8], offset: usize, bytes: &[u8]) {
    let end: Option<usize> = offset.checked_add(bytes.len());
    let slot: Option<&mut [u8]> = end.and_then(|end| buffer.get_mut(offset..end));

    if let Some(slot) = slot {
        slot.copy_from_slice(bytes);
    } // End of if let slot.
} // End of fn put_bytes.

/// `N` bytes at `offset`.
fn bytes_at<const N: usize>(buffer: &[u8], offset: usize) -> Option<[u8; N]> {
    let end: usize = offset.checked_add(N)?;
    let slice: &[u8] = buffer.get(offset..end)?;

    slice.try_into().ok()
} // End of fn bytes_at.

/// A little-endian `u16` at `offset`.
fn read_u16(buffer: &[u8], offset: usize) -> Option<u16> {
    bytes_at::<2>(buffer, offset).map(u16::from_le_bytes)
} // End of fn read_u16.

/// A little-endian `i16` at `offset`.
fn read_i16(buffer: &[u8], offset: usize) -> Option<i16> {
    bytes_at::<2>(buffer, offset).map(i16::from_le_bytes)
} // End of fn read_i16.

/// A little-endian `u32` at `offset`.
pub(crate) fn read_u32(buffer: &[u8], offset: usize) -> Option<u32> {
    bytes_at::<4>(buffer, offset).map(u32::from_le_bytes)
} // End of fn read_u32.

/// A little-endian `i64` at `offset`.
fn read_i64(buffer: &[u8], offset: usize) -> Option<i64> {
    bytes_at::<8>(buffer, offset).map(i64::from_le_bytes)
} // End of fn read_i64.

#[cfg(test)]
mod tests {
    use super::*;

    fn put_u32(buffer: &mut [u8], offset: usize, value: u32) {
        put_bytes(buffer, offset, &value.to_le_bytes());
    }

    fn device_descriptor(bus: u32, vendor: &str, product: &str) -> Vec<u8> {
        let mut reply = vec![0_u8; 256];
        let vendor_at = 100_usize;
        let product_at = 140_usize;
        put_u32(
            &mut reply,
            offset_of!(STORAGE_DEVICE_DESCRIPTOR, BusType),
            bus,
        );
        put_u32(
            &mut reply,
            offset_of!(STORAGE_DEVICE_DESCRIPTOR, VendorIdOffset),
            100,
        );
        put_u32(
            &mut reply,
            offset_of!(STORAGE_DEVICE_DESCRIPTOR, ProductIdOffset),
            140,
        );
        put_bytes(&mut reply, vendor_at, vendor.as_bytes());
        put_bytes(&mut reply, product_at, product.as_bytes());
        reply
    }

    #[test]
    fn bus_values_map_to_their_kinds() {
        assert_eq!(bus_kind(17), BusKind::Nvme);
        assert_eq!(bus_kind(11), BusKind::Sata);
        assert_eq!(bus_kind(3), BusKind::Ata);
        assert_eq!(bus_kind(7), BusKind::Usb);
        assert_eq!(bus_kind(12), BusKind::SdCard);
        assert_eq!(bus_kind(13), BusKind::SdCard);
        assert_eq!(bus_kind(15), BusKind::Virtual);
        assert_eq!(bus_kind(0), BusKind::Other(0));
        assert_eq!(bus_kind(16), BusKind::Other(16));
    }

    #[test]
    fn identity_joins_trimmed_vendor_and_product() {
        let reply = device_descriptor(17, "  ", "Micron 2450   ");
        let identity = identity_from_reply(&reply).unwrap();
        assert_eq!(identity.bus, BusKind::Nvme);
        assert_eq!(identity.model.as_deref(), Some("Micron 2450"));

        let both = identity_from_reply(&device_descriptor(11, "ATA", "WDC WD10")).unwrap();
        assert_eq!(both.model.as_deref(), Some("ATA WDC WD10"));
    }

    #[test]
    fn identity_ignores_zero_and_out_of_range_offsets() {
        let mut reply = device_descriptor(7, "", "");
        put_u32(
            &mut reply,
            offset_of!(STORAGE_DEVICE_DESCRIPTOR, VendorIdOffset),
            0,
        );
        put_u32(
            &mut reply,
            offset_of!(STORAGE_DEVICE_DESCRIPTOR, ProductIdOffset),
            9999,
        );
        let identity = identity_from_reply(&reply).unwrap();
        assert_eq!(identity.model, None);
        assert_eq!(identity.bus, BusKind::Usb);
        assert!(identity_from_reply(&reply[..8]).is_none());
    }

    #[test]
    fn property_query_has_the_id_and_a_standard_query() {
        let request = property_query_bytes(StorageDeviceTrimProperty);
        assert_eq!(request.len(), 12);
        assert_eq!(read_u32(&request, 0), Some(8));
        assert_eq!(read_u32(&request, 4), Some(0));
    }

    #[test]
    fn seek_penalty_and_trim_replies_decode() {
        let mut penalty = [0_u8; size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>()];
        assert_eq!(media_from_reply(&penalty), Some(DriveMedia::Ssd));
        penalty[offset_of!(DEVICE_SEEK_PENALTY_DESCRIPTOR, IncursSeekPenalty)] = 1;
        assert_eq!(media_from_reply(&penalty), Some(DriveMedia::Hdd));
        assert_eq!(media_from_reply(&penalty[..4]), None);

        let mut trim = [0_u8; size_of::<DEVICE_TRIM_DESCRIPTOR>()];
        assert_eq!(trim_from_reply(&trim), Some(false));
        trim[offset_of!(DEVICE_TRIM_DESCRIPTOR, TrimEnabled)] = 1;
        assert_eq!(trim_from_reply(&trim), Some(true));
    }

    #[test]
    fn disk_size_reads_the_geometry_size_field() {
        let mut reply = [0_u8; size_of::<DISK_GEOMETRY_EX>()];
        let offset = offset_of!(DISK_GEOMETRY_EX, DiskSize);
        put_bytes(&mut reply, offset, &512_110_190_592_i64.to_le_bytes());
        assert_eq!(disk_size_from_reply(&reply), Some(512_110_190_592));
        put_bytes(&mut reply, offset, &(-1_i64).to_le_bytes());
        assert_eq!(disk_size_from_reply(&reply), None);
    }

    #[test]
    fn temperature_entries_follow_the_descriptor_layout() {
        let first = offset_of!(STORAGE_TEMPERATURE_DATA_DESCRIPTOR, TemperatureInfo);
        let stride = size_of::<STORAGE_TEMPERATURE_INFO>();
        assert_eq!(stride, 16);
        let mut reply = vec![0_u8; first + 2 * stride];
        put_bytes(
            &mut reply,
            offset_of!(STORAGE_TEMPERATURE_DATA_DESCRIPTOR, InfoCount),
            &2_u16.to_le_bytes(),
        );
        put_bytes(&mut reply, first + 2, &41_i16.to_le_bytes());
        put_bytes(&mut reply, first + 4, &84_i16.to_le_bytes());
        put_bytes(&mut reply, first + stride, &1_u16.to_le_bytes());
        put_bytes(&mut reply, first + stride + 2, &(-5_i16).to_le_bytes());

        let readings = temperatures_from_reply(&reply).unwrap();
        assert_eq!(readings.len(), 2);
        assert_eq!(readings[0].celsius, 41);
        assert_eq!(readings[0].over_threshold_celsius, Some(84));
        assert_eq!(readings[1].index, 1);
        assert_eq!(readings[1].celsius, -5);
        assert_eq!(readings[1].over_threshold_celsius, Some(0));

        put_bytes(&mut reply, first + 6, &i16::MIN.to_le_bytes());
        let unreported = temperatures_from_reply(&reply).unwrap();
        assert_eq!(unreported[0].under_threshold_celsius, None);
        assert_eq!(unreported[0].over_threshold_celsius, Some(84));
    }

    #[test]
    fn a_temperature_count_past_the_reply_keeps_only_what_fits() {
        let first = offset_of!(STORAGE_TEMPERATURE_DATA_DESCRIPTOR, TemperatureInfo);
        let mut reply = vec![0_u8; first + 16];
        put_bytes(
            &mut reply,
            offset_of!(STORAGE_TEMPERATURE_DATA_DESCRIPTOR, InfoCount),
            &500_u16.to_le_bytes(),
        );
        assert_eq!(temperatures_from_reply(&reply).unwrap().len(), 1);
        assert!(temperatures_from_reply(&[0_u8; 4]).is_none());
    }

    #[test]
    fn nvme_request_asks_for_log_page_2_with_512_bytes() {
        let request = nvme_log_request(StorageDeviceProtocolSpecificProperty);
        assert_eq!(request.len(), 8 + 40 + 512);
        assert_eq!(read_u32(&request, 0), Some(50));
        assert_eq!(read_u32(&request, 8), Some(3), "ProtocolTypeNvme");
        assert_eq!(read_u32(&request, 12), Some(2), "NVMeDataTypeLogPage");
        assert_eq!(read_u32(&request, 16), Some(2), "log page 02h");
        assert_eq!(
            read_u32(&request, 24),
            Some(40),
            "data follows the protocol data"
        );
        assert_eq!(read_u32(&request, 28), Some(512));
    }

    fn nvme_reply(version: u32, data_offset: u32, data_length: u32) -> Vec<u8> {
        let mut reply = vec![0_u8; 8 + 40 + 512];
        put_u32(&mut reply, 0, version);
        put_u32(&mut reply, 4, version);
        put_u32(&mut reply, 8 + 16, data_offset);
        put_u32(&mut reply, 8 + 20, data_length);
        for (index, byte) in reply[48..].iter_mut().enumerate() {
            *byte = (index % 251) as u8;
        }
        reply
    }

    #[test]
    fn nvme_reply_yields_the_512_byte_log() {
        let log = nvme_log_from_reply(&nvme_reply(48, 40, 512)).unwrap();
        assert_eq!(log.len(), 512);
        assert_eq!(log[1], 1);
        assert_eq!(log[300], (300 % 251) as u8);
    }

    #[test]
    fn nvme_reply_with_a_bad_header_or_short_log_is_refused() {
        assert!(nvme_log_from_reply(&nvme_reply(47, 40, 512)).is_none());
        assert!(nvme_log_from_reply(&nvme_reply(48, 39, 512)).is_none());
        assert!(nvme_log_from_reply(&nvme_reply(48, 40, 511)).is_none());
        assert!(nvme_log_from_reply(&nvme_reply(48, 40, 512)[..300]).is_none());
    }

    #[test]
    fn smart_request_carries_the_smart_signature() {
        let request = smart_request(SMART_READ_DATA);
        assert_eq!(ATA_HEADER_BYTES, 48);
        assert_eq!(request.len(), 48 + 512);
        assert_eq!(request[0], 48);
        assert_eq!(request[2], 3, "DRDY required and data in");
        assert_eq!(read_u32(&request, 8), Some(512));
        assert_eq!(read_u32(&request, 24), Some(48), "data buffer offset");
        let task_file = offset_of!(ATA_PASS_THROUGH_EX, CurrentTaskFile);
        assert_eq!(
            &request[task_file..task_file + 7],
            &[0xD0, 1, 1, 0x4F, 0xC2, 0xA0, 0xB0]
        );
        assert_eq!(smart_request(SMART_READ_THRESHOLDS)[task_file], 0xD1);
    }

    #[test]
    fn smart_reply_returns_the_sector_unless_the_status_says_error() {
        let mut reply = smart_request(SMART_READ_DATA);
        let status = offset_of!(ATA_PASS_THROUGH_EX, CurrentTaskFile) + 6;
        reply[status] = 0x50;
        reply[48] = 0x10;
        let sector = smart_sector_from_reply(&reply).unwrap();
        assert_eq!(sector.len(), 512);
        assert_eq!(sector[0], 0x10);
        reply[status] = 0x51;
        assert!(smart_sector_from_reply(&reply).is_none());
        assert!(smart_sector_from_reply(&reply[..100]).is_none());
    }

    #[test]
    fn extents_list_each_disk_once() {
        let first = offset_of!(VOLUME_DISK_EXTENTS, Extents);
        let stride = size_of::<DISK_EXTENT>();
        let mut reply = vec![0_u8; first + 3 * stride];
        put_u32(&mut reply, 0, 3);
        put_u32(&mut reply, first, 1);
        put_u32(&mut reply, first + stride, 0);
        put_u32(&mut reply, first + 2 * stride, 1);
        assert_eq!(disk_numbers_from_extents(&reply), vec![1, 0]);

        put_u32(&mut reply, 0, 1000);
        assert_eq!(disk_numbers_from_extents(&reply), vec![1, 0]);
        assert!(disk_numbers_from_extents(&[]).is_empty());
    }

    #[test]
    fn refusal_codes_are_not_supported_and_others_are_not() {
        let invalid =
            windows::core::Error::from_hresult(windows::core::HRESULT(0x8007_0001_u32 as i32));
        let unsupported =
            windows::core::Error::from_hresult(windows::core::HRESULT(0x8007_0032_u32 as i32));
        let denied =
            windows::core::Error::from_hresult(windows::core::HRESULT(0x8007_0005_u32 as i32));
        assert_eq!(not_supported_code(&invalid), Some(1));
        assert_eq!(not_supported_code(&unsupported), Some(50));
        let parameter =
            windows::core::Error::from_hresult(windows::core::HRESULT(0x8007_0057_u32 as i32));
        assert_eq!(not_supported_code(&parameter), Some(87));
        assert_eq!(not_supported_code(&denied), None);
    }

    #[test]
    fn drive_paths_use_the_device_namespace() {
        assert_eq!(
            drive_path(PhysicalDrive(3)),
            PathBuf::from(r"\\.\PhysicalDrive3")
        );
    }
} // End of mod tests.
