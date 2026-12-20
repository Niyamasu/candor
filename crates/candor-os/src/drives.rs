//! OS-neutral traits and types for disk health and power (PLAN.md part F).
//!
//! - [`DriveHealthSource`]: physical drives, their bus and media, TRIM support, the NVMe
//!   health log (raw 512 bytes), temperatures and ATA S.M.A.R.T. tables (raw; admin).
//! - [`PowerSource`]: AC state and each battery's raw `BATTERY_INFORMATION`.
//!
//! "Not supported" is a valid answer ([`QueryAnswer::NotSupported`]), not an error: USB
//! bridges and some NVMe drivers refuse health queries. Contract: query IOCTLs only, opened
//! with the least access that works; never a protocol command, Set Features or firmware IOCTL.

use serde::{Deserialize, Serialize};

use crate::cancel::CancelToken;
use crate::error::OsError;

/// A physical drive number (`\\.\PhysicalDriveN`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PhysicalDrive(pub u32);

/// The bus a drive is attached through (`STORAGE_BUS_TYPE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "bus", content = "raw", rename_all = "kebab-case")]
pub enum BusKind {
    /// NVMe.
    Nvme,
    /// SATA.
    Sata,
    /// ATA (PATA).
    Ata,
    /// SCSI.
    Scsi,
    /// SAS.
    Sas,
    /// USB.
    Usb,
    /// A RAID controller.
    Raid,
    /// SD or MMC.
    SdCard,
    /// A virtual or file-backed disk.
    Virtual,
    /// Any other `STORAGE_BUS_TYPE` value.
    Other(u32),
} // End of enum BusKind.

/// Solid state or spinning, from `IncursSeekPenalty`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DriveMedia {
    /// No seek penalty.
    Ssd,
    /// Seek penalty.
    Hdd,
} // End of enum DriveMedia.

/// An answer that the drive or driver may not give.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "answer", content = "value", rename_all = "kebab-case")]
pub enum QueryAnswer<T> {
    /// The value.
    Answered(T),
    /// The drive, bridge or driver does not support the query ("health not available through
    /// this connection").
    NotSupported {
        /// The OS error code, when there was one.
        os_code: Option<i32>,
    },
} // End of enum QueryAnswer.

/// One physical drive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveSummary {
    /// The drive number.
    pub drive: PhysicalDrive,
    /// Vendor and product id, trimmed.
    pub model: Option<String>,
    /// The bus.
    pub bus: BusKind,
    /// SSD or HDD.
    pub media: QueryAnswer<DriveMedia>,
    /// Whether the drive supports TRIM (`StorageDeviceTrimProperty`).
    pub trim_supported: QueryAnswer<bool>,
    /// The size in bytes, when known.
    pub size_bytes: Option<u64>,
    /// The drive letters of volumes on it, such as `C:`.
    pub volume_letters: Vec<String>,
} // End of struct DriveSummary.

/// One temperature sensor reading (`STORAGE_TEMPERATURE_INFO`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemperatureReading {
    /// The sensor index.
    pub index: u16,
    /// The temperature in degrees Celsius.
    pub celsius: i16,
    /// The over-temperature threshold, when reported.
    pub over_threshold_celsius: Option<i16>,
    /// The under-temperature threshold, when reported.
    pub under_threshold_celsius: Option<i16>,
} // End of struct TemperatureReading.

/// Raw ATA S.M.A.R.T. data: the 512-byte attribute and threshold sectors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AtaSmartData {
    /// `SMART READ DATA`.
    pub attributes: Vec<u8>,
    /// `SMART READ THRESHOLDS`, when read.
    pub thresholds: Option<Vec<u8>>,
} // End of struct AtaSmartData.

/// Drive properties and health logs.
pub trait DriveHealthSource: Send + Sync {
    /// Lists the physical drives.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ListDrives`.
    fn drives(&self, cancel: &CancelToken) -> Result<Vec<DriveSummary>, OsError>;

    /// Reads the raw NVMe SMART / health information log page (512 bytes).
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `QueryDriveHealth`; refusal by the driver is
    /// [`QueryAnswer::NotSupported`].
    fn nvme_health_log(&self, drive: PhysicalDrive) -> Result<QueryAnswer<Vec<u8>>, OsError>;

    /// Reads the drive's temperature sensors.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `QueryDriveHealth`.
    fn temperatures(
        &self,
        drive: PhysicalDrive,
    ) -> Result<QueryAnswer<Vec<TemperatureReading>>, OsError>;

    /// Reads raw ATA S.M.A.R.T. data. Needs a read/write handle, which a standard user is
    /// refused: kind `NeedsElevation`.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `QueryDriveHealth`.
    fn ata_smart(&self, drive: PhysicalDrive) -> Result<QueryAnswer<AtaSmartData>, OsError>;
} // End of trait DriveHealthSource.

/// Whether the machine runs on mains power.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AcLine {
    /// On AC power.
    Online,
    /// On battery.
    Offline,
    /// Not reported.
    Unknown,
} // End of enum AcLine.

/// One battery's raw `BATTERY_INFORMATION` (32 bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatteryReading {
    /// The battery's index among the battery devices.
    pub index: u32,
    /// The raw structure.
    pub information: Vec<u8>,
} // End of struct BatteryReading.

/// AC state and batteries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowerState {
    /// AC or battery.
    pub ac_line: AcLine,
    /// Every battery that answered; empty means "no battery".
    pub batteries: Vec<BatteryReading>,
} // End of struct PowerState.

/// Power source and battery health.
pub trait PowerSource: Send + Sync {
    /// Reads the AC state and every battery's information.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `QueryBattery`; no battery is an empty list.
    fn power_state(&self, cancel: &CancelToken) -> Result<PowerState, OsError>;
} // End of trait PowerSource.
