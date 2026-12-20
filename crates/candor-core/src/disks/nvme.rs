//! The NVMe SMART / health log page explained field by field (PLAN.md F.1 "Policy"): raw
//! values with their meaning, no invented "health %". `percentage_used` is the vendor's own
//! estimate of life used and may exceed 100.

use candor_fs_parsers::FormatError;
use candor_fs_parsers::nvme_health::{NvmeHealthLog, parse};
use serde::{Deserialize, Serialize};

/// Kelvin to Celsius offset (the log stores whole kelvin).
const KELVIN_OFFSET: i32 = 273;

/// Bytes per NVMe "data unit" (1000 units of 512 bytes, per the NVMe base specification).
const DATA_UNIT_BYTES: u128 = 512_000;

/// One bit of the critical warning byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CriticalWarning {
    /// Bit 0: available spare is below its threshold.
    SpareBelowThreshold,
    /// Bit 1: a temperature is outside its threshold.
    Temperature,
    /// Bit 2: reliability is degraded by media or internal errors.
    ReliabilityDegraded,
    /// Bit 3: the media is read-only.
    ReadOnly,
    /// Bit 4: the volatile memory backup device failed.
    VolatileBackupFailed,
    /// Bit 5: the persistent memory region is read-only.
    PersistentMemoryReadOnly,
} // End of enum CriticalWarning.

/// Every warning bit in order.
const WARNING_BITS: [(u8, CriticalWarning); 6] = [
    (0x01, CriticalWarning::SpareBelowThreshold),
    (0x02, CriticalWarning::Temperature),
    (0x04, CriticalWarning::ReliabilityDegraded),
    (0x08, CriticalWarning::ReadOnly),
    (0x10, CriticalWarning::VolatileBackupFailed),
    (0x20, CriticalWarning::PersistentMemoryReadOnly),
];

/// The fields of the health log Candor shows, each a raw value from the drive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NvmeHealthReport {
    /// The raw critical warning byte.
    pub critical_warning_raw: u8,
    /// The warning bits set.
    pub critical_warnings: Vec<CriticalWarning>,
    /// The composite temperature in degrees Celsius; `None` when the drive reports 0 K.
    pub composite_temperature_celsius: Option<i32>,
    /// Remaining spare capacity, percent (normalized 0-100 by the drive).
    pub available_spare_percent: u8,
    /// The threshold below which the drive warns, percent.
    pub available_spare_threshold_percent: u8,
    /// The vendor's estimate of life used, percent; may exceed 100.
    pub percentage_used: u8,
    /// Bytes read by the host (data units times 512,000; saturates at `u64::MAX`).
    pub bytes_read: u64,
    /// Bytes written by the host (data units times 512,000; saturates at `u64::MAX`).
    pub bytes_written: u64,
    /// Power cycles.
    pub power_cycles: u64,
    /// Power-on hours.
    pub power_on_hours: u64,
    /// Unsafe shutdowns.
    pub unsafe_shutdowns: u64,
    /// Unrecovered data integrity errors.
    pub media_errors: u64,
    /// Error log entries over the drive's life.
    pub error_log_entries: u64,
    /// Minutes above the warning composite temperature.
    pub warning_temperature_minutes: u32,
    /// Minutes above the critical composite temperature.
    pub critical_temperature_minutes: u32,
} // End of struct NvmeHealthReport.

impl NvmeHealthReport {
    /// True when the log shows a sign that justifies an online `chkdsk /scan`: media errors
    /// or a reliability-degraded or read-only warning.
    #[must_use]
    pub fn has_check_signal(&self) -> bool {
        let has_media_errors = self.media_errors > 0;
        let has_reliability_warning = self.critical_warnings.iter().any(|warning| {
            matches!(
                warning,
                CriticalWarning::ReliabilityDegraded | CriticalWarning::ReadOnly
            )
        });

        has_media_errors || has_reliability_warning
    } // End of fn has_check_signal.
} // End of impl NvmeHealthReport.

/// Parses and explains a raw 512-byte health log page.
///
/// # Errors
///
/// [`FormatError`] from the parser for a short buffer.
pub fn explain_nvme_log(bytes: &[u8]) -> Result<NvmeHealthReport, FormatError> {
    let log: NvmeHealthLog = parse(bytes)?;

    Ok(report_of(&log))
} // End of fn explain_nvme_log.

/// The report of a parsed log.
fn report_of(log: &NvmeHealthLog) -> NvmeHealthReport {
    let warnings: Vec<CriticalWarning> = WARNING_BITS
        .iter()
        .filter(|(bit, _)| log.critical_warning & bit != 0)
        .map(|(_, warning)| *warning)
        .collect();

    NvmeHealthReport {
        critical_warning_raw: log.critical_warning,
        critical_warnings: warnings,
        composite_temperature_celsius: celsius(log.composite_temperature_kelvin),
        available_spare_percent: log.available_spare,
        available_spare_threshold_percent: log.available_spare_threshold,
        percentage_used: log.percentage_used,
        bytes_read: data_units_to_bytes(log.data_units_read),
        bytes_written: data_units_to_bytes(log.data_units_written),
        power_cycles: saturate(log.power_cycles),
        power_on_hours: saturate(log.power_on_hours),
        unsafe_shutdowns: saturate(log.unsafe_shutdowns),
        media_errors: saturate(log.media_errors),
        error_log_entries: saturate(log.error_log_entries),
        warning_temperature_minutes: log.warning_temperature_minutes,
        critical_temperature_minutes: log.critical_temperature_minutes,
    }
} // End of fn report_of.

/// Whole kelvin to Celsius; 0 K means "not reported".
fn celsius(kelvin: u16) -> Option<i32> {
    let is_reported = kelvin != 0;

    is_reported.then(|| i32::from(kelvin) - KELVIN_OFFSET)
} // End of fn celsius.

/// Data units to bytes, saturating.
fn data_units_to_bytes(units: u128) -> u64 {
    saturate(units.saturating_mul(DATA_UNIT_BYTES))
} // End of fn data_units_to_bytes.

/// A 128-bit counter as `u64`, saturating (a counter beyond `u64::MAX` is not realistic).
fn saturate(value: u128) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
} // End of fn saturate.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_kelvin_is_not_reported_and_others_convert() {
        assert_eq!(celsius(0), None);
        assert_eq!(celsius(310), Some(37));
    } // End of fn zero_kelvin_is_not_reported_and_others_convert.

    #[test]
    fn data_units_are_512000_bytes() {
        assert_eq!(data_units_to_bytes(2), 1_024_000);
        assert_eq!(data_units_to_bytes(u128::MAX), u64::MAX);
    } // End of fn data_units_are_512000_bytes.
} // End of mod tests.
