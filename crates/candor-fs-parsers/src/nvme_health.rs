//! The NVMe SMART / Health Information log page (log identifier 02h, 512 bytes), as returned by
//! `StorageDeviceProtocolSpecificProperty` with `NVMeDataTypeLogPage`.
//!
//! Field offsets follow the NVMe Base Specification's health log layout; multi-byte fields are
//! little-endian, 128-bit counters included. No "health %" is derived here: the raw fields are
//! reported and explained (PLAN.md F.1 policy).
//!
//! | Bytes | Field |
//! |---|---|
//! | 0 | Critical Warning |
//! | 1-2 | Composite Temperature (kelvin) |
//! | 3 | Available Spare (%) |
//! | 4 | Available Spare Threshold (%) |
//! | 5 | Percentage Used |
//! | 32-47 | Data Units Read |
//! | 48-63 | Data Units Written |
//! | 64-111 | Host Read/Write Commands, Controller Busy Time (not decoded) |
//! | 112-127 | Power Cycles |
//! | 128-143 | Power On Hours |
//! | 144-159 | Unsafe Shutdowns |
//! | 160-175 | Media and Data Integrity Errors |
//! | 176-191 | Number of Error Information Log Entries |
//! | 192-195 | Warning Composite Temperature Time (minutes) |
//! | 196-199 | Critical Composite Temperature Time (minutes) |
//! | 200-215 | Temperature Sensors 1-8 (kelvin, 2 bytes each) |

use crate::format_error::{FormatError, read_u8, read_u16, read_u32, read_u128, require_len};

/// The log page length.
pub const HEALTH_LOG_LEN: usize = 512;

/// The format name in errors.
const FORMAT: &str = "nvme health log";

/// The offset of temperature sensor 1.
const SENSOR_OFFSET: usize = 200;

/// The number of temperature sensors.
const SENSOR_COUNT: usize = 8;

/// The decoded health log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NvmeHealthLog {
    /// Byte 0: critical warning bits (spare, temperature, reliability, read-only, backup).
    pub critical_warning: u8,
    /// Bytes 1-2: composite temperature in kelvin.
    pub composite_temperature_kelvin: u16,
    /// Byte 3: available spare, percent.
    pub available_spare: u8,
    /// Byte 4: available spare threshold, percent.
    pub available_spare_threshold: u8,
    /// Byte 5: percentage used (may exceed 100).
    pub percentage_used: u8,
    /// Bytes 32-47: data units read (thousands of 512-byte units).
    pub data_units_read: u128,
    /// Bytes 48-63: data units written.
    pub data_units_written: u128,
    /// Bytes 112-127: power cycles.
    pub power_cycles: u128,
    /// Bytes 128-143: power-on hours.
    pub power_on_hours: u128,
    /// Bytes 144-159: unsafe shutdowns.
    pub unsafe_shutdowns: u128,
    /// Bytes 160-175: media and data integrity errors.
    pub media_errors: u128,
    /// Bytes 176-191: error information log entries.
    pub error_log_entries: u128,
    /// Bytes 192-195: warning composite temperature time, minutes.
    pub warning_temperature_minutes: u32,
    /// Bytes 196-199: critical composite temperature time, minutes.
    pub critical_temperature_minutes: u32,
    /// Bytes 200-215: temperature sensors 1-8 in kelvin (0 = not implemented).
    pub sensor_kelvin: [u16; 8],
} // End of struct NvmeHealthLog.

/// Parses a health log page; bytes beyond [`HEALTH_LOG_LEN`] are ignored.
///
/// # Errors
///
/// [`FormatError::Truncated`] when fewer than [`HEALTH_LOG_LEN`] bytes are given.
pub fn parse(bytes: &[u8]) -> Result<NvmeHealthLog, FormatError> {
    require_len(bytes, HEALTH_LOG_LEN, FORMAT)?;

    let sensor_kelvin: [u16; SENSOR_COUNT] = read_sensors(bytes)?;
    let log = NvmeHealthLog {
        critical_warning: read_u8(bytes, 0, FORMAT)?,
        composite_temperature_kelvin: read_u16(bytes, 1, FORMAT)?,
        available_spare: read_u8(bytes, 3, FORMAT)?,
        available_spare_threshold: read_u8(bytes, 4, FORMAT)?,
        percentage_used: read_u8(bytes, 5, FORMAT)?,
        data_units_read: read_u128(bytes, 32, FORMAT)?,
        data_units_written: read_u128(bytes, 48, FORMAT)?,
        power_cycles: read_u128(bytes, 112, FORMAT)?,
        power_on_hours: read_u128(bytes, 128, FORMAT)?,
        unsafe_shutdowns: read_u128(bytes, 144, FORMAT)?,
        media_errors: read_u128(bytes, 160, FORMAT)?,
        error_log_entries: read_u128(bytes, 176, FORMAT)?,
        warning_temperature_minutes: read_u32(bytes, 192, FORMAT)?,
        critical_temperature_minutes: read_u32(bytes, 196, FORMAT)?,
        sensor_kelvin,
    };

    Ok(log)
} // End of fn parse.

/// Reads the eight 2-byte temperature sensors from offset 200.
fn read_sensors(bytes: &[u8]) -> Result<[u16; SENSOR_COUNT], FormatError> {
    let mut sensors: [u16; SENSOR_COUNT] = [0; SENSOR_COUNT];

    for (index, sensor) in sensors.iter_mut().enumerate() {
        let offset: usize = SENSOR_OFFSET + index * 2;

        *sensor = read_u16(bytes, offset, FORMAT)?;
    } // End of for sensors.

    Ok(sensors)
} // End of fn read_sensors.

#[cfg(test)]
mod tests {
    use super::*;

    fn put(buffer: &mut [u8], offset: usize, bytes: &[u8]) {
        buffer[offset..offset + bytes.len()].copy_from_slice(bytes);
    } // End of fn put.

    /// A health log with a distinct value in every decoded field.
    fn fixture() -> Vec<u8> {
        let mut log: Vec<u8> = vec![0; HEALTH_LOG_LEN];

        put(&mut log, 0, &[0b0000_0101]);
        put(&mut log, 1, &310_u16.to_le_bytes());
        put(&mut log, 3, &[97, 10, 3]);
        put(&mut log, 32, &0x0123_4567_89AB_u128.to_le_bytes());
        put(&mut log, 48, &(u128::from(u64::MAX) + 7).to_le_bytes());
        put(&mut log, 112, &1_234_u128.to_le_bytes());
        put(&mut log, 128, &5_678_u128.to_le_bytes());
        put(&mut log, 144, &42_u128.to_le_bytes());
        put(&mut log, 160, &2_u128.to_le_bytes());
        put(&mut log, 176, &17_u128.to_le_bytes());
        put(&mut log, 192, &11_u32.to_le_bytes());
        put(&mut log, 196, &1_u32.to_le_bytes());
        put(&mut log, 200, &305_u16.to_le_bytes());
        put(&mut log, 214, &330_u16.to_le_bytes());
        log
    } // End of fn fixture.

    #[test]
    fn every_field_is_read_from_its_documented_offset() {
        let log: NvmeHealthLog = parse(&fixture()).unwrap();

        assert_eq!(log.critical_warning, 0b0000_0101);
        assert_eq!(log.composite_temperature_kelvin, 310);
        assert_eq!(log.available_spare, 97);
        assert_eq!(log.available_spare_threshold, 10);
        assert_eq!(log.percentage_used, 3);
        assert_eq!(log.data_units_read, 0x0123_4567_89AB);
        assert_eq!(log.data_units_written, u128::from(u64::MAX) + 7);
        assert_eq!(log.power_cycles, 1_234);
        assert_eq!(log.power_on_hours, 5_678);
        assert_eq!(log.unsafe_shutdowns, 42);
        assert_eq!(log.media_errors, 2);
        assert_eq!(log.error_log_entries, 17);
        assert_eq!(log.warning_temperature_minutes, 11);
        assert_eq!(log.critical_temperature_minutes, 1);
        assert_eq!(log.sensor_kelvin, [305, 0, 0, 0, 0, 0, 0, 330]);
    } // End of fn every_field_is_read_from_its_documented_offset.

    #[test]
    fn a_short_page_is_truncated_and_a_longer_one_is_accepted() {
        let short: Vec<u8> = vec![0; HEALTH_LOG_LEN - 1];
        let mut long: Vec<u8> = fixture();

        long.extend_from_slice(&[0xFF; 64]);

        assert_eq!(
            parse(&short),
            Err(FormatError::Truncated {
                format: FORMAT,
                needed: HEALTH_LOG_LEN,
                available: HEALTH_LOG_LEN - 1
            })
        );
        assert_eq!(parse(&long), parse(&fixture()));
    } // End of fn a_short_page_is_truncated_and_a_longer_one_is_accepted.
} // End of mod tests.
