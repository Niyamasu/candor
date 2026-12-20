//! `BATTERY_INFORMATION` (`IOCTL_BATTERY_QUERY_INFORMATION`, level `BatteryInformation`).
//!
//! Layout (36 bytes, little-endian; `size_of::<BATTERY_INFORMATION>()` in the `windows`
//! crate): Capabilities (4) at 0, Technology (1) at 4, Reserved (3), Chemistry (4) at 8,
//! DesignedCapacity (4) at 12, FullChargedCapacity (4) at 16, DefaultAlert1 (4) at 20,
//! DefaultAlert2 (4) at 24, CriticalBias (4) at 28, CycleCount (4) at 32. Capacities are mWh
//! unless the `BATTERY_CAPACITY_RELATIVE` capability bit is set.
//!
//! The Phase 3 contract named 32 bytes; the structure's six trailing `ULONG`s make it 36, so
//! the length below follows the structure (a 32-byte buffer would lose `CycleCount`).

use crate::format_error::{FormatError, field, read_u8, read_u32, require_len};

/// The structure length.
pub const BATTERY_INFORMATION_LEN: usize = 36;

/// The format name in errors.
const FORMAT: &str = "battery information";

/// `BATTERY_CAPACITY_RELATIVE`: capacities are relative units, not mWh.
pub const BATTERY_CAPACITY_RELATIVE: u32 = 0x4000_0000;

/// `BATTERY_UNKNOWN_CAPACITY`.
pub const BATTERY_UNKNOWN_CAPACITY: u32 = 0xFFFF_FFFF;

/// The decoded structure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BatteryInformation {
    /// Capability bits.
    pub capabilities: u32,
    /// 0 primary (not rechargeable), 1 rechargeable.
    pub technology: u8,
    /// Four ASCII characters such as `LION`.
    pub chemistry: [u8; 4],
    /// The designed capacity.
    pub designed_capacity: u32,
    /// The full-charge capacity now.
    pub full_charged_capacity: u32,
    /// Manufacturer's low-capacity alert.
    pub default_alert1: u32,
    /// Manufacturer's warning-capacity alert.
    pub default_alert2: u32,
    /// The critical bias.
    pub critical_bias: u32,
    /// Charge cycles; 0 when not supported.
    pub cycle_count: u32,
} // End of struct BatteryInformation.

/// Parses the structure; bytes beyond [`BATTERY_INFORMATION_LEN`] are ignored.
///
/// # Errors
///
/// [`FormatError::Truncated`] when fewer than [`BATTERY_INFORMATION_LEN`] bytes are given.
pub fn parse_information(bytes: &[u8]) -> Result<BatteryInformation, FormatError> {
    require_len(bytes, BATTERY_INFORMATION_LEN, FORMAT)?;

    let information = BatteryInformation {
        capabilities: read_u32(bytes, 0, FORMAT)?,
        technology: read_u8(bytes, 4, FORMAT)?,
        chemistry: field::<4>(bytes, 8, FORMAT)?,
        designed_capacity: read_u32(bytes, 12, FORMAT)?,
        full_charged_capacity: read_u32(bytes, 16, FORMAT)?,
        default_alert1: read_u32(bytes, 20, FORMAT)?,
        default_alert2: read_u32(bytes, 24, FORMAT)?,
        critical_bias: read_u32(bytes, 28, FORMAT)?,
        cycle_count: read_u32(bytes, 32, FORMAT)?,
    };

    Ok(information)
} // End of fn parse_information.

impl BatteryInformation {
    /// True when the capacities are relative units (`BATTERY_CAPACITY_RELATIVE`), not mWh.
    #[must_use]
    pub fn has_relative_capacity(&self) -> bool {
        self.capabilities & BATTERY_CAPACITY_RELATIVE != 0
    } // End of fn has_relative_capacity.

    /// True when both capacities are known and the designed one is not zero, so a wear ratio
    /// (1 - full-charge / designed) can be computed.
    #[must_use]
    pub fn has_usable_capacities(&self) -> bool {
        let is_designed_known =
            self.designed_capacity != 0 && self.designed_capacity != BATTERY_UNKNOWN_CAPACITY;
        let is_full_known = self.full_charged_capacity != BATTERY_UNKNOWN_CAPACITY;

        is_designed_known && is_full_known
    } // End of fn has_usable_capacities.
} // End of impl BatteryInformation.

#[cfg(test)]
mod tests {
    use super::*;

    /// A fixture with distinct values: a rechargeable LION battery at 85 % of its design.
    fn fixture(capabilities: u32, designed: u32, full: u32) -> Vec<u8> {
        let mut bytes: Vec<u8> = Vec::with_capacity(BATTERY_INFORMATION_LEN);

        bytes.extend_from_slice(&capabilities.to_le_bytes());
        bytes.extend_from_slice(&[1, 0, 0, 0]);
        bytes.extend_from_slice(b"LION");
        for value in [designed, full, 4_200, 2_100, 0, 312] {
            bytes.extend_from_slice(&value.to_le_bytes());
        } // End of for value.
        bytes
    } // End of fn fixture.

    #[test]
    fn every_field_is_read_from_its_offset() {
        let information: BatteryInformation =
            parse_information(&fixture(0x8000_0000, 50_000, 42_500)).unwrap();

        assert_eq!(
            information,
            BatteryInformation {
                capabilities: 0x8000_0000,
                technology: 1,
                chemistry: *b"LION",
                designed_capacity: 50_000,
                full_charged_capacity: 42_500,
                default_alert1: 4_200,
                default_alert2: 2_100,
                critical_bias: 0,
                cycle_count: 312,
            }
        );
        assert!(!information.has_relative_capacity());
        assert!(information.has_usable_capacities());
    } // End of fn every_field_is_read_from_its_offset.

    #[test]
    fn the_relative_capacity_flag_is_reported() {
        let relative: BatteryInformation =
            parse_information(&fixture(BATTERY_CAPACITY_RELATIVE | 0x8000_0000, 100, 93)).unwrap();

        assert!(relative.has_relative_capacity());
    } // End of fn the_relative_capacity_flag_is_reported.

    #[test]
    fn zero_or_unknown_capacities_are_not_usable() {
        let zero_designed = parse_information(&fixture(0, 0, 42_500)).unwrap();
        let unknown_designed =
            parse_information(&fixture(0, BATTERY_UNKNOWN_CAPACITY, 42_500)).unwrap();
        let unknown_full =
            parse_information(&fixture(0, 50_000, BATTERY_UNKNOWN_CAPACITY)).unwrap();

        assert!(!zero_designed.has_usable_capacities());
        assert!(!unknown_designed.has_usable_capacities());
        assert!(!unknown_full.has_usable_capacities());
    } // End of fn zero_or_unknown_capacities_are_not_usable.

    #[test]
    fn a_32_byte_buffer_is_truncated() {
        let short: Vec<u8> = fixture(0, 1, 1)[..32].to_vec();

        assert_eq!(
            parse_information(&short),
            Err(FormatError::Truncated {
                format: FORMAT,
                needed: BATTERY_INFORMATION_LEN,
                available: 32
            })
        );
    } // End of fn a_32_byte_buffer_is_truncated.
} // End of mod tests.
