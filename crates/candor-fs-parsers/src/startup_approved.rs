//! The `Explorer\StartupApproved` value format (PLAN.md D.3; no Microsoft specification).
//!
//! Community research reports 12 bytes: the first little-endian DWORD is 0x02 or 0x06 for
//! enabled and 0x03 for disabled; when disabled, the last 8 bytes are the FILETIME of the
//! change; re-enabling writes 0x02 and zeroes the rest. Anything else is
//! [`ApprovedState::Unknown`], and Candor refuses to change such an entry.
//!
//! The decoder is strict: an enabled flag counts only with the documented zero tail, so a
//! 0x02 or 0x06 value with other trailing bytes is `Unknown` too. A read-only probe on
//! Windows 11 (Phase 3 probe, 2026-12-19, 15 values) found every enabled value with a zero
//! tail and every disabled value with a FILETIME, so the strict rule loses nothing there.

use crate::format_error::{read_u32, read_u64};

/// The length of a known value.
pub const APPROVED_LEN: usize = 12;

/// The first DWORD Task Manager writes when enabling.
pub const ENABLED_FLAG: u32 = 0x02;

/// The other first DWORD reported for enabled entries.
pub const ENABLED_FLAG_ALT: u32 = 0x06;

/// The first DWORD for disabled entries.
pub const DISABLED_FLAG: u32 = 0x03;

/// The format name in errors.
const FORMAT: &str = "startup approved";

/// The offset of the FILETIME (or zero tail) after the flag.
const TAIL_OFFSET: usize = 4;

/// A decoded approval value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ApprovedState {
    /// Enabled; `flag` is 0x02 or 0x06.
    Enabled {
        /// The first DWORD.
        flag: u32,
    },
    /// Disabled at `disabled_at` (FILETIME ticks; 0 when not recorded).
    Disabled {
        /// The FILETIME of the change.
        disabled_at: u64,
    },
    /// Any other length or flag: never changed by Candor.
    Unknown,
} // End of enum ApprovedState.

/// Decodes a raw approval value; never fails, since anything unrecognized is
/// [`ApprovedState::Unknown`].
#[must_use]
pub fn decode(bytes: &[u8]) -> ApprovedState {
    let has_known_length = bytes.len() == APPROVED_LEN;
    let flag: Option<u32> = read_u32(bytes, 0, FORMAT).ok();
    let tail: Option<u64> = read_u64(bytes, TAIL_OFFSET, FORMAT).ok();

    match (has_known_length, flag, tail) {
        (true, Some(flag), Some(tail)) => state_from_fields(flag, tail),
        _ => ApprovedState::Unknown,
    } // End of match fields.
} // End of fn decode.

/// Classifies a 12-byte value by its flag and its 8-byte tail.
fn state_from_fields(flag: u32, tail: u64) -> ApprovedState {
    let is_enabled_flag = flag == ENABLED_FLAG || flag == ENABLED_FLAG_ALT;
    let has_zero_tail = tail == 0;
    let is_enabled = is_enabled_flag && has_zero_tail;
    let is_disabled = flag == DISABLED_FLAG;

    if is_enabled {
        ApprovedState::Enabled { flag }
    } else if is_disabled {
        ApprovedState::Disabled { disabled_at: tail }
    } else {
        ApprovedState::Unknown
    } // End of if is_enabled.
} // End of fn state_from_fields.

/// The 12 bytes Task Manager writes to enable an entry: 0x02 then zeros.
#[must_use]
pub fn encode_enabled() -> [u8; APPROVED_LEN] {
    let mut bytes: [u8; APPROVED_LEN] = [0; APPROVED_LEN];
    let flag: [u8; 4] = ENABLED_FLAG.to_le_bytes();

    bytes[..4].copy_from_slice(&flag);
    bytes
} // End of fn encode_enabled.

/// The 12 bytes that disable an entry at `disabled_at` (FILETIME ticks).
#[must_use]
pub fn encode_disabled(disabled_at: u64) -> [u8; APPROVED_LEN] {
    let mut bytes: [u8; APPROVED_LEN] = [0; APPROVED_LEN];
    let flag: [u8; 4] = DISABLED_FLAG.to_le_bytes();
    let time: [u8; 8] = disabled_at.to_le_bytes();

    bytes[..4].copy_from_slice(&flag);
    bytes[4..].copy_from_slice(&time);
    bytes
} // End of fn encode_disabled.

#[cfg(test)]
mod tests {
    use super::*;

    /// 2024-07-01 00:00:00 UTC as FILETIME ticks.
    const SAMPLE_FILETIME: u64 = 133_642_368_000_000_000;

    fn value(flag: u32, tail: u64) -> Vec<u8> {
        let mut bytes: Vec<u8> = flag.to_le_bytes().to_vec();

        bytes.extend_from_slice(&tail.to_le_bytes());
        bytes
    } // End of fn value.

    #[test]
    fn fixture_0x02_with_zero_tail_is_enabled() {
        let fixture: [u8; 12] = [0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

        assert_eq!(decode(&fixture), ApprovedState::Enabled { flag: 0x02 });
    } // End of fn fixture_0x02_with_zero_tail_is_enabled.

    #[test]
    fn fixture_0x06_with_zero_tail_is_enabled() {
        let fixture: [u8; 12] = [0x06, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

        assert_eq!(decode(&fixture), ApprovedState::Enabled { flag: 0x06 });
    } // End of fn fixture_0x06_with_zero_tail_is_enabled.

    #[test]
    fn fixture_0x03_carries_the_disable_filetime() {
        let fixture: Vec<u8> = value(DISABLED_FLAG, SAMPLE_FILETIME);

        assert_eq!(
            decode(&fixture),
            ApprovedState::Disabled {
                disabled_at: SAMPLE_FILETIME
            }
        );
        assert_eq!(decode(&encode_disabled(SAMPLE_FILETIME)), decode(&fixture));
    } // End of fn fixture_0x03_carries_the_disable_filetime.

    #[test]
    fn unknown_flags_lengths_and_enabled_with_a_tail_are_refused() {
        let unknown_flag: Vec<u8> = value(0x01, 0);
        let high_flag: Vec<u8> = value(0x0102, 0);
        let enabled_with_tail: Vec<u8> = value(ENABLED_FLAG, SAMPLE_FILETIME);
        let alt_with_tail: Vec<u8> = value(ENABLED_FLAG_ALT, 1);
        let mut too_long: Vec<u8> = encode_enabled().to_vec();

        too_long.push(0);

        assert_eq!(decode(&unknown_flag), ApprovedState::Unknown);
        assert_eq!(decode(&high_flag), ApprovedState::Unknown);
        assert_eq!(decode(&enabled_with_tail), ApprovedState::Unknown);
        assert_eq!(decode(&alt_with_tail), ApprovedState::Unknown);
        assert_eq!(decode(&too_long), ApprovedState::Unknown);
        assert_eq!(decode(&[0x02, 0, 0, 0]), ApprovedState::Unknown);
        assert_eq!(decode(&[]), ApprovedState::Unknown);
    } // End of fn unknown_flags_lengths_and_enabled_with_a_tail_are_refused.

    #[test]
    fn encoders_write_the_documented_bytes() {
        let enabled: [u8; 12] = encode_enabled();
        let disabled: [u8; 12] = encode_disabled(0x0102_0304_0506_0708);

        assert_eq!(enabled, [0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            disabled,
            [
                0x03, 0, 0, 0, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01
            ]
        );
    } // End of fn encoders_write_the_documented_bytes.
} // End of mod tests.
