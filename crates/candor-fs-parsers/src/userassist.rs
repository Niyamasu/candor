//! UserAssist values (`HKCU\...\Explorer\UserAssist\{GUID}\Count`).
//!
//! Value names are ROT13-encoded (letters only); data on Windows 7 and later is 72 bytes:
//! session (4), run count (4), focus count (4), focus time in ms (4), ..., last run FILETIME at
//! offset 60. Weak evidence of use (PLAN.md E.1): entries can exist without execution.

use crate::format_error::{FormatError, read_u32, read_u64, require_len};

/// The data length on Windows 7 and later.
pub const USER_ASSIST_LEN: usize = 72;

/// The format name in errors.
const FORMAT: &str = "user assist";

/// The offset of the run count.
const RUN_COUNT_OFFSET: usize = 4;

/// The offset of the focus count.
const FOCUS_COUNT_OFFSET: usize = 8;

/// The offset of the focus time in milliseconds.
const FOCUS_TIME_OFFSET: usize = 12;

/// The offset of the last-run FILETIME.
const LAST_RUN_OFFSET: usize = 60;

/// One decoded UserAssist record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UserAssistRecord {
    /// Times run.
    pub run_count: u32,
    /// Times focused.
    pub focus_count: u32,
    /// Focus time in milliseconds.
    pub focus_time_ms: u32,
    /// The last run time (FILETIME ticks); `None` when zero.
    pub last_run: Option<u64>,
} // End of struct UserAssistRecord.

/// Applies ROT13 to ASCII letters in UTF-16 units; every other unit is kept as is, so the
/// function is its own inverse.
#[must_use]
pub fn rot13(units: &[u16]) -> Vec<u16> {
    units.iter().map(|unit| rot13_unit(*unit)).collect()
} // End of fn rot13.

/// ROT13 of one unit.
fn rot13_unit(unit: u16) -> u16 {
    let is_upper = (u16::from(b'A')..=u16::from(b'Z')).contains(&unit);
    let is_lower = (u16::from(b'a')..=u16::from(b'z')).contains(&unit);

    if is_upper {
        (unit - u16::from(b'A') + 13) % 26 + u16::from(b'A')
    } else if is_lower {
        (unit - u16::from(b'a') + 13) % 26 + u16::from(b'a')
    } else {
        unit
    } // End of if is_upper.
} // End of fn rot13_unit.

/// Parses one value's data (the Windows 7+ layout); bytes beyond [`USER_ASSIST_LEN`] are
/// ignored. The older 16-byte layout (Windows XP) is refused as truncated.
///
/// # Errors
///
/// [`FormatError::Truncated`] when the data is shorter than [`USER_ASSIST_LEN`].
pub fn parse_value(data: &[u8]) -> Result<UserAssistRecord, FormatError> {
    require_len(data, USER_ASSIST_LEN, FORMAT)?;

    let last_run_ticks: u64 = read_u64(data, LAST_RUN_OFFSET, FORMAT)?;
    let has_last_run = last_run_ticks != 0;
    let last_run: Option<u64> = has_last_run.then_some(last_run_ticks);
    let record = UserAssistRecord {
        run_count: read_u32(data, RUN_COUNT_OFFSET, FORMAT)?,
        focus_count: read_u32(data, FOCUS_COUNT_OFFSET, FORMAT)?,
        focus_time_ms: read_u32(data, FOCUS_TIME_OFFSET, FORMAT)?,
        last_run,
    };

    Ok(record)
} // End of fn parse_value.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rot13_is_its_own_inverse_and_keeps_non_letters() {
        let text: Vec<u16> = "{Abc}.exe Zz9".encode_utf16().collect();
        let encoded: Vec<u16> = rot13(&text);

        assert_eq!(String::from_utf16_lossy(&encoded), "{Nop}.rkr Mm9");
        assert_eq!(rot13(&encoded), text);
    } // End of fn rot13_is_its_own_inverse_and_keeps_non_letters.

    #[test]
    fn rot13_decodes_a_real_style_value_name_and_keeps_non_ascii() {
        let encoded: Vec<u16> = "{1NP14R77-02R7-4R5Q-O744-2RO1NR5198O7}\\abgrcnq.rkr ü"
            .encode_utf16()
            .collect();
        let decoded: Vec<u16> = rot13(&encoded);

        assert_eq!(
            String::from_utf16_lossy(&decoded),
            "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\notepad.exe ü"
        );
    } // End of fn rot13_decodes_a_real_style_value_name_and_keeps_non_ascii.

    fn value(run_count: u32, focus_count: u32, focus_ms: u32, last_run: u64) -> Vec<u8> {
        let mut data: Vec<u8> = vec![0; USER_ASSIST_LEN];

        data[RUN_COUNT_OFFSET..8].copy_from_slice(&run_count.to_le_bytes());
        data[FOCUS_COUNT_OFFSET..12].copy_from_slice(&focus_count.to_le_bytes());
        data[FOCUS_TIME_OFFSET..16].copy_from_slice(&focus_ms.to_le_bytes());
        data[LAST_RUN_OFFSET..68].copy_from_slice(&last_run.to_le_bytes());
        data
    } // End of fn value.

    #[test]
    fn a_win7_value_gives_counts_focus_time_and_last_run() {
        let data: Vec<u8> = value(14, 22, 93_000, 133_642_368_000_000_000);
        let record: UserAssistRecord = parse_value(&data).unwrap();

        assert_eq!(
            record,
            UserAssistRecord {
                run_count: 14,
                focus_count: 22,
                focus_time_ms: 93_000,
                last_run: Some(133_642_368_000_000_000)
            }
        );
    } // End of fn a_win7_value_gives_counts_focus_time_and_last_run.

    #[test]
    fn a_zero_last_run_is_none_and_short_data_is_truncated() {
        let never_run: UserAssistRecord = parse_value(&value(0, 3, 10, 0)).unwrap();
        let xp_layout: Vec<u8> = vec![0; 16];

        assert_eq!(never_run.last_run, None);
        assert_eq!(never_run.focus_count, 3);
        assert_eq!(
            parse_value(&xp_layout),
            Err(FormatError::Truncated {
                format: FORMAT,
                needed: USER_ASSIST_LEN,
                available: 16
            })
        );
    } // End of fn a_zero_last_run_is_none_and_short_data_is_truncated.
} // End of mod tests.
