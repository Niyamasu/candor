//! Formatting of bytes, counts, percentages and dates for the text output.
//!
//! Unit symbols (`B`, `KiB`, `MiB`, ...) are IEC symbols, the same in every language, so they
//! live here rather than in the `.ftl` files.

use std::time::{Duration, UNIX_EPOCH};

use candor_os::FileTime;

/// IEC binary unit symbols, from bytes up to exbibytes.
const UNITS: [&str; 7] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
/// The largest exponent of 1024 in [`UNITS`].
const MAX_EXPONENT: u32 = 6;
/// Bits per step between two units (1024 = 2^10).
const BITS_PER_UNIT: u32 = 10;
/// Seconds in one day.
const SECONDS_PER_DAY: u64 = 86_400;

/// Formats a byte count with a binary unit: `512 B`, `1.50 KiB`, `3.21 GiB`.
#[must_use]
pub fn format_bytes(bytes: u64) -> String {
    let exponent: u32 = unit_exponent(bytes);
    let unit: &str = UNITS
        .get(usize::try_from(exponent).unwrap_or(0))
        .copied()
        .unwrap_or("B");
    let is_plain_bytes = exponent == 0;

    if is_plain_bytes {
        format!("{bytes} {unit}")
    } else {
        let scaled: f64 = scale(bytes, exponent);

        format!("{scaled:.2} {unit}")
    } // End of if is_plain_bytes.
} // End of fn format_bytes.

/// Formats a signed byte change the way [`format_bytes`] formats a size, with its sign:
/// `+1.50 KiB` freed, `-512 B` when the drive gained data, `0 B` for no change.
#[must_use]
pub fn format_signed_bytes(bytes: i128) -> String {
    let magnitude: u64 = u64::try_from(bytes.unsigned_abs()).unwrap_or(u64::MAX);
    let size: String = format_bytes(magnitude);
    let sign: &str = match bytes.signum() {
        1 => "+",
        -1 => "-",
        _ => "",
    }; // End of match signum.

    format!("{sign}{size}")
} // End of fn format_signed_bytes.

/// The power of 1024 used to show `bytes` (0 for less than 1 KiB).
fn unit_exponent(bytes: u64) -> u32 {
    let significant_bits: u32 = u64::BITS - bytes.leading_zeros();
    let exponent: u32 = significant_bits.saturating_sub(1) / BITS_PER_UNIT;

    exponent.min(MAX_EXPONENT)
} // End of fn unit_exponent.

/// `bytes` divided by 1024 to the power `exponent` (a displayed size with two decimals does
/// not need more than the 52 bits an `f64` keeps exactly).
fn scale(bytes: u64, exponent: u32) -> f64 {
    let divisor: f64 = (1u64 << (exponent * BITS_PER_UNIT)) as f64;

    bytes as f64 / divisor
} // End of fn scale.

/// Formats a count with thousands separators: `1,234,567`.
#[must_use]
pub fn format_count(count: u64) -> String {
    let digits: String = count.to_string();
    let mut grouped = String::with_capacity(digits.len() + digits.len() / 3);

    for (index, digit) in digits.chars().enumerate() {
        let remaining: usize = digits.len() - index;
        let starts_group = index > 0 && remaining.is_multiple_of(3);

        if starts_group {
            grouped.push(',');
        } // End of if starts_group.

        grouped.push(digit);
    } // End of for digit.

    grouped
} // End of fn format_count.

/// Formats a percentage with one decimal: `12.5%`.
#[must_use]
pub fn format_percent(percent: f64) -> String {
    format!("{percent:.1}%")
} // End of fn format_percent.

/// Formats a duration in seconds with one decimal: `2.0 s`.
#[must_use]
pub fn format_seconds(duration: Duration) -> String {
    let seconds: f64 = duration.as_secs_f64();

    format!("{seconds:.1} s")
} // End of fn format_seconds.

/// The calendar date (UTC) of a file time as `YYYY-MM-DD`; `None` before 1970.
#[must_use]
pub fn format_date(time: FileTime) -> Option<String> {
    let system_time = time.to_system_time()?;
    let since_epoch: Duration = system_time.duration_since(UNIX_EPOCH).ok()?;
    let days: i64 = i64::try_from(since_epoch.as_secs() / SECONDS_PER_DAY).ok()?;
    let (year, month, day) = civil_from_days(days);

    Some(format!("{year:04}-{month:02}-{day:02}"))
} // End of fn format_date.

/// Converts days since 1970-01-01 to (year, month, day) in the proleptic Gregorian calendar
/// (Howard Hinnant's `civil_from_days`).
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let shifted: i64 = days + 719_468;
    let era: i64 = shifted.div_euclid(146_097);
    let day_of_era: i64 = shifted.rem_euclid(146_097);
    let year_of_era: i64 =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year: i64 = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index: i64 = (5 * day_of_year + 2) / 153;
    let day: i64 = day_of_year - (153 * month_index + 2) / 5 + 1;
    let is_before_march = month_index >= 10;
    let month: i64 = if is_before_march {
        month_index - 9
    } else {
        month_index + 3
    };
    let march_based_year: i64 = year_of_era + era * 400;
    let year: i64 = if is_before_march {
        march_based_year + 1
    } else {
        march_based_year
    };

    (year, month, day)
} // End of fn civil_from_days.

/// Shortens `text` to at most `max_chars` characters by keeping its end behind `...`.
#[must_use]
pub fn shorten_start(text: &str, max_chars: usize) -> String {
    let length: usize = text.chars().count();
    let fits = length <= max_chars;

    if fits {
        text.to_owned()
    } else {
        let kept: usize = max_chars.saturating_sub(3);
        let tail: String = text.chars().skip(length - kept).collect();

        format!("...{tail}")
    } // End of if fits.
} // End of fn shorten_start.

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::SystemTime;

    #[test]
    fn bytes_use_binary_units() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(1023), "1023 B");
        assert_eq!(format_bytes(1024), "1.00 KiB");
        assert_eq!(format_bytes(1536), "1.50 KiB");
        assert_eq!(format_bytes(5 * 1024 * 1024 * 1024), "5.00 GiB");
        assert_eq!(format_bytes(u64::MAX), "16.00 EiB");
    } // End of fn bytes_use_binary_units.

    #[test]
    fn counts_are_grouped_by_thousands() {
        assert_eq!(format_count(0), "0");
        assert_eq!(format_count(999), "999");
        assert_eq!(format_count(1000), "1,000");
        assert_eq!(format_count(1_234_567), "1,234,567");
    } // End of fn counts_are_grouped_by_thousands.

    #[test]
    fn dates_are_utc_calendar_days() {
        let leap_day = SystemTime::UNIX_EPOCH + Duration::from_secs(951_782_400);
        let time = FileTime::from_system_time(leap_day).unwrap();

        assert_eq!(format_date(time).as_deref(), Some("2000-02-29"));
        assert_eq!(format_date(FileTime(0)), None);
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
    } // End of fn dates_are_utc_calendar_days.

    #[test]
    fn long_text_keeps_its_end() {
        assert_eq!(shorten_start("abcdef", 6), "abcdef");
        assert_eq!(shorten_start("abcdefgh", 6), "...fgh");
        assert_eq!(shorten_start("ééééé", 4), "...é");
    } // End of fn long_text_keeps_its_end.

    #[test]
    fn signed_bytes_carry_their_sign_and_unit() {
        assert_eq!(format_signed_bytes(1536), "+1.50 KiB");
        assert_eq!(format_signed_bytes(-512), "-512 B");
        assert_eq!(format_signed_bytes(0), "0 B");
        assert_eq!(format_signed_bytes(i128::MIN), "-16.00 EiB");
    }
} // End of mod tests.
