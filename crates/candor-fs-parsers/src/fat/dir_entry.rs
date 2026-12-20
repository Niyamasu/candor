//! FAT directory entries (32 bytes each) and long-file-name entries.
//!
//! A deleted entry's first name byte is 0xE5. Long-file-name (LFN) entries precede their short
//! entry in reverse order and carry the short name's checksum; deletion overwrites their order
//! byte with 0xE5 too, so the links are rebuilt from physical order and the checksum alone. A
//! deleted short entry lost its first name byte, so its checksum is matched by trying each
//! possible first byte.

use crate::format_error::{FormatError, read_u8, read_u16, read_u32};

/// The format name used in errors.
const FORMAT: &str = "fat directory";

/// The bytes of one directory entry.
pub const FAT_DIR_ENTRY_BYTES: usize = 32;

/// The first name byte of a deleted entry.
pub const DELETED_MARKER: u8 = 0xE5;

/// The attribute value of a long-file-name entry.
pub const LFN_ATTRIBUTES: u8 = 0x0F;

/// The directory attribute bit.
pub const ATTRIBUTE_DIRECTORY: u8 = 0x10;

/// The volume-label attribute bit.
pub const ATTRIBUTE_VOLUME_LABEL: u8 = 0x08;

/// The most LFN entries one name uses (255 UTF-16 units, 13 per entry).
const MAX_LFN_ENTRIES: usize = 20;

/// UTF-16 units in one LFN entry.
const LFN_UNITS_PER_ENTRY: usize = 13;

/// The byte offsets of the 13 UTF-16 units of an LFN entry.
const LFN_UNIT_OFFSETS: [usize; LFN_UNITS_PER_ENTRY] =
    [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];

/// 100-ns ticks per second.
const TICKS_PER_SECOND: u64 = 10_000_000;

/// 100-ns ticks per day.
const TICKS_PER_DAY: u64 = 86_400 * TICKS_PER_SECOND;

/// Days from 1601-01-01 to 1970-01-01.
const DAYS_1601_TO_1970: i64 = 134_774;

/// One short directory entry with the long name linked to it, deleted or not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FatDirEntry {
    /// The byte offset of the short entry in the parsed directory bytes.
    pub offset: usize,
    /// The 8.3 name bytes (the first byte is 0xE5 for a deleted entry).
    pub short_name: [u8; 11],
    /// The long name, when LFN entries with a matching checksum precede the entry.
    pub long_name: Option<Vec<u16>>,
    /// The attribute byte.
    pub attributes: u8,
    /// The first cluster (high word and low word).
    pub first_cluster: u32,
    /// The size in bytes.
    pub size: u32,
    /// The entry is deleted (first name byte 0xE5).
    pub is_deleted: bool,
    /// Creation date and time (DOS format: date in the high 16 bits).
    pub created: u32,
    /// Creation time refinement in 10 ms units (0 to 199).
    pub created_increment_10ms: u8,
    /// Last write date and time (DOS format).
    pub modified: u32,
    /// Last access date (DOS format).
    pub accessed_date: u16,
} // End of struct FatDirEntry.

impl FatDirEntry {
    /// True for a subdirectory.
    #[must_use]
    pub fn is_directory(&self) -> bool {
        self.attributes & ATTRIBUTE_DIRECTORY != 0
    } // End of fn is_directory.

    /// True for the volume-label entry (not a file).
    #[must_use]
    pub fn is_volume_label(&self) -> bool {
        self.attributes & ATTRIBUTE_VOLUME_LABEL != 0
    } // End of fn is_volume_label.

    /// True for the `.` and `..` entries of a subdirectory.
    #[must_use]
    pub fn is_dot_entry(&self) -> bool {
        let is_dot = self.short_name == *b".          ";
        let is_dot_dot = self.short_name == *b"..         ";

        is_dot || is_dot_dot
    } // End of fn is_dot_entry.

    /// The high word of the first cluster.
    #[must_use]
    pub fn first_cluster_high(&self) -> u16 {
        let high: u32 = self.first_cluster >> 16;

        u16::try_from(high).unwrap_or(u16::MAX)
    } // End of fn first_cluster_high.

    /// The name as UTF-16: the long name, else the 8.3 name as `NAME.EXT` (a deleted entry's
    /// lost first byte shown as `_`).
    #[must_use]
    pub fn display_name(&self) -> Vec<u16> {
        match &self.long_name {
            Some(long_name) => long_name.clone(),
            None => short_name_units(&self.short_name, self.is_deleted),
        } // End of match long_name.
    } // End of fn display_name.
} // End of impl FatDirEntry.

/// Parses directory bytes until the 0x00 end marker or the end of `bytes`.
///
/// # Errors
///
/// [`FormatError`] when `bytes` is not a whole number of 32-byte entries.
pub fn parse_directory(bytes: &[u8]) -> Result<Vec<FatDirEntry>, FormatError> {
    let is_whole = bytes.len().is_multiple_of(FAT_DIR_ENTRY_BYTES);

    if !is_whole {
        return Err(FormatError::Invalid {
            format: FORMAT,
            field: "directory length",
        });
    } // End of if not is_whole.

    let mut entries: Vec<FatDirEntry> = Vec::new();
    let mut pending_lfn: Vec<[u8; FAT_DIR_ENTRY_BYTES]> = Vec::new();

    for (index, raw) in bytes
        .as_chunks::<FAT_DIR_ENTRY_BYTES>()
        .0
        .iter()
        .enumerate()
    {
        let is_end = raw[0] == 0x00;

        if is_end {
            break;
        } // End of if is_end.

        let is_lfn = raw[11] == LFN_ATTRIBUTES;

        if is_lfn {
            push_lfn(&mut pending_lfn, *raw);
            continue;
        } // End of if is_lfn.

        let offset: usize = index * FAT_DIR_ENTRY_BYTES;
        let entry: FatDirEntry = parse_short_entry(raw, offset, &pending_lfn)?;

        pending_lfn.clear();
        entries.push(entry);
    } // End of for index.

    Ok(entries)
} // End of fn parse_directory.

/// Keeps an LFN entry, dropping the oldest when a run is longer than any valid name.
fn push_lfn(pending: &mut Vec<[u8; FAT_DIR_ENTRY_BYTES]>, raw: [u8; FAT_DIR_ENTRY_BYTES]) {
    let is_full = pending.len() >= MAX_LFN_ENTRIES;

    if is_full {
        pending.remove(0);
    } // End of if is_full.

    pending.push(raw);
} // End of fn push_lfn.

/// Parses a short entry and links the LFN entries before it when their checksum matches.
fn parse_short_entry(
    raw: &[u8; FAT_DIR_ENTRY_BYTES],
    offset: usize,
    pending_lfn: &[[u8; FAT_DIR_ENTRY_BYTES]],
) -> Result<FatDirEntry, FormatError> {
    let mut short_name: [u8; 11] = [0; 11];

    short_name.copy_from_slice(&raw[0..11]);

    let is_deleted = short_name[0] == DELETED_MARKER;
    let high: u16 = read_u16(raw, 20, FORMAT)?;
    let low: u16 = read_u16(raw, 26, FORMAT)?;
    let first_cluster: u32 = (u32::from(high) << 16) | u32::from(low);
    let long_name: Option<Vec<u16>> = link_long_name(&short_name, is_deleted, pending_lfn);

    Ok(FatDirEntry {
        offset,
        short_name,
        long_name,
        attributes: read_u8(raw, 11, FORMAT)?,
        first_cluster,
        size: read_u32(raw, 28, FORMAT)?,
        is_deleted,
        created: read_u32(raw, 14, FORMAT)?,
        created_increment_10ms: read_u8(raw, 13, FORMAT)?,
        modified: read_u32(raw, 22, FORMAT)?,
        accessed_date: read_u16(raw, 18, FORMAT)?,
    })
} // End of fn parse_short_entry.

/// The long name of the LFN run `pending` when its checksums all match `short_name`.
fn link_long_name(
    short_name: &[u8; 11],
    is_deleted: bool,
    pending: &[[u8; FAT_DIR_ENTRY_BYTES]],
) -> Option<Vec<u16>> {
    let first: &[u8; FAT_DIR_ENTRY_BYTES] = pending.first()?;
    let checksum: u8 = first[13];
    let is_consistent = pending.iter().all(|entry| entry[13] == checksum);
    let units: Vec<u16> = assemble_long_name(pending);
    let first_unit: Option<u16> = units.first().copied();
    let is_match = is_consistent && checksum_matches(short_name, is_deleted, checksum, first_unit);

    if is_match { Some(units) } else { None } // End of if is_match.
} // End of fn link_long_name.

/// True when `checksum` is the LFN checksum of `short_name`; for a deleted entry, of the name
/// with some first byte (the one the long name starts with, uppercased, is tried first).
fn checksum_matches(
    short_name: &[u8; 11],
    is_deleted: bool,
    checksum: u8,
    first_unit: Option<u16>,
) -> bool {
    if !is_deleted {
        return lfn_checksum(short_name) == checksum;
    } // End of if not is_deleted.

    let mut candidate: [u8; 11] = *short_name;
    let preferred: Option<u8> = first_unit
        .and_then(|unit| u8::try_from(unit).ok())
        .map(|byte| byte.to_ascii_uppercase());
    let preferred_matches = preferred.is_some_and(|byte| {
        candidate[0] = byte;
        lfn_checksum(&candidate) == checksum
    });

    preferred_matches
        || (0_u8..=255).any(|byte| {
            candidate[0] = byte;
            lfn_checksum(&candidate) == checksum
        })
} // End of fn checksum_matches.

/// The name of an LFN run stored in physical (reverse logical) order, cut at the terminator.
fn assemble_long_name(pending: &[[u8; FAT_DIR_ENTRY_BYTES]]) -> Vec<u16> {
    let mut units: Vec<u16> = Vec::with_capacity(pending.len() * LFN_UNITS_PER_ENTRY);

    for entry in pending.iter().rev() {
        let entry_units = LFN_UNIT_OFFSETS
            .iter()
            .filter_map(|offset| read_u16(entry, *offset, FORMAT).ok());

        units.extend(entry_units);
    } // End of for entry.

    let end: usize = units
        .iter()
        .position(|unit| *unit == 0x0000 || *unit == 0xFFFF)
        .unwrap_or(units.len());

    units.truncate(end);
    units
} // End of fn assemble_long_name.

/// The 8.3 name as `NAME.EXT` in UTF-16 (bytes above 0x7F kept as their code-page value).
fn short_name_units(short_name: &[u8; 11], is_deleted: bool) -> Vec<u16> {
    let (base, extension) = short_name.split_at(8);
    let mut units: Vec<u16> = trimmed_units(base);
    let extension_units: Vec<u16> = trimmed_units(extension);

    if let Some(first) = units.first_mut().filter(|_| is_deleted) {
        *first = u16::from(b'_');
    } // End of if let first.

    if !extension_units.is_empty() {
        units.push(u16::from(b'.'));
        units.extend(extension_units);
    } // End of if extension.

    units
} // End of fn short_name_units.

/// `bytes` without trailing spaces, as UTF-16 units.
fn trimmed_units(bytes: &[u8]) -> Vec<u16> {
    let end: usize = bytes
        .iter()
        .rposition(|byte| *byte != b' ')
        .map_or(0, |last| last + 1);

    bytes
        .iter()
        .take(end)
        .map(|byte| u16::from(*byte))
        .collect()
} // End of fn trimmed_units.

/// The long-file-name checksum of an 8.3 name.
#[must_use]
pub fn lfn_checksum(short_name: &[u8; 11]) -> u8 {
    short_name
        .iter()
        .fold(0_u8, |sum, byte| sum.rotate_right(1).wrapping_add(*byte))
} // End of fn lfn_checksum.

/// A DOS (and exFAT) timestamp - date in the high 16 bits, time in the low 16 - plus a 10 ms
/// refinement, as `FILETIME` ticks; `None` for a zero or invalid date. The value is the local
/// time the volume recorded (FAT keeps no time zone).
#[must_use]
pub fn dos_timestamp_to_filetime(timestamp: u32, increment_10ms: u8) -> Option<u64> {
    let date: u16 = u16::try_from(timestamp >> 16).ok()?;
    let time: u16 = u16::try_from(timestamp & 0xFFFF).ok()?;
    let day_ticks: u64 = dos_date_to_filetime(date)?;
    let seconds: u64 = u64::from(time & 0x1F) * 2;
    let minutes: u64 = u64::from((time >> 5) & 0x3F);
    let hours: u64 = u64::from(time >> 11);
    let is_valid_time = seconds < 60 && minutes < 60 && hours < 24 && increment_10ms < 200;

    if !is_valid_time {
        return None;
    } // End of if not is_valid_time.

    let second_of_day: u64 = hours * 3600 + minutes * 60 + seconds;
    let refinement: u64 = u64::from(increment_10ms) * (TICKS_PER_SECOND / 100);

    day_ticks.checked_add(second_of_day * TICKS_PER_SECOND + refinement)
} // End of fn dos_timestamp_to_filetime.

/// A DOS date (year from 1980, month, day) as `FILETIME` ticks at midnight; `None` when zero or
/// invalid.
#[must_use]
pub fn dos_date_to_filetime(date: u16) -> Option<u64> {
    let day: u32 = u32::from(date & 0x1F);
    let month: u32 = u32::from((date >> 5) & 0x0F);
    let year: i64 = 1980 + i64::from(date >> 9);
    let is_valid = (1..=31).contains(&day) && (1..=12).contains(&month);

    if !is_valid {
        return None;
    } // End of if not is_valid.

    let days_since_1601: i64 = days_from_civil(year, month, day) + DAYS_1601_TO_1970;
    let days: u64 = u64::try_from(days_since_1601).ok()?;

    days.checked_mul(TICKS_PER_DAY)
} // End of fn dos_date_to_filetime.

/// Days from 1970-01-01 to a proleptic Gregorian date (H. Hinnant's `days_from_civil`).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let shifted_year: i64 = if month <= 2 { year - 1 } else { year }; // End of if month.
    let era: i64 = shifted_year.div_euclid(400);
    let year_of_era: i64 = shifted_year - era * 400;
    let month_index: i64 = (i64::from(month) + 9) % 12;
    let day_of_year: i64 = (153 * month_index + 2) / 5 + i64::from(day) - 1;
    let day_of_era: i64 = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;

    era * 146_097 + day_of_era - 719_468
} // End of fn days_from_civil.

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn short_entry(name: &[u8; 11], attributes: u8, cluster: u32, size: u32) -> [u8; 32] {
        let mut raw = [0_u8; 32];
        raw[0..11].copy_from_slice(name);
        raw[11] = attributes;
        raw[20..22].copy_from_slice(&((cluster >> 16) as u16).to_le_bytes());
        raw[26..28].copy_from_slice(&((cluster & 0xFFFF) as u16).to_le_bytes());
        raw[28..32].copy_from_slice(&size.to_le_bytes());
        raw
    }

    fn lfn_entries(name: &[u16], checksum: u8) -> Vec<[u8; 32]> {
        let mut units = name.to_vec();
        units.push(0);
        while !units.len().is_multiple_of(13) {
            units.push(0xFFFF);
        }
        let count = units.len() / 13;
        let mut physical = Vec::new();
        for ordinal in (1..=count).rev() {
            let mut raw = [0_u8; 32];
            raw[0] = ordinal as u8 | if ordinal == count { 0x40 } else { 0 };
            raw[11] = LFN_ATTRIBUTES;
            raw[13] = checksum;
            for (slot, offset) in LFN_UNIT_OFFSETS.iter().enumerate() {
                let unit = units[(ordinal - 1) * 13 + slot];
                raw[*offset..*offset + 2].copy_from_slice(&unit.to_le_bytes());
            }
            physical.push(raw);
        }
        physical
    }

    /// The directory of the seed corpus: a live LFN file, a deleted LFN file, a deleted
    /// short-only file, then the end marker.
    fn sample_directory() -> Vec<u8> {
        let live_name = *b"REPORT~1TXT";
        let deleted_name = *b"PHOTO~1 JPG";
        let mut bytes = Vec::new();
        for entry in lfn_entries(
            &"Report final.txt".encode_utf16().collect::<Vec<_>>(),
            lfn_checksum(&live_name),
        ) {
            bytes.extend_from_slice(&entry);
        }
        bytes.extend_from_slice(&short_entry(&live_name, 0x20, 5, 1234));
        let photo: Vec<u16> = "Photo é.jpg".encode_utf16().collect();
        for mut entry in lfn_entries(&photo, lfn_checksum(&deleted_name)) {
            entry[0] = DELETED_MARKER;
            bytes.extend_from_slice(&entry);
        }
        let mut deleted = deleted_name;
        deleted[0] = DELETED_MARKER;
        bytes.extend_from_slice(&short_entry(&deleted, 0x20, 0x0001_0009, 70_000));
        let mut short_only = *b"NOTES   TXT";
        short_only[0] = DELETED_MARKER;
        bytes.extend_from_slice(&short_entry(&short_only, 0x20, 9, 10));
        bytes.extend_from_slice(&[0; 32]);
        bytes.extend_from_slice(&short_entry(b"AFTER   END", 0x20, 9, 10));
        bytes
    }

    #[test]
    fn lfn_checksum_matches_the_known_vectors() {
        // Values from an independent Python implementation of the FAT specification's
        // ChkSum: for each byte, sum = ((sum & 1) << 7) + (sum >> 1) + byte.
        assert_eq!(lfn_checksum(b"FILENAMETXT"), 0x3A);
        assert_eq!(lfn_checksum(b"REPORT~1TXT"), 0xAB);
        assert_eq!(lfn_checksum(&[b' '; 11]), 0xF7);
    }

    #[test]
    fn parses_live_and_deleted_entries_with_their_long_names() {
        let entries = parse_directory(&sample_directory()).unwrap();

        assert_eq!(entries.len(), 3, "parsing stops at the end marker");
        assert_eq!(
            entries[0].long_name.as_deref(),
            Some(
                "Report final.txt"
                    .encode_utf16()
                    .collect::<Vec<_>>()
                    .as_slice()
            )
        );
        assert!(!entries[0].is_deleted);
        assert_eq!(entries[0].first_cluster, 5);
        assert!(entries[1].is_deleted);
        assert_eq!(entries[1].first_cluster, 0x0001_0009);
        assert_eq!(entries[1].first_cluster_high(), 1);
        assert_eq!(
            entries[1].long_name,
            Some("Photo é.jpg".encode_utf16().collect::<Vec<_>>())
        );
        assert_eq!(entries[2].long_name, None, "no LFN run precedes it");
        assert_eq!(
            entries[2].display_name(),
            "_OTES.TXT".encode_utf16().collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_long_name_with_a_wrong_checksum_is_not_linked() {
        let name = *b"REPORT~1TXT";
        let mut bytes = Vec::new();
        for entry in lfn_entries(&"Other.txt".encode_utf16().collect::<Vec<_>>(), 0x11) {
            bytes.extend_from_slice(&entry);
        }
        bytes.extend_from_slice(&short_entry(&name, 0x20, 5, 1));

        let entries = parse_directory(&bytes).unwrap();

        assert_eq!(entries[0].long_name, None);
        assert_eq!(
            entries[0].display_name(),
            "REPORT~1.TXT".encode_utf16().collect::<Vec<_>>()
        );
    }

    #[test]
    fn unpaired_utf16_units_are_kept_exact() {
        let name: Vec<u16> = vec![0xD800, u16::from(b'a')];
        let short = *b"A~1        ";
        let mut bytes = Vec::new();
        for entry in lfn_entries(&name, lfn_checksum(&short)) {
            bytes.extend_from_slice(&entry);
        }
        bytes.extend_from_slice(&short_entry(&short, 0x20, 5, 1));

        assert_eq!(parse_directory(&bytes).unwrap()[0].long_name, Some(name));
    }

    #[test]
    fn rejects_a_partial_entry() {
        assert!(matches!(
            parse_directory(&[1; 33]),
            Err(FormatError::Invalid { .. })
        ));
        assert_eq!(parse_directory(&[]).unwrap(), Vec::new());
    }

    #[test]
    fn dos_timestamps_convert_to_filetime() {
        // 2024-03-15 13:45:30 plus 1.5 s: FILETIME from Python's datetime arithmetic.
        let date: u32 = ((2024 - 1980) << 9) | (3 << 5) | 15;
        let time: u32 = (13 << 11) | (45 << 5) | 15;
        let ticks = dos_timestamp_to_filetime((date << 16) | time, 150).unwrap();

        assert_eq!(ticks, 133_549_839_315_000_000);
        assert_eq!(dos_timestamp_to_filetime(0, 0), None);
        assert_eq!(dos_date_to_filetime(0x0021), Some(119_600_064_000_000_000));
        assert_eq!(
            dos_timestamp_to_filetime((date << 16) | (24 << 11), 0),
            None
        );
    }

    #[test]
    fn seed_corpus_replays_and_the_sample_seed_matches() {
        let directory = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fuzz/corpus/fat_dir_entry"
        );
        let mut sample_seen = false;

        for entry in std::fs::read_dir(directory).unwrap() {
            let bytes = std::fs::read(entry.unwrap().path()).unwrap();
            let parsed = parse_directory(&bytes);

            sample_seen |= bytes == sample_directory() && parsed.is_ok_and(|e| e.len() == 3);
        }
        assert!(sample_seen, "the sample seed is committed and parses");
    }

    proptest! {
        #[test]
        fn never_panics_on_arbitrary_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
            let _ignored = parse_directory(&bytes);
        }

        #[test]
        fn timestamps_never_panic(timestamp in any::<u32>(), increment in any::<u8>()) {
            let _ignored = dos_timestamp_to_filetime(timestamp, increment);
        }
    }
}
