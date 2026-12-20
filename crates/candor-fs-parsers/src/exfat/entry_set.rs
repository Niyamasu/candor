//! exFAT directory entry sets: File (7.4), Stream Extension (7.6) and File Name (7.7) entries,
//! plus the Allocation Bitmap entry (7.1) the recovery scan needs from the root directory.
//!
//! An entry whose `EntryType` bit 7 (InUse) is 0 is unused; a File entry set whose entries all
//! have InUse clear is a deleted file. `SetChecksum` (6.3.3) is computed and compared, as a
//! confidence signal only.

use crate::format_error::{FormatError, read_u8, read_u16, read_u32, read_u64};

/// The format name used in errors.
const FORMAT: &str = "exfat directory";

/// The bytes of one directory entry.
pub const EXFAT_ENTRY_BYTES: usize = 32;

/// The InUse bit of `EntryType`.
pub const IN_USE_BIT: u8 = 0x80;

/// The File entry type (in use).
pub const ENTRY_FILE: u8 = 0x85;

/// The Stream Extension entry type (in use).
pub const ENTRY_STREAM_EXTENSION: u8 = 0xC0;

/// The File Name entry type (in use).
pub const ENTRY_FILE_NAME: u8 = 0xC1;

/// The Allocation Bitmap entry type (in use).
pub const ENTRY_ALLOCATION_BITMAP: u8 = 0x81;

/// The directory attribute bit of `FileAttributes`.
pub const ATTRIBUTE_DIRECTORY: u16 = 0x10;

/// The `NoFatChain` bit of `GeneralSecondaryFlags`.
pub const FLAG_NO_FAT_CHAIN: u8 = 0x02;

/// UTF-16 units in one File Name entry.
pub const NAME_UNITS_PER_ENTRY: usize = 15;

/// The smallest and largest `SecondaryCount` of a File entry.
const SECONDARY_COUNT_RANGE: std::ops::RangeInclusive<u8> = 2..=18;

/// One File directory entry set, in use or not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExfatEntrySet {
    /// The byte offset of the File entry in the parsed directory bytes.
    pub offset: usize,
    /// Every entry of the set has InUse set (false: deleted, a recovery candidate).
    pub in_use: bool,
    /// The file attributes.
    pub attributes: u16,
    /// Create timestamp (exFAT format).
    pub created: u32,
    /// Last-modified timestamp (exFAT format).
    pub modified: u32,
    /// Last-accessed timestamp (exFAT format).
    pub accessed: u32,
    /// Create time refinement in 10 ms units (0 to 199).
    pub created_increment_10ms: u8,
    /// Last-modified time refinement in 10 ms units (0 to 199).
    pub modified_increment_10ms: u8,
    /// The UTC offsets of the create, modified and accessed timestamps (bit 7: valid; bits 0-6:
    /// signed 15-minute steps).
    pub utc_offsets: [u8; 3],
    /// The name, exact UTF-16.
    pub name: Vec<u16>,
    /// The first cluster.
    pub first_cluster: u32,
    /// `DataLength`.
    pub data_length: u64,
    /// `ValidDataLength`.
    pub valid_data_length: u64,
    /// `NoFatChain`: the data is one contiguous run.
    pub no_fat_chain: bool,
    /// `SecondaryCount`: the entries after the File entry.
    pub secondary_count: u8,
    /// The stored `SetChecksum` equals the computed one (a confidence signal only). For a
    /// deleted set the sum is also tried with the InUse bits restored, since deletion clears
    /// them after the sum was written.
    pub checksum_matches: bool,
} // End of struct ExfatEntrySet.

impl ExfatEntrySet {
    /// True for a directory.
    #[must_use]
    pub fn is_directory(&self) -> bool {
        self.attributes & ATTRIBUTE_DIRECTORY != 0
    } // End of fn is_directory.

    /// The number of 32-byte entries the set spans (the File entry and its secondaries).
    #[must_use]
    pub fn entry_count(&self) -> usize {
        1 + usize::from(self.secondary_count)
    } // End of fn entry_count.
} // End of impl ExfatEntrySet.

/// An Allocation Bitmap directory entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExfatBitmapEntry {
    /// `BitmapFlags` bit 0: 0 for the first FAT's bitmap, 1 for the second (TexFAT).
    pub second_fat: bool,
    /// The bitmap's first cluster.
    pub first_cluster: u32,
    /// The bitmap's length in bytes.
    pub data_length: u64,
} // End of struct ExfatBitmapEntry.

/// Parses every File entry set in directory bytes, stopping at the 0x00 end marker.
///
/// A set is kept only when its Stream Extension and File Name entries follow in order, share
/// the File entry's InUse state and hold a name of 1 to 255 units; any other File entry is
/// skipped one entry at a time.
///
/// # Errors
///
/// [`FormatError`] when `bytes` is not a whole number of 32-byte entries.
pub fn parse_directory(bytes: &[u8]) -> Result<Vec<ExfatEntrySet>, FormatError> {
    check_whole(bytes)?;

    let mut sets: Vec<ExfatEntrySet> = Vec::new();
    let mut offset: usize = 0;

    while offset < bytes.len() {
        let entry_type: u8 = read_u8(bytes, offset, FORMAT)?;
        let is_end = entry_type == 0x00;

        if is_end {
            break;
        } // End of if is_end.

        let is_file = entry_type & !IN_USE_BIT == ENTRY_FILE & !IN_USE_BIT;
        let parsed: Option<ExfatEntrySet> = if is_file {
            parse_set(bytes, offset)
        } else {
            None
        }; // End of if is_file.
        let step: usize = parsed.as_ref().map_or(EXFAT_ENTRY_BYTES, |set| {
            set.entry_count() * EXFAT_ENTRY_BYTES
        });

        if let Some(set) = parsed {
            sets.push(set);
        } // End of if let set.

        offset = offset.saturating_add(step);
    } // End of while offset.

    Ok(sets)
} // End of fn parse_directory.

/// Every in-use Allocation Bitmap entry before the 0x00 end marker.
///
/// # Errors
///
/// [`FormatError`] when `bytes` is not a whole number of 32-byte entries.
pub fn parse_allocation_bitmaps(bytes: &[u8]) -> Result<Vec<ExfatBitmapEntry>, FormatError> {
    check_whole(bytes)?;

    let mut entries: Vec<ExfatBitmapEntry> = Vec::new();

    for chunk in bytes.as_chunks::<EXFAT_ENTRY_BYTES>().0 {
        let entry_type: u8 = read_u8(chunk, 0, FORMAT)?;
        let is_end = entry_type == 0x00;
        let is_bitmap = entry_type == ENTRY_ALLOCATION_BITMAP;

        if is_end {
            break;
        } // End of if is_end.

        if is_bitmap {
            let flags: u8 = read_u8(chunk, 1, FORMAT)?;

            entries.push(ExfatBitmapEntry {
                second_fat: flags & 0x01 != 0,
                first_cluster: read_u32(chunk, 20, FORMAT)?,
                data_length: read_u64(chunk, 24, FORMAT)?,
            });
        } // End of if is_bitmap.
    } // End of for chunk.

    Ok(entries)
} // End of fn parse_allocation_bitmaps.

/// The `SetChecksum` of an entry set's bytes (6.3.3): every byte except bytes 2 and 3 of the
/// first entry, which hold the checksum itself.
#[must_use]
pub fn set_checksum(set_bytes: &[u8]) -> u16 {
    set_bytes
        .iter()
        .enumerate()
        .filter(|(index, _)| *index != 2 && *index != 3)
        .fold(0_u16, |sum, (_, byte)| {
            sum.rotate_right(1).wrapping_add(u16::from(*byte))
        })
} // End of fn set_checksum.

/// Fails when `bytes` is not a whole number of entries.
fn check_whole(bytes: &[u8]) -> Result<(), FormatError> {
    let is_whole = bytes.len().is_multiple_of(EXFAT_ENTRY_BYTES);

    if is_whole {
        Ok(())
    } else {
        Err(FormatError::Invalid {
            format: FORMAT,
            field: "directory length",
        })
    } // End of if is_whole.
} // End of fn check_whole.

/// The File entry set at `offset`, or `None` when its entries are missing or inconsistent.
fn parse_set(bytes: &[u8], offset: usize) -> Option<ExfatEntrySet> {
    let file_type: u8 = read_u8(bytes, offset, FORMAT).ok()?;
    let in_use = file_type & IN_USE_BIT != 0;
    let secondary_count: u8 = read_u8(bytes, offset + 1, FORMAT).ok()?;
    let is_count_ok = SECONDARY_COUNT_RANGE.contains(&secondary_count);

    if !is_count_ok {
        return None;
    } // End of if not is_count_ok.

    let stream_offset: usize = offset.checked_add(EXFAT_ENTRY_BYTES)?;
    let stream: StreamFields = parse_stream(bytes, stream_offset, in_use)?;
    let name_entries: usize = usize::from(stream.name_length).div_ceil(NAME_UNITS_PER_ENTRY);
    let fits_count = name_entries < usize::from(secondary_count);

    if !fits_count {
        return None;
    } // End of if not fits_count.

    let name_offset: usize = stream_offset.checked_add(EXFAT_ENTRY_BYTES)?;
    let name: Vec<u16> = parse_name(bytes, name_offset, name_entries, stream.name_length, in_use)?;
    let set_length: usize = (1 + usize::from(secondary_count)) * EXFAT_ENTRY_BYTES;
    let checksum_matches: bool = check_set_checksum(bytes, offset, set_length, in_use);

    Some(ExfatEntrySet {
        offset,
        in_use,
        attributes: read_u16(bytes, offset + 4, FORMAT).ok()?,
        created: read_u32(bytes, offset + 8, FORMAT).ok()?,
        modified: read_u32(bytes, offset + 12, FORMAT).ok()?,
        accessed: read_u32(bytes, offset + 16, FORMAT).ok()?,
        created_increment_10ms: read_u8(bytes, offset + 20, FORMAT).ok()?,
        modified_increment_10ms: read_u8(bytes, offset + 21, FORMAT).ok()?,
        utc_offsets: [
            read_u8(bytes, offset + 22, FORMAT).ok()?,
            read_u8(bytes, offset + 23, FORMAT).ok()?,
            read_u8(bytes, offset + 24, FORMAT).ok()?,
        ],
        name,
        first_cluster: stream.first_cluster,
        data_length: stream.data_length,
        valid_data_length: stream.valid_data_length,
        no_fat_chain: stream.no_fat_chain,
        secondary_count,
        checksum_matches,
    })
} // End of fn parse_set.

/// The Stream Extension fields a set needs.
struct StreamFields {
    /// `NameLength`.
    name_length: u8,
    /// `NoFatChain`.
    no_fat_chain: bool,
    /// `ValidDataLength`.
    valid_data_length: u64,
    /// `FirstCluster`.
    first_cluster: u32,
    /// `DataLength`.
    data_length: u64,
} // End of struct StreamFields.

/// The Stream Extension entry at `offset` when its type and InUse state match.
fn parse_stream(bytes: &[u8], offset: usize, in_use: bool) -> Option<StreamFields> {
    let entry_type: u8 = read_u8(bytes, offset, FORMAT).ok()?;
    let is_stream = has_type(entry_type, ENTRY_STREAM_EXTENSION, in_use);
    let flags: u8 = read_u8(bytes, offset + 1, FORMAT).ok()?;
    let name_length: u8 = read_u8(bytes, offset + 3, FORMAT).ok()?;

    if !is_stream || name_length == 0 {
        return None;
    } // End of if not is_stream.

    Some(StreamFields {
        name_length,
        no_fat_chain: flags & FLAG_NO_FAT_CHAIN != 0,
        valid_data_length: read_u64(bytes, offset + 8, FORMAT).ok()?,
        first_cluster: read_u32(bytes, offset + 20, FORMAT).ok()?,
        data_length: read_u64(bytes, offset + 24, FORMAT).ok()?,
    })
} // End of fn parse_stream.

/// The name held by `count` File Name entries at `offset`, cut to `length` units.
fn parse_name(
    bytes: &[u8],
    offset: usize,
    count: usize,
    length: u8,
    in_use: bool,
) -> Option<Vec<u16>> {
    let mut name: Vec<u16> = Vec::with_capacity(count * NAME_UNITS_PER_ENTRY);

    for index in 0..count {
        let entry_offset: usize = offset.checked_add(index * EXFAT_ENTRY_BYTES)?;
        let entry_type: u8 = read_u8(bytes, entry_offset, FORMAT).ok()?;
        let is_name = has_type(entry_type, ENTRY_FILE_NAME, in_use);

        if !is_name {
            return None;
        } // End of if not is_name.

        for unit_index in 0..NAME_UNITS_PER_ENTRY {
            let unit: u16 = read_u16(bytes, entry_offset + 2 + unit_index * 2, FORMAT).ok()?;

            name.push(unit);
        } // End of for unit_index.
    } // End of for index.

    name.truncate(usize::from(length));
    Some(name)
} // End of fn parse_name.

/// True when `entry_type` is `wanted` with the InUse bit equal to `in_use`.
fn has_type(entry_type: u8, wanted: u8, in_use: bool) -> bool {
    let is_kind = entry_type & !IN_USE_BIT == wanted & !IN_USE_BIT;
    let entry_in_use = entry_type & IN_USE_BIT != 0;

    is_kind && entry_in_use == in_use
} // End of fn has_type.

/// True when the stored checksum matches the set's bytes as they are, or (for a deleted set)
/// with the InUse bits restored; false when the set runs past `bytes`.
fn check_set_checksum(bytes: &[u8], offset: usize, set_length: usize, in_use: bool) -> bool {
    let Some(set_bytes) = offset
        .checked_add(set_length)
        .and_then(|end| bytes.get(offset..end))
    else {
        return false;
    }; // End of let-else set_bytes.
    let Ok(stored) = read_u16(set_bytes, 2, FORMAT) else {
        return false;
    }; // End of let-else stored.
    let matches_as_is = set_checksum(set_bytes) == stored;

    matches_as_is || (!in_use && set_checksum(&with_in_use_restored(set_bytes)) == stored)
} // End of fn check_set_checksum.

/// A copy of `set_bytes` with the InUse bit set on every entry type.
fn with_in_use_restored(set_bytes: &[u8]) -> Vec<u8> {
    let mut restored: Vec<u8> = set_bytes.to_vec();

    for entry in restored.as_chunks_mut::<EXFAT_ENTRY_BYTES>().0 {
        entry[0] |= IN_USE_BIT;
    } // End of for entry.

    restored
} // End of fn with_in_use_restored.

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn entry_set(name: &str, first_cluster: u32, length: u64, no_fat_chain: bool) -> Vec<u8> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let name_entries = units.len().div_ceil(15);
        let mut bytes = vec![0_u8; (2 + name_entries) * 32];
        bytes[0] = ENTRY_FILE;
        bytes[1] = (1 + name_entries) as u8;
        bytes[4] = 0x20;
        bytes[8..12].copy_from_slice(&0x5862_6C8F_u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&0x5862_6C8F_u32.to_le_bytes());
        bytes[16..20].copy_from_slice(&0x5862_6C8F_u32.to_le_bytes());
        bytes[32] = ENTRY_STREAM_EXTENSION;
        bytes[33] = 0x01 | if no_fat_chain { FLAG_NO_FAT_CHAIN } else { 0 };
        bytes[35] = units.len() as u8;
        bytes[40..48].copy_from_slice(&length.to_le_bytes());
        bytes[52..56].copy_from_slice(&first_cluster.to_le_bytes());
        bytes[56..64].copy_from_slice(&length.to_le_bytes());
        for (index, unit) in units.iter().enumerate() {
            let entry = 2 + index / 15;
            let at = entry * 32 + 2 + (index % 15) * 2;
            bytes[entry * 32] = ENTRY_FILE_NAME;
            bytes[at..at + 2].copy_from_slice(&unit.to_le_bytes());
        }
        let checksum = set_checksum(&bytes);
        bytes[2..4].copy_from_slice(&checksum.to_le_bytes());
        bytes
    }

    fn deleted(mut bytes: Vec<u8>) -> Vec<u8> {
        for entry in bytes.as_chunks_mut::<32>().0 {
            entry[0] &= !IN_USE_BIT;
        }
        bytes
    }

    /// The directory of the seed corpus: a bitmap entry, a live file, a deleted file with a
    /// two-entry name, then the end marker.
    fn sample_directory() -> Vec<u8> {
        let mut bytes = vec![0_u8; 32];
        bytes[0] = ENTRY_ALLOCATION_BITMAP;
        bytes[20..24].copy_from_slice(&2_u32.to_le_bytes());
        bytes[24..32].copy_from_slice(&512_u64.to_le_bytes());
        bytes.extend(entry_set("live.txt", 10, 100, true));
        bytes.extend(deleted(entry_set(
            "A deleted photo é.jpg",
            20,
            70_000,
            true,
        )));
        bytes.extend_from_slice(&[0; 32]);
        bytes
    }

    #[test]
    fn set_checksum_matches_the_known_vector() {
        // Value from an independent Python implementation of specification 6.3.3:
        // for each byte except 2 and 3, sum = ((sum & 1) << 15) + (sum >> 1) + byte.
        let bytes = entry_set("a.txt", 5, 3, true);

        assert_eq!(set_checksum(&bytes), 0x3532);
        assert_eq!(u16::from_le_bytes([bytes[2], bytes[3]]), 0x3532);
    }

    #[test]
    fn parses_live_and_deleted_sets() {
        let sets = parse_directory(&sample_directory()).unwrap();

        assert_eq!(sets.len(), 2);
        assert!(sets[0].in_use);
        assert!(sets[0].checksum_matches);
        assert_eq!(sets[0].name, "live.txt".encode_utf16().collect::<Vec<_>>());
        assert!(!sets[1].in_use);
        assert!(sets[1].checksum_matches, "matches with InUse restored");
        assert_eq!(
            sets[1].name,
            "A deleted photo é.jpg".encode_utf16().collect::<Vec<_>>()
        );
        assert_eq!(sets[1].first_cluster, 20);
        assert_eq!(sets[1].data_length, 70_000);
        assert!(sets[1].no_fat_chain);
        assert_eq!(sets[1].entry_count(), 4);
        assert_eq!(
            parse_allocation_bitmaps(&sample_directory()).unwrap(),
            vec![ExfatBitmapEntry {
                second_fat: false,
                first_cluster: 2,
                data_length: 512
            }]
        );
    }

    #[test]
    fn a_damaged_set_reports_a_checksum_mismatch() {
        let mut bytes = deleted(entry_set("x.bin", 7, 9, false));
        bytes[56] ^= 0x01;

        let sets = parse_directory(&bytes).unwrap();

        assert!(!sets[0].checksum_matches);
        assert!(!sets[0].no_fat_chain);
    }

    #[test]
    fn a_set_with_a_reused_secondary_is_skipped() {
        let mut bytes = deleted(entry_set("reused.txt", 7, 9, true));
        bytes[32] = ENTRY_STREAM_EXTENSION;

        assert_eq!(parse_directory(&bytes).unwrap(), Vec::new());
    }

    #[test]
    fn rejects_partial_entries_and_stops_at_the_end_marker() {
        assert!(parse_directory(&[0x85; 40]).is_err());
        let mut bytes = vec![0_u8; 32];
        bytes.extend(entry_set("after.txt", 3, 1, true));

        assert_eq!(parse_directory(&bytes).unwrap(), Vec::new());
    }

    #[test]
    fn seed_corpus_replays_and_the_sample_seed_matches() {
        let directory = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fuzz/corpus/exfat_entry_set"
        );
        let mut sample_seen = false;

        for entry in std::fs::read_dir(directory).unwrap() {
            let bytes = std::fs::read(entry.unwrap().path()).unwrap();
            let parsed = parse_directory(&bytes);

            sample_seen |= bytes == sample_directory() && parsed.is_ok_and(|s| s.len() == 2);
        }
        assert!(sample_seen, "the sample seed is committed and parses");
    }

    proptest! {
        #[test]
        fn never_panics_on_arbitrary_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
            let _ignored = parse_directory(&bytes);
            let _bitmaps = parse_allocation_bitmaps(&bytes);
        }

        #[test]
        fn entry_like_input_never_panics(types in proptest::collection::vec(prop_oneof![Just(0x85_u8), Just(0x05), Just(0xC0), Just(0x40), Just(0xC1), Just(0x41), any::<u8>()], 1..40), fill in any::<u8>()) {
            let mut bytes = Vec::new();
            for entry_type in types {
                let mut entry = [fill; 32];
                entry[0] = entry_type;
                bytes.extend_from_slice(&entry);
            }
            let _ignored = parse_directory(&bytes);
        }
    }
}
