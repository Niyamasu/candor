//! The ATA S.M.A.R.T. attribute table (`SMART READ DATA`, 512 bytes) and threshold table
//! (`SMART READ THRESHOLDS`, 512 bytes).
//!
//! Layout (de-facto standard, not in the ATA spec): bytes 0-1 revision, then 30 entries of 12
//! bytes from offset 2. Attribute entry: id, flags (2), current, worst, raw (6), reserved.
//! Threshold entry: id, threshold, reserved (10). An id of 0 marks an unused entry.
//!
//! Thresholds are joined by attribute id through a 256-slot table, so the join is linear; when
//! the threshold table lists an id twice, the first entry wins.

use crate::format_error::{FormatError, field, read_u8, read_u16, require_len};

/// The sector length of both tables.
pub const SMART_SECTOR_LEN: usize = 512;

/// The number of entries in a table.
pub const SMART_ENTRY_COUNT: usize = 30;

/// The offset of the first entry.
const ENTRIES_OFFSET: usize = 2;

/// The length of one entry.
const ENTRY_LEN: usize = 12;

/// The format name for the attribute table.
const DATA_FORMAT: &str = "ata smart";

/// The format name for the threshold table.
const THRESHOLD_FORMAT: &str = "ata smart thresholds";

/// One attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmartAttribute {
    /// The attribute id (1 to 255).
    pub id: u8,
    /// The flags word.
    pub flags: u16,
    /// The normalized current value.
    pub current: u8,
    /// The worst normalized value seen.
    pub worst: u8,
    /// The 48-bit raw value, little-endian.
    pub raw: u64,
    /// The threshold from the threshold table, when given and listed.
    pub threshold: Option<u8>,
} // End of struct SmartAttribute.

/// Thresholds indexed by attribute id.
type ThresholdTable = [Option<u8>; 256];

/// Parses the attribute table, joining thresholds by id when the threshold table is given.
/// Unused entries (id 0) are skipped; bytes beyond [`SMART_SECTOR_LEN`] are ignored.
///
/// # Errors
///
/// [`FormatError::Truncated`] when a table is shorter than [`SMART_SECTOR_LEN`].
pub fn parse_attributes(
    data: &[u8],
    thresholds: Option<&[u8]>,
) -> Result<Vec<SmartAttribute>, FormatError> {
    require_len(data, SMART_SECTOR_LEN, DATA_FORMAT)?;

    let table: ThresholdTable = match thresholds {
        Some(sector) => threshold_table(sector)?,
        None => [None; 256],
    }; // End of match thresholds.
    let mut attributes: Vec<SmartAttribute> = Vec::with_capacity(SMART_ENTRY_COUNT);

    for entry in entries(data) {
        let attribute: Option<SmartAttribute> = parse_entry(entry, &table)?;

        attributes.extend(attribute);
    } // End of for entries.

    Ok(attributes)
} // End of fn parse_attributes.

/// The 30 12-byte entries after the revision word (fewer only if the sector is short).
fn entries(sector: &[u8]) -> impl Iterator<Item = &[u8]> {
    let end: usize = ENTRIES_OFFSET + SMART_ENTRY_COUNT * ENTRY_LEN;
    let region: &[u8] = sector.get(ENTRIES_OFFSET..end).unwrap_or_default();

    let (whole_entries, _remainder) = region.as_chunks::<ENTRY_LEN>();

    whole_entries.iter().map(<[u8; ENTRY_LEN]>::as_slice)
} // End of fn entries.

/// Builds the id-to-threshold table from a threshold sector.
fn threshold_table(sector: &[u8]) -> Result<ThresholdTable, FormatError> {
    require_len(sector, SMART_SECTOR_LEN, THRESHOLD_FORMAT)?;

    let mut table: ThresholdTable = [None; 256];

    for entry in entries(sector) {
        let id: u8 = read_u8(entry, 0, THRESHOLD_FORMAT)?;
        let threshold: u8 = read_u8(entry, 1, THRESHOLD_FORMAT)?;
        let is_used_id = id != 0;
        // A u8 id always indexes the 256-slot table; `get_mut` keeps the access checked.
        let Some(slot) = table.get_mut(usize::from(id)) else {
            continue;
        }; // End of let-else slot.
        let is_first = slot.is_none();

        if is_used_id && is_first {
            *slot = Some(threshold);
        } // End of if is_used_id.
    } // End of for entries.

    Ok(table)
} // End of fn threshold_table.

/// Decodes one attribute entry; `None` for an unused entry (id 0).
fn parse_entry(
    entry: &[u8],
    table: &ThresholdTable,
) -> Result<Option<SmartAttribute>, FormatError> {
    let id: u8 = read_u8(entry, 0, DATA_FORMAT)?;
    let is_unused = id == 0;

    if is_unused {
        return Ok(None);
    } // End of if is_unused.

    let raw_bytes: [u8; 6] = field::<6>(entry, 5, DATA_FORMAT)?;
    let threshold: Option<u8> = table.get(usize::from(id)).copied().flatten();
    let attribute = SmartAttribute {
        id,
        flags: read_u16(entry, 1, DATA_FORMAT)?,
        current: read_u8(entry, 3, DATA_FORMAT)?,
        worst: read_u8(entry, 4, DATA_FORMAT)?,
        raw: raw_48(raw_bytes),
        threshold,
    };

    Ok(Some(attribute))
} // End of fn parse_entry.

/// Widens a 6-byte little-endian raw value to `u64`.
fn raw_48(bytes: [u8; 6]) -> u64 {
    let [b0, b1, b2, b3, b4, b5] = bytes;

    u64::from_le_bytes([b0, b1, b2, b3, b4, b5, 0, 0])
} // End of fn raw_48.

#[cfg(test)]
mod tests {
    use super::*;

    fn put_entry(sector: &mut [u8], index: usize, entry: [u8; 12]) {
        let offset: usize = ENTRIES_OFFSET + index * ENTRY_LEN;

        sector[offset..offset + ENTRY_LEN].copy_from_slice(&entry);
    } // End of fn put_entry.

    fn data_fixture() -> Vec<u8> {
        let mut sector: Vec<u8> = vec![0; SMART_SECTOR_LEN];

        sector[0] = 0x10;
        // Reallocated sectors: flags 0x0033, current 100, worst 99, raw 5.
        put_entry(&mut sector, 0, [5, 0x33, 0, 100, 99, 5, 0, 0, 0, 0, 0, 0]);
        // Entry 1 unused (id 0) stays zero.
        // Power-on hours with a 48-bit raw value.
        put_entry(
            &mut sector,
            2,
            [9, 0x32, 0, 90, 90, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0xEE],
        );
        // Temperature in the last slot, not listed in the thresholds.
        put_entry(
            &mut sector,
            29,
            [194, 0x22, 0, 64, 40, 36, 0, 0, 0, 0, 0, 0],
        );
        sector
    } // End of fn data_fixture.

    fn threshold_fixture() -> Vec<u8> {
        let mut sector: Vec<u8> = vec![0; SMART_SECTOR_LEN];

        put_entry(&mut sector, 0, [9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        put_entry(&mut sector, 1, [5, 36, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        put_entry(&mut sector, 2, [5, 99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        sector
    } // End of fn threshold_fixture.

    #[test]
    fn attributes_are_decoded_and_unused_entries_skipped() {
        let attributes: Vec<SmartAttribute> = parse_attributes(&data_fixture(), None).unwrap();
        let ids: Vec<u8> = attributes.iter().map(|attribute| attribute.id).collect();

        assert_eq!(ids, vec![5, 9, 194]);
        assert_eq!(
            attributes[0],
            SmartAttribute {
                id: 5,
                flags: 0x0033,
                current: 100,
                worst: 99,
                raw: 5,
                threshold: None
            }
        );
        assert_eq!(attributes[1].raw, 0x0605_0403_0201);
        assert!(
            attributes
                .iter()
                .all(|attribute| attribute.threshold.is_none())
        );
    } // End of fn attributes_are_decoded_and_unused_entries_skipped.

    #[test]
    fn thresholds_join_by_id_with_the_first_entry_winning() {
        let thresholds: Vec<u8> = threshold_fixture();
        let attributes: Vec<SmartAttribute> =
            parse_attributes(&data_fixture(), Some(&thresholds)).unwrap();
        let joined: Vec<(u8, Option<u8>)> = attributes
            .iter()
            .map(|attribute| (attribute.id, attribute.threshold))
            .collect();

        assert_eq!(joined, vec![(5, Some(36)), (9, Some(0)), (194, None)]);
    } // End of fn thresholds_join_by_id_with_the_first_entry_winning.

    #[test]
    fn short_tables_are_truncated() {
        let short: Vec<u8> = vec![0; SMART_SECTOR_LEN - 1];
        let data_error = parse_attributes(&short, None).unwrap_err();
        let threshold_error = parse_attributes(&data_fixture(), Some(&short)).unwrap_err();

        assert!(matches!(
            data_error,
            FormatError::Truncated {
                format: DATA_FORMAT,
                ..
            }
        ));
        assert!(matches!(
            threshold_error,
            FormatError::Truncated {
                format: THRESHOLD_FORMAT,
                ..
            }
        ));
    } // End of fn short_tables_are_truncated.
} // End of mod tests.
