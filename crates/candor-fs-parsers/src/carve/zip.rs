//! ZIP and OOXML (APPNOTE 4.3): a local file header first (its compression method one APPNOTE
//! 4.4.5 lists, so a stray PK 03 04 breaks at once instead of costing a search for the end
//! record through the rest of the data), then an end-of-central-directory
//! record whose central directory ends right where the record starts; every central entry
//! points at a local header that repeats its fields, and each member's data lies before the
//! central directory.
//!
//! The CRC-32 of a **stored** member (method 0) is checked against its data. **Deflated and
//! other compressed members are checked for structure only** (header agreement and data
//! bounds), because checking their CRC needs decompression; so are encrypted members, whose
//! CRC covers the plain text. A member with a data descriptor (flag bit 3) skips the
//! local/central comparison of CRC and sizes, which its local header leaves zero. ZIP64 and
//! multi-disk archives are not recognised (their end record fails the consistency check).
//! Fields no check covers: a central entry's "version made by", its internal and external
//! attributes, and comment and extra-field contents.

use crate::carve::{
    Step, StructureCheck, add, capped, conclude, find, take, to_usize, u16_le, u32_le,
};

/// The local file header signature (PK 03 04).
const LOCAL_SIGNATURE: u32 = 0x0403_4B50;
/// The central directory entry signature (PK 01 02).
const CENTRAL_SIGNATURE: u32 = 0x0201_4B50;
/// The end-of-central-directory signature bytes (PK 05 06).
const END_SIGNATURE: [u8; 4] = [b'P', b'K', 0x05, 0x06];
/// The fixed size of the end-of-central-directory record.
const END_RECORD_BYTES: usize = 22;
/// The fixed size of a central directory entry.
const CENTRAL_ENTRY_BYTES: usize = 46;
/// The fixed size of a local file header.
const LOCAL_HEADER_BYTES: usize = 30;
/// General-purpose flag: the member is encrypted.
const FLAG_ENCRYPTED: u16 = 0x0001;
/// General-purpose flag: CRC and sizes follow the data in a data descriptor.
const FLAG_DATA_DESCRIPTOR: u16 = 0x0008;
/// Compression method: stored.
const METHOD_STORED: u16 = 0;
/// The compression method field's offset in a local file header.
const LOCAL_METHOD_OFFSET: usize = 8;

/// The end-of-central-directory fields.
struct EndRecord {
    /// Where the record starts.
    at: usize,
    /// This disk's number.
    disk: u16,
    /// The disk where the central directory starts.
    directory_disk: u16,
    /// Entries on this disk.
    disk_entries: u16,
    /// Entries in total.
    total_entries: u16,
    /// The central directory's size.
    directory_size: usize,
    /// The central directory's offset.
    directory_offset: usize,
    /// The archive comment's length.
    comment_length: usize,
} // End of struct EndRecord.

/// The fields a central entry and its local header both carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SharedFields {
    /// Version needed to extract.
    version: u16,
    /// General-purpose flags.
    flags: u16,
    /// Compression method.
    method: u16,
    /// Modification time.
    time: u16,
    /// Modification date.
    date: u16,
    /// CRC-32 of the uncompressed data.
    crc: u32,
    /// Compressed size.
    compressed_size: usize,
    /// Uncompressed size.
    size: usize,
    /// File name length.
    name_length: usize,
} // End of struct SharedFields.

/// True when `header` starts with a local file header signature.
#[must_use]
pub(crate) fn starts(header: &[u8]) -> bool {
    header.starts_with(&LOCAL_SIGNATURE.to_le_bytes())
} // End of fn starts.

/// Checks `bytes` against the format's structure; `Valid { length }` ends after the
/// end-of-central-directory record and its comment.
#[must_use]
pub fn validate(bytes: &[u8]) -> StructureCheck {
    let data: &[u8] = capped(bytes);

    conclude(walk(data), data)
} // End of fn validate.

/// Finds the archive's end record and checks the archive it describes.
fn walk(data: &[u8]) -> Step<usize> {
    let first: u32 = u32_le(data, 0)?;
    let is_local = first == LOCAL_SIGNATURE;

    if !is_local {
        return Err(0);
    } // End of if not is_local.

    let method: u16 = u16_le(data, LOCAL_METHOD_OFFSET)?;

    if !is_known_method(method) {
        return Err(LOCAL_METHOD_OFFSET);
    } // End of if not is_known_method.

    let mut search_from: usize = 0;

    loop {
        let end_at: usize = find(data, &END_SIGNATURE, search_from).ok_or(data.len())?;
        let record: EndRecord = read_end_record(data, end_at)?;

        if is_consistent(&record) {
            return check_archive(data, &record);
        } // End of if is_consistent.

        search_from = add(end_at, 1)?;
    } // End of loop end records.
} // End of fn walk.

/// True when `method` is a compression method APPNOTE 4.4.5 lists (0 to 20, 93 to 99); any
/// other value marks a signature that is not the start of an archive.
fn is_known_method(method: u16) -> bool {
    let is_classic = method <= 20;
    let is_modern = (93..=99).contains(&method);

    is_classic || is_modern
} // End of fn is_known_method.

/// Reads the end-of-central-directory record at `at`.
fn read_end_record(data: &[u8], at: usize) -> Step<EndRecord> {
    take(data, at, END_RECORD_BYTES)?;

    Ok(EndRecord {
        at,
        disk: u16_le(data, add(at, 4)?)?,
        directory_disk: u16_le(data, add(at, 6)?)?,
        disk_entries: u16_le(data, add(at, 8)?)?,
        total_entries: u16_le(data, add(at, 10)?)?,
        directory_size: read_u32_size(data, add(at, 12)?)?,
        directory_offset: read_u32_size(data, add(at, 16)?)?,
        comment_length: usize::from(u16_le(data, add(at, 20)?)?),
    })
} // End of fn read_end_record.

/// True when the record's central directory ends exactly where the record starts (the record
/// belongs to the archive that starts at offset 0).
fn is_consistent(record: &EndRecord) -> bool {
    record
        .directory_offset
        .checked_add(record.directory_size)
        .is_some_and(|directory_end| directory_end == record.at)
} // End of fn is_consistent.

/// Checks the disk fields, every central entry and the comment; returns the archive's end.
fn check_archive(data: &[u8], record: &EndRecord) -> Step<usize> {
    let is_single_disk = record.disk == 0 && record.directory_disk == 0;
    let is_count_agreed = record.disk_entries == record.total_entries;

    if !is_single_disk || !is_count_agreed {
        return Err(record.at);
    } // End of if not is_single_disk.

    let mut position: usize = record.directory_offset;

    for _ in 0..record.total_entries {
        position = check_member(data, position, record)?;
    } // End of for entries.

    let is_tiled = position == record.at;

    if !is_tiled {
        return Err(position);
    } // End of if not is_tiled.

    let comment_at: usize = add(record.at, END_RECORD_BYTES)?;

    take(data, comment_at, record.comment_length)?;
    add(comment_at, record.comment_length)
} // End of fn check_archive.

/// Checks the central entry at `entry_at` and its member; returns the next entry's position.
fn check_member(data: &[u8], entry_at: usize, record: &EndRecord) -> Step<usize> {
    let signature: u32 = u32_le(data, entry_at)?;
    let is_central = signature == CENTRAL_SIGNATURE;

    if !is_central {
        return Err(entry_at);
    } // End of if not is_central.

    let central: SharedFields = read_central_fields(data, entry_at)?;
    let extra_length: usize = usize::from(u16_le(data, add(entry_at, 30)?)?);
    let comment_length: usize = usize::from(u16_le(data, add(entry_at, 32)?)?);
    let disk_start: u16 = u16_le(data, add(entry_at, 34)?)?;
    let local_at: usize = read_u32_size(data, add(entry_at, 42)?)?;
    let name_at: usize = add(entry_at, CENTRAL_ENTRY_BYTES)?;
    let name: &[u8] = take(data, name_at, central.name_length)?;
    let entry_end: usize = add(
        add(add(name_at, central.name_length)?, extra_length)?,
        comment_length,
    )?;
    let is_inside = entry_end <= record.at;

    if disk_start != 0 || !is_inside {
        return Err(entry_at);
    } // End of if disk_start.

    check_local(data, local_at, &central, name, record.directory_offset)?;
    Ok(entry_end)
} // End of fn check_member.

/// Checks the local header at `local_at` against `central` and the member's data.
fn check_local(
    data: &[u8],
    local_at: usize,
    central: &SharedFields,
    central_name: &[u8],
    directory_offset: usize,
) -> Step<()> {
    let signature: u32 = u32_le(data, local_at)?;
    let is_local = signature == LOCAL_SIGNATURE && local_at < directory_offset;

    if !is_local {
        return Err(local_at);
    } // End of if not is_local.

    let local: SharedFields = read_local_fields(data, local_at)?;
    let extra_length: usize = usize::from(u16_le(data, add(local_at, 28)?)?);
    let name_at: usize = add(local_at, LOCAL_HEADER_BYTES)?;
    let name: &[u8] = take(data, name_at, local.name_length)?;
    let data_at: usize = add(add(name_at, local.name_length)?, extra_length)?;
    let is_agreed = fields_agree(&local, central) && name == central_name;

    if !is_agreed {
        return Err(local_at);
    } // End of if not is_agreed.

    check_data(data, data_at, central, directory_offset)
} // End of fn check_local.

/// True when a local header repeats its central entry's fields (CRC and sizes only when no data
/// descriptor carries them).
fn fields_agree(local: &SharedFields, central: &SharedFields) -> bool {
    let has_descriptor = central.flags & FLAG_DATA_DESCRIPTOR != 0;
    let is_header_agreed = local.version == central.version
        && local.flags == central.flags
        && local.method == central.method
        && local.time == central.time
        && local.date == central.date
        && local.name_length == central.name_length;
    let is_size_agreed = has_descriptor
        || (local.crc == central.crc
            && local.compressed_size == central.compressed_size
            && local.size == central.size);

    is_header_agreed && is_size_agreed
} // End of fn fields_agree.

/// Checks that the member's data lies before the central directory and, for a stored member
/// that is not encrypted, that its CRC-32 matches.
fn check_data(
    data: &[u8],
    data_at: usize,
    central: &SharedFields,
    directory_offset: usize,
) -> Step<()> {
    let data_end: usize = add(data_at, central.compressed_size)?;
    let is_before_directory = data_end <= directory_offset;

    if !is_before_directory {
        return Err(data_at);
    } // End of if not is_before_directory.

    let content: &[u8] = take(data, data_at, central.compressed_size)?;
    let is_stored = central.method == METHOD_STORED;
    let is_encrypted = central.flags & FLAG_ENCRYPTED != 0;
    let is_crc_checkable = is_stored && !is_encrypted;

    if is_crc_checkable {
        let is_size_agreed = central.compressed_size == central.size;
        let is_crc_match = crc32fast::hash(content) == central.crc;

        if !is_size_agreed || !is_crc_match {
            return Err(data_at);
        } // End of if not is_size_agreed.
    } // End of if is_crc_checkable.

    Ok(())
} // End of fn check_data.

/// The shared fields of the central entry at `at`.
fn read_central_fields(data: &[u8], at: usize) -> Step<SharedFields> {
    Ok(SharedFields {
        version: u16_le(data, add(at, 6)?)?,
        flags: u16_le(data, add(at, 8)?)?,
        method: u16_le(data, add(at, 10)?)?,
        time: u16_le(data, add(at, 12)?)?,
        date: u16_le(data, add(at, 14)?)?,
        crc: u32_le(data, add(at, 16)?)?,
        compressed_size: read_u32_size(data, add(at, 20)?)?,
        size: read_u32_size(data, add(at, 24)?)?,
        name_length: usize::from(u16_le(data, add(at, 28)?)?),
    })
} // End of fn read_central_fields.

/// The shared fields of the local header at `at`.
fn read_local_fields(data: &[u8], at: usize) -> Step<SharedFields> {
    Ok(SharedFields {
        version: u16_le(data, add(at, 4)?)?,
        flags: u16_le(data, add(at, 6)?)?,
        method: u16_le(data, add(at, 8)?)?,
        time: u16_le(data, add(at, 10)?)?,
        date: u16_le(data, add(at, 12)?)?,
        crc: u32_le(data, add(at, 14)?)?,
        compressed_size: read_u32_size(data, add(at, 18)?)?,
        size: read_u32_size(data, add(at, 22)?)?,
        name_length: usize::from(u16_le(data, add(at, 26)?)?),
    })
} // End of fn read_local_fields.

/// The little-endian `u32` size or offset at `at` as `usize`.
fn read_u32_size(data: &[u8], at: usize) -> Step<usize> {
    let value: u32 = u32_le(data, at)?;

    to_usize(u64::from(value), at)
} // End of fn read_u32_size.
