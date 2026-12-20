//! Binary frames of the MFT metadata stream (part A.4.5, A10).
//!
//! After an `ElevatedOperation::ScanMft` request the helper answers once in JSON (`Done` with
//! [`MftSessionInfo`] as its output, or `Refused` / `Failed`), then sends
//! [`MftFrame::Batch`] frames of at most [`MAX_MFT_FRAME_BYTES`] bytes and one final
//! [`MftFrame::End`]. Each [`MftEntry`] holds metadata only (record and parent references, one
//! name, flags, sizes, attributes and times); no frame ever carries file content, even when a
//! small file's data sits inside its MFT record. The stream ends when Candor's end of the pipe
//! closes.
//!
//! Wire format (little-endian): a batch is tag `1`, an entry count (`u32`) and the entries; an
//! entry is the record number (`u64`), sequence (`u16`), parent record (`u64`), parent
//! sequence (`u16`), flags (`u8`), logical size, allocated size (`u64` each), attributes
//! (`u32`), created, modified and accessed times (`u64` each), the name length in UTF-16 units
//! (`u16`) and the units. The end frame is tag `2`, records read and records skipped (`u64`).

use crate::elevation::ProtocolError;

/// The largest frame of the stream.
pub const MAX_MFT_FRAME_BYTES: usize = 1024 * 1024;

/// The longest name an entry carries, in UTF-16 units (the NTFS limit).
pub const MAX_MFT_NAME_UNITS: usize = 255;

/// The size of the session info.
pub const MFT_SESSION_INFO_BYTES: usize = 24;

/// The bytes of an entry without its name units.
pub const MFT_ENTRY_FIXED_BYTES: usize = 67;

/// The bytes a batch frame needs before its entries (tag and count).
const BATCH_HEADER_BYTES: usize = 5;

/// The size of the end frame.
const END_FRAME_BYTES: usize = 17;

/// Frame tag: a batch of entries.
const TAG_BATCH: u8 = 1;
/// Frame tag: the end of the stream.
const TAG_END: u8 = 2;

/// The volume the helper opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MftSessionInfo {
    /// The NTFS volume serial number (the volume half of every file key).
    pub volume_serial: u64,
    /// Bytes per cluster.
    pub cluster_bytes: u32,
    /// Bytes per FILE record.
    pub record_bytes: u32,
    /// FILE records in `$MFT` (an upper bound on the entries that follow).
    pub record_count: u64,
} // End of struct MftSessionInfo.

/// An NTFS file reference: record number and sequence number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct MftReference {
    /// The FILE record number.
    pub record: u64,
    /// The record's sequence number (bumped each time the record is reused).
    pub sequence: u16,
} // End of struct MftReference.

/// The flag bits of an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct MftEntryFlags(u8);

impl MftEntryFlags {
    /// The record is a directory.
    pub const DIRECTORY: u8 = 0b0000_0001;
    /// The entry comes from an extension record: its sizes add to the base record named by
    /// `record`, and its times and attributes are not used.
    pub const EXTENSION: u8 = 0b0000_0010;
    /// Every bit a valid entry may set.
    const KNOWN: u8 = Self::DIRECTORY | Self::EXTENSION;

    /// Flags from bits; `None` when an unknown bit is set.
    #[must_use]
    pub fn from_bits(bits: u8) -> Option<Self> {
        let has_unknown_bits = bits & !Self::KNOWN != 0;

        if has_unknown_bits {
            None
        } else {
            Some(Self(bits))
        }
    } // End of fn from_bits.

    /// The raw bits.
    #[must_use]
    pub fn bits(self) -> u8 {
        self.0
    } // End of fn bits.

    /// True when every bit of `flag` is set.
    #[must_use]
    pub fn contains(self, flag: u8) -> bool {
        self.0 & flag == flag
    } // End of fn contains.
} // End of impl MftEntryFlags.

/// The metadata of one name of one file (or the sizes of one extension record).
///
/// A file with several hard-link names gives one entry per name, each with the same `record`.
/// An entry with an empty name only carries sizes (a record whose names are elsewhere, or an
/// extension record's data).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct MftEntry {
    /// The base record this entry belongs to.
    pub record: MftReference,
    /// The folder holding this name.
    pub parent: MftReference,
    /// The name, UTF-16 units (at most [`MAX_MFT_NAME_UNITS`]); empty for a sizes-only entry.
    pub name: Vec<u16>,
    /// Directory and extension flags.
    pub flags: MftEntryFlags,
    /// The unnamed data stream's length in bytes.
    pub logical_size: u64,
    /// The clusters the unnamed data stream holds, in bytes (0 for data inside the record).
    pub allocated_size: u64,
    /// `$STANDARD_INFORMATION` file attributes.
    pub attributes: u32,
    /// Creation time (`FILETIME`, 0 = unknown).
    pub created: u64,
    /// Last-write time (`FILETIME`, 0 = unknown).
    pub modified: u64,
    /// Last-access time (`FILETIME`, 0 = unknown).
    pub accessed: u64,
} // End of struct MftEntry.

impl MftEntry {
    /// The bytes this entry takes in a batch frame.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        let name_bytes: usize = self.name.len().saturating_mul(2);

        MFT_ENTRY_FIXED_BYTES.saturating_add(name_bytes)
    } // End of fn encoded_len.
} // End of impl MftEntry.

/// What the helper read, sent once at the end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct MftSummary {
    /// FILE records read.
    pub records_read: u64,
    /// Records skipped because they could not be read or parsed.
    pub records_skipped: u64,
} // End of struct MftSummary.

/// One frame of the stream.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum MftFrame {
    /// Entries in record order.
    Batch(Vec<MftEntry>),
    /// The stream is complete.
    End(MftSummary),
} // End of enum MftFrame.

/// Groups entries into batch frames that stay under [`MAX_MFT_FRAME_BYTES`].
#[derive(Debug, Default)]
pub struct MftBatcher {
    /// The entries of the batch being filled.
    entries: Vec<MftEntry>,
    /// Their encoded size, header included.
    bytes: usize,
} // End of struct MftBatcher.

impl MftBatcher {
    /// An empty batcher.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    } // End of fn new.

    /// Adds `entry`; returns the full batch to send first when `entry` would not fit.
    ///
    /// # Errors
    ///
    /// [`ProtocolError::Invalid`] when the name is longer than [`MAX_MFT_NAME_UNITS`].
    pub fn push(&mut self, entry: MftEntry) -> Result<Option<MftFrame>, ProtocolError> {
        check_name(&entry.name)?;

        let entry_bytes: usize = entry.encoded_len();
        let filled_bytes: usize = self.bytes.max(BATCH_HEADER_BYTES);
        let would_overflow = filled_bytes.saturating_add(entry_bytes) > MAX_MFT_FRAME_BYTES;
        let full: Option<MftFrame> = if would_overflow { self.take() } else { None };

        self.bytes = self
            .bytes
            .max(BATCH_HEADER_BYTES)
            .saturating_add(entry_bytes);
        self.entries.push(entry);
        Ok(full)
    } // End of fn push.

    /// The batch being filled, when it holds any entry; the batcher is empty afterwards.
    pub fn take(&mut self) -> Option<MftFrame> {
        let is_empty = self.entries.is_empty();

        if is_empty {
            return None;
        } // End of if is_empty.

        let entries: Vec<MftEntry> = std::mem::take(&mut self.entries);

        self.bytes = 0;
        Some(MftFrame::Batch(entries))
    } // End of fn take.
} // End of impl MftBatcher.

/// Encodes a frame.
///
/// # Errors
///
/// [`ProtocolError::Invalid`] for a name past [`MAX_MFT_NAME_UNITS`] or a batch of more than
/// `u32::MAX` entries; [`ProtocolError::Oversized`] past [`MAX_MFT_FRAME_BYTES`].
pub fn encode_mft_frame(frame: &MftFrame) -> Result<Vec<u8>, ProtocolError> {
    let bytes: Vec<u8> = match frame {
        MftFrame::Batch(entries) => encode_batch(entries)?,
        MftFrame::End(summary) => encode_end(summary),
    }; // End of match frame.
    let is_oversized = bytes.len() > MAX_MFT_FRAME_BYTES;

    if is_oversized {
        return Err(ProtocolError::Oversized {
            size: bytes.len(),
            limit: MAX_MFT_FRAME_BYTES,
        });
    } // End of if is_oversized.

    Ok(bytes)
} // End of fn encode_mft_frame.

/// Decodes a frame.
///
/// # Errors
///
/// [`ProtocolError::Oversized`] past [`MAX_MFT_FRAME_BYTES`]; [`ProtocolError::Invalid`] for an
/// unknown tag or flag, a count that does not match the bytes, a name past
/// [`MAX_MFT_NAME_UNITS`] or trailing bytes.
pub fn decode_mft_frame(bytes: &[u8]) -> Result<MftFrame, ProtocolError> {
    let is_oversized = bytes.len() > MAX_MFT_FRAME_BYTES;

    if is_oversized {
        return Err(ProtocolError::Oversized {
            size: bytes.len(),
            limit: MAX_MFT_FRAME_BYTES,
        });
    } // End of if is_oversized.

    let Some((&tag, rest)) = bytes.split_first() else {
        return Err(invalid("empty mft frame"));
    }; // End of let-else tag.

    match tag {
        TAG_BATCH => decode_batch(rest),
        TAG_END => decode_end(rest),
        _ => Err(invalid("unknown mft frame tag")),
    } // End of match tag.
} // End of fn decode_mft_frame.

/// Encodes the session info (the `Done` output of the first response).
#[must_use]
pub fn encode_mft_session_info(info: &MftSessionInfo) -> Vec<u8> {
    let mut bytes: Vec<u8> = Vec::with_capacity(MFT_SESSION_INFO_BYTES);

    bytes.extend_from_slice(&info.volume_serial.to_le_bytes());
    bytes.extend_from_slice(&info.cluster_bytes.to_le_bytes());
    bytes.extend_from_slice(&info.record_bytes.to_le_bytes());
    bytes.extend_from_slice(&info.record_count.to_le_bytes());
    bytes
} // End of fn encode_mft_session_info.

/// Decodes the session info.
///
/// # Errors
///
/// [`ProtocolError::Invalid`] for a wrong size or a cluster or record size of 0.
pub fn decode_mft_session_info(bytes: &[u8]) -> Result<MftSessionInfo, ProtocolError> {
    let is_wrong_size = bytes.len() != MFT_SESSION_INFO_BYTES;

    if is_wrong_size {
        return Err(invalid("mft session info has the wrong size"));
    } // End of if is_wrong_size.

    let mut reader = FieldReader::new(bytes);
    let info = MftSessionInfo {
        volume_serial: reader.u64()?,
        cluster_bytes: reader.u32()?,
        record_bytes: reader.u32()?,
        record_count: reader.u64()?,
    };
    let has_sizes = info.cluster_bytes > 0 && info.record_bytes > 0;

    if has_sizes {
        Ok(info)
    } else {
        Err(invalid("mft session info has a zero size"))
    } // End of if has_sizes.
} // End of fn decode_mft_session_info.

/// Encodes a batch frame.
fn encode_batch(entries: &[MftEntry]) -> Result<Vec<u8>, ProtocolError> {
    let count: u32 =
        u32::try_from(entries.len()).map_err(|_| invalid("too many entries in one batch"))?;
    let capacity: usize = entries
        .iter()
        .map(MftEntry::encoded_len)
        .fold(BATCH_HEADER_BYTES, usize::saturating_add)
        .min(MAX_MFT_FRAME_BYTES.saturating_add(1));
    let mut bytes: Vec<u8> = Vec::with_capacity(capacity);

    bytes.push(TAG_BATCH);
    bytes.extend_from_slice(&count.to_le_bytes());

    for entry in entries {
        encode_entry(entry, &mut bytes)?;
    } // End of for entry.

    Ok(bytes)
} // End of fn encode_batch.

/// Appends one entry.
fn encode_entry(entry: &MftEntry, bytes: &mut Vec<u8>) -> Result<(), ProtocolError> {
    let name_units: u16 = check_name(&entry.name)?;

    bytes.extend_from_slice(&entry.record.record.to_le_bytes());
    bytes.extend_from_slice(&entry.record.sequence.to_le_bytes());
    bytes.extend_from_slice(&entry.parent.record.to_le_bytes());
    bytes.extend_from_slice(&entry.parent.sequence.to_le_bytes());
    bytes.push(entry.flags.bits());
    bytes.extend_from_slice(&entry.logical_size.to_le_bytes());
    bytes.extend_from_slice(&entry.allocated_size.to_le_bytes());
    bytes.extend_from_slice(&entry.attributes.to_le_bytes());
    bytes.extend_from_slice(&entry.created.to_le_bytes());
    bytes.extend_from_slice(&entry.modified.to_le_bytes());
    bytes.extend_from_slice(&entry.accessed.to_le_bytes());
    bytes.extend_from_slice(&name_units.to_le_bytes());

    for unit in &entry.name {
        bytes.extend_from_slice(&unit.to_le_bytes());
    } // End of for unit.

    Ok(())
} // End of fn encode_entry.

/// Encodes the end frame.
fn encode_end(summary: &MftSummary) -> Vec<u8> {
    let mut bytes: Vec<u8> = Vec::with_capacity(END_FRAME_BYTES);

    bytes.push(TAG_END);
    bytes.extend_from_slice(&summary.records_read.to_le_bytes());
    bytes.extend_from_slice(&summary.records_skipped.to_le_bytes());
    bytes
} // End of fn encode_end.

/// Decodes the body of a batch frame.
fn decode_batch(rest: &[u8]) -> Result<MftFrame, ProtocolError> {
    let mut reader = FieldReader::new(rest);
    let count: u32 = reader.u32()?;
    let count_bound: usize = reader.remaining() / MFT_ENTRY_FIXED_BYTES;
    let declared: usize = usize::try_from(count).map_err(|_| invalid("entry count overflows"))?;
    let is_count_possible = declared <= count_bound;

    if !is_count_possible {
        return Err(invalid("mft batch count exceeds its bytes"));
    } // End of if not is_count_possible.

    let mut entries: Vec<MftEntry> = Vec::with_capacity(declared);

    for _ in 0..declared {
        let entry: MftEntry = decode_entry(&mut reader)?;

        entries.push(entry);
    } // End of for each entry.

    reader.finish()?;
    Ok(MftFrame::Batch(entries))
} // End of fn decode_batch.

/// Decodes one entry.
fn decode_entry(reader: &mut FieldReader<'_>) -> Result<MftEntry, ProtocolError> {
    let record = MftReference {
        record: reader.u64()?,
        sequence: reader.u16()?,
    };
    let parent = MftReference {
        record: reader.u64()?,
        sequence: reader.u16()?,
    };
    let flag_bits: u8 = reader.u8()?;
    let flags: MftEntryFlags =
        MftEntryFlags::from_bits(flag_bits).ok_or_else(|| invalid("unknown mft entry flag"))?;
    let logical_size: u64 = reader.u64()?;
    let allocated_size: u64 = reader.u64()?;
    let attributes: u32 = reader.u32()?;
    let created: u64 = reader.u64()?;
    let modified: u64 = reader.u64()?;
    let accessed: u64 = reader.u64()?;
    let name: Vec<u16> = decode_name(reader)?;

    Ok(MftEntry {
        record,
        parent,
        name,
        flags,
        logical_size,
        allocated_size,
        attributes,
        created,
        modified,
        accessed,
    })
} // End of fn decode_entry.

/// Decodes a length-prefixed name.
fn decode_name(reader: &mut FieldReader<'_>) -> Result<Vec<u16>, ProtocolError> {
    let units: usize = usize::from(reader.u16()?);
    let is_too_long = units > MAX_MFT_NAME_UNITS;

    if is_too_long {
        return Err(invalid("mft entry name is too long"));
    } // End of if is_too_long.

    let mut name: Vec<u16> = Vec::with_capacity(units);

    for _ in 0..units {
        let unit: u16 = reader.u16()?;

        name.push(unit);
    } // End of for each unit.

    Ok(name)
} // End of fn decode_name.

/// Decodes the body of the end frame.
fn decode_end(rest: &[u8]) -> Result<MftFrame, ProtocolError> {
    let mut reader = FieldReader::new(rest);
    let summary = MftSummary {
        records_read: reader.u64()?,
        records_skipped: reader.u64()?,
    };

    reader.finish()?;
    Ok(MftFrame::End(summary))
} // End of fn decode_end.

/// The name's length in units, when it fits the limit.
fn check_name(name: &[u16]) -> Result<u16, ProtocolError> {
    let is_too_long = name.len() > MAX_MFT_NAME_UNITS;

    if is_too_long {
        return Err(invalid("mft entry name is too long"));
    } // End of if is_too_long.

    u16::try_from(name.len()).map_err(|_| invalid("mft entry name is too long"))
} // End of fn check_name.

/// Reads little-endian fields in order.
struct FieldReader<'a> {
    /// The bytes not read yet.
    rest: &'a [u8],
} // End of struct FieldReader.

impl<'a> FieldReader<'a> {
    /// A reader over `bytes`.
    fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    } // End of fn new.

    /// The bytes not read yet.
    fn remaining(&self) -> usize {
        self.rest.len()
    } // End of fn remaining.

    /// The next `N` bytes.
    fn take<const N: usize>(&mut self) -> Result<[u8; N], ProtocolError> {
        let Some((head, tail)) = self.rest.split_first_chunk::<N>() else {
            return Err(invalid("mft frame is too short"));
        }; // End of let-else head.

        self.rest = tail;
        Ok(*head)
    } // End of fn take.

    /// The next byte.
    fn u8(&mut self) -> Result<u8, ProtocolError> {
        let [byte] = self.take::<1>()?;

        Ok(byte)
    } // End of fn u8.

    /// The next `u16`.
    fn u16(&mut self) -> Result<u16, ProtocolError> {
        let raw: [u8; 2] = self.take()?;

        Ok(u16::from_le_bytes(raw))
    } // End of fn u16.

    /// The next `u32`.
    fn u32(&mut self) -> Result<u32, ProtocolError> {
        let raw: [u8; 4] = self.take()?;

        Ok(u32::from_le_bytes(raw))
    } // End of fn u32.

    /// The next `u64`.
    fn u64(&mut self) -> Result<u64, ProtocolError> {
        let raw: [u8; 8] = self.take()?;

        Ok(u64::from_le_bytes(raw))
    } // End of fn u64.

    /// Fails when bytes are left over.
    fn finish(&self) -> Result<(), ProtocolError> {
        let is_consumed = self.rest.is_empty();

        if is_consumed {
            Ok(())
        } else {
            Err(invalid("mft frame has trailing bytes"))
        } // End of if is_consumed.
    } // End of fn finish.
} // End of impl FieldReader.

/// An invalid-frame error.
fn invalid(what: &str) -> ProtocolError {
    ProtocolError::Invalid(what.to_owned())
} // End of fn invalid.

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(record: u64, name: &str) -> MftEntry {
        MftEntry {
            record: MftReference {
                record,
                sequence: 3,
            },
            parent: MftReference {
                record: 5,
                sequence: 5,
            },
            name: name.encode_utf16().collect(),
            flags: MftEntryFlags::from_bits(MftEntryFlags::DIRECTORY).unwrap(),
            logical_size: 1234,
            allocated_size: 4096,
            attributes: 0x20,
            created: 1,
            modified: 2,
            accessed: 3,
        }
    }

    #[test]
    fn batch_and_end_round_trip() {
        let frames = [
            MftFrame::Batch(vec![entry(40, "a.txt"), entry(41, ""), entry(42, "ü€")]),
            MftFrame::Batch(Vec::new()),
            MftFrame::End(MftSummary {
                records_read: 9,
                records_skipped: 1,
            }),
        ];

        for frame in frames {
            let bytes = encode_mft_frame(&frame).unwrap();

            assert_eq!(decode_mft_frame(&bytes).unwrap(), frame);
        }
    }

    #[test]
    fn entry_size_matches_the_wire() {
        let one = entry(40, "abc");
        let bytes = encode_mft_frame(&MftFrame::Batch(vec![one.clone()])).unwrap();

        assert_eq!(bytes.len(), BATCH_HEADER_BYTES + one.encoded_len());
        assert_eq!(one.encoded_len(), MFT_ENTRY_FIXED_BYTES + 6);
    }

    #[test]
    fn malformed_frames_are_invalid() {
        let good = encode_mft_frame(&MftFrame::Batch(vec![entry(40, "abc")])).unwrap();
        let mut trailing = good.clone();
        let mut bad_flag = good.clone();
        let mut huge_count = good.clone();

        trailing.push(0);
        bad_flag[5 + 20] = 0x80;
        huge_count[1..5].copy_from_slice(&u32::MAX.to_le_bytes());

        for bytes in [
            &[][..],
            &[9][..],
            &good[..good.len() - 1],
            &trailing[..],
            &bad_flag[..],
            &huge_count[..],
            &[TAG_END, 1, 2][..],
        ] {
            assert!(matches!(
                decode_mft_frame(bytes),
                Err(ProtocolError::Invalid(_))
            ));
        }
    }

    #[test]
    fn long_names_are_refused_both_ways() {
        let long = MftEntry {
            name: vec![0x41; MAX_MFT_NAME_UNITS + 1],
            ..MftEntry::default()
        };
        let mut wire = encode_mft_frame(&MftFrame::Batch(vec![MftEntry::default()])).unwrap();
        let length_at = wire.len() - 2;

        wire[length_at..].copy_from_slice(&256u16.to_le_bytes());

        assert!(encode_mft_frame(&MftFrame::Batch(vec![long.clone()])).is_err());
        assert!(MftBatcher::new().push(long).is_err());
        assert!(decode_mft_frame(&wire).is_err());
    }

    #[test]
    fn oversized_frames_are_refused() {
        let mut bytes = vec![TAG_BATCH; MAX_MFT_FRAME_BYTES + 1];

        bytes[1..5].copy_from_slice(&0u32.to_le_bytes());

        assert!(matches!(
            decode_mft_frame(&bytes),
            Err(ProtocolError::Oversized { .. })
        ));
    }

    #[test]
    fn batcher_keeps_every_frame_under_the_cap() {
        let mut batcher = MftBatcher::new();
        let mut frames: Vec<MftFrame> = Vec::new();
        let total: u64 = 40_000;

        for record in 0..total {
            if let Some(frame) = batcher.push(entry(record, &"n".repeat(100))).unwrap() {
                frames.push(frame);
            }
        }
        frames.extend(batcher.take());

        let mut seen: u64 = 0;

        assert!(frames.len() > 1);
        for frame in &frames {
            let bytes = encode_mft_frame(frame).unwrap();

            assert!(bytes.len() <= MAX_MFT_FRAME_BYTES);
            if let MftFrame::Batch(entries) = decode_mft_frame(&bytes).unwrap() {
                seen += entries.len() as u64;
            }
        }
        assert_eq!(seen, total);
        assert!(batcher.take().is_none());
    }

    #[test]
    fn session_info_round_trips_and_rejects_zero_sizes() {
        let info = MftSessionInfo {
            volume_serial: 0xABCD,
            cluster_bytes: 4096,
            record_bytes: 1024,
            record_count: 70_000,
        };

        assert_eq!(
            decode_mft_session_info(&encode_mft_session_info(&info)).unwrap(),
            info
        );
        assert!(decode_mft_session_info(&[0; MFT_SESSION_INFO_BYTES]).is_err());
        assert!(decode_mft_session_info(&[1; 3]).is_err());
    }
}
