//! NTFS FILE records, parsed through the `mft` crate.
//!
//! [`parse_file_record`] hands a copy of the record to [`mft::MftEntry::from_buffer`], which
//! checks the signature and applies the fixups, then walks the attribute records the crate
//! yields: `$STANDARD_INFORMATION` (0x10), every `$FILE_NAME` (0x30) and the unnamed `$DATA`
//! (0x80). Times are kept as raw FILETIME ticks read from the attribute values, so nothing is
//! rounded. Runlists go through Candor's own [`decode_runlist`].
//!
//! [`encode_file_record`] is the inverse, used by the synthetic test images and the fuzz seeds.

use mft::MftEntry;
use mft::attribute::header::{MftAttributeHeader, NonResidentHeader, ResidentialHeader};
use mft::attribute::x10::StandardInfoAttr;
use mft::attribute::x30::FileNameAttr;
use mft::err::Error as MftError;

use crate::format_error::{FormatError, read_u32, read_u64};
use crate::ntfs::boot::MAX_RECORD_BYTES;
use crate::ntfs::runlist::{DataRun, decode_runlist, encode_runlist};

/// The format name used in errors.
const FORMAT: &str = "ntfs file record";

/// The fixup stride: every 512-byte sector ends with the update sequence number.
const SECTOR_BYTES: usize = 512;

/// The smallest record the parser accepts (one sector).
const MIN_RECORD_BYTES: usize = SECTOR_BYTES;

/// Record header flag "in use".
const FLAG_IN_USE: u16 = 0x0001;

/// Record header flag "directory".
const FLAG_DIRECTORY: u16 = 0x0002;

/// Attribute type `$STANDARD_INFORMATION`.
const TYPE_STANDARD_INFORMATION: u32 = 0x10;

/// Attribute type `$FILE_NAME`.
const TYPE_FILE_NAME: u32 = 0x30;

/// Attribute type `$DATA`.
const TYPE_DATA: u32 = 0x80;

/// The attribute list terminator.
const END_MARKER: u32 = 0xFFFF_FFFF;

/// Attribute data flags: any compression method.
const DATA_FLAG_COMPRESSION_MASK: u16 = 0x00FF;

/// Attribute data flag: EFS encrypted.
const DATA_FLAG_ENCRYPTED: u16 = 0x4000;

/// The name [`encode_file_record`] gives the stream that carries [`NtfsRecord::other_runs`].
const CLAIMS_STREAM_NAME: &str = "claims";

/// A reference to a FILE record: its number and the sequence number it must still have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileReference {
    /// The record number.
    pub record: u64,
    /// The expected sequence number.
    pub sequence: u16,
} // End of struct FileReference.

impl FileReference {
    /// The 64-bit on-disk form: the record number in the low 48 bits, the sequence above.
    #[must_use]
    pub fn to_raw(self) -> u64 {
        let record: u64 = self.record & 0x0000_FFFF_FFFF_FFFF;
        let sequence: u64 = u64::from(self.sequence) << 48;

        record | sequence
    } // End of fn to_raw.
} // End of impl FileReference.

/// The four NTFS times, as FILETIME ticks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NtfsTimes {
    /// Creation.
    pub created: u64,
    /// Last content change.
    pub modified: u64,
    /// Last MFT record change.
    pub mft_changed: u64,
    /// Last access.
    pub accessed: u64,
} // End of struct NtfsTimes.

/// One `$FILE_NAME` attribute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NtfsFileName {
    /// The parent directory.
    pub parent: FileReference,
    /// The name, exact UTF-16.
    pub name: Vec<u16>,
    /// The `$FILE_NAME` namespace byte (0 POSIX, 1 Win32, 2 DOS, 3 Win32 and DOS).
    pub namespace: u8,
    /// The times kept in `$FILE_NAME`.
    pub times: NtfsTimes,
} // End of struct NtfsFileName.

/// The unnamed `$DATA` stream of a record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NtfsData {
    /// No unnamed `$DATA` attribute (a directory, or the attribute is in an extension record).
    Missing,
    /// The bytes sit inside the record.
    Resident(Vec<u8>),
    /// The bytes are in clusters described by runs.
    NonResident {
        /// The runs, absolute.
        runs: Vec<DataRun>,
        /// The logical size in bytes.
        size: u64,
        /// The attribute is compressed (not decoded: unrecoverable).
        compressed: bool,
        /// The attribute is encrypted (EFS, not decoded: unrecoverable).
        encrypted: bool,
    },
} // End of enum NtfsData.

/// One FILE record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NtfsRecord {
    /// The record number.
    pub number: u64,
    /// The record's sequence number.
    pub sequence: u16,
    /// Flag 0x01 "in use"; a clear flag makes the record a recovery candidate.
    pub in_use: bool,
    /// Flag 0x02 "directory".
    pub is_directory: bool,
    /// The base record when this is an extension record.
    pub base: Option<FileReference>,
    /// `$STANDARD_INFORMATION` times.
    pub standard_times: Option<NtfsTimes>,
    /// `$STANDARD_INFORMATION` file attributes.
    pub file_attributes: u32,
    /// Every `$FILE_NAME` attribute.
    pub names: Vec<NtfsFileName>,
    /// The unnamed `$DATA` stream.
    pub data: NtfsData,
    /// The runs of every other non-resident attribute (named streams, indexes, later
    /// segments of `$DATA`): clusters the record claims besides [`NtfsRecord::data`].
    pub other_runs: Vec<DataRun>,
} // End of struct NtfsRecord.

impl NtfsRecord {
    /// The name to show: Win32 first, then POSIX, then the DOS short name.
    #[must_use]
    pub fn best_name(&self) -> Option<&NtfsFileName> {
        self.names
            .iter()
            .min_by_key(|name| namespace_rank(name.namespace))
    } // End of fn best_name.
} // End of impl NtfsRecord.

/// The preference of a namespace (lower is better).
fn namespace_rank(namespace: u8) -> u8 {
    match namespace {
        1 | 3 => 0,
        0 => 1,
        _ => 2,
    } // End of match namespace.
} // End of fn namespace_rank.

/// True when `bytes` starts with the `FILE` signature of a FILE record.
#[must_use]
pub fn has_file_signature(bytes: &[u8]) -> bool {
    bytes.get(0..4) == Some(b"FILE".as_slice())
} // End of fn has_file_signature.

/// Parses one FILE record (`bytes` is exactly one record; fixups are applied to a copy).
///
/// # Errors
///
/// [`FormatError`] when the size, the signature, the fixups or an attribute is invalid.
pub fn parse_file_record(bytes: &[u8], number: u64) -> Result<NtfsRecord, FormatError> {
    check_record_size(bytes)?;

    let entry: MftEntry = open_entry(bytes, number)?;
    let flags: u16 = entry.header.flags.bits();
    let base: Option<FileReference> = base_reference(&entry);
    let attributes: RecordAttributes = read_attributes(&entry)?;

    Ok(NtfsRecord {
        number,
        sequence: entry.header.sequence,
        in_use: flags & FLAG_IN_USE != 0,
        is_directory: flags & FLAG_DIRECTORY != 0,
        base,
        standard_times: attributes.standard_times,
        file_attributes: attributes.file_attributes,
        names: attributes.names,
        data: attributes.data,
        other_runs: attributes.other_runs,
    })
} // End of fn parse_file_record.

/// Fails unless `bytes` is between one sector and [`MAX_RECORD_BYTES`].
fn check_record_size(bytes: &[u8]) -> Result<(), FormatError> {
    let limit: usize = usize::try_from(MAX_RECORD_BYTES).unwrap_or(usize::MAX);
    let is_short = bytes.len() < MIN_RECORD_BYTES;
    let is_large = bytes.len() > limit;

    if is_short {
        return Err(FormatError::Truncated {
            format: FORMAT,
            needed: MIN_RECORD_BYTES,
            available: bytes.len(),
        });
    } // End of if is_short.

    if is_large {
        return Err(FormatError::TooLarge {
            format: FORMAT,
            size: bytes.len(),
            limit,
        });
    } // End of if is_large.

    Ok(())
} // End of fn check_record_size.

/// The record through `mft`: `FILE` signature and valid fixups required.
fn open_entry(bytes: &[u8], number: u64) -> Result<MftEntry, FormatError> {
    let entry: MftEntry =
        MftEntry::from_buffer(bytes.to_vec(), number).map_err(|_| invalid("header"))?;
    let is_file = entry.header.is_valid();
    let has_valid_fixups = entry.valid_fixup == Some(true);

    if !is_file {
        return Err(invalid("signature"));
    } // End of if not is_file.

    if !has_valid_fixups {
        return Err(invalid("fixup"));
    } // End of if not has_valid_fixups.

    Ok(entry)
} // End of fn open_entry.

/// The base record of an extension record, `None` for a base record.
fn base_reference(entry: &MftEntry) -> Option<FileReference> {
    let is_base = entry.header.is_base_record();
    let reference = FileReference {
        record: entry.header.base_reference.entry,
        sequence: entry.header.base_reference.sequence,
    };

    (!is_base).then_some(reference)
} // End of fn base_reference.

/// The attributes recovery needs, gathered from one record.
struct RecordAttributes {
    /// `$STANDARD_INFORMATION` times.
    standard_times: Option<NtfsTimes>,
    /// `$STANDARD_INFORMATION` file attributes.
    file_attributes: u32,
    /// Every `$FILE_NAME`.
    names: Vec<NtfsFileName>,
    /// The first segment of the unnamed `$DATA`.
    data: NtfsData,
    /// The runs of every other non-resident attribute.
    other_runs: Vec<DataRun>,
} // End of struct RecordAttributes.

/// Walks the attribute records of `entry` (attributes of unknown type are skipped).
fn read_attributes(entry: &MftEntry) -> Result<RecordAttributes, FormatError> {
    let mut attributes = RecordAttributes {
        standard_times: None,
        file_attributes: 0,
        names: Vec::new(),
        data: NtfsData::Missing,
        other_runs: Vec::new(),
    };

    for item in entry.iter_attribute_records_matching(None) {
        match item {
            Ok((header, record)) => add_attribute(&mut attributes, &header, record)?,
            Err(MftError::UnknownAttributeType { .. }) => {}
            Err(_) => return Err(invalid("attribute")),
        } // End of match item.
    } // End of for item.

    Ok(attributes)
} // End of fn read_attributes.

/// Adds one attribute record to `attributes`.
fn add_attribute(
    attributes: &mut RecordAttributes,
    header: &MftAttributeHeader<'_>,
    record: &[u8],
) -> Result<(), FormatError> {
    match &header.residential_header {
        ResidentialHeader::Resident(resident) => {
            let value: &[u8] = resident
                .value(record)
                .map_err(|_| invalid("resident value"))?;

            add_resident(attributes, header, value)
        }
        ResidentialHeader::NonResident(non_resident) => {
            add_non_resident(attributes, header, non_resident, record)
        }
    } // End of match residential_header.
} // End of fn add_attribute.

/// Adds a resident `$STANDARD_INFORMATION`, `$FILE_NAME` or unnamed `$DATA` value.
fn add_resident(
    attributes: &mut RecordAttributes,
    header: &MftAttributeHeader<'_>,
    value: &[u8],
) -> Result<(), FormatError> {
    let type_code: u32 = header.type_code.clone() as u32;
    let is_first_standard =
        type_code == TYPE_STANDARD_INFORMATION && attributes.standard_times.is_none();
    let is_unnamed_data = type_code == TYPE_DATA && header.name_size == 0;
    let is_first_data = is_unnamed_data && attributes.data == NtfsData::Missing;

    if is_first_standard {
        let (times, file_attributes): (NtfsTimes, u32) = parse_standard_information(value)?;

        attributes.standard_times = Some(times);
        attributes.file_attributes = file_attributes;
    } else if type_code == TYPE_FILE_NAME {
        let name: NtfsFileName = parse_file_name(value)?;

        attributes.names.push(name);
    } else if is_first_data {
        attributes.data = NtfsData::Resident(value.to_vec());
    } // End of if is_first_standard.

    Ok(())
} // End of fn add_resident.

/// The times and file attributes of a `$STANDARD_INFORMATION` value (checked by `mft`).
fn parse_standard_information(value: &[u8]) -> Result<(NtfsTimes, u32), FormatError> {
    StandardInfoAttr::from_slice(value).map_err(|_| invalid("standard information"))?;

    let times: NtfsTimes = read_times(value, 0)?;
    let file_attributes: u32 = read_u32(value, 0x20, FORMAT)?;

    Ok((times, file_attributes))
} // End of fn parse_standard_information.

/// A `$FILE_NAME` value, parsed by `mft`; times are read raw.
fn parse_file_name(value: &[u8]) -> Result<NtfsFileName, FormatError> {
    let parsed: FileNameAttr<'_> =
        FileNameAttr::from_slice(value).map_err(|_| invalid("file name"))?;
    let name: Vec<u16> = utf16_units(parsed.name.as_utf16le_bytes());
    let times: NtfsTimes = read_times(value, 0x08)?;
    let parent = FileReference {
        record: parsed.parent.entry,
        sequence: parsed.parent.sequence,
    };

    Ok(NtfsFileName {
        parent,
        name,
        namespace: parsed.namespace as u8,
        times,
    })
} // End of fn parse_file_name.

/// The four FILETIME values from `offset` (creation, modification, MFT change, access).
fn read_times(value: &[u8], offset: usize) -> Result<NtfsTimes, FormatError> {
    Ok(NtfsTimes {
        created: read_u64(value, offset, FORMAT)?,
        modified: read_u64(value, offset + 0x08, FORMAT)?,
        mft_changed: read_u64(value, offset + 0x10, FORMAT)?,
        accessed: read_u64(value, offset + 0x18, FORMAT)?,
    })
} // End of fn read_times.

/// Little-endian UTF-16 bytes as units (an odd last byte is dropped).
fn utf16_units(bytes: &[u8]) -> Vec<u16> {
    let (pairs, _odd): (&[[u8; 2]], &[u8]) = bytes.as_chunks::<2>();

    pairs.iter().copied().map(u16::from_le_bytes).collect()
} // End of fn utf16_units.

/// Adds a non-resident attribute: the first unnamed `$DATA` segment, or claimed runs.
fn add_non_resident(
    attributes: &mut RecordAttributes,
    header: &MftAttributeHeader<'_>,
    non_resident: &NonResidentHeader,
    record: &[u8],
) -> Result<(), FormatError> {
    let start: usize = usize::from(non_resident.datarun_offset);
    let runlist: &[u8] = record
        .get(start..)
        .ok_or_else(|| invalid("runlist offset"))?;
    let runs: Vec<DataRun> = decode_runlist(runlist)?;
    let type_code: u32 = header.type_code.clone() as u32;
    let is_first_segment = type_code == TYPE_DATA
        && header.name_size == 0
        && non_resident.vnc_first == 0
        && attributes.data == NtfsData::Missing;

    if is_first_segment {
        let flags: u16 = header.data_flags.bits();

        attributes.data = NtfsData::NonResident {
            runs,
            size: non_resident.file_size,
            compressed: flags & DATA_FLAG_COMPRESSION_MASK != 0,
            encrypted: flags & DATA_FLAG_ENCRYPTED != 0,
        };
    } else {
        attributes.other_runs.extend(runs);
    } // End of if is_first_segment.

    Ok(())
} // End of fn add_non_resident.

/// Encodes `record` as a FILE record of `record_bytes` bytes with fixups applied (the inverse of
/// [`parse_file_record`]). [`NtfsRecord::other_runs`] become one named `$DATA` stream.
///
/// # Errors
///
/// [`FormatError`] when `record_bytes` is not a multiple of 512 within the parser's limits, a
/// name is longer than 255 units, a runlist cannot be encoded, or the attributes do not fit.
pub fn encode_file_record(record: &NtfsRecord, record_bytes: u32) -> Result<Vec<u8>, FormatError> {
    let size: usize = checked_record_bytes(record_bytes)?;
    let mut writer = RecordWriter::new(size);

    writer.write_header(record);

    if let Some(times) = record.standard_times {
        let value: Vec<u8> = standard_information_value(&times, record.file_attributes);

        writer.push_resident(TYPE_STANDARD_INFORMATION, &value, 0);
    } // End of if let times.

    for name in &record.names {
        let value: Vec<u8> = file_name_value(name)?;

        writer.push_resident(TYPE_FILE_NAME, &value, 1);
    } // End of for name.

    push_data(&mut writer, &record.data)?;

    let has_claims = !record.other_runs.is_empty();

    if has_claims {
        let runlist: Vec<u8> = encode_runlist(&record.other_runs)?;
        let clusters: u64 = record.other_runs.iter().map(|run| run.clusters).sum();
        let stream = NonResidentStream {
            name: CLAIMS_STREAM_NAME,
            runlist: &runlist,
            size: 0,
            clusters,
            flags: 0,
        };

        writer.push_non_resident(&stream);
    } // End of if has_claims.

    writer.finish()
} // End of fn encode_file_record.

/// `record_bytes` as a size, when it is a multiple of 512 within the parser's limits.
fn checked_record_bytes(record_bytes: u32) -> Result<usize, FormatError> {
    let size: usize = usize::try_from(record_bytes).map_err(|_| invalid("record size"))?;
    let is_valid = size >= MIN_RECORD_BYTES
        && record_bytes <= MAX_RECORD_BYTES
        && size.is_multiple_of(SECTOR_BYTES);

    if is_valid {
        Ok(size)
    } else {
        Err(invalid("record size"))
    } // End of if is_valid.
} // End of fn checked_record_bytes.

/// Pushes the unnamed `$DATA` attribute of `data`.
fn push_data(writer: &mut RecordWriter, data: &NtfsData) -> Result<(), FormatError> {
    match data {
        NtfsData::Missing => {}
        NtfsData::Resident(bytes) => writer.push_resident(TYPE_DATA, bytes, 0),
        NtfsData::NonResident {
            runs,
            size,
            compressed,
            encrypted,
        } => {
            let runlist: Vec<u8> = encode_runlist(runs)?;
            let clusters: u64 = runs.iter().map(|run| run.clusters).sum();
            let compression_flag: u16 = if *compressed { 0x0001 } else { 0 };
            let encryption_flag: u16 = if *encrypted { DATA_FLAG_ENCRYPTED } else { 0 };
            let stream = NonResidentStream {
                name: "",
                runlist: &runlist,
                size: *size,
                clusters,
                flags: compression_flag | encryption_flag,
            };

            writer.push_non_resident(&stream);
        }
    } // End of match data.

    Ok(())
} // End of fn push_data.

/// The 72-byte `$STANDARD_INFORMATION` value (NTFS 3.x layout).
fn standard_information_value(times: &NtfsTimes, file_attributes: u32) -> Vec<u8> {
    let mut value: Vec<u8> = Vec::with_capacity(72);

    push_times(&mut value, times);
    value.extend_from_slice(&file_attributes.to_le_bytes());
    value.resize(72, 0);

    value
} // End of fn standard_information_value.

/// The `$FILE_NAME` value of `name` (sizes and flags 0).
fn file_name_value(name: &NtfsFileName) -> Result<Vec<u8>, FormatError> {
    let length: u8 = u8::try_from(name.name.len()).map_err(|_| invalid("file name length"))?;
    let mut value: Vec<u8> = Vec::with_capacity(0x42 + name.name.len() * 2);

    value.extend_from_slice(&name.parent.to_raw().to_le_bytes());
    push_times(&mut value, &name.times);
    value.resize(0x40, 0);
    value.push(length);
    value.push(name.namespace);

    for unit in &name.name {
        value.extend_from_slice(&unit.to_le_bytes());
    } // End of for unit.

    Ok(value)
} // End of fn file_name_value.

/// Appends the four times in on-disk order.
fn push_times(value: &mut Vec<u8>, times: &NtfsTimes) {
    for tick in [
        times.created,
        times.modified,
        times.mft_changed,
        times.accessed,
    ] {
        value.extend_from_slice(&tick.to_le_bytes());
    } // End of for tick.
} // End of fn push_times.

/// A non-resident attribute to write.
struct NonResidentStream<'a> {
    /// The attribute name (empty for the unnamed stream).
    name: &'a str,
    /// The encoded runlist.
    runlist: &'a [u8],
    /// The logical size.
    size: u64,
    /// The clusters the runs cover.
    clusters: u64,
    /// The attribute data flags.
    flags: u16,
} // End of struct NonResidentStream.

/// Builds a FILE record attribute by attribute.
struct RecordWriter {
    /// The record bytes, attributes appended from [`RecordWriter::attributes_start`].
    bytes: Vec<u8>,
    /// The record size.
    size: usize,
    /// The next attribute instance id.
    next_instance: u16,
} // End of struct RecordWriter.

/// The update sequence array offset.
const USA_OFFSET: usize = 0x30;

impl RecordWriter {
    /// A writer for a record of `size` bytes.
    fn new(size: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(size),
            size,
            next_instance: 0,
        }
    } // End of fn new.

    /// The update sequence array entries (one per sector plus the sequence number).
    fn usa_count(&self) -> usize {
        self.size / SECTOR_BYTES + 1
    } // End of fn usa_count.

    /// Where the first attribute starts (after the array, 8-aligned).
    fn attributes_start(&self) -> usize {
        (USA_OFFSET + self.usa_count() * 2).next_multiple_of(8)
    } // End of fn attributes_start.

    /// Writes the 0x30-byte header and reserves the update sequence array.
    fn write_header(&mut self, record: &NtfsRecord) {
        let in_use: u16 = if record.in_use { FLAG_IN_USE } else { 0 };
        let directory: u16 = if record.is_directory {
            FLAG_DIRECTORY
        } else {
            0
        };
        let base: u64 = record.base.map_or(0, FileReference::to_raw);
        let links: u16 = u16::try_from(record.names.len()).unwrap_or(u16::MAX);
        let usa_count: u16 = u16::try_from(self.usa_count()).unwrap_or(u16::MAX);
        let first_attribute: u16 = u16::try_from(self.attributes_start()).unwrap_or(u16::MAX);
        let allocated: u32 = u32::try_from(self.size).unwrap_or(u32::MAX);
        let number_low: u32 = u32::try_from(record.number & 0xFFFF_FFFF).unwrap_or(0);

        self.bytes.extend_from_slice(b"FILE");
        self.bytes
            .extend_from_slice(&u16::try_from(USA_OFFSET).unwrap_or(0).to_le_bytes());
        self.bytes.extend_from_slice(&usa_count.to_le_bytes());
        self.bytes.extend_from_slice(&0_u64.to_le_bytes());
        self.bytes.extend_from_slice(&record.sequence.to_le_bytes());
        self.bytes.extend_from_slice(&links.to_le_bytes());
        self.bytes.extend_from_slice(&first_attribute.to_le_bytes());
        self.bytes
            .extend_from_slice(&(in_use | directory).to_le_bytes());
        self.bytes.extend_from_slice(&0_u32.to_le_bytes());
        self.bytes.extend_from_slice(&allocated.to_le_bytes());
        self.bytes.extend_from_slice(&base.to_le_bytes());
        self.bytes.extend_from_slice(&0_u16.to_le_bytes());
        self.bytes.extend_from_slice(&0_u16.to_le_bytes());
        self.bytes.extend_from_slice(&number_low.to_le_bytes());
        self.bytes.resize(self.attributes_start(), 0);
    } // End of fn write_header.

    /// Takes the next instance id.
    fn take_instance(&mut self) -> u16 {
        let instance: u16 = self.next_instance;

        self.next_instance = self.next_instance.wrapping_add(1);

        instance
    } // End of fn take_instance.

    /// Appends a resident, unnamed attribute.
    fn push_resident(&mut self, type_code: u32, value: &[u8], indexed: u8) {
        let length: usize = (0x18 + value.len()).next_multiple_of(8);
        let instance: u16 = self.take_instance();
        let start: usize = self.bytes.len();

        self.bytes.extend_from_slice(&type_code.to_le_bytes());
        self.bytes
            .extend_from_slice(&u32::try_from(length).unwrap_or(u32::MAX).to_le_bytes());
        self.bytes.extend_from_slice(&[0, 0]);
        self.bytes.extend_from_slice(&0x18_u16.to_le_bytes());
        self.bytes.extend_from_slice(&0_u16.to_le_bytes());
        self.bytes.extend_from_slice(&instance.to_le_bytes());
        self.bytes
            .extend_from_slice(&u32::try_from(value.len()).unwrap_or(u32::MAX).to_le_bytes());
        self.bytes.extend_from_slice(&0x18_u16.to_le_bytes());
        self.bytes.extend_from_slice(&[indexed, 0]);
        self.bytes.extend_from_slice(value);
        self.bytes.resize(start + length, 0);
    } // End of fn push_resident.

    /// Appends a non-resident `$DATA` attribute (named when `stream.name` is not empty).
    fn push_non_resident(&mut self, stream: &NonResidentStream<'_>) {
        let name: Vec<u16> = stream.name.encode_utf16().collect();
        let is_compressed = stream.flags & DATA_FLAG_COMPRESSION_MASK != 0;
        let header_size: usize = if is_compressed { 0x48 } else { 0x40 };
        let name_offset: usize = header_size;
        let runlist_offset: usize = (name_offset + name.len() * 2).next_multiple_of(8);
        let length: usize = (runlist_offset + stream.runlist.len()).next_multiple_of(8);
        let instance: u16 = self.take_instance();
        let start: usize = self.bytes.len();
        let last_vcn: u64 = stream.clusters.saturating_sub(1);
        let compression_unit: u16 = if is_compressed { 4 } else { 0 };

        self.bytes.extend_from_slice(&TYPE_DATA.to_le_bytes());
        self.bytes
            .extend_from_slice(&u32::try_from(length).unwrap_or(u32::MAX).to_le_bytes());
        self.bytes.push(1);
        self.bytes.push(u8::try_from(name.len()).unwrap_or(u8::MAX));
        self.bytes
            .extend_from_slice(&u16::try_from(name_offset).unwrap_or(0).to_le_bytes());
        self.bytes.extend_from_slice(&stream.flags.to_le_bytes());
        self.bytes.extend_from_slice(&instance.to_le_bytes());
        self.bytes.extend_from_slice(&0_u64.to_le_bytes());
        self.bytes.extend_from_slice(&last_vcn.to_le_bytes());
        self.bytes
            .extend_from_slice(&u16::try_from(runlist_offset).unwrap_or(0).to_le_bytes());
        self.bytes
            .extend_from_slice(&compression_unit.to_le_bytes());
        self.bytes.extend_from_slice(&0_u32.to_le_bytes());
        self.bytes
            .extend_from_slice(&stream.size.next_multiple_of(4096).to_le_bytes());
        self.bytes.extend_from_slice(&stream.size.to_le_bytes());
        self.bytes.extend_from_slice(&stream.size.to_le_bytes());
        self.bytes.resize(start + name_offset, 0);

        for unit in &name {
            self.bytes.extend_from_slice(&unit.to_le_bytes());
        } // End of for unit.

        self.bytes.resize(start + runlist_offset, 0);
        self.bytes.extend_from_slice(stream.runlist);
        self.bytes.resize(start + length, 0);
    } // End of fn push_non_resident.

    /// Ends the attribute list, sets the used size, pads and applies the fixups.
    fn finish(mut self) -> Result<Vec<u8>, FormatError> {
        self.bytes.extend_from_slice(&END_MARKER.to_le_bytes());
        self.bytes.extend_from_slice(&[0; 4]);

        let used: usize = self.bytes.len();
        let fits = used <= self.size;

        if !fits {
            return Err(FormatError::TooLarge {
                format: FORMAT,
                size: used,
                limit: self.size,
            });
        } // End of if not fits.

        let used_field: [u8; 4] = u32::try_from(used).unwrap_or(u32::MAX).to_le_bytes();

        self.bytes.resize(self.size, 0);
        write_at(&mut self.bytes, 0x18, &used_field);
        apply_fixups(&mut self.bytes, self.size / SECTOR_BYTES);

        Ok(self.bytes)
    } // End of fn finish.
} // End of impl RecordWriter.

/// Copies `value` into `bytes` at `offset` (a range past the end is ignored).
fn write_at(bytes: &mut [u8], offset: usize, value: &[u8]) {
    if let Some(slot) = bytes.get_mut(offset..offset + value.len()) {
        slot.copy_from_slice(value);
    } // End of if let slot.
} // End of fn write_at.

/// Moves the last two bytes of each sector into the array and stamps the sequence number 1.
fn apply_fixups(bytes: &mut [u8], sectors: usize) {
    let sequence: [u8; 2] = 1_u16.to_le_bytes();

    write_at(bytes, USA_OFFSET, &sequence);

    for sector in 0..sectors {
        let tail: usize = (sector + 1) * SECTOR_BYTES - 2;
        let original: [u8; 2] = [
            bytes.get(tail).copied().unwrap_or(0),
            bytes.get(tail + 1).copied().unwrap_or(0),
        ];

        write_at(bytes, USA_OFFSET + 2 + sector * 2, &original);
        write_at(bytes, tail, &sequence);
    } // End of for sector.
} // End of fn apply_fixups.

/// An [`FormatError::Invalid`] of this format.
fn invalid(field: &'static str) -> FormatError {
    FormatError::Invalid {
        format: FORMAT,
        field,
    }
} // End of fn invalid.

#[cfg(test)]
mod tests {
    //! The fixtures double as the fuzz seed corpora in `fuzz/corpus/ntfs_boot_sector/`,
    //! `ntfs_file_record/` and `ntfs_runlist/`. `seed_corpora_match_the_fixtures` checks the
    //! committed seeds; set `CANDOR_WRITE_NTFS_CORPUS=1` to rewrite them from the builders (the
    //! only write any test here makes, and only into the repository's own corpus folders).

    use std::path::PathBuf;

    use proptest::prelude::*;

    use super::*;

    fn times(base: u64) -> NtfsTimes {
        NtfsTimes {
            created: base,
            modified: base + 1,
            mft_changed: base + 2,
            accessed: base + 3,
        }
    }

    fn name(text: &str, parent: u64, namespace: u8) -> NtfsFileName {
        NtfsFileName {
            parent: FileReference {
                record: parent,
                sequence: 3,
            },
            name: text.encode_utf16().collect(),
            namespace,
            times: times(133_000_000_000_000_000),
        }
    }

    fn resident_record() -> NtfsRecord {
        NtfsRecord {
            number: 41,
            sequence: 7,
            in_use: false,
            is_directory: false,
            base: None,
            standard_times: Some(times(132_000_000_000_000_000)),
            file_attributes: 0x20,
            names: vec![name("REPORT~1.TXT", 5, 2), name("report é.txt", 5, 1)],
            data: NtfsData::Resident(b"resident content".to_vec()),
            other_runs: Vec::new(),
        }
    }

    fn non_resident_record() -> NtfsRecord {
        NtfsRecord {
            number: 42,
            sequence: 2,
            in_use: true,
            is_directory: false,
            base: None,
            standard_times: Some(times(131_000_000_000_000_000)),
            file_attributes: 0x820,
            names: vec![name("movie.mp4", 16, 3)],
            data: NtfsData::NonResident {
                runs: vec![
                    DataRun {
                        lcn: Some(100),
                        clusters: 3,
                    },
                    DataRun {
                        lcn: None,
                        clusters: 2,
                    },
                    DataRun {
                        lcn: Some(40),
                        clusters: 1,
                    },
                ],
                size: 20_000,
                compressed: true,
                encrypted: false,
            },
            other_runs: vec![DataRun {
                lcn: Some(7),
                clusters: 1,
            }],
        }
    }

    fn directory_record() -> NtfsRecord {
        NtfsRecord {
            number: 5,
            sequence: 5,
            in_use: true,
            is_directory: true,
            base: None,
            standard_times: Some(times(130_000_000_000_000_000)),
            file_attributes: 0x06,
            names: vec![name(".", 5, 3)],
            data: NtfsData::Missing,
            other_runs: Vec::new(),
        }
    }

    fn extension_record() -> NtfsRecord {
        NtfsRecord {
            number: 43,
            sequence: 1,
            in_use: true,
            is_directory: false,
            base: Some(FileReference {
                record: 42,
                sequence: 2,
            }),
            standard_times: None,
            file_attributes: 0,
            names: Vec::new(),
            data: NtfsData::NonResident {
                runs: vec![DataRun {
                    lcn: Some(9),
                    clusters: 4,
                }],
                size: 16_384,
                compressed: false,
                encrypted: true,
            },
            other_runs: Vec::new(),
        }
    }

    /// The record fixtures (1024-byte records).
    fn record_fixtures() -> Vec<(&'static str, Vec<u8>)> {
        [
            ("resident", resident_record()),
            ("non_resident", non_resident_record()),
            ("directory", directory_record()),
            ("extension", extension_record()),
        ]
        .into_iter()
        .map(|(label, record)| (label, encode_file_record(&record, 1024).unwrap()))
        .collect()
    }

    /// The runlist fixtures.
    fn runlist_fixtures() -> Vec<(&'static str, Vec<u8>)> {
        let fragmented = [(Some(5000), 16), (Some(120), 4), (Some(90_000), 200)];
        let sparse = [(Some(64), 8), (None, 1024), (Some(80), 8)];

        [
            ("fragmented", fragmented.as_slice()),
            ("sparse", sparse.as_slice()),
        ]
        .into_iter()
        .map(|(label, runs)| {
            let runs: Vec<DataRun> = runs
                .iter()
                .map(|(lcn, clusters)| DataRun {
                    lcn: *lcn,
                    clusters: *clusters,
                })
                .collect();

            (label, encode_runlist(&runs).unwrap())
        })
        .collect()
    }

    #[test]
    fn records_round_trip_through_encode_and_parse() {
        for record in [
            resident_record(),
            non_resident_record(),
            directory_record(),
            extension_record(),
        ] {
            let bytes: Vec<u8> = encode_file_record(&record, 1024).unwrap();

            assert_eq!(parse_file_record(&bytes, record.number).unwrap(), record);
        }

        let large: Vec<u8> = encode_file_record(&resident_record(), 4096).unwrap();

        assert_eq!(parse_file_record(&large, 41).unwrap(), resident_record());
    } // End of fn records_round_trip_through_encode_and_parse.

    #[test]
    fn best_name_prefers_win32_over_dos() {
        let record: NtfsRecord = resident_record();
        let best: Vec<u16> = record.best_name().unwrap().name.clone();

        assert_eq!(String::from_utf16(&best).unwrap(), "report é.txt");
        assert!(directory_record().best_name().is_some());
    } // End of fn best_name_prefers_win32_over_dos.

    #[test]
    fn signature_fixups_and_size_are_checked() {
        let good: Vec<u8> = encode_file_record(&resident_record(), 1024).unwrap();
        let mut baad: Vec<u8> = good.clone();
        let mut torn: Vec<u8> = good.clone();

        baad[0..4].copy_from_slice(b"BAAD");
        // A torn write: the end of the second sector no longer holds the sequence number.
        torn[1022] ^= 0xFF;

        assert!(has_file_signature(&good));
        assert!(!has_file_signature(&baad));
        assert_eq!(parse_file_record(&baad, 41), Err(invalid("signature")));
        assert_eq!(parse_file_record(&torn, 41), Err(invalid("fixup")));
        assert_eq!(parse_file_record(&[0; 1024], 41), Err(invalid("signature")));
        assert!(matches!(
            parse_file_record(&good[..100], 41),
            Err(FormatError::Truncated { .. })
        ));
        assert!(matches!(
            parse_file_record(&vec![0; 65 * 1024], 41),
            Err(FormatError::TooLarge { .. })
        ));
    } // End of fn signature_fixups_and_size_are_checked.

    #[test]
    fn encoding_refuses_what_does_not_fit() {
        let mut record: NtfsRecord = resident_record();

        record.data = NtfsData::Resident(vec![7; 2000]);

        assert!(matches!(
            encode_file_record(&record, 1024),
            Err(FormatError::TooLarge { .. })
        ));
        assert_eq!(
            encode_file_record(&resident_record(), 1000),
            Err(invalid("record size"))
        );
    } // End of fn encoding_refuses_what_does_not_fit.

    /// The repository's corpus folder of a fuzz target.
    fn corpus_dir(target: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../fuzz/corpus")
            .join(target)
    }

    #[test]
    fn seed_corpora_match_the_fixtures() {
        let should_write =
            std::env::var("CANDOR_WRITE_NTFS_CORPUS").is_ok_and(|value| value == "1");
        let boot: Vec<(&str, Vec<u8>)> = vec![("golden", crate::ntfs::boot::tests::golden())];
        let corpora = [
            ("ntfs_boot_sector", boot),
            ("ntfs_file_record", record_fixtures()),
            ("ntfs_runlist", runlist_fixtures()),
        ];

        for (target, fixtures) in corpora {
            let folder: PathBuf = corpus_dir(target);

            for (label, bytes) in fixtures {
                let path: PathBuf = folder.join(format!("{label}.bin"));

                if should_write {
                    std::fs::create_dir_all(&folder).unwrap();
                    std::fs::write(&path, &bytes).unwrap();
                }

                let committed: Vec<u8> = std::fs::read(&path).unwrap();

                assert_eq!(
                    committed, bytes,
                    "{target}/{label}.bin differs from its fixture"
                );
            }
        }
    } // End of fn seed_corpora_match_the_fixtures.

    proptest! {
        #[test]
        fn arbitrary_bytes_never_panic(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
            let _ = parse_file_record(&data, 0);
        }

        #[test]
        fn mutated_fixtures_never_panic(
            index in 0_usize..4,
            position in any::<prop::sample::Index>(),
            value in any::<u8>(),
        ) {
            let (_, mut bytes) = record_fixtures().swap_remove(index);
            let at: usize = position.index(bytes.len());

            bytes[at] = value;

            let _ = parse_file_record(&bytes, 0);
        }
    }
} // End of mod tests.
