//! The NTFS boot sector (`$Boot`, first sector of the volume): Candor's own parser.
//!
//! Field offsets follow the linux-ntfs documentation of `$Boot`: the OEM id `NTFS    ` at 0x03,
//! bytes per sector at 0x0B, sectors per cluster at 0x0D (a byte above 0x80 is a negative
//! shift: the cluster holds `2^(256 - value)` sectors), total sectors at 0x28, the `$MFT` and
//! `$MFTMirr` clusters at 0x30 and 0x38, clusters per FILE record at 0x40 (a negative value
//! `-n` means `2^n` bytes), the serial at 0x48 and the 0x55AA end marker at 0x1FE.

use crate::format_error::{FormatError, read_u8, read_u16, read_u64, require_len};

/// The format name used in errors.
const FORMAT: &str = "ntfs boot sector";

/// The bytes the parser reads.
pub const BOOT_SECTOR_BYTES: usize = 512;

/// The OEM id at offset 3.
const OEM_ID: &[u8; 8] = b"NTFS    ";

/// The end-of-sector marker at offset 0x1FE.
const END_MARKER: u16 = 0xAA55;

/// The largest cluster NTFS supports (2 MiB).
pub const MAX_CLUSTER_BYTES: u32 = 2 * 1024 * 1024;

/// The smallest FILE record the parser accepts (one fixup stride).
const MIN_RECORD_BYTES: u32 = 512;

/// The index buffer size the encoder writes.
const INDEX_BUFFER_BYTES: u32 = 4096;

/// The largest FILE record the parser accepts.
pub const MAX_RECORD_BYTES: u32 = 64 * 1024;

/// The fields of an NTFS boot sector that recovery needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtfsBoot {
    /// Bytes per sector (512 or 4096).
    pub bytes_per_sector: u16,
    /// Bytes per cluster.
    pub cluster_bytes: u32,
    /// Sectors in the volume.
    pub total_sectors: u64,
    /// The first cluster of `$MFT`.
    pub mft_lcn: u64,
    /// The first cluster of `$MFTMirr`.
    pub mft_mirror_lcn: u64,
    /// Bytes per FILE record (usually 1024).
    pub record_bytes: u32,
    /// The volume serial number.
    pub serial: u64,
} // End of struct NtfsBoot.

impl NtfsBoot {
    /// The number of whole clusters in the volume.
    #[must_use]
    pub fn cluster_count(&self) -> u64 {
        let volume_bytes: u128 = u128::from(self.total_sectors) * u128::from(self.bytes_per_sector);
        let clusters: u128 = volume_bytes / u128::from(self.cluster_bytes.max(1));

        u64::try_from(clusters).unwrap_or(u64::MAX)
    } // End of fn cluster_count.

    /// The byte offset of cluster `lcn`, or `None` when it overflows.
    #[must_use]
    pub fn cluster_offset(&self, lcn: u64) -> Option<u64> {
        lcn.checked_mul(u64::from(self.cluster_bytes))
    } // End of fn cluster_offset.
} // End of impl NtfsBoot.

/// Parses an NTFS boot sector.
///
/// # Errors
///
/// [`FormatError`] when `bytes` is short or not an NTFS boot sector.
pub fn parse_boot_sector(bytes: &[u8]) -> Result<NtfsBoot, FormatError> {
    require_len(bytes, BOOT_SECTOR_BYTES, FORMAT)?;
    check_markers(bytes)?;

    let bytes_per_sector: u16 = parse_bytes_per_sector(bytes)?;
    let cluster_bytes: u32 = parse_cluster_bytes(bytes, bytes_per_sector)?;
    let record_bytes: u32 = parse_record_bytes(bytes, cluster_bytes)?;
    let total_sectors: u64 = read_u64(bytes, 0x28, FORMAT)?;
    let mft_lcn: u64 = read_u64(bytes, 0x30, FORMAT)?;
    let mft_mirror_lcn: u64 = read_u64(bytes, 0x38, FORMAT)?;
    let serial: u64 = read_u64(bytes, 0x48, FORMAT)?;
    let boot = NtfsBoot {
        bytes_per_sector,
        cluster_bytes,
        total_sectors,
        mft_lcn,
        mft_mirror_lcn,
        record_bytes,
        serial,
    };

    check_mft_inside(&boot)?;

    Ok(boot)
} // End of fn parse_boot_sector.

/// Checks the OEM id and the end-of-sector marker.
fn check_markers(bytes: &[u8]) -> Result<(), FormatError> {
    let oem: Option<&[u8]> = bytes.get(3..11);
    let has_oem = oem == Some(OEM_ID.as_slice());
    let marker: u16 = read_u16(bytes, 0x1FE, FORMAT)?;
    let has_marker = marker == END_MARKER;

    if !has_oem {
        return Err(invalid("oem id"));
    } // End of if not has_oem.

    if !has_marker {
        return Err(invalid("end marker"));
    } // End of if not has_marker.

    Ok(())
} // End of fn check_markers.

/// Bytes per sector: a power of two from 256 to 4096.
fn parse_bytes_per_sector(bytes: &[u8]) -> Result<u16, FormatError> {
    let value: u16 = read_u16(bytes, 0x0B, FORMAT)?;
    let is_valid = value.is_power_of_two() && (256..=4096).contains(&value);

    if is_valid {
        Ok(value)
    } else {
        Err(invalid("bytes per sector"))
    } // End of if is_valid.
} // End of fn parse_bytes_per_sector.

/// Bytes per cluster from the sectors-per-cluster byte (1..=128, or a negative shift).
fn parse_cluster_bytes(bytes: &[u8], bytes_per_sector: u16) -> Result<u32, FormatError> {
    let raw: u8 = read_u8(bytes, 0x0D, FORMAT)?;
    let sectors: Option<u32> = sectors_per_cluster(raw);
    let cluster_bytes: Option<u32> =
        sectors.and_then(|sectors| sectors.checked_mul(u32::from(bytes_per_sector)));
    let is_valid = cluster_bytes.is_some_and(|value| value <= MAX_CLUSTER_BYTES);

    match cluster_bytes {
        Some(value) if is_valid => Ok(value),
        Some(_) | None => Err(invalid("sectors per cluster")),
    } // End of match cluster_bytes.
} // End of fn parse_cluster_bytes.

/// Sectors per cluster: the byte itself up to 0x80 (a power of two), `2^(256 - raw)` above.
fn sectors_per_cluster(raw: u8) -> Option<u32> {
    let is_shift = raw > 0x80;

    if is_shift {
        let shift: u32 = 256 - u32::from(raw);

        1_u32.checked_shl(shift)
    } else {
        let value: u32 = u32::from(raw);

        Some(value).filter(|value| value.is_power_of_two())
    } // End of if is_shift.
} // End of fn sectors_per_cluster.

/// Bytes per FILE record: clusters when positive, `2^-value` bytes when negative.
fn parse_record_bytes(bytes: &[u8], cluster_bytes: u32) -> Result<u32, FormatError> {
    let raw: u8 = read_u8(bytes, 0x40, FORMAT)?;
    let signed: i8 = i8::from_ne_bytes([raw]);
    let record_bytes: Option<u32> = record_size(signed, cluster_bytes);
    let is_valid = record_bytes.is_some_and(|value| {
        value.is_power_of_two() && (MIN_RECORD_BYTES..=MAX_RECORD_BYTES).contains(&value)
    });

    match record_bytes {
        Some(value) if is_valid => Ok(value),
        Some(_) | None => Err(invalid("clusters per file record")),
    } // End of match record_bytes.
} // End of fn parse_record_bytes.

/// The record size the signed byte encodes, or `None` for 0 or an overflow.
fn record_size(signed: i8, cluster_bytes: u32) -> Option<u32> {
    let is_negative = signed < 0;

    if is_negative {
        let shift: u32 = u32::from(signed.unsigned_abs());

        1_u32.checked_shl(shift)
    } else {
        let clusters: u32 = u32::try_from(signed).ok().filter(|value| *value > 0)?;

        clusters.checked_mul(cluster_bytes)
    } // End of if is_negative.
} // End of fn record_size.

/// Fails when the volume is empty or `$MFT` does not start inside it.
fn check_mft_inside(boot: &NtfsBoot) -> Result<(), FormatError> {
    let cluster_count: u64 = boot.cluster_count();
    let is_inside = boot.mft_lcn < cluster_count && boot.mft_mirror_lcn < cluster_count;

    if is_inside {
        Ok(())
    } else {
        Err(invalid("mft cluster"))
    } // End of if is_inside.
} // End of fn check_mft_inside.

/// Encodes `boot` as a 512-byte boot sector (the inverse of [`parse_boot_sector`]; used by the
/// synthetic test images).
///
/// # Errors
///
/// [`FormatError::Invalid`] when the cluster or record size cannot be encoded or the result
/// would not parse back.
pub fn encode_boot_sector(boot: &NtfsBoot) -> Result<Vec<u8>, FormatError> {
    let sectors_byte: u8 = encode_sectors_per_cluster(boot)?;
    let record_byte: u8 = encode_record_size(boot)?;
    let index_byte: u8 = encode_index_buffer_size(boot.cluster_bytes);
    let mut bytes: Vec<u8> = vec![0; BOOT_SECTOR_BYTES];
    let fields: [(usize, &[u8]); 11] = [
        (0x00, &[0xEB, 0x52, 0x90]),
        (0x03, OEM_ID),
        (0x0B, &boot.bytes_per_sector.to_le_bytes()),
        (0x0D, &[sectors_byte]),
        (0x15, &[0xF8]),
        (0x28, &boot.total_sectors.to_le_bytes()),
        (0x30, &boot.mft_lcn.to_le_bytes()),
        (0x38, &boot.mft_mirror_lcn.to_le_bytes()),
        (0x40, &[record_byte]),
        (0x44, &[index_byte]),
        (0x48, &boot.serial.to_le_bytes()),
    ];

    for (offset, value) in fields {
        let end: usize = offset + value.len();

        if let Some(slot) = bytes.get_mut(offset..end) {
            slot.copy_from_slice(value);
        } // End of if let slot.
    } // End of for offset.

    if let Some(slot) = bytes.get_mut(0x1FE..0x200) {
        slot.copy_from_slice(&END_MARKER.to_le_bytes());
    } // End of if let slot.

    let parsed: NtfsBoot = parse_boot_sector(&bytes)?;
    let is_faithful = parsed == *boot;

    if is_faithful {
        Ok(bytes)
    } else {
        Err(invalid("encoded boot sector"))
    } // End of if is_faithful.
} // End of fn encode_boot_sector.

/// The sectors-per-cluster byte: the count up to 128, a negative shift above.
fn encode_sectors_per_cluster(boot: &NtfsBoot) -> Result<u8, FormatError> {
    let sectors: u32 = boot.cluster_bytes / u32::from(boot.bytes_per_sector.max(1));
    let is_power = sectors.is_power_of_two();
    let is_small = sectors <= 0x80;

    if !is_power {
        return Err(invalid("sectors per cluster"));
    } // End of if not is_power.

    if is_small {
        u8::try_from(sectors).map_err(|_| invalid("sectors per cluster"))
    } else {
        let shift: u32 = sectors.trailing_zeros();

        u8::try_from(256 - shift).map_err(|_| invalid("sectors per cluster"))
    } // End of if is_small.
} // End of fn encode_sectors_per_cluster.

/// The clusters-per-index-buffer byte for 4096-byte index buffers (the Windows default):
/// whole clusters up to 4 KiB clusters, the negative shift -12 above.
fn encode_index_buffer_size(cluster_bytes: u32) -> u8 {
    let is_small_cluster = cluster_bytes <= INDEX_BUFFER_BYTES;

    if is_small_cluster {
        let clusters: u32 = INDEX_BUFFER_BYTES / cluster_bytes.max(1);

        u8::try_from(clusters).unwrap_or(1)
    } else {
        0xF4
    } // End of if is_small_cluster.
} // End of fn encode_index_buffer_size.

/// The clusters-per-record byte: whole clusters, or a negative shift for smaller records.
fn encode_record_size(boot: &NtfsBoot) -> Result<u8, FormatError> {
    let is_whole_clusters = boot.record_bytes >= boot.cluster_bytes
        && boot.record_bytes.is_multiple_of(boot.cluster_bytes.max(1));

    if is_whole_clusters {
        let clusters: u32 = boot.record_bytes / boot.cluster_bytes.max(1);
        let value: i8 = i8::try_from(clusters).map_err(|_| invalid("clusters per file record"))?;

        let [byte]: [u8; 1] = value.to_ne_bytes();

        Ok(byte)
    } else {
        let shift: i8 = i8::try_from(boot.record_bytes.trailing_zeros())
            .map_err(|_| invalid("clusters per file record"))?;
        let [byte]: [u8; 1] = (-shift).to_ne_bytes();

        Ok(byte)
    } // End of if is_whole_clusters.
} // End of fn encode_record_size.

/// An [`FormatError::Invalid`] of this format.
fn invalid(field: &'static str) -> FormatError {
    FormatError::Invalid {
        format: FORMAT,
        field,
    }
} // End of fn invalid.

#[cfg(test)]
pub(crate) mod tests {
    use proptest::prelude::*;

    use super::*;

    /// A golden boot sector: 512-byte sectors, 8 sectors per cluster, 2,097,151 sectors,
    /// `$MFT` at cluster 4, `$MFTMirr` at 2, 1024-byte records (0xF6), serial 0x1234ABCD5678EF90.
    pub(crate) fn golden() -> Vec<u8> {
        let mut bytes: Vec<u8> = vec![0; BOOT_SECTOR_BYTES];

        bytes[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
        bytes[3..11].copy_from_slice(OEM_ID);
        bytes[0x0B..0x0D].copy_from_slice(&512_u16.to_le_bytes());
        bytes[0x0D] = 8;
        bytes[0x15] = 0xF8;
        bytes[0x28..0x30].copy_from_slice(&2_097_151_u64.to_le_bytes());
        bytes[0x30..0x38].copy_from_slice(&4_u64.to_le_bytes());
        bytes[0x38..0x40].copy_from_slice(&2_u64.to_le_bytes());
        bytes[0x40] = 0xF6;
        bytes[0x44] = 1;
        bytes[0x48..0x50].copy_from_slice(&0x1234_ABCD_5678_EF90_u64.to_le_bytes());
        bytes[0x1FE..0x200].copy_from_slice(&[0x55, 0xAA]);

        bytes
    } // End of fn golden.

    #[test]
    fn golden_boot_sector_parses_every_field() {
        let boot = parse_boot_sector(&golden()).unwrap();

        assert_eq!(
            boot,
            NtfsBoot {
                bytes_per_sector: 512,
                cluster_bytes: 4096,
                total_sectors: 2_097_151,
                mft_lcn: 4,
                mft_mirror_lcn: 2,
                record_bytes: 1024,
                serial: 0x1234_ABCD_5678_EF90,
            }
        );
        assert_eq!(boot.cluster_count(), 262_143);
        assert_eq!(boot.cluster_offset(4), Some(16_384));
        assert_eq!(encode_boot_sector(&boot).unwrap(), golden());
    } // End of fn golden_boot_sector_parses_every_field.

    #[test]
    fn negative_sectors_per_cluster_is_a_shift() {
        let mut bytes: Vec<u8> = golden();

        // 0xF4 = -12: 4096 sectors of 512 bytes, a 2 MiB cluster.
        bytes[0x0D] = 0xF4;
        bytes[0x28..0x30].copy_from_slice(&(1_u64 << 40).to_le_bytes());

        let large = parse_boot_sector(&bytes).unwrap();

        assert_eq!(large.cluster_bytes, 2 * 1024 * 1024);
        assert_eq!(encode_boot_sector(&large).unwrap()[0x0D], 0xF4);

        // 0xF3 = -13 would be a 4 MiB cluster: refused.
        bytes[0x0D] = 0xF3;

        assert_eq!(
            parse_boot_sector(&bytes),
            Err(invalid("sectors per cluster"))
        );
    } // End of fn negative_sectors_per_cluster_is_a_shift.

    #[test]
    fn positive_record_size_counts_clusters() {
        let mut bytes: Vec<u8> = golden();

        // One 512-byte cluster per record.
        bytes[0x0D] = 1;
        bytes[0x40] = 1;
        bytes[0x28..0x30].copy_from_slice(&1_000_u64.to_le_bytes());

        assert_eq!(parse_boot_sector(&bytes).unwrap().record_bytes, 512);

        bytes[0x40] = 0;

        assert_eq!(
            parse_boot_sector(&bytes),
            Err(invalid("clusters per file record"))
        );
    } // End of fn positive_record_size_counts_clusters.

    #[test]
    fn wrong_markers_and_short_input_are_refused() {
        let mut no_oem: Vec<u8> = golden();
        let mut no_marker: Vec<u8> = golden();
        let mut bad_sector: Vec<u8> = golden();
        let mut mft_outside: Vec<u8> = golden();

        no_oem[3] = b'X';
        no_marker[0x1FF] = 0;
        bad_sector[0x0B..0x0D].copy_from_slice(&500_u16.to_le_bytes());
        mft_outside[0x30..0x38].copy_from_slice(&u64::MAX.to_le_bytes());

        assert_eq!(parse_boot_sector(&no_oem), Err(invalid("oem id")));
        assert_eq!(parse_boot_sector(&no_marker), Err(invalid("end marker")));
        assert_eq!(
            parse_boot_sector(&bad_sector),
            Err(invalid("bytes per sector"))
        );
        assert_eq!(parse_boot_sector(&mft_outside), Err(invalid("mft cluster")));
        assert!(matches!(
            parse_boot_sector(&golden()[..511]),
            Err(FormatError::Truncated { .. })
        ));
    } // End of fn wrong_markers_and_short_input_are_refused.

    proptest! {
        #[test]
        fn arbitrary_bytes_never_panic(data in proptest::collection::vec(any::<u8>(), 0..1024)) {
            let _ = parse_boot_sector(&data);
        }

        #[test]
        fn mutated_golden_never_panics(position in 0_usize..512, value in any::<u8>()) {
            let mut bytes: Vec<u8> = golden();

            bytes[position] = value;

            let _ = parse_boot_sector(&bytes);
        }
    }
} // End of mod tests.
