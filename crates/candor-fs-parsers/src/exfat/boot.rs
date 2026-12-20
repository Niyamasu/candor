//! The exFAT main boot sector (exFAT specification section 3.1), with the range checks of the
//! specification applied before any offset derived from it is trusted.

use crate::format_error::{FormatError, field, read_u8, read_u16, read_u32, read_u64, require_len};

/// The format name used in errors.
const FORMAT: &str = "exfat boot sector";

/// The bytes the parser reads (one 512-byte sector; larger sectors keep the fields there).
pub const EXFAT_BOOT_SECTOR_BYTES: usize = 512;

/// The `FileSystemName` field.
pub const EXFAT_SIGNATURE: [u8; 8] = *b"EXFAT   ";

/// The number of the first data cluster.
pub const EXFAT_FIRST_DATA_CLUSTER: u32 = 2;

/// The largest cluster count the specification allows (2^32 - 11).
const MAX_CLUSTER_COUNT: u32 = 0xFFFF_FFF5;

/// The largest cluster the specification allows: 32 MiB (`BytesPerSectorShift +
/// SectorsPerClusterShift <= 25`).
const MAX_CLUSTER_SHIFT: u8 = 25;

/// The exFAT boot-sector fields recovery needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExfatBoot {
    /// The volume length in sectors.
    pub volume_length: u64,
    /// The FAT's offset in sectors.
    pub fat_offset: u32,
    /// The FAT's length in sectors.
    pub fat_length: u32,
    /// The cluster heap's offset in sectors.
    pub cluster_heap_offset: u32,
    /// The number of clusters in the heap.
    pub cluster_count: u32,
    /// The root directory's first cluster.
    pub root_cluster: u32,
    /// log2 of bytes per sector.
    pub bytes_per_sector_shift: u8,
    /// log2 of sectors per cluster.
    pub sectors_per_cluster_shift: u8,
    /// Number of FATs (1, or 2 for TexFAT).
    pub fat_count: u8,
} // End of struct ExfatBoot.

impl ExfatBoot {
    /// Bytes per sector.
    #[must_use]
    pub fn bytes_per_sector(&self) -> u64 {
        1_u64 << self.bytes_per_sector_shift
    } // End of fn bytes_per_sector.

    /// Bytes per cluster.
    #[must_use]
    pub fn cluster_bytes(&self) -> u32 {
        let shift: u8 = self.bytes_per_sector_shift + self.sectors_per_cluster_shift;

        1_u32 << shift
    } // End of fn cluster_bytes.

    /// The byte offset of the first FAT.
    #[must_use]
    pub fn fat_byte_offset(&self) -> u64 {
        u64::from(self.fat_offset) << self.bytes_per_sector_shift
    } // End of fn fat_byte_offset.

    /// The byte length of one FAT.
    #[must_use]
    pub fn fat_byte_length(&self) -> u64 {
        u64::from(self.fat_length) << self.bytes_per_sector_shift
    } // End of fn fat_byte_length.

    /// The byte offset of the cluster heap (cluster 2).
    #[must_use]
    pub fn heap_byte_offset(&self) -> u64 {
        u64::from(self.cluster_heap_offset) << self.bytes_per_sector_shift
    } // End of fn heap_byte_offset.
} // End of impl ExfatBoot.

/// Parses an exFAT main boot sector.
///
/// The checks: the jump instruction, the `EXFAT   ` name, the 53 must-be-zero bytes, the 0xAA55
/// signature, sector and cluster shifts inside the specification's ranges, one or two FATs, a
/// FAT that holds every cluster, a heap after the FATs and inside the volume, and a root
/// directory cluster inside the heap.
///
/// # Errors
///
/// [`FormatError`] when `bytes` is short or not an exFAT boot sector.
pub fn parse_boot_sector(bytes: &[u8]) -> Result<ExfatBoot, FormatError> {
    require_len(bytes, EXFAT_BOOT_SECTOR_BYTES, FORMAT)?;
    check_identity(bytes)?;

    let boot: ExfatBoot = read_fields(bytes)?;

    check_shifts(&boot)?;
    check_fat_region(&boot)?;
    check_heap(&boot)?;
    Ok(boot)
} // End of fn parse_boot_sector.

/// Checks the jump instruction, the file-system name, the must-be-zero range and the signature.
fn check_identity(bytes: &[u8]) -> Result<(), FormatError> {
    let jump: [u8; 3] = field::<3>(bytes, 0, FORMAT)?;
    let name: [u8; 8] = field::<8>(bytes, 3, FORMAT)?;
    let must_be_zero: [u8; 53] = field::<53>(bytes, 11, FORMAT)?;
    let signature: u16 = read_u16(bytes, 510, FORMAT)?;
    let has_jump = jump == [0xEB, 0x76, 0x90];
    let has_name = name == EXFAT_SIGNATURE;
    let is_zero = must_be_zero.iter().all(|byte| *byte == 0);
    let has_signature = signature == 0xAA55;

    if !has_jump || !has_name {
        return Err(invalid("file system name"));
    } // End of if not has_jump.

    if !is_zero {
        return Err(invalid("must-be-zero range"));
    } // End of if not is_zero.

    if !has_signature {
        return Err(invalid("signature"));
    } // End of if not has_signature.

    Ok(())
} // End of fn check_identity.

/// Reads the fields.
fn read_fields(bytes: &[u8]) -> Result<ExfatBoot, FormatError> {
    Ok(ExfatBoot {
        volume_length: read_u64(bytes, 72, FORMAT)?,
        fat_offset: read_u32(bytes, 80, FORMAT)?,
        fat_length: read_u32(bytes, 84, FORMAT)?,
        cluster_heap_offset: read_u32(bytes, 88, FORMAT)?,
        cluster_count: read_u32(bytes, 92, FORMAT)?,
        root_cluster: read_u32(bytes, 96, FORMAT)?,
        bytes_per_sector_shift: read_u8(bytes, 108, FORMAT)?,
        sectors_per_cluster_shift: read_u8(bytes, 109, FORMAT)?,
        fat_count: read_u8(bytes, 110, FORMAT)?,
    })
} // End of fn read_fields.

/// Checks the sector shift (9 to 12), the cluster shift (cluster at most 32 MiB) and the FAT
/// count (1 or 2).
fn check_shifts(boot: &ExfatBoot) -> Result<(), FormatError> {
    let is_sector_ok = (9..=12).contains(&boot.bytes_per_sector_shift);
    let cluster_limit: u8 = MAX_CLUSTER_SHIFT.saturating_sub(boot.bytes_per_sector_shift);
    let is_cluster_ok = boot.sectors_per_cluster_shift <= cluster_limit;
    let is_fat_count_ok = (1..=2).contains(&boot.fat_count);

    if !is_sector_ok {
        return Err(invalid("bytes per sector shift"));
    } // End of if not is_sector_ok.

    if !is_cluster_ok {
        return Err(invalid("sectors per cluster shift"));
    } // End of if not is_cluster_ok.

    if !is_fat_count_ok {
        return Err(invalid("number of fats"));
    } // End of if not is_fat_count_ok.

    Ok(())
} // End of fn check_shifts.

/// Checks that the FAT starts after the boot regions and holds an entry per cluster.
fn check_fat_region(boot: &ExfatBoot) -> Result<(), FormatError> {
    let is_offset_ok = boot.fat_offset >= 24;
    let entries: u64 = u64::from(boot.cluster_count) + u64::from(EXFAT_FIRST_DATA_CLUSTER);
    let needed_bytes: u64 = entries * 4;
    let is_length_ok = boot.fat_byte_length() >= needed_bytes;

    if !is_offset_ok {
        return Err(invalid("fat offset"));
    } // End of if not is_offset_ok.

    if !is_length_ok {
        return Err(invalid("fat length"));
    } // End of if not is_length_ok.

    Ok(())
} // End of fn check_fat_region.

/// Checks that the heap follows the FATs, its clusters fit in the volume and the root is
/// inside it.
fn check_heap(boot: &ExfatBoot) -> Result<(), FormatError> {
    let fats_end: u64 =
        u64::from(boot.fat_offset) + u64::from(boot.fat_length) * u64::from(boot.fat_count);
    let is_after_fats = u64::from(boot.cluster_heap_offset) >= fats_end;
    let heap_sectors: u64 = boot
        .volume_length
        .saturating_sub(u64::from(boot.cluster_heap_offset));
    let heap_clusters: u64 = heap_sectors >> boot.sectors_per_cluster_shift;
    let is_count_ok = boot.cluster_count > 0
        && boot.cluster_count <= MAX_CLUSTER_COUNT
        && u64::from(boot.cluster_count) <= heap_clusters;
    let last_cluster: u64 = u64::from(boot.cluster_count) + u64::from(EXFAT_FIRST_DATA_CLUSTER);
    let is_root_ok = boot.root_cluster >= EXFAT_FIRST_DATA_CLUSTER
        && u64::from(boot.root_cluster) < last_cluster;

    if !is_after_fats {
        return Err(invalid("cluster heap offset"));
    } // End of if not is_after_fats.

    if !is_count_ok {
        return Err(invalid("cluster count"));
    } // End of if not is_count_ok.

    if !is_root_ok {
        return Err(invalid("first cluster of root directory"));
    } // End of if not is_root_ok.

    Ok(())
} // End of fn check_heap.

/// A [`FormatError::Invalid`] of this format.
fn invalid(field: &'static str) -> FormatError {
    FormatError::Invalid {
        format: FORMAT,
        field,
    }
} // End of fn invalid.

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// A golden exFAT boot sector: 512-byte sectors, 512-byte clusters, FAT at sector 24 of
    /// 40 sectors, heap at sector 64 with 4 096 clusters, root at cluster 4.
    fn golden() -> Vec<u8> {
        let mut bytes = vec![0_u8; 512];
        bytes[0..3].copy_from_slice(&[0xEB, 0x76, 0x90]);
        bytes[3..11].copy_from_slice(b"EXFAT   ");
        bytes[72..80].copy_from_slice(&4160_u64.to_le_bytes());
        bytes[80..84].copy_from_slice(&24_u32.to_le_bytes());
        bytes[84..88].copy_from_slice(&40_u32.to_le_bytes());
        bytes[88..92].copy_from_slice(&64_u32.to_le_bytes());
        bytes[92..96].copy_from_slice(&4096_u32.to_le_bytes());
        bytes[96..100].copy_from_slice(&4_u32.to_le_bytes());
        bytes[104..106].copy_from_slice(&0x0100_u16.to_le_bytes());
        bytes[108] = 9;
        bytes[109] = 0;
        bytes[110] = 1;
        bytes[111] = 0x80;
        bytes[510] = 0x55;
        bytes[511] = 0xAA;
        bytes
    }

    #[test]
    fn golden_sector_parses_to_its_fields() {
        let boot = parse_boot_sector(&golden()).unwrap();

        assert_eq!(boot.cluster_bytes(), 512);
        assert_eq!(boot.fat_byte_offset(), 24 * 512);
        assert_eq!(boot.heap_byte_offset(), 64 * 512);
        assert_eq!(boot.cluster_count, 4096);
        assert_eq!(boot.root_cluster, 4);
        assert_eq!(boot.fat_count, 1);
    }

    #[test]
    fn rejects_each_broken_field() {
        let cases: [(usize, u8); 8] = [
            (3, b'F'), // name
            (20, 1),   // must be zero
            (511, 0),  // signature
            (108, 13), // sector shift
            (109, 17), // cluster shift over 32 MiB
            (110, 3),  // fat count
            (80, 1),   // fat offset inside the boot region
            (96, 0),   // root cluster 0
        ];

        for (index, value) in cases {
            let mut bytes = golden();
            bytes[index] = value;
            assert!(
                matches!(parse_boot_sector(&bytes), Err(FormatError::Invalid { .. })),
                "byte {index} = {value}"
            );
        }
        assert!(matches!(
            parse_boot_sector(&golden()[..200]),
            Err(FormatError::Truncated { .. })
        ));
    }

    #[test]
    fn a_cluster_count_past_the_volume_is_rejected() {
        let mut bytes = golden();
        bytes[92..96].copy_from_slice(&5000_u32.to_le_bytes());

        assert!(parse_boot_sector(&bytes).is_err());
    }

    #[test]
    fn seed_corpus_replays_and_the_golden_seed_matches() {
        let directory = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fuzz/corpus/exfat_boot_sector"
        );
        let mut golden_seen = false;

        for entry in std::fs::read_dir(directory).unwrap() {
            let bytes = std::fs::read(entry.unwrap().path()).unwrap();
            let parsed = parse_boot_sector(&bytes);

            golden_seen |= bytes == golden() && parsed.is_ok();
        }
        assert!(golden_seen, "the golden seed is committed and parses");
    }

    proptest! {
        #[test]
        fn never_panics_on_arbitrary_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..1024)) {
            let _ignored = parse_boot_sector(&bytes);
        }

        #[test]
        fn a_mutated_golden_sector_never_panics(index in 0_usize..512, value in any::<u8>()) {
            let mut bytes = golden();
            bytes[index] = value;
            if let Ok(boot) = parse_boot_sector(&bytes) {
                prop_assert!(boot.cluster_bytes() > 0);
            }
        }
    }
}
