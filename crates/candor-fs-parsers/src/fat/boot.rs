//! The FAT32 boot sector (BIOS parameter block), with the sanity checks recovery relies on
//! before trusting any offset it derives from the sector.

use crate::format_error::{FormatError, read_u8, read_u16, read_u32, require_len};

/// The format name used in errors.
const FORMAT: &str = "fat boot sector";

/// The bytes of a boot sector.
pub const FAT_BOOT_SECTOR_BYTES: usize = 512;

/// The mask of the 28 bits a FAT32 cluster number uses.
pub const FAT32_CLUSTER_MASK: u32 = 0x0FFF_FFFF;

/// The number of the first data cluster.
pub const FAT_FIRST_DATA_CLUSTER: u32 = 2;

/// The FAT32 BPB fields recovery needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FatBoot {
    /// Bytes per sector.
    pub bytes_per_sector: u16,
    /// Sectors per cluster.
    pub sectors_per_cluster: u8,
    /// Reserved sectors before the first FAT.
    pub reserved_sectors: u16,
    /// Number of FATs.
    pub fat_count: u8,
    /// Sectors per FAT.
    pub sectors_per_fat: u32,
    /// The root directory's first cluster.
    pub root_cluster: u32,
    /// Sectors in the volume.
    pub total_sectors: u32,
} // End of struct FatBoot.

impl FatBoot {
    /// Bytes per cluster.
    #[must_use]
    pub fn cluster_bytes(&self) -> u32 {
        u32::from(self.bytes_per_sector) * u32::from(self.sectors_per_cluster)
    } // End of fn cluster_bytes.

    /// The byte offset of the first FAT.
    #[must_use]
    pub fn fat_offset(&self) -> u64 {
        u64::from(self.reserved_sectors) * u64::from(self.bytes_per_sector)
    } // End of fn fat_offset.

    /// The byte length of one FAT.
    #[must_use]
    pub fn fat_bytes(&self) -> u64 {
        u64::from(self.sectors_per_fat) * u64::from(self.bytes_per_sector)
    } // End of fn fat_bytes.

    /// The first sector of the data area (cluster 2).
    #[must_use]
    pub fn data_start_sector(&self) -> u64 {
        let fat_sectors: u64 = u64::from(self.fat_count) * u64::from(self.sectors_per_fat);

        u64::from(self.reserved_sectors) + fat_sectors
    } // End of fn data_start_sector.

    /// The byte offset of the data area (cluster 2).
    #[must_use]
    pub fn data_offset(&self) -> u64 {
        self.data_start_sector() * u64::from(self.bytes_per_sector)
    } // End of fn data_offset.

    /// The number of data clusters, bounded by the entries one FAT can hold.
    #[must_use]
    pub fn cluster_count(&self) -> u32 {
        let data_sectors: u64 =
            u64::from(self.total_sectors).saturating_sub(self.data_start_sector());
        let by_area: u64 = data_sectors / u64::from(self.sectors_per_cluster.max(1));
        let by_fat: u64 = (self.fat_bytes() / 4).saturating_sub(u64::from(FAT_FIRST_DATA_CLUSTER));
        let by_mask: u64 = u64::from(FAT32_CLUSTER_MASK - FAT_FIRST_DATA_CLUSTER);
        let count: u64 = by_area.min(by_fat).min(by_mask);

        u32::try_from(count).unwrap_or(u32::MAX)
    } // End of fn cluster_count.
} // End of impl FatBoot.

/// Parses a FAT32 boot sector.
///
/// The checks: the 0x55AA signature, a jump instruction, a power-of-two sector size of 512 to
/// 4096 bytes, a power-of-two cluster of at most 128 sectors, one or two FATs, the FAT32 shape
/// (no fixed root directory, no 16-bit FAT size), a data area inside the volume and a root
/// cluster inside it.
///
/// # Errors
///
/// [`FormatError`] when `bytes` is short or not a FAT32 boot sector.
pub fn parse_boot_sector(bytes: &[u8]) -> Result<FatBoot, FormatError> {
    require_len(bytes, FAT_BOOT_SECTOR_BYTES, FORMAT)?;
    check_signature(bytes)?;
    check_fat32_shape(bytes)?;

    let boot: FatBoot = read_fields(bytes)?;

    check_geometry(&boot)?;
    check_layout(&boot)?;
    Ok(boot)
} // End of fn parse_boot_sector.

/// Checks the boot signature and the jump instruction.
fn check_signature(bytes: &[u8]) -> Result<(), FormatError> {
    let signature: u16 = read_u16(bytes, 510, FORMAT)?;
    let jump: u8 = read_u8(bytes, 0, FORMAT)?;
    let has_signature = signature == 0xAA55;
    let has_jump = jump == 0xEB || jump == 0xE9;

    if !has_signature {
        return Err(invalid("signature"));
    } // End of if not has_signature.

    if !has_jump {
        return Err(invalid("jump instruction"));
    } // End of if not has_jump.

    Ok(())
} // End of fn check_signature.

/// Checks the fields that are zero on FAT32 (root entry count, 16-bit FAT size).
fn check_fat32_shape(bytes: &[u8]) -> Result<(), FormatError> {
    let root_entries: u16 = read_u16(bytes, 17, FORMAT)?;
    let sectors_per_fat_16: u16 = read_u16(bytes, 22, FORMAT)?;
    let is_fat32 = root_entries == 0 && sectors_per_fat_16 == 0;

    if is_fat32 {
        Ok(())
    } else {
        Err(invalid("fat32 shape"))
    } // End of if is_fat32.
} // End of fn check_fat32_shape.

/// Reads the BPB fields.
fn read_fields(bytes: &[u8]) -> Result<FatBoot, FormatError> {
    let total_16: u16 = read_u16(bytes, 19, FORMAT)?;
    let total_32: u32 = read_u32(bytes, 32, FORMAT)?;
    let total_sectors: u32 = if total_16 == 0 {
        total_32
    } else {
        u32::from(total_16)
    }; // End of if total_16.
    let root_raw: u32 = read_u32(bytes, 44, FORMAT)?;

    Ok(FatBoot {
        bytes_per_sector: read_u16(bytes, 11, FORMAT)?,
        sectors_per_cluster: read_u8(bytes, 13, FORMAT)?,
        reserved_sectors: read_u16(bytes, 14, FORMAT)?,
        fat_count: read_u8(bytes, 16, FORMAT)?,
        sectors_per_fat: read_u32(bytes, 36, FORMAT)?,
        root_cluster: root_raw & FAT32_CLUSTER_MASK,
        total_sectors,
    })
} // End of fn read_fields.

/// Checks sector size, cluster size, reserved sectors and FAT count.
fn check_geometry(boot: &FatBoot) -> Result<(), FormatError> {
    let is_sector_ok =
        boot.bytes_per_sector.is_power_of_two() && (512..=4096).contains(&boot.bytes_per_sector);
    let is_cluster_ok =
        boot.sectors_per_cluster.is_power_of_two() && boot.sectors_per_cluster <= 128;
    let has_reserved = boot.reserved_sectors > 0;
    let is_fat_count_ok = (1..=2).contains(&boot.fat_count);

    if !is_sector_ok {
        return Err(invalid("bytes per sector"));
    } // End of if not is_sector_ok.

    if !is_cluster_ok {
        return Err(invalid("sectors per cluster"));
    } // End of if not is_cluster_ok.

    if !has_reserved {
        return Err(invalid("reserved sectors"));
    } // End of if not has_reserved.

    if !is_fat_count_ok {
        return Err(invalid("fat count"));
    } // End of if not is_fat_count_ok.

    Ok(())
} // End of fn check_geometry.

/// Checks that the FATs and at least one cluster fit in the volume and the root is inside.
fn check_layout(boot: &FatBoot) -> Result<(), FormatError> {
    let has_fat = boot.sectors_per_fat > 0;
    let fits = boot.data_start_sector() < u64::from(boot.total_sectors);
    let cluster_count: u32 = boot.cluster_count();
    let last_cluster: u64 = u64::from(cluster_count) + u64::from(FAT_FIRST_DATA_CLUSTER);
    let is_root_inside =
        boot.root_cluster >= FAT_FIRST_DATA_CLUSTER && u64::from(boot.root_cluster) < last_cluster;

    if !has_fat {
        return Err(invalid("sectors per fat"));
    } // End of if not has_fat.

    if !fits || cluster_count == 0 {
        return Err(invalid("total sectors"));
    } // End of if not fits.

    if !is_root_inside {
        return Err(invalid("root cluster"));
    } // End of if not is_root_inside.

    Ok(())
} // End of fn check_layout.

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

    /// A golden FAT32 boot sector: 512-byte sectors, 1 sector per cluster, 32 reserved
    /// sectors, 2 FATs of 520 sectors, 68 000 sectors, root at cluster 2.
    fn golden() -> Vec<u8> {
        let mut bytes: Vec<u8> = vec![0; 512];

        bytes[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
        bytes[3..11].copy_from_slice(b"MSDOS5.0");
        bytes[11..13].copy_from_slice(&512_u16.to_le_bytes());
        bytes[13] = 1;
        bytes[14..16].copy_from_slice(&32_u16.to_le_bytes());
        bytes[16] = 2;
        bytes[21] = 0xF8;
        bytes[32..36].copy_from_slice(&68_000_u32.to_le_bytes());
        bytes[36..40].copy_from_slice(&520_u32.to_le_bytes());
        bytes[44..48].copy_from_slice(&2_u32.to_le_bytes());
        bytes[48..50].copy_from_slice(&1_u16.to_le_bytes());
        bytes[82..90].copy_from_slice(b"FAT32   ");
        bytes[510] = 0x55;
        bytes[511] = 0xAA;
        bytes
    }

    #[test]
    fn golden_sector_parses_to_its_fields() {
        let boot = parse_boot_sector(&golden()).unwrap();

        assert_eq!(boot.bytes_per_sector, 512);
        assert_eq!(boot.cluster_bytes(), 512);
        assert_eq!(boot.fat_offset(), 32 * 512);
        assert_eq!(boot.data_start_sector(), 32 + 2 * 520);
        // The data area holds 66 928 clusters, but a 520-sector FAT has entries for 66 558.
        assert_eq!(boot.cluster_count(), 520 * 512 / 4 - 2);
        assert_eq!(boot.root_cluster, 2);
    }

    #[test]
    fn rejects_bad_signature_shape_and_geometry() {
        let mut no_signature = golden();
        no_signature[511] = 0;
        let mut fat16 = golden();
        fat16[17] = 0x00;
        fat16[18] = 0x02;
        let mut odd_cluster = golden();
        odd_cluster[13] = 3;
        let mut root_outside = golden();
        root_outside[44..48].copy_from_slice(&0x00FF_FFFF_u32.to_le_bytes());
        let mut no_fat = golden();
        no_fat[36..40].copy_from_slice(&0_u32.to_le_bytes());

        for bytes in [no_signature, fat16, odd_cluster, root_outside, no_fat] {
            assert!(matches!(
                parse_boot_sector(&bytes),
                Err(FormatError::Invalid { .. })
            ));
        }
        assert!(matches!(
            parse_boot_sector(&[0; 100]),
            Err(FormatError::Truncated { .. })
        ));
    }

    #[test]
    fn an_exfat_or_zero_sector_is_not_fat32() {
        let mut exfat: Vec<u8> = vec![0; 512];
        exfat[0..3].copy_from_slice(&[0xEB, 0x76, 0x90]);
        exfat[3..11].copy_from_slice(b"EXFAT   ");
        exfat[510] = 0x55;
        exfat[511] = 0xAA;

        assert!(parse_boot_sector(&exfat).is_err());
        assert!(parse_boot_sector(&[0; 512]).is_err());
    }

    #[test]
    fn seed_corpus_replays_and_the_golden_seed_matches() {
        let directory = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fuzz/corpus/fat_boot_sector"
        );
        let entries = std::fs::read_dir(directory).unwrap();
        let mut golden_seen = false;

        for entry in entries {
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
        fn never_panics_on_a_mutated_golden_sector(index in 0_usize..512, value in any::<u8>()) {
            let mut bytes = golden();
            bytes[index] = value;
            if let Ok(boot) = parse_boot_sector(&bytes) {
                prop_assert!(boot.cluster_count() > 0);
            }
        }
    }
}
