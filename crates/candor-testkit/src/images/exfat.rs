//! Synthetic exFAT images from a small builder that follows the Microsoft exFAT specification
//! (boot region with its checksum sector and backup, FAT, Allocation Bitmap, up-case table,
//! root directory, a `Docs` subdirectory). Deletion is simulated by clearing the InUse bit of
//! every entry of the file's set and its Allocation Bitmap bits, which encodes Candor's own
//! model of deletion: the images are labelled synthetic.

use candor_fs_parsers::extent::ByteExtent;

use crate::images::fat32::{LARGE_FILE_BYTES, SMALL_FILE_BYTES, jpeg_content, random_bytes};
use crate::images::truth::{
    ExpectedOutcome, GroundTruth, Scenario, SyntheticImage, TruthFile, sha256_hex,
};

/// Bytes per sector and per cluster.
pub const EXFAT_CLUSTER_BYTES: u32 = 512;

/// Clusters in the heap.
pub const EXFAT_CLUSTER_COUNT: u32 = 4096;

/// The FAT's first sector.
const FAT_OFFSET_SECTORS: u32 = 24;

/// The FAT's length in sectors (room for every cluster's 4-byte entry).
const FAT_LENGTH_SECTORS: u32 = 40;

/// The heap's first sector.
const HEAP_OFFSET_SECTORS: u32 = 64;

/// The Allocation Bitmap's cluster.
const BITMAP_CLUSTER: u32 = 2;

/// The up-case table's cluster.
const UPCASE_CLUSTER: u32 = 3;

/// The root directory's first cluster (4 clusters, chained in the FAT).
pub const EXFAT_ROOT_CLUSTER: u32 = 4;

/// The root directory's clusters.
const ROOT_CLUSTERS: u32 = 4;

/// The `Docs` directory's first cluster (2 clusters, `NoFatChain`).
const DOCS_CLUSTER: u32 = 8;

/// The `Docs` directory's clusters.
const DOCS_CLUSTERS: u32 = 2;

/// The first cluster files are allocated from.
const FIRST_FILE_CLUSTER: u32 = 10;

/// The FAT's end-of-chain mark.
const END_OF_CHAIN: u32 = 0xFFFF_FFFF;

/// The timestamp every entry gets: 2024-03-15 13:45:30 (exFAT format).
pub const EXFAT_TEST_TIMESTAMP: u32 =
    (44 << 25) | (3 << 21) | (15 << 16) | (13 << 11) | (45 << 5) | 15;

/// The 10 ms increment of the create and modified timestamps (1.5 s).
pub const EXFAT_TEST_INCREMENT: u8 = 150;

/// The UTC offset of every timestamp: valid, -3 hours (-12 steps of 15 minutes).
pub const EXFAT_TEST_UTC_OFFSET: u8 = 0x80 | 0x74;

/// The S3 head and splitter sizes in clusters.
const FRAGMENT_CLUSTERS: u32 = 4;

/// Why a synthetic exFAT image could not be built.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ExfatImageError {
    /// The heap has no room for the files.
    #[error("the synthetic exFAT heap is full")]
    HeapFull,
    /// A directory has no room for another entry set.
    #[error("the synthetic exFAT directory is full")]
    DirectoryFull,
    /// A write fell outside the image (a builder bug).
    #[error("the synthetic exFAT builder wrote outside the image at {offset}")]
    OutOfBounds {
        /// The offset.
        offset: usize,
    },
    /// The scenario has no exFAT form (S7 belongs to the Recycle Bin).
    #[error("scenario {0:?} has no exFAT image")]
    Unsupported(Scenario),
} // End of enum ExfatImageError.

/// Which directory an entry set goes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Parent {
    /// The root directory.
    Root,
    /// `Docs`.
    Docs,
} // End of enum Parent.

/// A file written to the image.
struct Placed {
    /// The path, `/`-separated.
    path: String,
    /// The content.
    content: Vec<u8>,
    /// The clusters, in file order.
    clusters: Vec<u32>,
    /// The byte offset of the File entry of its set.
    entry_offset: usize,
    /// The number of entries in its set.
    entry_count: usize,
} // End of struct Placed.

/// The builder: the image bytes and the next free directory slots and cluster.
struct Builder {
    /// The image.
    bytes: Vec<u8>,
    /// The next free entry offset of the root directory.
    root_slot: usize,
    /// The next free entry offset of `Docs`.
    docs_slot: usize,
    /// The next cluster to allocate.
    next_cluster: u32,
} // End of struct Builder.

/// Builds the synthetic exFAT image of `scenario` (S1 to S6), with a live control file
/// `Docs/keep.txt` and the scenario's file `Docs/<scenario> photo é.jpg`.
///
/// # Errors
///
/// [`ExfatImageError`] when the files do not fit or the scenario is S7.
pub fn exfat_image(scenario: Scenario) -> Result<SyntheticImage, ExfatImageError> {
    let mut builder: Builder = Builder::formatted()?;
    let target_path: String = format!("Docs/{} photo é.jpg", scenario_label(scenario));
    let files: Vec<TruthFile> = match scenario {
        Scenario::S1 | Scenario::S2 | Scenario::S5 => {
            build_simple(&mut builder, scenario, &target_path)?
        }
        Scenario::S3 => build_fragmented(&mut builder, &target_path)?,
        Scenario::S4 => build_overwritten(&mut builder, &target_path)?,
        Scenario::S6 => build_formatted(&mut builder, &target_path)?,
        Scenario::S7 => return Err(ExfatImageError::Unsupported(scenario)),
    }; // End of match scenario.
    let truth = GroundTruth {
        image: format!("exfat-{}", scenario_label(scenario).to_ascii_lowercase()),
        file_system: "exfat".to_owned(),
        synthetic: true,
        files,
    };

    Ok(SyntheticImage {
        bytes: builder.bytes,
        truth,
    })
} // End of fn exfat_image.

/// The scenario's label.
fn scenario_label(scenario: Scenario) -> &'static str {
    match scenario {
        Scenario::S1 => "S1",
        Scenario::S2 => "S2",
        Scenario::S3 => "S3",
        Scenario::S4 => "S4",
        Scenario::S5 => "S5",
        Scenario::S6 => "S6",
        Scenario::S7 => "S7",
    } // End of match scenario.
} // End of fn scenario_label.

/// S1, S2 and S5: write the file and the control, delete the file; S5 zeroes its clusters.
fn build_simple(
    builder: &mut Builder,
    scenario: Scenario,
    path: &str,
) -> Result<Vec<TruthFile>, ExfatImageError> {
    let size: usize = if scenario == Scenario::S1 {
        SMALL_FILE_BYTES
    } else {
        LARGE_FILE_BYTES
    }; // End of if S1.
    let seed: u64 = 200 + scenario_seed_offset(scenario);
    let target: Placed = builder.add_contiguous(path, jpeg_content(seed, size))?;
    let control: Placed = builder.add_contiguous("Docs/keep.txt", random_bytes(8, 1_000))?;

    builder.delete(&target)?;

    let expected: ExpectedOutcome = if scenario == Scenario::S5 {
        builder.zero_clusters(&target.clusters)?;
        ExpectedOutcome::Unrecoverable
    } else {
        ExpectedOutcome::Intact
    }; // End of if S5.

    Ok(vec![
        builder.truth(&target, scenario, expected, true),
        builder.truth(&control, scenario, ExpectedOutcome::Intact, false),
    ])
} // End of fn build_simple.

/// S3: the file in two pieces around a splitter (a FAT chain), then deleted.
fn build_fragmented(builder: &mut Builder, path: &str) -> Result<Vec<TruthFile>, ExfatImageError> {
    let content: Vec<u8> = jpeg_content(203, 12 * 512 + 100);
    let head: Vec<u32> = builder.allocate(FRAGMENT_CLUSTERS)?;
    let splitter: Placed =
        builder.add_contiguous("Docs/splitter.bin", random_bytes(22, 4 * 512))?;
    let needed: u32 = clusters_for(content.len());
    let tail: Vec<u32> = builder.allocate(needed.saturating_sub(FRAGMENT_CLUSTERS))?;
    let clusters: Vec<u32> = head.into_iter().chain(tail).collect();
    let target: Placed = builder.add_chained(path, content, clusters)?;
    let control: Placed = builder.add_contiguous("Docs/keep.txt", random_bytes(8, 1_000))?;

    builder.delete(&target)?;

    Ok(vec![
        builder.truth(
            &target,
            Scenario::S3,
            ExpectedOutcome::StructureInvalid,
            true,
        ),
        builder.truth(&splitter, Scenario::S3, ExpectedOutcome::Intact, false),
        builder.truth(&control, Scenario::S3, ExpectedOutcome::Intact, false),
    ])
} // End of fn build_fragmented.

/// S4: S2, then a live file over the first half of the freed clusters.
fn build_overwritten(builder: &mut Builder, path: &str) -> Result<Vec<TruthFile>, ExfatImageError> {
    let target: Placed = builder.add_contiguous(path, jpeg_content(204, LARGE_FILE_BYTES))?;
    let control: Placed = builder.add_contiguous("Docs/keep.txt", random_bytes(8, 1_000))?;

    builder.delete(&target)?;
    builder.next_cluster = target
        .clusters
        .first()
        .copied()
        .unwrap_or(FIRST_FILE_CLUSTER);

    let overwriter: Placed =
        builder.add_contiguous("overwrite.bin", random_bytes(42, LARGE_FILE_BYTES / 2))?;

    Ok(vec![
        builder.truth(
            &target,
            Scenario::S4,
            ExpectedOutcome::PartiallyOverwritten,
            true,
        ),
        builder.truth(&control, Scenario::S4, ExpectedOutcome::Intact, false),
        builder.truth(&overwriter, Scenario::S4, ExpectedOutcome::Intact, false),
    ])
} // End of fn build_overwritten.

/// S6: S2's file written, then a quick format (FAT, bitmap and root rewritten; data kept).
fn build_formatted(builder: &mut Builder, path: &str) -> Result<Vec<TruthFile>, ExfatImageError> {
    let target: Placed = builder.add_contiguous(path, jpeg_content(206, LARGE_FILE_BYTES))?;
    let truth: TruthFile = builder.truth(&target, Scenario::S6, ExpectedOutcome::CarvingOnly, true);

    builder.quick_format()?;
    Ok(vec![truth])
} // End of fn build_formatted.

/// A per-scenario seed offset.
fn scenario_seed_offset(scenario: Scenario) -> u64 {
    match scenario {
        Scenario::S1 => 1,
        Scenario::S2 => 2,
        Scenario::S3 => 3,
        Scenario::S4 => 4,
        Scenario::S5 => 5,
        Scenario::S6 => 6,
        Scenario::S7 => 7,
    } // End of match scenario.
} // End of fn scenario_seed_offset.

/// Clusters needed for `length` bytes.
fn clusters_for(length: usize) -> u32 {
    let clusters: usize = length.div_ceil(EXFAT_CLUSTER_BYTES as usize);

    u32::try_from(clusters).unwrap_or(u32::MAX)
} // End of fn clusters_for.

/// The byte offset of `cluster`.
fn cluster_offset(cluster: u32) -> usize {
    let heap: usize = (HEAP_OFFSET_SECTORS as usize) * (EXFAT_CLUSTER_BYTES as usize);
    let index: usize = cluster.saturating_sub(2) as usize;

    heap + index * EXFAT_CLUSTER_BYTES as usize
} // End of fn cluster_offset.

/// Copies `data` into `bytes` at `at`.
fn put(bytes: &mut [u8], at: usize, data: &[u8]) -> Result<(), ExfatImageError> {
    let target: &mut [u8] = at
        .checked_add(data.len())
        .and_then(|end| bytes.get_mut(at..end))
        .ok_or(ExfatImageError::OutOfBounds { offset: at })?;

    target.copy_from_slice(data);
    Ok(())
} // End of fn put.

/// The byte at `at`, mutable.
fn byte_mut(bytes: &mut [u8], at: usize) -> Result<&mut u8, ExfatImageError> {
    bytes
        .get_mut(at)
        .ok_or(ExfatImageError::OutOfBounds { offset: at })
} // End of fn byte_mut.

impl Builder {
    /// A freshly formatted volume.
    fn formatted() -> Result<Self, ExfatImageError> {
        let sectors: usize = (HEAP_OFFSET_SECTORS + EXFAT_CLUSTER_COUNT) as usize;
        let mut builder = Self {
            bytes: vec![0; sectors * EXFAT_CLUSTER_BYTES as usize],
            root_slot: 0,
            docs_slot: 0,
            next_cluster: FIRST_FILE_CLUSTER,
        };

        builder.write_boot_region()?;
        builder.quick_format()?;
        Ok(builder)
    } // End of fn formatted.

    /// Rewrites the FAT, the bitmap, the up-case table and the root directory, and creates
    /// `Docs`; file data in the heap is kept.
    fn quick_format(&mut self) -> Result<(), ExfatImageError> {
        let fat_start: usize = (FAT_OFFSET_SECTORS as usize) * EXFAT_CLUSTER_BYTES as usize;
        let fat_end: usize = (HEAP_OFFSET_SECTORS as usize) * EXFAT_CLUSTER_BYTES as usize;
        let system_clusters: Vec<u32> = (BITMAP_CLUSTER..DOCS_CLUSTER + DOCS_CLUSTERS).collect();

        self.fill(fat_start, fat_end - fat_start)?;
        self.fill(cluster_offset(BITMAP_CLUSTER), EXFAT_CLUSTER_BYTES as usize)?;
        self.fill(
            cluster_offset(EXFAT_ROOT_CLUSTER),
            (ROOT_CLUSTERS * EXFAT_CLUSTER_BYTES) as usize,
        )?;
        self.fill(
            cluster_offset(DOCS_CLUSTER),
            (DOCS_CLUSTERS * EXFAT_CLUSTER_BYTES) as usize,
        )?;
        self.set_fat(0, 0xFFFF_FFF8)?;
        self.set_fat(1, END_OF_CHAIN)?;
        self.set_fat(BITMAP_CLUSTER, END_OF_CHAIN)?;
        self.set_fat(UPCASE_CLUSTER, END_OF_CHAIN)?;
        self.write_chain(&[4, 5, 6, 7])?;
        self.mark_clusters(&system_clusters, true)?;
        self.write_upcase_table()?;
        self.root_slot = 0;
        self.docs_slot = 0;
        self.next_cluster = FIRST_FILE_CLUSTER;
        self.write_root_system_entries()?;
        self.write_docs_entry()
    } // End of fn quick_format.

    /// Writes the main boot sector, the boot checksum sector and the backup boot region.
    fn write_boot_region(&mut self) -> Result<(), ExfatImageError> {
        let volume_length: u64 = u64::from(HEAP_OFFSET_SECTORS + EXFAT_CLUSTER_COUNT);
        let fields: [(usize, &[u8]); 12] = [
            (0, &[0xEB, 0x76, 0x90]),
            (3, b"EXFAT   "),
            (72, &volume_length.to_le_bytes()),
            (80, &FAT_OFFSET_SECTORS.to_le_bytes()),
            (84, &FAT_LENGTH_SECTORS.to_le_bytes()),
            (88, &HEAP_OFFSET_SECTORS.to_le_bytes()),
            (92, &EXFAT_CLUSTER_COUNT.to_le_bytes()),
            (96, &EXFAT_ROOT_CLUSTER.to_le_bytes()),
            (100, &0x1234_5678_u32.to_le_bytes()),
            (104, &0x0100_u16.to_le_bytes()),
            (108, &[9, 0, 1, 0x80, 0xFF]),
            (510, &[0x55, 0xAA]),
        ];

        for (at, data) in fields {
            put(&mut self.bytes, at, data)?;
        } // End of for field.

        for extended in 1..9 {
            put(&mut self.bytes, extended * 512 + 510, &[0x55, 0xAA])?;
        } // End of for extended.

        let boot_sectors: &[u8] = self.bytes.get(..11 * 512).unwrap_or_default();
        let checksum: [u8; 4] = boot_checksum(boot_sectors).to_le_bytes();

        for word in 0..128 {
            put(&mut self.bytes, 11 * 512 + word * 4, &checksum)?;
        } // End of for word.

        let main: Vec<u8> = self.bytes.get(..12 * 512).unwrap_or_default().to_vec();

        put(&mut self.bytes, 12 * 512, &main)
    } // End of fn write_boot_region.

    /// Writes an up-case table mapping a-z to A-Z (other units map to themselves).
    fn write_upcase_table(&mut self) -> Result<(), ExfatImageError> {
        let start: usize = cluster_offset(UPCASE_CLUSTER);

        for unit in 0_u8..128 {
            let upper: u16 = u16::from(unit.to_ascii_uppercase());

            put(
                &mut self.bytes,
                start + usize::from(unit) * 2,
                &upper.to_le_bytes(),
            )?;
        } // End of for unit.

        Ok(())
    } // End of fn write_upcase_table.

    /// Writes the Volume Label, Allocation Bitmap and Up-case Table entries.
    fn write_root_system_entries(&mut self) -> Result<(), ExfatImageError> {
        let table_start: usize = cluster_offset(UPCASE_CLUSTER);
        let table: &[u8] = self
            .bytes
            .get(table_start..table_start + 256)
            .unwrap_or_default();
        let table_sum: u32 = table_checksum(table);
        let mut label: Vec<u8> = vec![0x83, 6];
        let mut bitmap: Vec<u8> = vec![0; 32];
        let mut upcase: Vec<u8> = vec![0; 32];

        label.extend("CANDOR".encode_utf16().flat_map(u16::to_le_bytes));
        label.resize(32, 0);
        put(&mut bitmap, 0, &[0x81])?;
        put(&mut bitmap, 20, &BITMAP_CLUSTER.to_le_bytes())?;
        put(
            &mut bitmap,
            24,
            &u64::from(EXFAT_CLUSTER_COUNT / 8).to_le_bytes(),
        )?;
        put(&mut upcase, 0, &[0x82])?;
        put(&mut upcase, 4, &table_sum.to_le_bytes())?;
        put(&mut upcase, 20, &UPCASE_CLUSTER.to_le_bytes())?;
        put(&mut upcase, 24, &256_u64.to_le_bytes())?;

        for entry in [label, bitmap, upcase] {
            self.append_set(Parent::Root, &entry)?;
        } // End of for entry.

        Ok(())
    } // End of fn write_root_system_entries.

    /// Writes the `Docs` directory's entry set in the root.
    fn write_docs_entry(&mut self) -> Result<(), ExfatImageError> {
        let length: u64 = u64::from(DOCS_CLUSTERS * EXFAT_CLUSTER_BYTES);
        let set: Vec<u8> = entry_set("Docs", 0x10, DOCS_CLUSTER, length, true)?;

        self.append_set(Parent::Root, &set)?;
        Ok(())
    } // End of fn write_docs_entry.

    /// Allocates `count` contiguous clusters from the next free one.
    fn allocate(&mut self, count: u32) -> Result<Vec<u32>, ExfatImageError> {
        let end: u32 = self
            .next_cluster
            .checked_add(count)
            .ok_or(ExfatImageError::HeapFull)?;
        let fits = end <= EXFAT_CLUSTER_COUNT + 2;

        if !fits {
            return Err(ExfatImageError::HeapFull);
        } // End of if not fits.

        let clusters: Vec<u32> = (self.next_cluster..end).collect();

        self.next_cluster = end;
        Ok(clusters)
    } // End of fn allocate.

    /// Writes a contiguous file with `NoFatChain` set.
    fn add_contiguous(&mut self, path: &str, content: Vec<u8>) -> Result<Placed, ExfatImageError> {
        let clusters: Vec<u32> = self.allocate(clusters_for(content.len()))?;

        self.place(path, content, clusters, true)
    } // End of fn add_contiguous.

    /// Writes a file on `clusters` linked by a FAT chain.
    fn add_chained(
        &mut self,
        path: &str,
        content: Vec<u8>,
        clusters: Vec<u32>,
    ) -> Result<Placed, ExfatImageError> {
        self.write_chain(&clusters)?;
        self.place(path, content, clusters, false)
    } // End of fn add_chained.

    /// Writes the content, marks the clusters and writes the entry set.
    fn place(
        &mut self,
        path: &str,
        content: Vec<u8>,
        clusters: Vec<u32>,
        no_fat_chain: bool,
    ) -> Result<Placed, ExfatImageError> {
        let (parent, name): (Parent, &str) = match path.strip_prefix("Docs/") {
            Some(name) => (Parent::Docs, name),
            None => (Parent::Root, path),
        }; // End of match strip_prefix.
        let first: u32 = clusters.first().copied().unwrap_or(0);
        let set: Vec<u8> = entry_set(name, 0x20, first, content.len() as u64, no_fat_chain)?;
        let entry_offset: usize = self.append_set(parent, &set)?;

        for (chunk, cluster) in content.chunks(EXFAT_CLUSTER_BYTES as usize).zip(&clusters) {
            put(&mut self.bytes, cluster_offset(*cluster), chunk)?;
        } // End of for chunk.

        self.mark_clusters(&clusters, true)?;
        Ok(Placed {
            path: path.to_owned(),
            content,
            clusters,
            entry_offset,
            entry_count: set.len() / 32,
        })
    } // End of fn place.

    /// Appends `set` to `parent`; returns its byte offset in the image.
    fn append_set(&mut self, parent: Parent, set: &[u8]) -> Result<usize, ExfatImageError> {
        let (start, capacity, slot): (usize, usize, &mut usize) = match parent {
            Parent::Root => (
                cluster_offset(EXFAT_ROOT_CLUSTER),
                (ROOT_CLUSTERS * EXFAT_CLUSTER_BYTES) as usize,
                &mut self.root_slot,
            ),
            Parent::Docs => (
                cluster_offset(DOCS_CLUSTER),
                (DOCS_CLUSTERS * EXFAT_CLUSTER_BYTES) as usize,
                &mut self.docs_slot,
            ),
        }; // End of match parent.
        let fits = *slot + set.len() < capacity;

        if !fits {
            return Err(ExfatImageError::DirectoryFull);
        } // End of if not fits.

        let at: usize = start + *slot;

        *slot += set.len();
        put(&mut self.bytes, at, set)?;
        Ok(at)
    } // End of fn append_set.

    /// Deletes a file: InUse cleared on each entry of its set, bitmap bits and FAT entries
    /// cleared.
    fn delete(&mut self, placed: &Placed) -> Result<(), ExfatImageError> {
        for index in 0..placed.entry_count {
            *byte_mut(&mut self.bytes, placed.entry_offset + index * 32)? &= 0x7F;
        } // End of for index.

        self.mark_clusters(&placed.clusters, false)?;

        for cluster in &placed.clusters {
            self.set_fat(*cluster, 0)?;
        } // End of for cluster.

        Ok(())
    } // End of fn delete.

    /// Zeroes the clusters (S5, TRIM-like).
    fn zero_clusters(&mut self, clusters: &[u32]) -> Result<(), ExfatImageError> {
        for cluster in clusters {
            self.fill(cluster_offset(*cluster), EXFAT_CLUSTER_BYTES as usize)?;
        } // End of for cluster.

        Ok(())
    } // End of fn zero_clusters.

    /// Sets or clears the Allocation Bitmap bits of `clusters`.
    fn mark_clusters(&mut self, clusters: &[u32], allocated: bool) -> Result<(), ExfatImageError> {
        let bitmap: usize = cluster_offset(BITMAP_CLUSTER);

        for cluster in clusters {
            let index: usize = cluster.saturating_sub(2) as usize;
            let mask: u8 = 1 << (index % 8);
            let byte: &mut u8 = byte_mut(&mut self.bytes, bitmap + index / 8)?;

            if allocated {
                *byte |= mask;
            } else {
                *byte &= !mask;
            } // End of if allocated.
        } // End of for cluster.

        Ok(())
    } // End of fn mark_clusters.

    /// Links `clusters` in the FAT, the last one ending the chain.
    fn write_chain(&mut self, clusters: &[u32]) -> Result<(), ExfatImageError> {
        for (current, next) in clusters.iter().zip(clusters.iter().skip(1)) {
            self.set_fat(*current, *next)?;
        } // End of for current.

        match clusters.last() {
            Some(last) => self.set_fat(*last, END_OF_CHAIN),
            None => Ok(()),
        } // End of match last.
    } // End of fn write_chain.

    /// Writes FAT entry `cluster`.
    fn set_fat(&mut self, cluster: u32, value: u32) -> Result<(), ExfatImageError> {
        let fat_start: usize = (FAT_OFFSET_SECTORS as usize) * EXFAT_CLUSTER_BYTES as usize;

        put(
            &mut self.bytes,
            fat_start + cluster as usize * 4,
            &value.to_le_bytes(),
        )
    } // End of fn set_fat.

    /// Zeroes `length` bytes from `start`.
    fn fill(&mut self, start: usize, length: usize) -> Result<(), ExfatImageError> {
        let zeroes: Vec<u8> = vec![0; length];

        put(&mut self.bytes, start, &zeroes)
    } // End of fn fill.

    /// The truth record of a placed file (its extents merged from its clusters).
    fn truth(
        &self,
        placed: &Placed,
        scenario: Scenario,
        expected: ExpectedOutcome,
        deleted: bool,
    ) -> TruthFile {
        TruthFile {
            path: placed.path.clone(),
            size: placed.content.len() as u64,
            sha256: sha256_hex(&placed.content),
            extents: extents_of(&placed.clusters, placed.content.len() as u64),
            scenario,
            expected,
            deleted,
        }
    } // End of fn truth.
} // End of impl Builder.

/// The merged byte extents of `clusters` holding `size` bytes.
fn extents_of(clusters: &[u32], size: u64) -> Vec<ByteExtent> {
    let cluster_bytes: u64 = u64::from(EXFAT_CLUSTER_BYTES);
    let mut extents: Vec<ByteExtent> = Vec::new();
    let mut remaining: u64 = size;

    for cluster in clusters {
        let offset: u64 = cluster_offset(*cluster) as u64;
        let length: u64 = remaining.min(cluster_bytes);
        let continues = extents
            .last()
            .is_some_and(|last: &ByteExtent| last.offset + last.length == offset);

        match extents.last_mut().filter(|_| continues) {
            Some(last) => last.length += length,
            None => extents.push(ByteExtent::new(offset, length)),
        } // End of match last.

        remaining -= length;
    } // End of for cluster.

    extents
} // End of fn extents_of.

/// A File, Stream Extension and File Name entry set (in use) with its checksum.
fn entry_set(
    name: &str,
    attributes: u16,
    first_cluster: u32,
    length: u64,
    no_fat_chain: bool,
) -> Result<Vec<u8>, ExfatImageError> {
    let units: Vec<u16> = name.encode_utf16().collect();
    let name_entries: usize = units.len().div_ceil(15);
    let mut set: Vec<u8> = vec![0; (2 + name_entries) * 32];
    let secondary_count: u8 = u8::try_from(1 + name_entries).unwrap_or(u8::MAX);
    let name_length: u8 = u8::try_from(units.len()).unwrap_or(u8::MAX);
    let flags: u8 = if no_fat_chain { 0x03 } else { 0x01 }; // End of if no_fat_chain.
    let timestamp: [u8; 4] = EXFAT_TEST_TIMESTAMP.to_le_bytes();
    let fields: [(usize, &[u8]); 12] = [
        (0, &[0x85, secondary_count]),
        (4, &attributes.to_le_bytes()),
        (8, &timestamp),
        (12, &timestamp),
        (16, &timestamp),
        (20, &[EXFAT_TEST_INCREMENT, EXFAT_TEST_INCREMENT]),
        (22, &[EXFAT_TEST_UTC_OFFSET; 3]),
        (32, &[0xC0, flags, 0, name_length]),
        (36, &name_hash(&units).to_le_bytes()),
        (40, &length.to_le_bytes()),
        (52, &first_cluster.to_le_bytes()),
        (56, &length.to_le_bytes()),
    ];

    for (at, data) in fields {
        put(&mut set, at, data)?;
    } // End of for field.

    for (index, unit) in units.iter().enumerate() {
        let entry: usize = 2 + index / 15;

        put(&mut set, entry * 32, &[0xC1])?;
        put(
            &mut set,
            entry * 32 + 2 + (index % 15) * 2,
            &unit.to_le_bytes(),
        )?;
    } // End of for index.

    let checksum: u16 = candor_fs_parsers::exfat::entry_set::set_checksum(&set);

    put(&mut set, 2, &checksum.to_le_bytes())?;
    Ok(set)
} // End of fn entry_set.

/// `NameHash` (7.6.4) over the up-cased name (ASCII up-casing, as the image's table).
fn name_hash(units: &[u16]) -> u16 {
    units.iter().fold(0_u16, |hash, unit| {
        let is_lower = (u16::from(b'a')..=u16::from(b'z')).contains(unit);
        let upper: u16 = if is_lower { unit - 32 } else { *unit }; // End of if is_lower.
        let [low, high] = upper.to_le_bytes();
        let first: u16 = hash.rotate_right(1).wrapping_add(u16::from(low));

        first.rotate_right(1).wrapping_add(u16::from(high))
    }) // End of closure hash.
} // End of fn name_hash.

/// The boot checksum (3.4) of the first 11 sectors, skipping `VolumeFlags` and `PercentInUse`.
fn boot_checksum(sectors: &[u8]) -> u32 {
    sectors
        .iter()
        .enumerate()
        .filter(|(index, _)| !matches!(index, 106 | 107 | 112))
        .fold(0_u32, |sum, (_, byte)| {
            sum.rotate_right(1).wrapping_add(u32::from(*byte))
        })
} // End of fn boot_checksum.

/// The up-case table checksum (7.2.2).
fn table_checksum(table: &[u8]) -> u32 {
    table.iter().fold(0_u32, |sum, byte| {
        sum.rotate_right(1).wrapping_add(u32::from(*byte))
    })
} // End of fn table_checksum.

#[cfg(test)]
mod tests {
    use super::*;
    use candor_fs_parsers::exfat::boot::parse_boot_sector;
    use candor_fs_parsers::exfat::entry_set::parse_directory;

    #[test]
    fn the_boot_sector_parses_and_the_deleted_set_is_not_in_use() {
        let image = exfat_image(Scenario::S2).unwrap();
        let boot = parse_boot_sector(&image.bytes[..512]).unwrap();
        let docs = cluster_offset(DOCS_CLUSTER);
        let sets = parse_directory(&image.bytes[docs..docs + 1024]).unwrap();

        assert_eq!(boot.cluster_count, EXFAT_CLUSTER_COUNT);
        assert_eq!(sets.len(), 2);
        assert!(!sets[0].in_use);
        assert!(sets[1].in_use);
        assert_eq!(image.truth.files[0].extents.len(), 1);
    }

    #[test]
    fn s3_has_two_extents_and_s7_is_refused() {
        let image = exfat_image(Scenario::S3).unwrap();

        assert_eq!(image.truth.files[0].extents.len(), 2);
        assert_eq!(
            exfat_image(Scenario::S7).unwrap_err(),
            ExfatImageError::Unsupported(Scenario::S7)
        );
    }
}
