//! A minimal synthetic NTFS image (boot sector, `$MFT` records, `$Bitmap`) for scanner tests.
//!
//! [`NtfsImageBuilder`] lays out a small volume in memory: the boot sector in cluster 0, a
//! one-cluster `$MFTMirr` at cluster 2, `$MFT` (32 records of 1024 bytes) from cluster 4 and
//! `$Bitmap` at cluster 12, with records 0 (`$MFT`), 1 (`$MFTMirr`), 5 (the root) and 6
//! (`$Bitmap`). User records start at 16. Deletion follows Candor's model of what Windows does:
//! the in-use flag is cleared, the sequence number goes up by one and the clusters are freed in
//! `$Bitmap`, while the record and the content stay. The image is labelled synthetic: it encodes
//! that model, not Windows itself (part H.2, tests).
//!
//! [`scenario_image`] builds scenarios S1 to S5 with a live control file and its ground truth.

use std::collections::BTreeMap;

use candor_fs_parsers::FormatError;
use candor_fs_parsers::extent::ByteExtent;
use candor_fs_parsers::ntfs::boot::{NtfsBoot, encode_boot_sector};
use candor_fs_parsers::ntfs::record::{
    FileReference, NtfsData, NtfsFileName, NtfsRecord, NtfsTimes, encode_file_record,
};
use candor_fs_parsers::ntfs::runlist::DataRun;

use crate::images::truth::{
    ExpectedOutcome, GroundTruth, Scenario, SyntheticImage, TruthFile, sha256_hex,
};

/// Bytes per sector.
pub const SECTOR_BYTES: u16 = 512;

/// Bytes per cluster.
pub const CLUSTER_BYTES: u32 = 4096;

/// Bytes per FILE record.
pub const RECORD_BYTES: u32 = 1024;

/// Clusters in the default volume (1 MiB).
pub const DEFAULT_CLUSTER_COUNT: u64 = 256;

/// The first cluster of `$MFT`.
pub const MFT_LCN: u64 = 4;

/// The first cluster of `$MFTMirr`.
pub const MFT_MIRROR_LCN: u64 = 2;

/// The cluster of `$Bitmap`'s data.
pub const BITMAP_LCN: u64 = 12;

/// Records in `$MFT`.
pub const MFT_RECORDS: u64 = 32;

/// The root directory's record.
pub const ROOT_RECORD: u64 = 5;

/// The first record the builder gives to user files and directories.
pub const FIRST_USER_RECORD: u64 = 16;

/// The `$MFT` record.
const MFT_RECORD: u64 = 0;

/// The `$MFTMirr` record.
const MIRROR_RECORD: u64 = 1;

/// The `$Bitmap` record.
const BITMAP_RECORD: u64 = 6;

/// Records `$MFTMirr` copies.
const MIRROR_RECORDS: u64 = 4;

/// The FILETIME every synthetic record carries (2026-01-01, as ticks).
const SYNTHETIC_TIME: u64 = 134_115_840_000_000_000;

/// The volume serial of synthetic images.
const SERIAL: u64 = 0x0C0F_FEE0_5EED_0001;

/// Why the builder could not do what it was asked.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum NtfsImageError {
    /// A record or the boot sector could not be encoded.
    #[error("synthetic ntfs: {0}")]
    Encode(#[from] FormatError),
    /// `$MFT` has no free record left.
    #[error("synthetic ntfs: no free mft record")]
    MftFull,
    /// A record number the builder does not hold.
    #[error("synthetic ntfs: record {0} does not exist")]
    UnknownRecord(u64),
    /// A cluster range outside the volume, or one that is already allocated.
    #[error("synthetic ntfs: clusters {first}..+{count} are not free inside the volume")]
    ClustersUnavailable {
        /// The first cluster.
        first: u64,
        /// The cluster count.
        count: u64,
    },
    /// The content does not fit the runs, or the runs leave a whole cluster unused.
    #[error("synthetic ntfs: {size} bytes do not fit the runs exactly")]
    SizeMismatch {
        /// The content size.
        size: u64,
    },
} // End of enum NtfsImageError.

/// Builds a synthetic NTFS image in memory.
#[derive(Debug, Clone)]
pub struct NtfsImageBuilder {
    /// The image bytes.
    bytes: Vec<u8>,
    /// The clusters `$Bitmap` marks allocated.
    allocated: Vec<bool>,
    /// The FILE records by number.
    records: BTreeMap<u64, NtfsRecord>,
} // End of struct NtfsImageBuilder.

impl Default for NtfsImageBuilder {
    fn default() -> Self {
        Self::new()
    } // End of fn default.
} // End of impl Default for NtfsImageBuilder.

impl NtfsImageBuilder {
    /// A volume of [`DEFAULT_CLUSTER_COUNT`] clusters with the system records in place.
    #[must_use]
    pub fn new() -> Self {
        let cluster_count: u64 = DEFAULT_CLUSTER_COUNT;
        let image_bytes: usize = cluster_index(cluster_count) * CLUSTER_BYTES as usize;
        let mut builder = Self {
            bytes: vec![0; image_bytes],
            allocated: vec![false; cluster_index(cluster_count)],
            records: BTreeMap::new(),
        };

        builder.add_system_records();

        builder
    } // End of fn new.

    /// Adds `$MFT`, `$MFTMirr`, the root and `$Bitmap`, and marks their clusters allocated.
    fn add_system_records(&mut self) {
        let mft_clusters: u64 = MFT_RECORDS * u64::from(RECORD_BYTES) / u64::from(CLUSTER_BYTES);
        let bitmap_bytes: u64 = (self.cluster_count() / 8).next_multiple_of(8);
        let system: [(u64, &str, u64, u64, u64); 3] = [
            (
                MFT_RECORD,
                "$MFT",
                MFT_LCN,
                mft_clusters,
                mft_clusters * u64::from(CLUSTER_BYTES),
            ),
            (
                MIRROR_RECORD,
                "$MFTMirr",
                MFT_MIRROR_LCN,
                1,
                u64::from(CLUSTER_BYTES),
            ),
            (BITMAP_RECORD, "$Bitmap", BITMAP_LCN, 1, bitmap_bytes),
        ];

        // Cluster 0 holds the boot sector.
        self.mark(0, 1, true);

        for (number, name, lcn, clusters, size) in system {
            let runs: Vec<DataRun> = vec![DataRun {
                lcn: Some(lcn),
                clusters,
            }];
            let data = NtfsData::NonResident {
                runs,
                size,
                compressed: false,
                encrypted: false,
            };

            self.mark(lcn, clusters, true);
            self.records.insert(
                number,
                live_record(number, 1, name, ROOT_RECORD, false, data),
            );
        } // End of for number.

        let root: NtfsRecord = live_record(
            ROOT_RECORD,
            ROOT_RECORD as u16,
            ".",
            ROOT_RECORD,
            true,
            NtfsData::Missing,
        );

        self.records.insert(ROOT_RECORD, root);
    } // End of fn add_system_records.

    /// The number of clusters in the volume.
    #[must_use]
    pub fn cluster_count(&self) -> u64 {
        u64::try_from(self.allocated.len()).unwrap_or(u64::MAX)
    } // End of fn cluster_count.

    /// The reference (number and sequence) of record `number`.
    ///
    /// # Errors
    ///
    /// [`NtfsImageError::UnknownRecord`] when the record does not exist.
    pub fn reference(&self, number: u64) -> Result<FileReference, NtfsImageError> {
        let record: &NtfsRecord = self
            .records
            .get(&number)
            .ok_or(NtfsImageError::UnknownRecord(number))?;

        Ok(FileReference {
            record: number,
            sequence: record.sequence,
        })
    } // End of fn reference.

    /// Adds a live directory named `name` under `parent`; returns its record number.
    ///
    /// # Errors
    ///
    /// [`NtfsImageError`] when `$MFT` is full or `parent` does not exist.
    pub fn add_directory(&mut self, name: &str, parent: u64) -> Result<u64, NtfsImageError> {
        let parent_reference: FileReference = self.reference(parent)?;
        let number: u64 = self.free_record()?;
        let mut record: NtfsRecord = live_record(number, 1, name, parent, true, NtfsData::Missing);

        set_parent(&mut record, parent_reference);
        self.records.insert(number, record);

        Ok(number)
    } // End of fn add_directory.

    /// Adds a live file whose content sits inside its record.
    ///
    /// # Errors
    ///
    /// [`NtfsImageError`] when `$MFT` is full or `parent` does not exist.
    pub fn add_resident_file(
        &mut self,
        name: &str,
        parent: u64,
        content: &[u8],
    ) -> Result<u64, NtfsImageError> {
        let data = NtfsData::Resident(content.to_vec());

        self.insert_file(name, parent, data)
    } // End of fn add_resident_file.

    /// Adds a live file stored in `runs` (sparse runs are not written); the content must end
    /// inside the last run's last cluster.
    ///
    /// # Errors
    ///
    /// [`NtfsImageError`] when a cluster is outside the volume or allocated, the content does
    /// not fit the runs exactly, `$MFT` is full or `parent` does not exist.
    pub fn add_file(
        &mut self,
        name: &str,
        parent: u64,
        content: &[u8],
        runs: &[DataRun],
    ) -> Result<u64, NtfsImageError> {
        check_fit(content, runs)?;
        self.check_free(runs)?;
        self.write_runs(content, runs);

        for run in runs {
            if let Some(lcn) = run.lcn {
                self.mark(lcn, run.clusters, true);
            } // End of if let lcn.
        } // End of for run.

        let data = NtfsData::NonResident {
            runs: runs.to_vec(),
            size: len_u64(content),
            compressed: false,
            encrypted: false,
        };

        self.insert_file(name, parent, data)
    } // End of fn add_file.

    /// Sets the compressed and encrypted flags of a non-resident file's `$DATA`.
    ///
    /// # Errors
    ///
    /// [`NtfsImageError::UnknownRecord`] when the record does not exist.
    pub fn set_data_flags(
        &mut self,
        number: u64,
        compressed: bool,
        encrypted: bool,
    ) -> Result<(), NtfsImageError> {
        let record: &mut NtfsRecord = self.record_mut(number)?;

        if let NtfsData::NonResident {
            compressed: is_compressed,
            encrypted: is_encrypted,
            ..
        } = &mut record.data
        {
            *is_compressed = compressed;
            *is_encrypted = encrypted;
        } // End of if let NonResident.

        Ok(())
    } // End of fn set_data_flags.

    /// Deletes record `number` the way Candor models Windows: the in-use flag is cleared, the
    /// sequence number goes up and its clusters are freed; content and record stay.
    ///
    /// # Errors
    ///
    /// [`NtfsImageError::UnknownRecord`] when the record does not exist.
    pub fn delete(&mut self, number: u64) -> Result<(), NtfsImageError> {
        let record: &mut NtfsRecord = self.record_mut(number)?;

        record.in_use = false;
        record.sequence = record.sequence.wrapping_add(1);

        let runs: Vec<DataRun> = data_runs(&record.data);

        for run in runs {
            if let Some(lcn) = run.lcn {
                self.mark(lcn, run.clusters, false);
            } // End of if let lcn.
        } // End of for run.

        Ok(())
    } // End of fn delete.

    /// Reuses record `number` for a new live directory (its sequence number goes up again).
    ///
    /// # Errors
    ///
    /// [`NtfsImageError`] when either record does not exist.
    pub fn reuse_as_directory(
        &mut self,
        number: u64,
        name: &str,
        parent: u64,
    ) -> Result<(), NtfsImageError> {
        let parent_reference: FileReference = self.reference(parent)?;
        let old_sequence: u16 = self.reference(number)?.sequence;
        let sequence: u16 = old_sequence.wrapping_add(1);
        let mut record: NtfsRecord =
            live_record(number, sequence, name, parent, true, NtfsData::Missing);

        set_parent(&mut record, parent_reference);
        self.records.insert(number, record);

        Ok(())
    } // End of fn reuse_as_directory.

    /// Overwrites `count` clusters from `first` with zeroes (TRIM-like), allocation unchanged.
    pub fn zero_clusters(&mut self, first: u64, count: u64) {
        let range: Option<(usize, usize)> = self.byte_range(first, count);

        if let Some((start, end)) = range {
            self.bytes
                .get_mut(start..end)
                .into_iter()
                .flatten()
                .for_each(|byte| *byte = 0);
        } // End of if let range.
    } // End of fn zero_clusters.

    /// The image bytes and ground truth `truth` (named `image`, labelled synthetic).
    ///
    /// # Errors
    ///
    /// [`NtfsImageError::Encode`] when a record or the boot sector cannot be encoded.
    pub fn build(
        mut self,
        image: &str,
        files: Vec<TruthFile>,
    ) -> Result<SyntheticImage, NtfsImageError> {
        self.write_boot_sector()?;
        self.write_records()?;
        self.write_bitmap();

        let truth = GroundTruth {
            image: image.to_owned(),
            file_system: "ntfs".to_owned(),
            synthetic: true,
            files,
        };

        Ok(SyntheticImage {
            bytes: self.bytes,
            truth,
        })
    } // End of fn build.

    /// Inserts a live file record under `parent`.
    fn insert_file(
        &mut self,
        name: &str,
        parent: u64,
        data: NtfsData,
    ) -> Result<u64, NtfsImageError> {
        let parent_reference: FileReference = self.reference(parent)?;
        let number: u64 = self.free_record()?;
        let mut record: NtfsRecord = live_record(number, 1, name, parent, false, data);

        set_parent(&mut record, parent_reference);
        self.records.insert(number, record);

        Ok(number)
    } // End of fn insert_file.

    /// The record `number`, mutable.
    fn record_mut(&mut self, number: u64) -> Result<&mut NtfsRecord, NtfsImageError> {
        self.records
            .get_mut(&number)
            .ok_or(NtfsImageError::UnknownRecord(number))
    } // End of fn record_mut.

    /// The first record number from [`FIRST_USER_RECORD`] no record uses.
    fn free_record(&self) -> Result<u64, NtfsImageError> {
        (FIRST_USER_RECORD..MFT_RECORDS)
            .find(|number| !self.records.contains_key(number))
            .ok_or(NtfsImageError::MftFull)
    } // End of fn free_record.

    /// Fails unless every stored run is inside the volume and free.
    fn check_free(&self, runs: &[DataRun]) -> Result<(), NtfsImageError> {
        for run in runs {
            let Some(lcn) = run.lcn else {
                continue;
            }; // End of let-else lcn.
            let end: Option<u64> = lcn.checked_add(run.clusters);
            let is_inside = end.is_some_and(|end| end <= self.cluster_count());
            let is_free =
                is_inside && (lcn..lcn + run.clusters).all(|cluster| !self.is_marked(cluster));

            if !is_free {
                return Err(NtfsImageError::ClustersUnavailable {
                    first: lcn,
                    count: run.clusters,
                });
            } // End of if not is_free.
        } // End of for run.

        Ok(())
    } // End of fn check_free.

    /// Writes `content` into the stored runs, in file order (sparse runs are skipped).
    fn write_runs(&mut self, content: &[u8], runs: &[DataRun]) {
        let mut position: usize = 0;
        let cluster_bytes: usize = CLUSTER_BYTES as usize;

        for run in runs {
            let run_bytes: usize = cluster_index(run.clusters).saturating_mul(cluster_bytes);
            let end: usize = position.saturating_add(run_bytes).min(content.len());
            let piece: &[u8] = content.get(position..end).unwrap_or_default();

            if let Some((start, _)) = run.lcn.and_then(|lcn| self.byte_range(lcn, run.clusters))
                && let Some(slot) = self.bytes.get_mut(start..start.saturating_add(piece.len()))
            {
                slot.copy_from_slice(piece);
            } // End of if let slot.

            position = end;
        } // End of for run.
    } // End of fn write_runs.

    /// The byte range of `count` clusters from `first`, when inside the image.
    fn byte_range(&self, first: u64, count: u64) -> Option<(usize, usize)> {
        let cluster_bytes: u64 = u64::from(CLUSTER_BYTES);
        let start: usize = usize::try_from(first.checked_mul(cluster_bytes)?).ok()?;
        let length: usize = usize::try_from(count.checked_mul(cluster_bytes)?).ok()?;
        let end: usize = start.checked_add(length)?;
        let is_inside = end <= self.bytes.len();

        is_inside.then_some((start, end))
    } // End of fn byte_range.

    /// Sets the allocation of `count` clusters from `first`.
    fn mark(&mut self, first: u64, count: u64, allocated: bool) {
        for cluster in first..first.saturating_add(count) {
            if let Some(slot) = self.allocated.get_mut(cluster_index(cluster)) {
                *slot = allocated;
            } // End of if let slot.
        } // End of for cluster.
    } // End of fn mark.

    /// True when `cluster` is allocated.
    fn is_marked(&self, cluster: u64) -> bool {
        self.allocated
            .get(cluster_index(cluster))
            .copied()
            .unwrap_or(true)
    } // End of fn is_marked.

    /// Writes the boot sector into cluster 0.
    fn write_boot_sector(&mut self) -> Result<(), NtfsImageError> {
        let total_bytes: u64 = len_u64(&self.bytes);
        let boot = NtfsBoot {
            bytes_per_sector: SECTOR_BYTES,
            cluster_bytes: CLUSTER_BYTES,
            total_sectors: total_bytes / u64::from(SECTOR_BYTES),
            mft_lcn: MFT_LCN,
            mft_mirror_lcn: MFT_MIRROR_LCN,
            record_bytes: RECORD_BYTES,
            serial: SERIAL,
        };
        let sector: Vec<u8> = encode_boot_sector(&boot)?;

        self.write_bytes(0, &sector);

        Ok(())
    } // End of fn write_boot_sector.

    /// Encodes every record into `$MFT`, and the first four into `$MFTMirr`.
    fn write_records(&mut self) -> Result<(), NtfsImageError> {
        let mut encoded: Vec<(u64, Vec<u8>)> = Vec::with_capacity(self.records.len());

        for (number, record) in &self.records {
            let bytes: Vec<u8> = encode_file_record(record, RECORD_BYTES)?;

            encoded.push((*number, bytes));
        } // End of for number.

        for (number, bytes) in encoded {
            let record_offset: u64 = number * u64::from(RECORD_BYTES);
            let is_mirrored = number < MIRROR_RECORDS;

            self.write_bytes(MFT_LCN * u64::from(CLUSTER_BYTES) + record_offset, &bytes);

            if is_mirrored {
                self.write_bytes(
                    MFT_MIRROR_LCN * u64::from(CLUSTER_BYTES) + record_offset,
                    &bytes,
                );
            } // End of if is_mirrored.
        } // End of for number.

        Ok(())
    } // End of fn write_records.

    /// Writes `$Bitmap` (bit `n` of byte `n / 8` is cluster `n`, 1 = allocated).
    fn write_bitmap(&mut self) {
        let mut bitmap: Vec<u8> = vec![0; self.allocated.len().div_ceil(8)];

        for (cluster, is_allocated) in self.allocated.iter().enumerate() {
            if let (true, Some(byte)) = (*is_allocated, bitmap.get_mut(cluster / 8)) {
                *byte |= 1 << (cluster % 8);
            } // End of if let byte.
        } // End of for cluster.

        self.write_bytes(BITMAP_LCN * u64::from(CLUSTER_BYTES), &bitmap);
    } // End of fn write_bitmap.

    /// Copies `value` into the image at `offset` (a range past the end is ignored).
    fn write_bytes(&mut self, offset: u64, value: &[u8]) {
        let start: usize = usize::try_from(offset).unwrap_or(usize::MAX);
        let end: usize = start.saturating_add(value.len());

        if let Some(slot) = self.bytes.get_mut(start..end) {
            slot.copy_from_slice(value);
        } // End of if let slot.
    } // End of fn write_bytes.
} // End of impl NtfsImageBuilder.

/// A live record with one Win32 name under `parent` (sequence 1 of the parent is replaced by
/// [`set_parent`] for user records).
fn live_record(
    number: u64,
    sequence: u16,
    name: &str,
    parent: u64,
    is_directory: bool,
    data: NtfsData,
) -> NtfsRecord {
    let times = NtfsTimes {
        created: SYNTHETIC_TIME,
        modified: SYNTHETIC_TIME + 10,
        mft_changed: SYNTHETIC_TIME + 20,
        accessed: SYNTHETIC_TIME + 30,
    };
    let file_name = NtfsFileName {
        parent: FileReference {
            record: parent,
            sequence: if parent == ROOT_RECORD {
                ROOT_RECORD as u16
            } else {
                1
            },
        },
        name: name.encode_utf16().collect(),
        namespace: 1,
        times,
    };

    NtfsRecord {
        number,
        sequence,
        in_use: true,
        is_directory,
        base: None,
        standard_times: Some(times),
        file_attributes: if is_directory { 0x10 } else { 0x20 },
        names: vec![file_name],
        data,
        other_runs: Vec::new(),
    }
} // End of fn live_record.

/// Points every name of `record` at `parent`.
fn set_parent(record: &mut NtfsRecord, parent: FileReference) {
    for name in &mut record.names {
        name.parent = parent;
    } // End of for name.
} // End of fn set_parent.

/// The runs of non-resident data (none otherwise).
fn data_runs(data: &NtfsData) -> Vec<DataRun> {
    match data {
        NtfsData::NonResident { runs, .. } => runs.clone(),
        NtfsData::Missing | NtfsData::Resident(_) => Vec::new(),
    } // End of match data.
} // End of fn data_runs.

/// Fails unless `content` ends inside the last cluster the runs cover.
fn check_fit(content: &[u8], runs: &[DataRun]) -> Result<(), NtfsImageError> {
    let size: u64 = len_u64(content);
    let clusters: u64 = runs.iter().map(|run| run.clusters).sum();
    let capacity: u64 = clusters.saturating_mul(u64::from(CLUSTER_BYTES));
    let fits = size <= capacity && capacity - size < u64::from(CLUSTER_BYTES);

    if fits {
        Ok(())
    } else {
        Err(NtfsImageError::SizeMismatch { size })
    } // End of if fits.
} // End of fn check_fit.

/// A cluster number as an index (saturating on 32-bit targets).
fn cluster_index(cluster: u64) -> usize {
    usize::try_from(cluster).unwrap_or(usize::MAX)
} // End of fn cluster_index.

/// A length as `u64`.
fn len_u64(bytes: &[u8]) -> u64 {
    u64::try_from(bytes.len()).unwrap_or(u64::MAX)
} // End of fn len_u64.

/// Deterministic content of `size` bytes: a readable label, then xorshift bytes. The label keeps
/// the start free of any carving signature.
#[must_use]
pub fn synthetic_content(label: &str, size: usize) -> Vec<u8> {
    let mut content: Vec<u8> = Vec::with_capacity(size);
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15 ^ len_u64(label.as_bytes());

    content.extend(label.bytes().take(size));

    while content.len() < size {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        content.extend(state.to_le_bytes().into_iter().take(size - content.len()));
    } // End of while content.

    content
} // End of fn synthetic_content.

/// The byte extents of `size` bytes stored in `runs` (sparse runs give none).
#[must_use]
pub fn run_extents(runs: &[DataRun], size: u64) -> Vec<ByteExtent> {
    let cluster_bytes: u64 = u64::from(CLUSTER_BYTES);
    let mut remaining: u64 = size;
    let mut extents: Vec<ByteExtent> = Vec::new();

    for run in runs {
        let length: u64 = run.clusters.saturating_mul(cluster_bytes).min(remaining);

        if let Some(lcn) = run.lcn {
            extents.push(ByteExtent::new(lcn.saturating_mul(cluster_bytes), length));
        } // End of if let lcn.

        remaining -= length;
    } // End of for run.

    extents
} // End of fn run_extents.

/// One contiguous run.
fn run(lcn: u64, clusters: u64) -> DataRun {
    DataRun {
        lcn: Some(lcn),
        clusters,
    }
} // End of fn run.

/// A file of the scenario image.
struct ScenarioFile {
    /// The name under `docs`.
    name: &'static str,
    /// The content size.
    size: usize,
    /// The runs (empty for resident content).
    runs: Vec<DataRun>,
    /// The scenario.
    scenario: Scenario,
    /// The expected outcome.
    expected: ExpectedOutcome,
} // End of struct ScenarioFile.

/// The files of [`scenario_image`], in creation order.
fn scenario_files() -> Vec<ScenarioFile> {
    let cluster: usize = CLUSTER_BYTES as usize;

    vec![
        ScenarioFile {
            name: "s1-small.txt",
            size: 300,
            runs: Vec::new(),
            scenario: Scenario::S1,
            expected: ExpectedOutcome::Intact,
        },
        ScenarioFile {
            name: "s2-large.bin",
            size: 10 * cluster - 100,
            runs: vec![run(20, 10)],
            scenario: Scenario::S2,
            expected: ExpectedOutcome::Intact,
        },
        ScenarioFile {
            name: "s3-fragmented.bin",
            size: 7 * cluster - 10,
            runs: vec![run(50, 3), run(36, 2), run(60, 2)],
            scenario: Scenario::S3,
            expected: ExpectedOutcome::Intact,
        },
        ScenarioFile {
            name: "s4-partial.bin",
            size: 8 * cluster,
            runs: vec![run(70, 4), run(80, 4)],
            scenario: Scenario::S4,
            expected: ExpectedOutcome::PartiallyOverwritten,
        },
        ScenarioFile {
            name: "s5-trimmed.bin",
            size: 5 * cluster - 1,
            runs: vec![run(90, 5)],
            scenario: Scenario::S5,
            expected: ExpectedOutcome::Unrecoverable,
        },
    ]
} // End of fn scenario_files.

/// The synthetic NTFS image of scenarios S1 to S5 under `docs`, plus the live file
/// `docs/live.bin` written over half of S4 after S4 was deleted; S5's clusters are zeroed.
///
/// # Errors
///
/// [`NtfsImageError`] when the layout does not fit (a bug in this builder).
pub fn scenario_image() -> Result<SyntheticImage, NtfsImageError> {
    let mut builder = NtfsImageBuilder::new();
    let docs: u64 = builder.add_directory("docs", ROOT_RECORD)?;
    let mut truth: Vec<TruthFile> = Vec::new();

    for file in scenario_files() {
        let content: Vec<u8> = synthetic_content(file.name, file.size);
        let is_resident = file.runs.is_empty();
        let number: u64 = if is_resident {
            builder.add_resident_file(file.name, docs, &content)?
        } else {
            builder.add_file(file.name, docs, &content, &file.runs)?
        }; // End of if is_resident.

        builder.delete(number)?;
        truth.push(truth_file(&file, &content, true));
    } // End of for file.

    // S4: a live file takes the second half of the deleted file's clusters.
    let live = ScenarioFile {
        name: "live.bin",
        size: 4 * CLUSTER_BYTES as usize,
        runs: vec![run(80, 4)],
        scenario: Scenario::S4,
        expected: ExpectedOutcome::Intact,
    };
    let live_content: Vec<u8> = synthetic_content(live.name, live.size);

    builder.add_file(live.name, docs, &live_content, &live.runs)?;
    truth.push(truth_file(&live, &live_content, false));

    // S5: the freed clusters are zeroed.
    builder.zero_clusters(90, 5);

    builder.build("ntfs-synthetic-s1-s5", truth)
} // End of fn scenario_image.

/// The ground-truth entry of a scenario file under `docs`.
fn truth_file(file: &ScenarioFile, content: &[u8], deleted: bool) -> TruthFile {
    let size: u64 = len_u64(content);

    TruthFile {
        path: format!("docs/{}", file.name),
        size,
        sha256: sha256_hex(content),
        extents: run_extents(&file.runs, size),
        scenario: file.scenario,
        expected: file.expected,
        deleted,
    }
} // End of fn truth_file.

#[cfg(test)]
mod tests {
    use candor_fs_parsers::ntfs::boot::parse_boot_sector;
    use candor_fs_parsers::ntfs::record::parse_file_record;

    use super::*;

    fn record_at(image: &[u8], number: u64) -> NtfsRecord {
        let offset =
            (MFT_LCN * u64::from(CLUSTER_BYTES) + number * u64::from(RECORD_BYTES)) as usize;

        parse_file_record(&image[offset..offset + RECORD_BYTES as usize], number).unwrap()
    }

    #[test]
    fn scenario_image_has_a_boot_sector_records_and_truth() {
        let image = scenario_image().unwrap();
        let boot = parse_boot_sector(&image.bytes[..512]).unwrap();

        assert_eq!(boot.cluster_bytes, CLUSTER_BYTES);
        assert_eq!(image.bytes.len(), 256 * 4096);
        assert!(image.truth.synthetic);
        assert_eq!(image.truth.files.len(), 6);
        assert!(record_at(&image.bytes, 0).in_use);
        assert!(record_at(&image.bytes, 5).is_directory);

        let deleted = record_at(&image.bytes, 17);

        assert!(!deleted.in_use);
        assert_eq!(deleted.sequence, 2);
    }

    #[test]
    fn deleted_content_stays_and_s5_is_zeroed() {
        let image = scenario_image().unwrap();
        let s2 = &image.truth.files[1];
        let extent = s2.extents[0];
        let start = extent.offset as usize;
        let stored = &image.bytes[start..start + extent.length as usize];

        assert_eq!(sha256_hex(stored), s2.sha256);
        assert!(
            image.bytes[90 * 4096..95 * 4096]
                .iter()
                .all(|byte| *byte == 0)
        );
        // Bitmap: cluster 20 (S2) free, cluster 80 (live file) allocated.
        let bitmap = &image.bytes[12 * 4096..12 * 4096 + 32];

        assert_eq!(bitmap[20 / 8] & (1 << (20 % 8)), 0);
        assert_ne!(bitmap[80 / 8] & (1 << (80 % 8)), 0);
    }

    #[test]
    fn allocated_clusters_and_misfit_content_are_refused() {
        let mut builder = NtfsImageBuilder::new();
        let content = synthetic_content("x", 4096);

        assert!(matches!(
            builder.add_file("a", ROOT_RECORD, &content, &[run(MFT_LCN, 1)]),
            Err(NtfsImageError::ClustersUnavailable { .. })
        ));
        assert!(matches!(
            builder.add_file("a", ROOT_RECORD, &content, &[run(40, 2)]),
            Err(NtfsImageError::SizeMismatch { .. })
        ));
        assert!(matches!(
            builder.add_file("a", 99, &content, &[run(40, 1)]),
            Err(NtfsImageError::UnknownRecord(99))
        ));
    }
}
