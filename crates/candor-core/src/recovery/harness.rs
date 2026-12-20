//! The recovery measurement harness: reads ground-truth manifests (the JSON shape of
//! `candor_testkit::images::GroundTruth`), matches candidates, and computes found/deleted,
//! byte-exact SHA-256 matches, names and paths recovered, the condition confusion matrix and
//! false positives; writes `recovery-metrics.json`.
//!
//! Matching (one truth file per candidate, first rule that hits):
//! 1. the candidate's full path equals the truth path (case-insensitive, `\` and `/` alike);
//! 2. the SHA-256 of the candidate's content equals the truth SHA-256;
//! 3. the candidate's first stored byte equals the truth file's first extent offset;
//! 4. the candidate's name equals the truth file name and the sizes are equal.
//!
//! A candidate that matches no truth file, deleted or live, is a false positive. Nothing is
//! estimated: a number the harness cannot measure is not reported.

use std::collections::HashMap;
use std::path::Path;

use candor_fs_parsers::extent::ByteExtent;
use candor_os::{BlockSource, CancelToken};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::recovery::error::RecoveryError;
use crate::recovery::model::{
    CandidateData, Condition, PathState, RecoveryCandidate, RecoverySource, Verification,
};
use crate::recovery::read::stream_pieces;

/// The file name the harness writes.
pub const METRICS_FILE_NAME: &str = "recovery-metrics.json";

/// The schema version of the metrics file.
pub const METRICS_SCHEMA_VERSION: u32 = 1;

/// A recovery scenario of part H.2 "Tests" (same JSON as the testkit's `Scenario`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TruthScenario {
    /// Small NTFS file with resident data, deleted.
    S1,
    /// Large contiguous file, deleted.
    S2,
    /// Fragmented file, deleted.
    S3,
    /// S2, then partly overwritten.
    S4,
    /// Freed clusters zeroed (TRIM-like).
    S5,
    /// Quick format after S2.
    S6,
    /// Shell delete to the Recycle Bin, and Shift+Delete.
    S7,
} // End of enum TruthScenario.

/// What the scan must report (same JSON as the testkit's `ExpectedOutcome`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TruthExpectation {
    /// Condition Intact.
    Intact,
    /// Condition PartiallyOverwritten.
    PartiallyOverwritten,
    /// Condition Unrecoverable.
    Unrecoverable,
    /// Found, with verification StructureInvalid.
    StructureInvalid,
    /// Only carving finds it.
    CarvingOnly,
    /// A `$I`/`$R` pair is found.
    InRecycleBin,
    /// Nothing is in the bin.
    NotInRecycleBin,
} // End of enum TruthExpectation.

/// One file of an image (same JSON as the testkit's `TruthFile`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TruthEntry {
    /// The path inside the volume, `/`-separated, from the root.
    pub path: String,
    /// The size in bytes.
    pub size: u64,
    /// The SHA-256 of the original content, lowercase hex.
    pub sha256: String,
    /// Where the content was before deletion.
    pub extents: Vec<ByteExtent>,
    /// The scenario.
    pub scenario: TruthScenario,
    /// What the scan must report.
    pub expected: TruthExpectation,
    /// True when the file was deleted (live files are controls).
    pub deleted: bool,
} // End of struct TruthEntry.

/// The manifest of one image (same JSON as the testkit's `GroundTruth`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TruthManifest {
    /// The image name.
    pub image: String,
    /// `ntfs`, `exfat` or `fat32`.
    pub file_system: String,
    /// True for images built by Candor's own model of deletion.
    pub synthetic: bool,
    /// Every file.
    pub files: Vec<TruthEntry>,
} // End of struct TruthManifest.

/// What the scan reported for a truth file, as a confusion-matrix column.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReportedOutcome {
    /// No candidate matched.
    NotFound,
    /// Condition Intact.
    Intact,
    /// Condition PartiallyOverwritten.
    PartiallyOverwritten,
    /// Condition Unrecoverable.
    Unrecoverable,
    /// Verification StructureInvalid.
    StructureInvalid,
    /// Found only by carving, structure not invalid.
    Carved,
    /// Found in the Recycle Bin.
    InRecycleBin,
} // End of enum ReportedOutcome.

/// One cell of the confusion matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfusionCell {
    /// The expected outcome (row).
    pub expected: TruthExpectation,
    /// The reported outcome (column).
    pub reported: ReportedOutcome,
    /// Deleted files in this cell.
    pub count: u64,
} // End of struct ConfusionCell.

/// The result for one deleted truth file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMetrics {
    /// The truth path.
    pub path: String,
    /// The scenario.
    pub scenario: TruthScenario,
    /// The expected outcome.
    pub expected: TruthExpectation,
    /// The reported outcome.
    pub reported: ReportedOutcome,
    /// True when the reported candidate's content has the truth SHA-256 (the restore path the
    /// user gets by default; a carved duplicate does not count here).
    pub byte_exact: bool,
    /// True when a carved candidate's content has the truth SHA-256 (deep scan, measured apart).
    #[serde(default)]
    pub carved_byte_exact: bool,
    /// True when the reported candidate carries the file's name.
    pub name_recovered: bool,
    /// True when the reported candidate carries the full path.
    pub path_recovered: bool,
} // End of struct FileMetrics.

/// The measured metrics of one image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryMetrics {
    /// The image name.
    pub image: String,
    /// Its file system.
    pub file_system: String,
    /// True for synthetic images.
    pub synthetic: bool,
    /// Deleted truth files.
    pub deleted: u64,
    /// Deleted files with at least one matching candidate.
    pub found: u64,
    /// Deleted files whose reported candidate is byte-exact (SHA-256 match).
    pub byte_exact: u64,
    /// Deleted files with a byte-exact carved candidate (deep scan, measured apart).
    #[serde(default)]
    pub carved_byte_exact: u64,
    /// Deleted files whose name was recovered.
    pub names_recovered: u64,
    /// Deleted files whose full path was recovered.
    pub full_paths_recovered: u64,
    /// Deleted files whose reported outcome is the expected one.
    pub condition_correct: u64,
    /// Expected (row) by reported (column) counts, non-zero cells only, sorted.
    pub confusion: Vec<ConfusionCell>,
    /// Candidates that match no truth file.
    pub false_positives: u64,
    /// Candidates that match a live (not deleted) file.
    pub live_file_hits: u64,
    /// Per deleted file.
    pub files: Vec<FileMetrics>,
} // End of struct RecoveryMetrics.

/// The metrics file: every image measured in one run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsFile {
    /// Always [`METRICS_SCHEMA_VERSION`].
    pub schema_version: u32,
    /// One entry per image.
    pub images: Vec<RecoveryMetrics>,
} // End of struct MetricsFile.

/// Parses a ground-truth manifest.
///
/// # Errors
///
/// [`RecoveryError::MetricsEncode`] when the JSON is not a manifest.
pub fn parse_truth(json: &str) -> Result<TruthManifest, RecoveryError> {
    serde_json::from_str(json).map_err(|error| RecoveryError::MetricsEncode(error.to_string()))
} // End of fn parse_truth.

/// Measures `candidates` (one scan of the image held by `source`) against `truth`.
///
/// # Errors
///
/// [`RecoveryError::Cancelled`] when cancelled. Unreadable candidate content is not an error:
/// that candidate simply has no hash.
pub fn measure(
    truth: &TruthManifest,
    candidates: &[RecoveryCandidate],
    source: &mut dyn BlockSource,
    cancel: &CancelToken,
) -> Result<RecoveryMetrics, RecoveryError> {
    let index = TruthIndex::new(truth);
    let mut matches: Vec<Vec<CandidateMatch<'_>>> = vec![Vec::new(); truth.files.len()];
    let mut false_positives: u64 = 0;

    for candidate in candidates {
        cancel.check().map_err(|_| RecoveryError::Cancelled)?;

        let sha256: Option<String> = candidate_sha256(candidate, source, cancel)?;
        let matched: Option<usize> = index.match_candidate(candidate, sha256.as_deref());

        match matched.and_then(|position| matches.get_mut(position)) {
            Some(slot) => slot.push(CandidateMatch { candidate, sha256 }),
            None => false_positives = false_positives.saturating_add(1),
        } // End of match matched.
    } // End of for candidate.

    Ok(summarize(truth, &matches, false_positives))
} // End of fn measure.

/// A candidate matched to a truth file, with its content hash when readable.
#[derive(Debug, Clone)]
struct CandidateMatch<'a> {
    /// The candidate.
    candidate: &'a RecoveryCandidate,
    /// Its content SHA-256.
    sha256: Option<String>,
} // End of struct CandidateMatch.

/// Lookups from candidate facts to truth file positions.
struct TruthIndex<'a> {
    /// Normalized path to position.
    by_path: HashMap<String, usize>,
    /// SHA-256 to positions (deleted files first).
    by_sha: HashMap<&'a str, Vec<usize>>,
    /// First extent offset to position.
    by_offset: HashMap<u64, usize>,
    /// Lowercase name and size to position.
    by_name_size: HashMap<(String, u64), usize>,
} // End of struct TruthIndex.

impl<'a> TruthIndex<'a> {
    /// Indexes every truth file.
    fn new(truth: &'a TruthManifest) -> Self {
        let mut index = Self {
            by_path: HashMap::new(),
            by_sha: HashMap::new(),
            by_offset: HashMap::new(),
            by_name_size: HashMap::new(),
        };

        for (position, file) in truth.files.iter().enumerate() {
            index.add(position, file);
        } // End of for file.

        for positions in index.by_sha.values_mut() {
            positions.sort_by_key(|position| {
                truth.files.get(*position).is_none_or(|file| !file.deleted)
            });
        } // End of for positions.

        index
    } // End of fn new.

    /// Adds one file under each key.
    fn add(&mut self, position: usize, file: &'a TruthEntry) {
        let name: String = normalize(last_component(&file.path));

        self.by_path
            .entry(normalize(&file.path))
            .or_insert(position);
        self.by_sha
            .entry(file.sha256.as_str())
            .or_default()
            .push(position);

        if let Some(first) = file.extents.first() {
            self.by_offset.entry(first.offset).or_insert(position);
        } // End of if let first.

        self.by_name_size
            .entry((name, file.size))
            .or_insert(position);
    } // End of fn add.

    /// The truth file a candidate matches, by the documented rule order.
    fn match_candidate(
        &self,
        candidate: &RecoveryCandidate,
        sha256: Option<&str>,
    ) -> Option<usize> {
        let by_path = || {
            candidate
                .path
                .as_ref()
                .and_then(|path| self.by_path.get(&normalize(&path.to_string_lossy())))
                .copied()
        };
        let by_sha = || {
            sha256
                .and_then(|sha| self.by_sha.get(sha))
                .and_then(|positions| positions.first())
                .copied()
        };
        let by_offset = || {
            first_stored_offset(candidate).and_then(|offset| self.by_offset.get(&offset).copied())
        };
        let by_name = || {
            candidate.name.as_ref().and_then(|name| {
                let key: (String, u64) = (normalize(&name.to_string_lossy()), candidate.size);

                self.by_name_size.get(&key).copied()
            })
        };

        by_path()
            .or_else(by_sha)
            .or_else(by_offset)
            .or_else(by_name)
    } // End of fn match_candidate.
} // End of impl TruthIndex.

/// Lowercase, `\` as `/`, without leading or trailing separators.
fn normalize(path: &str) -> String {
    path.replace('\\', "/").trim_matches('/').to_lowercase()
} // End of fn normalize.

/// The last `/`- or `\`-separated component.
fn last_component(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
} // End of fn last_component.

/// The offset of the first stored piece.
fn first_stored_offset(candidate: &RecoveryCandidate) -> Option<u64> {
    let CandidateData::Pieces { pieces } = &candidate.data else {
        return None;
    }; // End of let-else pieces.

    pieces.iter().find_map(|piece| match piece {
        crate::recovery::model::DataPiece::Stored { extent } => Some(extent.offset),
        crate::recovery::model::DataPiece::Zeroes { .. } => None,
    })
} // End of fn first_stored_offset.

/// The SHA-256 of a candidate's content: pieces read from the source, resident bytes as they
/// are; `None` for data the harness cannot read (Recycle Bin, shadow copy, unreadable, or a
/// read error).
fn candidate_sha256(
    candidate: &RecoveryCandidate,
    source: &mut dyn BlockSource,
    cancel: &CancelToken,
) -> Result<Option<String>, RecoveryError> {
    match &candidate.data {
        CandidateData::Pieces { pieces } => {
            let mut hasher = Sha256::new();
            let streamed: Result<u64, RecoveryError> = stream_pieces(
                source,
                pieces,
                candidate.size,
                cancel,
                &mut |chunk: &[u8]| {
                    hasher.update(chunk);
                    Ok(())
                },
            );

            match streamed {
                Ok(_) => Ok(Some(hex(&hasher.finalize()))),
                Err(RecoveryError::Cancelled) => Err(RecoveryError::Cancelled),
                // A piece outside the image is a scanner finding, not a harness failure.
                Err(_) => Ok(None),
            } // End of match streamed.
        }
        CandidateData::Resident { bytes } => {
            let wanted: usize = usize::try_from(candidate.size).unwrap_or(usize::MAX);
            let content: &[u8] = bytes.get(..wanted).unwrap_or(bytes);

            Ok(Some(hex(&Sha256::digest(content))))
        }
        CandidateData::RecycleBinFile { .. }
        | CandidateData::ShadowCopyFile { .. }
        | CandidateData::Unreadable => Ok(None),
    } // End of match data.
} // End of fn candidate_sha256.

/// Lowercase hex.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
} // End of fn hex.

/// Builds the metrics from the per-file matches.
fn summarize(
    truth: &TruthManifest,
    matches: &[Vec<CandidateMatch<'_>>],
    false_positives: u64,
) -> RecoveryMetrics {
    let mut metrics = RecoveryMetrics {
        image: truth.image.clone(),
        file_system: truth.file_system.clone(),
        synthetic: truth.synthetic,
        deleted: 0,
        found: 0,
        byte_exact: 0,
        carved_byte_exact: 0,
        names_recovered: 0,
        full_paths_recovered: 0,
        condition_correct: 0,
        confusion: Vec::new(),
        false_positives,
        live_file_hits: 0,
        files: Vec::new(),
    };
    let mut cells: HashMap<(TruthExpectation, ReportedOutcome), u64> = HashMap::new();

    for (file, found) in truth.files.iter().zip(matches) {
        if file.deleted {
            let result: FileMetrics = file_metrics(file, found);

            add_file(&mut metrics, &mut cells, result);
        } else {
            let hits: u64 = u64::try_from(found.len()).unwrap_or(u64::MAX);

            metrics.live_file_hits = metrics.live_file_hits.saturating_add(hits);
        } // End of if deleted.
    } // End of for file.

    metrics.confusion = sorted_cells(cells);
    metrics
} // End of fn summarize.

/// Adds one deleted file's result to the totals and the matrix.
fn add_file(
    metrics: &mut RecoveryMetrics,
    cells: &mut HashMap<(TruthExpectation, ReportedOutcome), u64>,
    result: FileMetrics,
) {
    let is_found = result.reported != ReportedOutcome::NotFound;
    let is_correct = is_expected(result.expected, result.reported);
    let cell: &mut u64 = cells.entry((result.expected, result.reported)).or_insert(0);

    *cell = cell.saturating_add(1);
    metrics.deleted = metrics.deleted.saturating_add(1);
    metrics.found = metrics.found.saturating_add(u64::from(is_found));
    metrics.byte_exact = metrics
        .byte_exact
        .saturating_add(u64::from(result.byte_exact));
    metrics.carved_byte_exact = metrics
        .carved_byte_exact
        .saturating_add(u64::from(result.carved_byte_exact));
    metrics.names_recovered = metrics
        .names_recovered
        .saturating_add(u64::from(result.name_recovered));
    metrics.full_paths_recovered = metrics
        .full_paths_recovered
        .saturating_add(u64::from(result.path_recovered));
    metrics.condition_correct = metrics
        .condition_correct
        .saturating_add(u64::from(is_correct));
    metrics.files.push(result);
} // End of fn add_file.

/// The matrix cells, sorted by row then column.
fn sorted_cells(cells: HashMap<(TruthExpectation, ReportedOutcome), u64>) -> Vec<ConfusionCell> {
    let mut sorted: Vec<ConfusionCell> = cells
        .into_iter()
        .map(|((expected, reported), count)| ConfusionCell {
            expected,
            reported,
            count,
        })
        .collect();

    sorted.sort_by_key(|cell| (cell.expected, cell.reported));
    sorted
} // End of fn sorted_cells.

/// The result of one deleted file: the reported candidate is the first non-carved match, else
/// the first carved one.
fn file_metrics(file: &TruthEntry, found: &[CandidateMatch<'_>]) -> FileMetrics {
    let reported_match: Option<&CandidateMatch<'_>> = found
        .iter()
        .find(|found| !is_carved(found.candidate))
        .or_else(|| found.first());
    let reported: ReportedOutcome = reported_match.map_or(ReportedOutcome::NotFound, |found| {
        reported_outcome(found.candidate)
    });
    let byte_exact: bool = reported_match.is_some_and(|found| has_truth_hash(found, file));
    let carved_byte_exact: bool = found
        .iter()
        .any(|found| is_carved(found.candidate) && has_truth_hash(found, file));
    let name_recovered: bool =
        reported_match.is_some_and(|found| has_name(found.candidate, &file.path));
    let path_recovered: bool =
        reported_match.is_some_and(|found| has_full_path(found.candidate, &file.path));

    FileMetrics {
        path: file.path.clone(),
        scenario: file.scenario,
        expected: file.expected,
        reported,
        byte_exact,
        carved_byte_exact,
        name_recovered,
        path_recovered,
    }
} // End of fn file_metrics.

/// True when the matched candidate's content has the truth file's SHA-256.
fn has_truth_hash(found: &CandidateMatch<'_>, file: &TruthEntry) -> bool {
    found.sha256.as_deref() == Some(file.sha256.as_str())
} // End of fn has_truth_hash.

/// True for a carved candidate.
fn is_carved(candidate: &RecoveryCandidate) -> bool {
    matches!(candidate.source, RecoverySource::Carved { .. })
} // End of fn is_carved.

/// The column of a candidate: bin first, then an invalid structure, then carving, then the
/// condition.
fn reported_outcome(candidate: &RecoveryCandidate) -> ReportedOutcome {
    let is_recycled = candidate.source == RecoverySource::RecycleBin;
    let is_invalid = matches!(
        candidate.verification,
        Verification::StructureInvalid { .. }
    );

    if is_recycled {
        ReportedOutcome::InRecycleBin
    } else if is_invalid {
        ReportedOutcome::StructureInvalid
    } else if is_carved(candidate) {
        ReportedOutcome::Carved
    } else {
        condition_outcome(candidate.condition)
    } // End of if is_recycled.
} // End of fn reported_outcome.

/// The column of a condition.
fn condition_outcome(condition: Condition) -> ReportedOutcome {
    match condition {
        Condition::Intact => ReportedOutcome::Intact,
        Condition::PartiallyOverwritten { .. } => ReportedOutcome::PartiallyOverwritten,
        Condition::Unrecoverable { .. } => ReportedOutcome::Unrecoverable,
    } // End of match condition.
} // End of fn condition_outcome.

/// True when `reported` is what `expected` asks for.
#[must_use]
pub fn is_expected(expected: TruthExpectation, reported: ReportedOutcome) -> bool {
    let wanted: ReportedOutcome = match expected {
        TruthExpectation::Intact => ReportedOutcome::Intact,
        TruthExpectation::PartiallyOverwritten => ReportedOutcome::PartiallyOverwritten,
        TruthExpectation::Unrecoverable => ReportedOutcome::Unrecoverable,
        TruthExpectation::StructureInvalid => ReportedOutcome::StructureInvalid,
        TruthExpectation::CarvingOnly => ReportedOutcome::Carved,
        TruthExpectation::InRecycleBin => ReportedOutcome::InRecycleBin,
        TruthExpectation::NotInRecycleBin => ReportedOutcome::NotFound,
    }; // End of match expected.

    wanted == reported
} // End of fn is_expected.

/// True when the candidate's name equals the truth file name (case-insensitive).
fn has_name(candidate: &RecoveryCandidate, truth_path: &str) -> bool {
    let wanted: String = normalize(last_component(truth_path));

    candidate
        .name
        .as_ref()
        .is_some_and(|name| normalize(&name.to_string_lossy()) == wanted)
} // End of fn has_name.

/// True when the candidate's full path equals the truth path.
fn has_full_path(candidate: &RecoveryCandidate, truth_path: &str) -> bool {
    let is_full = candidate.path_state == PathState::Full;
    let wanted: String = normalize(truth_path);

    is_full
        && candidate
            .path
            .as_ref()
            .is_some_and(|path| normalize(&path.to_string_lossy()) == wanted)
} // End of fn has_full_path.

/// The metrics file as pretty JSON.
///
/// # Errors
///
/// [`RecoveryError::MetricsEncode`] when encoding fails.
pub fn metrics_json(images: &[RecoveryMetrics]) -> Result<String, RecoveryError> {
    let file = MetricsFile {
        schema_version: METRICS_SCHEMA_VERSION,
        images: images.to_vec(),
    };

    serde_json::to_string_pretty(&file)
        .map_err(|error| RecoveryError::MetricsEncode(error.to_string()))
} // End of fn metrics_json.

/// Writes [`METRICS_FILE_NAME`] into `folder` (normally the cargo `target` folder).
///
/// # Errors
///
/// [`RecoveryError::MetricsEncode`] or [`RecoveryError::MetricsWrite`].
pub fn write_metrics(folder: &Path, images: &[RecoveryMetrics]) -> Result<(), RecoveryError> {
    let json: String = metrics_json(images)?;
    let path = folder.join(METRICS_FILE_NAME);

    std::fs::write(&path, json).map_err(|source| RecoveryError::MetricsWrite { source })
} // End of fn write_metrics.
