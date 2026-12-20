//! Deep scan (part H.2.4): headers at cluster starts, each hit validated against its format;
//! a fragmented file is cut at the first cluster that belongs to something else and its
//! validation failure is reported with the offset. Carved files have no name, path or dates.
//!
//! In free-space mode the region is the free clusters of the allocation map, in runs; a hit is
//! read forward only inside its run, so a file whose next cluster is allocated is cut there
//! ([`CandidateNote::CarvedTruncated`] and [`Verification::StructureInvalid`] at the cut). In
//! whole-source mode every 512 bytes of the source is a possible start. A hit is first read
//! [`FIRST_READ_BYTES`] long and the read doubles while the structure runs past it, up to the
//! end of the run or [`MAX_CARVE_BYTES`], so a small file never costs a 64 MiB read.
//!
//! Every hit's condition is [`Condition::Intact`]: in free-space mode its bytes lie only in free
//! clusters, which is what Intact means (H.2.7). A whole-source hit has no allocation map to
//! check against, so there Intact only says the bytes were read as found; such a hit may be a
//! live file's content. ZIP members compressed with deflate are checked for structure only (see
//! `candor_fs_parsers::carve::zip`), and JPEG, PDF and MP4 carry no checksum, so a
//! StructureValid hit of those formats can still hold damaged content.

use candor_fs_parsers::carve::{
    self, CarveFormat, MAX_CARVE_BYTES, SIGNATURE_BYTES, StructureCheck,
};
use candor_os::{
    BlockError, BlockSource, ByteExtent, CancelToken, MAX_BLOCK_READ_BYTES, Message,
    read_unaligned, read_vec,
};

use crate::recovery::condition::{AllocationView, free_extents};
use crate::recovery::error::{RecoveryError, RecoveryStep};
use crate::recovery::model::{
    CandidateData, CandidateId, CandidateNote, Condition, DataPiece, PathState, RecoveredTimes,
    RecoveryCandidate, RecoverySource, Verification,
};
use crate::recovery::scan::{CarveRegion, RecoveryScanOptions};

/// The header step of a whole-source deep scan (one sector).
pub const WHOLE_SOURCE_STEP_BYTES: u64 = 512;

/// The first read of a hit; it doubles while the structure runs past the bytes read.
pub const FIRST_READ_BYTES: u64 = 1024 * 1024;

/// An invalid hit whose structure breaks before this many bytes is a bare signature, not a
/// candidate.
pub const MIN_INVALID_CANDIDATE_BYTES: u64 = 64;

/// The bytes read at once while looking for headers.
const HEADER_WINDOW_BYTES: u64 = MAX_BLOCK_READ_BYTES as u64;

/// The carve limit as `u64`.
const MAX_CARVE_LENGTH: u64 = MAX_CARVE_BYTES as u64;

/// A stretch of the source searched for headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Run {
    /// The first byte.
    start: u64,
    /// One past the last byte.
    end: u64,
} // End of struct Run.

/// What examining one hit gave.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Hit {
    /// The candidate, when the hit is more than a bare signature.
    candidate: Option<RecoveryCandidate>,
    /// Bytes to skip before the next header check (a multiple of the step).
    advance: u64,
} // End of struct Hit.

/// A cached window of source bytes used to read headers without one read per cluster.
struct HeaderWindow {
    /// Where the cached bytes start.
    start: u64,
    /// The cached bytes.
    bytes: Vec<u8>,
} // End of struct HeaderWindow.

impl HeaderWindow {
    /// An empty window.
    fn new() -> Self {
        Self {
            start: 0,
            bytes: Vec::new(),
        }
    } // End of fn new.

    /// The header bytes at `position` (at most [`SIGNATURE_BYTES`], never past `run_end`),
    /// refilling the window when they are not cached.
    fn header_at(
        &mut self,
        source: &mut dyn BlockSource,
        position: u64,
        run_end: u64,
        step: u64,
    ) -> Result<&[u8], RecoveryError> {
        let header_length: u64 = (SIGNATURE_BYTES as u64).min(run_end.saturating_sub(position));
        let cached_end: u64 = self.start.saturating_add(self.bytes.len() as u64);
        let is_cached =
            position >= self.start && position.saturating_add(header_length) <= cached_end;

        if !is_cached {
            let window_length: u64 = if step >= HEADER_WINDOW_BYTES {
                header_length
            } else {
                HEADER_WINDOW_BYTES.min(run_end.saturating_sub(position))
            }; // End of if step.

            self.bytes = read_vec(source, position, window_length, MAX_BLOCK_READ_BYTES)
                .map_err(block_error)?;
            self.start = position;
        } // End of if not is_cached.

        let first: usize = to_index(position.saturating_sub(self.start));
        let last: usize = first.saturating_add(to_index(header_length));

        Ok(self.bytes.get(first..last).unwrap_or_default())
    } // End of fn header_at.
} // End of impl HeaderWindow.

/// Carves `region` of `source`: candidates in source order, at most `options.max_candidates`.
///
/// # Errors
///
/// [`RecoveryError::Block`] when a read fails, [`RecoveryError::Cancelled`] when `cancel`
/// fires.
pub fn carve(
    source: &mut dyn BlockSource,
    region: CarveRegion<'_>,
    options: &RecoveryScanOptions,
    cancel: &CancelToken,
) -> Result<Vec<RecoveryCandidate>, RecoveryError> {
    let total: u64 = source.total_bytes();
    let (runs, step): (Vec<Run>, u64) = plan_runs(region, total);
    let mut candidates: Vec<RecoveryCandidate> = Vec::new();

    for run in runs {
        let is_full = candidates.len() >= options.max_candidates;

        if is_full {
            break;
        } // End of if is_full.

        carve_run(
            source,
            run,
            step,
            options.max_candidates,
            cancel,
            &mut candidates,
        )?;
    } // End of for run.

    Ok(candidates)
} // End of fn carve.

/// The runs to search and the header step: the free extents (clipped to the source) and the
/// cluster size, or the whole source in 512-byte steps.
fn plan_runs(region: CarveRegion<'_>, total: u64) -> (Vec<Run>, u64) {
    match region {
        CarveRegion::FreeSpace(allocation) => {
            let runs: Vec<Run> = free_runs(allocation, total);
            let cluster_bytes: u64 = u64::from(allocation.layout().cluster_bytes);
            let step: u64 = if cluster_bytes == 0 {
                WHOLE_SOURCE_STEP_BYTES
            } else {
                cluster_bytes
            }; // End of if cluster_bytes.

            (runs, step)
        }
        CarveRegion::WholeSource => {
            let whole: Run = Run {
                start: 0,
                end: total,
            };

            (vec![whole], WHOLE_SOURCE_STEP_BYTES)
        }
    } // End of match region.
} // End of fn plan_runs.

/// The free extents of `allocation` as runs inside the first `total` bytes.
fn free_runs(allocation: &dyn AllocationView, total: u64) -> Vec<Run> {
    free_extents(allocation)
        .iter()
        .filter_map(|extent| clip(extent, total))
        .collect()
} // End of fn free_runs.

/// `extent` cut to the first `total` bytes, or `None` when nothing is left.
fn clip(extent: &ByteExtent, total: u64) -> Option<Run> {
    let end: u64 = extent.end().unwrap_or(u64::MAX).min(total);
    let has_bytes = extent.offset < end;

    has_bytes.then_some(Run {
        start: extent.offset,
        end,
    })
} // End of fn clip.

/// Looks for headers at every `step` of `run` and appends what it finds to `candidates`.
fn carve_run(
    source: &mut dyn BlockSource,
    run: Run,
    step: u64,
    max_candidates: usize,
    cancel: &CancelToken,
    candidates: &mut Vec<RecoveryCandidate>,
) -> Result<(), RecoveryError> {
    let mut window: HeaderWindow = HeaderWindow::new();
    let mut position: u64 = run.start;

    while has_room(position, run.end, candidates.len(), max_candidates) {
        check_cancel(cancel)?;

        let header: &[u8] = window.header_at(source, position, run.end, step)?;
        let advance: u64 = match carve::detect(header) {
            Some(format) => {
                let hit: Hit = examine(source, format, position, run.end, step, cancel)?;

                candidates.extend(hit.candidate);
                hit.advance
            }
            None => step,
        }; // End of match detect.

        position = position.saturating_add(advance);
    } // End of while has_room.

    Ok(())
} // End of fn carve_run.

/// True while `position` is inside the run and the candidate list has room.
fn has_room(position: u64, run_end: u64, found: usize, max_candidates: usize) -> bool {
    let is_inside = position < run_end;
    let is_open = found < max_candidates;

    is_inside && is_open
} // End of fn has_room.

/// Reads and validates the hit of `format` at `position`, staying inside the run.
fn examine(
    source: &mut dyn BlockSource,
    format: CarveFormat,
    position: u64,
    run_end: u64,
    step: u64,
    cancel: &CancelToken,
) -> Result<Hit, RecoveryError> {
    let available: u64 = run_end.saturating_sub(position).min(MAX_CARVE_LENGTH);
    let (check, read_length): (StructureCheck, u64) =
        validate_growing(source, format, position, available, cancel)?;
    let hit: Hit = match check {
        StructureCheck::Valid { length } => Hit {
            candidate: Some(candidate(
                format,
                position,
                length,
                Verification::StructureValid,
                None,
            )),
            advance: steps_covering(length, step),
        },
        StructureCheck::Invalid { offset } => Hit {
            candidate: invalid_candidate(format, position, offset, read_length),
            advance: step,
        },
    }; // End of match check.

    Ok(hit)
} // End of fn examine.

/// Validates the bytes at `position`, reading more while the structure runs past what was
/// read; returns the check and how many bytes it saw.
fn validate_growing(
    source: &mut dyn BlockSource,
    format: CarveFormat,
    position: u64,
    available: u64,
    cancel: &CancelToken,
) -> Result<(StructureCheck, u64), RecoveryError> {
    let mut length: u64 = FIRST_READ_BYTES.min(available);
    let mut bytes: Vec<u8> =
        read_vec(source, position, length, MAX_CARVE_BYTES).map_err(block_error)?;

    loop {
        let check: StructureCheck = carve::validate(format, &bytes);
        let can_grow = length < available;

        if !(runs_to_end(check, length) && can_grow) {
            return Ok((check, length));
        } // End of if not growing.

        check_cancel(cancel)?;

        let grown: u64 = length.saturating_mul(2).min(available);
        let next_offset: u64 = position.saturating_add(length);
        let added: u64 = grown.saturating_sub(length);

        append(source, &mut bytes, next_offset, added)?;
        length = grown;
    } // End of loop growing.
} // End of fn validate_growing.

/// True when `check` reached the end of the `length` bytes it was given (more may follow).
fn runs_to_end(check: StructureCheck, length: u64) -> bool {
    match check {
        StructureCheck::Valid { length: end } => end == length,
        StructureCheck::Invalid { offset } => offset == length,
    } // End of match check.
} // End of fn runs_to_end.

/// Appends `length` bytes read at `offset` to `bytes`.
fn append(
    source: &mut dyn BlockSource,
    bytes: &mut Vec<u8>,
    offset: u64,
    length: u64,
) -> Result<(), RecoveryError> {
    let old_length: usize = bytes.len();
    let new_length: usize = old_length.saturating_add(to_index(length));

    bytes.resize(new_length, 0);

    let target: &mut [u8] = bytes.get_mut(old_length..).unwrap_or_default();

    read_unaligned(source, offset, target).map_err(block_error)
} // End of fn append.

/// The candidate of a hit whose structure breaks at `offset` after `read_length` bytes were
/// read: cut there, or `None` for a bare signature.
fn invalid_candidate(
    format: CarveFormat,
    position: u64,
    offset: u64,
    read_length: u64,
) -> Option<RecoveryCandidate> {
    let is_noise = offset < MIN_INVALID_CANDIDATE_BYTES;
    let is_cut = offset == read_length;
    let note: Option<CandidateNote> =
        is_cut.then_some(CandidateNote::CarvedTruncated { at: offset });
    let verification: Verification = Verification::StructureInvalid { offset };

    if is_noise {
        None
    } else {
        Some(candidate(format, position, offset, verification, note))
    } // End of if is_noise.
} // End of fn invalid_candidate.

/// A carved candidate of `length` bytes at `position` (renumbered by the scan).
fn candidate(
    format: CarveFormat,
    position: u64,
    length: u64,
    verification: Verification,
    note: Option<CandidateNote>,
) -> RecoveryCandidate {
    let extent: ByteExtent = ByteExtent::new(position, length);
    let notes: Vec<CandidateNote> = note.into_iter().collect();

    RecoveryCandidate {
        id: CandidateId(0),
        source: RecoverySource::Carved { format },
        name: None,
        path: None,
        path_state: PathState::Unknown,
        size: length,
        times: RecoveredTimes::default(),
        name_times: None,
        data: CandidateData::Pieces {
            pieces: vec![DataPiece::Stored { extent }],
        },
        condition: Condition::Intact,
        verification,
        notes,
    }
} // End of fn candidate.

/// The smallest whole number of steps that covers `length` (at least one).
fn steps_covering(length: u64, step: u64) -> u64 {
    let steps: u64 = length.div_ceil(step.max(1)).max(1);

    steps.saturating_mul(step.max(1))
} // End of fn steps_covering.

/// Fails with [`RecoveryError::Cancelled`] once `cancel` fires.
fn check_cancel(cancel: &CancelToken) -> Result<(), RecoveryError> {
    cancel.check().map_err(|_| RecoveryError::Cancelled)
} // End of fn check_cancel.

/// A block read failure of the deep scan.
fn block_error(error: BlockError) -> RecoveryError {
    match error {
        BlockError::Cancelled => RecoveryError::Cancelled,
        other => RecoveryError::Block {
            step: RecoveryStep::Carve,
            source: other,
        },
    } // End of match error.
} // End of fn block_error.

/// `value` as an index (saturating; lengths here never exceed [`MAX_CARVE_BYTES`]).
fn to_index(value: u64) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
} // End of fn to_index.

/// The message naming `format` for the user (`recovery-carve-format`).
#[must_use]
pub fn format_message(format: CarveFormat) -> Message {
    let selector: &str = match format {
        CarveFormat::Jpeg => "jpeg",
        CarveFormat::Png => "png",
        CarveFormat::Zip => "zip",
        CarveFormat::Pdf => "pdf",
        CarveFormat::Mp4 => "mp4",
    }; // End of match format.

    Message::new("recovery-carve-format").with_arg("format", selector)
} // End of fn format_message.

/// The message of a [`CandidateNote::CarvedTruncated`] note cut at `at` bytes.
#[must_use]
pub fn truncated_note_message(at: u64) -> Message {
    Message::new("recovery-carve-note-truncated").with_arg("at", at)
} // End of fn truncated_note_message.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steps_cover_the_length_and_always_advance() {
        assert_eq!(steps_covering(0, 4096), 4096);
        assert_eq!(steps_covering(1, 4096), 4096);
        assert_eq!(steps_covering(4096, 4096), 4096);
        assert_eq!(steps_covering(4097, 4096), 8192);
        assert_eq!(steps_covering(10, 0), 10);
    }

    #[test]
    fn extents_are_clipped_to_the_source() {
        assert_eq!(
            clip(&ByteExtent::new(100, 50), 120),
            Some(Run {
                start: 100,
                end: 120
            })
        );
        assert_eq!(clip(&ByteExtent::new(200, 50), 120), None);
        assert_eq!(
            clip(&ByteExtent::new(u64::MAX - 1, 50), u64::MAX).map(|run| run.end),
            Some(u64::MAX)
        );
    }

    #[test]
    fn a_bare_signature_is_not_a_candidate() {
        assert_eq!(invalid_candidate(CarveFormat::Jpeg, 0, 6, 4096), None);

        let cut: RecoveryCandidate = invalid_candidate(CarveFormat::Jpeg, 0, 4096, 4096).unwrap();

        assert_eq!(cut.notes, vec![CandidateNote::CarvedTruncated { at: 4096 }]);

        let broken: RecoveryCandidate = invalid_candidate(CarveFormat::Png, 0, 900, 4096).unwrap();

        assert!(broken.notes.is_empty());
        assert_eq!(
            broken.verification,
            Verification::StructureInvalid { offset: 900 }
        );
    }
}
