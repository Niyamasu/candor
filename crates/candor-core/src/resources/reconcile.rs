//! Memory reconciliation: named lines (available, modified list, process private working
//! sets, compressed memory store, kernel pools, not attributed) that sum exactly to the
//! physical memory total the OS reports.
//!
//! Why the process sum differs from the total (plan C.4): shared pages sit in every working
//! set that maps them, and pools and the system cache belong to no process. Candor therefore
//! sums **private** working sets. Whatever the named lines do not cover is the "not attributed"
//! remainder: shared pages, the system working set, driver-locked and hardware-reserved
//! memory, which cannot be separated without administrator rights. A negative remainder is an
//! error, never clamped, so the lines always sum to the total exactly.

use std::collections::HashSet;

use candor_os::{ProcessKey, ProcessSample, SystemTotals};

/// The process id of the idle pseudo-process, which owns no memory.
const IDLE_PROCESS_ID: u32 = 0;

/// The image name of the process whose working set is the compressed memory store.
pub const COMPRESSION_PROCESS_NAME: &str = "Memory Compression";

/// What a reconciliation line counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LineKind {
    /// Available physical memory: the standby, free and zero lists.
    Available,
    /// The modified page list (written to disk before reuse).
    ModifiedList,
    /// The sum of every process's private working set.
    ProcessPrivate,
    /// The working set of the "Memory Compression" process: the compressed memory store.
    CompressedStore,
    /// The resident part of the paged kernel pool plus the non-paged pool.
    KernelPools,
    /// The total minus every other line.
    NotAttributed,
} // End of enum LineKind.

impl LineKind {
    /// The stable name used in JSON output; unchanged when a variant is renamed in code.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Available => "Available",
            Self::ModifiedList => "ModifiedList",
            Self::ProcessPrivate => "ProcessPrivate",
            Self::CompressedStore => "CompressedStore",
            Self::KernelPools => "KernelPools",
            Self::NotAttributed => "NotAttributed",
        } // End of match self.
    } // End of fn as_str.
} // End of impl LineKind.

/// One named line of the reconciliation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconciliationLine {
    /// What the line counts.
    pub kind: LineKind,
    /// Its size in bytes.
    pub bytes: u64,
} // End of struct ReconciliationLine.

/// The split of available memory, when the list counters are readable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AvailableSplit {
    /// The standby lists (cached pages that can be reused at once).
    pub standby: u64,
    /// The free and zero page lists.
    pub free_zero: u64,
} // End of struct AvailableSplit.

/// Something the reconciliation could not measure; its bytes fall into the remainder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ReconcileGap {
    /// The modified page list counter was unreadable; no modified-list line is shown.
    ModifiedListUnreadable,
    /// These processes had no readable private working set.
    PrivateWorkingSetMissing {
        /// How many processes.
        processes: usize,
    },
    /// No "Memory Compression" process was listed; no compressed-store line is shown.
    CompressedStoreNotFound,
    /// The "Memory Compression" process was listed but its counters were unreadable.
    CompressedStoreUnreadable,
    /// The resident paged-pool counter was unreadable; the pools line uses the paged pool's
    /// committed size, which can be larger than what is in physical memory.
    PagedPoolResidentUnreadable,
} // End of enum ReconcileGap.

/// Named lines that sum exactly to the physical memory total, plus what could not be measured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reconciliation {
    /// The physical memory total the OS reports.
    pub physical_total: u64,
    /// The lines in display order; the last is always [`LineKind::NotAttributed`].
    pub lines: Vec<ReconciliationLine>,
    /// The split of the available line, when readable.
    pub available_split: Option<AvailableSplit>,
    /// What could not be measured.
    pub gaps: Vec<ReconcileGap>,
    /// System-wide commit charge, shown as a separate bar: commit is charged at allocation,
    /// physical memory only when pages are touched.
    pub commit_total: u64,
    /// The commit limit (physical memory plus page files).
    pub commit_limit: u64,
} // End of struct Reconciliation.

impl Reconciliation {
    /// The bytes of the first line of `kind`, when present.
    #[must_use]
    pub fn line(&self, kind: LineKind) -> Option<u64> {
        self.lines
            .iter()
            .find(|line| line.kind == kind)
            .map(|line| line.bytes)
    } // End of fn line.

    /// The sum of every line, or `None` on overflow; equal to
    /// [`Reconciliation::physical_total`] by construction.
    #[must_use]
    pub fn lines_sum(&self) -> Option<u64> {
        self.lines
            .iter()
            .try_fold(0_u64, |sum, line| sum.checked_add(line.bytes))
    } // End of fn lines_sum.
} // End of impl Reconciliation.

/// Why the lines could not be made to sum to the total.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ReconcileError {
    /// Adding the measured lines overflowed 64 bits: the readings are corrupt.
    #[error("memory reconciliation overflowed while adding the {line:?} line")]
    Overflow {
        /// The line being added.
        line: LineKind,
    },
    /// The measured lines exceed the physical total; the remainder would be negative.
    #[error(
        "memory reconciliation attributes {attributed} bytes, more than the {total} bytes of physical memory"
    )]
    OverAttributed {
        /// The physical total.
        total: u64,
        /// The sum of the measured lines.
        attributed: u64,
    },
} // End of enum ReconcileError.

impl ReconcileError {
    /// A stable machine-readable code for JSON output.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Overflow { .. } => "overflow",
            Self::OverAttributed { .. } => "over_attributed",
        } // End of match self.
    } // End of fn code.
} // End of impl ReconcileError.

/// Measured lines and gaps before the remainder is computed.
struct MeasuredLines {
    /// The measured lines, in display order.
    lines: Vec<ReconciliationLine>,
    /// What could not be measured.
    gaps: Vec<ReconcileGap>,
} // End of struct MeasuredLines.

/// Process sums split into the private working sets and the compressed store.
#[derive(Default)]
struct ProcessSums {
    /// Sum of private working sets, the compression process excluded.
    private: u64,
    /// Processes without a readable private working set.
    missing_private: usize,
    /// The compression process's working set, when listed and readable.
    compressed: Option<u64>,
    /// True when the compression process was listed.
    compression_listed: bool,
} // End of struct ProcessSums.

/// Builds the reconciliation of `totals` with the process `samples` of the same moment.
///
/// # Errors
///
/// [`ReconcileError::Overflow`] when the measured lines overflow 64 bits;
/// [`ReconcileError::OverAttributed`] when they exceed the physical total.
pub fn reconcile(
    totals: &SystemTotals,
    samples: &[ProcessSample],
) -> Result<Reconciliation, ReconcileError> {
    let sums: ProcessSums = sum_processes(samples)?;
    let mut measured: MeasuredLines = measure_lines(totals, &sums)?;
    let remainder: ReconciliationLine = not_attributed(totals.physical_total, &measured.lines)?;

    measured.lines.push(remainder);

    Ok(Reconciliation {
        physical_total: totals.physical_total,
        lines: measured.lines,
        available_split: available_split(totals),
        gaps: measured.gaps,
        commit_total: totals.commit_total,
        commit_limit: totals.commit_limit,
    })
} // End of fn reconcile.

/// Sums private working sets and finds the compressed store. The idle pseudo-process (id 0)
/// owns no memory and is skipped; a process listed twice (same [`ProcessKey`]) is counted once.
fn sum_processes(samples: &[ProcessSample]) -> Result<ProcessSums, ReconcileError> {
    let mut sums = ProcessSums::default();
    let mut seen: HashSet<ProcessKey> = HashSet::with_capacity(samples.len());

    for sample in samples {
        let is_first_listing = seen.insert(sample.info.key);
        let should_count = is_first_listing && owns_memory(sample);

        if !should_count {
            continue;
        } // End of if should_count.

        let is_compression = sample
            .info
            .image_name
            .eq_ignore_ascii_case(COMPRESSION_PROCESS_NAME);

        if is_compression {
            add_compression_process(&mut sums, sample);
        } else {
            add_private_working_set(&mut sums, sample)?;
        } // End of if is_compression.
    } // End of for sample.

    Ok(sums)
} // End of fn sum_processes.

/// False for the idle pseudo-process (id 0), whose counters are not memory of its own.
fn owns_memory(sample: &ProcessSample) -> bool {
    sample.info.key.pid != IDLE_PROCESS_ID
} // End of fn owns_memory.

/// Records the compression process's working set (summed if it is listed more than once).
fn add_compression_process(sums: &mut ProcessSums, sample: &ProcessSample) {
    sums.compression_listed = true;

    if let Some(memory) = sample.memory {
        let previous: u64 = sums.compressed.unwrap_or(0);

        sums.compressed = Some(previous.saturating_add(memory.working_set));
    } // End of if let memory.
} // End of fn add_compression_process.

/// Adds one process's private working set, or counts it as missing.
fn add_private_working_set(
    sums: &mut ProcessSums,
    sample: &ProcessSample,
) -> Result<(), ReconcileError> {
    let private: Option<u64> = sample.memory.and_then(|memory| memory.private_working_set);

    match private {
        Some(bytes) => {
            sums.private = sums
                .private
                .checked_add(bytes)
                .ok_or(ReconcileError::Overflow {
                    line: LineKind::ProcessPrivate,
                })?;
        }
        None => {
            sums.missing_private = sums.missing_private.saturating_add(1);
        }
    } // End of match private.

    Ok(())
} // End of fn add_private_working_set.

/// The measured lines in display order, and the gaps.
fn measure_lines(
    totals: &SystemTotals,
    sums: &ProcessSums,
) -> Result<MeasuredLines, ReconcileError> {
    let paged_in_memory: u64 = totals.kernel_paged_resident.unwrap_or(totals.kernel_paged);
    let kernel_pools: u64 =
        paged_in_memory
            .checked_add(totals.kernel_nonpaged)
            .ok_or(ReconcileError::Overflow {
                line: LineKind::KernelPools,
            })?;
    let candidates: [(LineKind, Option<u64>); 5] = [
        (LineKind::Available, Some(totals.physical_available)),
        (LineKind::ModifiedList, totals.modified_list),
        (LineKind::ProcessPrivate, Some(sums.private)),
        (LineKind::CompressedStore, sums.compressed),
        (LineKind::KernelPools, Some(kernel_pools)),
    ];
    let lines: Vec<ReconciliationLine> = candidates
        .into_iter()
        .filter_map(|(kind, bytes)| bytes.map(|bytes| ReconciliationLine { kind, bytes }))
        .collect();

    Ok(MeasuredLines {
        lines,
        gaps: gaps(totals, sums),
    })
} // End of fn measure_lines.

/// What could not be measured.
fn gaps(totals: &SystemTotals, sums: &ProcessSums) -> Vec<ReconcileGap> {
    let mut gaps: Vec<ReconcileGap> = Vec::new();
    let is_modified_unreadable = totals.modified_list.is_none();
    let has_missing_private = sums.missing_private > 0;

    if is_modified_unreadable {
        gaps.push(ReconcileGap::ModifiedListUnreadable);
    } // End of if is_modified_unreadable.

    if has_missing_private {
        gaps.push(ReconcileGap::PrivateWorkingSetMissing {
            processes: sums.missing_private,
        });
    } // End of if has_missing_private.

    let compression_gap: Option<ReconcileGap> = match (sums.compression_listed, sums.compressed) {
        (false, _) => Some(ReconcileGap::CompressedStoreNotFound),
        (true, None) => Some(ReconcileGap::CompressedStoreUnreadable),
        (true, Some(_)) => None,
    }; // End of match compression.

    gaps.extend(compression_gap);

    let is_paged_resident_unreadable = totals.kernel_paged_resident.is_none();

    if is_paged_resident_unreadable {
        gaps.push(ReconcileGap::PagedPoolResidentUnreadable);
    } // End of if is_paged_resident_unreadable.

    gaps
} // End of fn gaps.

/// The remainder line: the total minus the measured lines; an error when negative.
fn not_attributed(
    total: u64,
    lines: &[ReconciliationLine],
) -> Result<ReconciliationLine, ReconcileError> {
    let attributed: u64 = sum_lines(lines)?;
    let bytes: u64 = total
        .checked_sub(attributed)
        .ok_or(ReconcileError::OverAttributed { total, attributed })?;

    Ok(ReconciliationLine {
        kind: LineKind::NotAttributed,
        bytes,
    })
} // End of fn not_attributed.

/// Sums the lines with overflow checks.
fn sum_lines(lines: &[ReconciliationLine]) -> Result<u64, ReconcileError> {
    lines.iter().try_fold(0_u64, |sum, line| {
        sum.checked_add(line.bytes)
            .ok_or(ReconcileError::Overflow { line: line.kind })
    })
} // End of fn sum_lines.

/// The standby / free-and-zero split, when both counters are readable.
fn available_split(totals: &SystemTotals) -> Option<AvailableSplit> {
    let standby: u64 = totals.standby_list?;
    let free_zero: u64 = totals.free_zero_list?;

    Some(AvailableSplit { standby, free_zero })
} // End of fn available_split.
