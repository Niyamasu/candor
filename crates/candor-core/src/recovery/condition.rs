//! Condition classification (part H.2.7): each extent is checked against the file system's
//! allocation and against the clusters live records claim, then read for all-zero content.
//! Intact is never reported when any extent is in use.

use candor_os::{BlockError, BlockSource, ByteExtent, CancelToken, read_unaligned};

use crate::recovery::model::{Condition, FsKind, PartialReason, UnrecoverableReason};

/// The chunk size of the all-zero check.
const ZERO_CHECK_CHUNK_BYTES: u64 = 1024 * 1024;

/// Where the clusters of a volume lie.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VolumeLayout {
    /// The file system.
    pub file_system: FsKind,
    /// Bytes per cluster (never 0 for a parsed volume).
    pub cluster_bytes: u32,
    /// The byte offset of the first data cluster.
    pub heap_offset: u64,
    /// The number of the first data cluster (0 on NTFS, 2 on FAT32 and exFAT).
    pub first_cluster: u64,
    /// The number of data clusters.
    pub cluster_count: u64,
} // End of struct VolumeLayout.

impl VolumeLayout {
    /// The byte offset of `cluster`, or `None` outside the data area.
    #[must_use]
    pub fn cluster_offset(&self, cluster: u64) -> Option<u64> {
        let index: u64 = cluster.checked_sub(self.first_cluster)?;
        let is_inside = index < self.cluster_count;

        if is_inside {
            index
                .checked_mul(u64::from(self.cluster_bytes))?
                .checked_add(self.heap_offset)
        } else {
            None
        } // End of if is_inside.
    } // End of fn cluster_offset.

    /// The first cluster and the cluster count covering `extent`, or `None` when the extent is
    /// empty or leaves the data area.
    #[must_use]
    pub fn cluster_span(&self, extent: &ByteExtent) -> Option<(u64, u64)> {
        let cluster_bytes: u64 = u64::from(self.cluster_bytes);
        let relative_start: u64 = extent.offset.checked_sub(self.heap_offset)?;
        let relative_end: u64 = extent.end()?.checked_sub(self.heap_offset)?;
        let is_usable = cluster_bytes > 0 && !extent.is_empty();

        if !is_usable {
            return None;
        } // End of if not is_usable.

        let first_index: u64 = relative_start / cluster_bytes;
        let end_index: u64 = relative_end.div_ceil(cluster_bytes);
        let is_inside = end_index <= self.cluster_count;

        if is_inside {
            let first: u64 = first_index.checked_add(self.first_cluster)?;

            Some((first, end_index - first_index))
        } else {
            None
        } // End of if is_inside.
    } // End of fn cluster_span.
} // End of impl VolumeLayout.

/// A file system's allocation map (NTFS `$Bitmap`, the exFAT Allocation Bitmap, the FAT).
pub trait AllocationView: Send + Sync {
    /// The volume layout.
    fn layout(&self) -> &VolumeLayout;

    /// True when the file system marks `cluster` allocated (clusters outside the data area
    /// count as allocated).
    fn is_allocated(&self, cluster: u64) -> bool;
} // End of trait AllocationView.

/// The clusters live records claim, as sorted, merged `(first, count)` ranges.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClaimedClusters {
    /// Sorted, non-overlapping, non-adjacent ranges.
    ranges: Vec<(u64, u64)>,
} // End of struct ClaimedClusters.

impl ClaimedClusters {
    /// Sorts and merges `ranges` (`(first, count)`; empty ranges are dropped).
    #[must_use]
    pub fn from_ranges(mut ranges: Vec<(u64, u64)>) -> Self {
        ranges.retain(|(_, count)| *count > 0);
        ranges.sort_unstable();

        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());

        for (first, count) in ranges {
            let end: u64 = first.saturating_add(count);

            match merged.last_mut() {
                Some((last_first, last_count)) if touches(*last_first, *last_count, first) => {
                    let last_end: u64 = last_first.saturating_add(*last_count);

                    *last_count = last_end.max(end) - *last_first;
                }
                _ => merged.push((first, count)),
            } // End of match merged.last_mut.
        } // End of for first.

        Self { ranges: merged }
    } // End of fn from_ranges.

    /// True when any cluster of `first..first + count` is claimed.
    #[must_use]
    pub fn overlaps(&self, first: u64, count: u64) -> bool {
        let end: u64 = first.saturating_add(count);
        let index: usize = self
            .ranges
            .partition_point(|(start, length)| start.saturating_add(*length) <= first);

        self.ranges
            .get(index)
            .is_some_and(|(start, _)| count > 0 && *start < end)
    } // End of fn overlaps.
} // End of impl ClaimedClusters.

/// True when a range ending at `last_first + last_count` touches or overlaps one at `first`.
fn touches(last_first: u64, last_count: u64, first: u64) -> bool {
    last_first.saturating_add(last_count) >= first
} // End of fn touches.

/// What one extent of a deleted file looks like now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExtentState {
    /// Free in the allocation map, unclaimed, and not all zero.
    FreeUnclaimed,
    /// Allocated again, claimed by a live record, or outside the data area.
    InUse,
    /// Free but every byte is zero (likely trimmed or wiped).
    AllZero,
} // End of enum ExtentState.

/// How a candidate's content is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DataForm {
    /// Inside the metadata record (NTFS resident data): always readable.
    Resident,
    /// In extents, classified by their states.
    Extents,
    /// No runlist or first cluster survived.
    NoRunlist,
    /// NTFS compressed.
    Compressed,
    /// EFS encrypted.
    Encrypted,
} // End of enum DataForm.

/// The condition of a candidate stored as `form` whose extents are in `states`.
#[must_use]
pub fn classify(form: DataForm, states: &[ExtentState]) -> Condition {
    match form {
        DataForm::Resident => Condition::Intact,
        DataForm::NoRunlist => unrecoverable(UnrecoverableReason::NoRunlist),
        DataForm::Compressed => unrecoverable(UnrecoverableReason::Compressed),
        DataForm::Encrypted => unrecoverable(UnrecoverableReason::Encrypted),
        DataForm::Extents => classify_extents(states),
    } // End of match form.
} // End of fn classify.

/// The condition of extents in `states` (no extent: an empty file, Intact).
fn classify_extents(states: &[ExtentState]) -> Condition {
    let free: usize = count_state(states, ExtentState::FreeUnclaimed);
    let in_use: usize = count_state(states, ExtentState::InUse);
    let zero: usize = count_state(states, ExtentState::AllZero);
    let is_all_free = free == states.len();
    let has_no_free = free == 0;
    let is_all_zero = zero == states.len();

    if is_all_free {
        Condition::Intact
    } else if has_no_free && is_all_zero {
        unrecoverable(UnrecoverableReason::LikelyTrimmed)
    } else if has_no_free {
        unrecoverable(UnrecoverableReason::AllExtentsReused)
    } else if in_use > 0 {
        partial(PartialReason::SomeExtentsReused)
    } else {
        partial(PartialReason::SomeExtentsZeroed)
    } // End of if is_all_free.
} // End of fn classify_extents.

/// How many entries of `states` equal `wanted`.
fn count_state(states: &[ExtentState], wanted: ExtentState) -> usize {
    states.iter().filter(|state| **state == wanted).count()
} // End of fn count_state.

/// The condition of content whose runs end before its recorded size: never Intact (the tail
/// is missing), and a worse condition is kept.
#[must_use]
pub fn cap_for_short_runs(condition: Condition) -> Condition {
    match condition {
        Condition::Intact => partial(PartialReason::RunsEndEarly),
        worse @ (Condition::PartiallyOverwritten { .. } | Condition::Unrecoverable { .. }) => worse,
    } // End of match condition.
} // End of fn cap_for_short_runs.

/// An Unrecoverable condition.
fn unrecoverable(reason: UnrecoverableReason) -> Condition {
    Condition::Unrecoverable { reason }
} // End of fn unrecoverable.

/// A PartiallyOverwritten condition.
fn partial(reason: PartialReason) -> Condition {
    Condition::PartiallyOverwritten { reason }
} // End of fn partial.

/// The state of `extent`: allocation and claims first, then an all-zero read.
///
/// # Errors
///
/// [`BlockError`] from the read, [`BlockError::Cancelled`] when `cancel` fires.
pub fn extent_state(
    source: &mut dyn BlockSource,
    extent: &ByteExtent,
    allocation: &dyn AllocationView,
    claimed: &ClaimedClusters,
    cancel: &CancelToken,
) -> Result<ExtentState, BlockError> {
    let Some((first, count)) = allocation.layout().cluster_span(extent) else {
        return Ok(ExtentState::InUse);
    }; // End of let-else span.
    let is_claimed = claimed.overlaps(first, count);
    let is_allocated = (first..first.saturating_add(count)).any(|c| allocation.is_allocated(c));

    if is_claimed || is_allocated {
        return Ok(ExtentState::InUse);
    } // End of if is_claimed.

    let is_zero: bool = is_all_zero(source, extent, cancel)?;

    if is_zero {
        Ok(ExtentState::AllZero)
    } else {
        Ok(ExtentState::FreeUnclaimed)
    } // End of if is_zero.
} // End of fn extent_state.

/// True when every byte of `extent` is zero (read in chunks, cancellable).
fn is_all_zero(
    source: &mut dyn BlockSource,
    extent: &ByteExtent,
    cancel: &CancelToken,
) -> Result<bool, BlockError> {
    let end: u64 = extent.end().ok_or(BlockError::OutOfRange {
        offset: extent.offset,
        length: extent.length,
        total: source.total_bytes(),
    })?;
    let mut position: u64 = extent.offset;
    let mut buffer: Vec<u8> = Vec::new();

    while position < end {
        if cancel.is_cancelled() {
            return Err(BlockError::Cancelled);
        } // End of if is_cancelled.

        let length: u64 = (end - position).min(ZERO_CHECK_CHUNK_BYTES);
        let size: usize = usize::try_from(length).map_err(|_| BlockError::TooLarge { length })?;

        buffer.resize(size, 0);
        read_unaligned(source, position, &mut buffer)?;

        let has_data = buffer.iter().any(|byte| *byte != 0);

        if has_data {
            return Ok(false);
        } // End of if has_data.

        position += length;
    } // End of while position.

    Ok(true)
} // End of fn is_all_zero.

/// The free clusters of `allocation` as merged byte extents, in volume order (the carving
/// region in free-space mode).
#[must_use]
pub fn free_extents(allocation: &dyn AllocationView) -> Vec<ByteExtent> {
    let layout: VolumeLayout = *allocation.layout();
    let cluster_bytes: u64 = u64::from(layout.cluster_bytes);
    let last: u64 = layout.first_cluster.saturating_add(layout.cluster_count);
    let mut extents: Vec<ByteExtent> = Vec::new();
    let mut run_start: Option<u64> = None;

    for cluster in layout.first_cluster..=last {
        let is_free = cluster < last && !allocation.is_allocated(cluster);

        match (run_start, is_free) {
            (None, true) => run_start = Some(cluster),
            (Some(start), false) => {
                push_run(&mut extents, &layout, start, cluster - start, cluster_bytes);
                run_start = None;
            }
            (None, false) | (Some(_), true) => {}
        } // End of match run_start.
    } // End of for cluster.

    extents
} // End of fn free_extents.

/// Appends the byte extent of `count` clusters from `start`.
fn push_run(
    extents: &mut Vec<ByteExtent>,
    layout: &VolumeLayout,
    start: u64,
    count: u64,
    cluster_bytes: u64,
) {
    let offset: Option<u64> = layout.cluster_offset(start);
    let length: Option<u64> = count.checked_mul(cluster_bytes);

    if let (Some(offset), Some(length)) = (offset, length) {
        extents.push(ByteExtent::new(offset, length));
    } // End of if let offset.
} // End of fn push_run.

#[cfg(test)]
mod tests {
    use super::*;
    use candor_os::MemorySource;
    use proptest::prelude::*;

    struct Bits {
        layout: VolumeLayout,
        allocated: Vec<bool>,
    }

    impl AllocationView for Bits {
        fn layout(&self) -> &VolumeLayout {
            &self.layout
        }

        fn is_allocated(&self, cluster: u64) -> bool {
            let index = cluster.checked_sub(self.layout.first_cluster);
            index
                .and_then(|index| self.allocated.get(index as usize).copied())
                .unwrap_or(true)
        }
    }

    fn bits(allocated: Vec<bool>) -> Bits {
        Bits {
            layout: VolumeLayout {
                file_system: FsKind::Fat32,
                cluster_bytes: 512,
                heap_offset: 1024,
                first_cluster: 2,
                cluster_count: allocated.len() as u64,
            },
            allocated,
        }
    }

    #[test]
    fn cluster_span_covers_partial_clusters() {
        let view = bits(vec![false; 8]);
        let span = view.layout.cluster_span(&ByteExtent::new(1024 + 100, 600));

        assert_eq!(span, Some((2, 2)));
        assert_eq!(view.layout.cluster_span(&ByteExtent::new(0, 10)), None);
        assert_eq!(
            view.layout
                .cluster_span(&ByteExtent::new(1024 + 8 * 512, 1)),
            None
        );
    }

    #[test]
    fn claimed_ranges_merge_and_overlap() {
        let claimed = ClaimedClusters::from_ranges(vec![(10, 5), (2, 3), (14, 4), (30, 0)]);

        assert!(claimed.overlaps(4, 1));
        assert!(!claimed.overlaps(5, 5));
        assert!(claimed.overlaps(17, 10));
        assert!(!claimed.overlaps(18, 100));
        assert!(!claimed.overlaps(30, 1));
    }

    #[test]
    fn extent_state_checks_allocation_claims_and_zeroes() {
        let mut image = vec![0_u8; 1024 + 8 * 512];
        image[1024 + 512] = 7;
        let mut source = MemorySource::new(image);
        let mut allocated = vec![false; 8];
        allocated[3] = true;
        let view = bits(allocated);
        let none = ClaimedClusters::default();
        let cancel = CancelToken::new();
        let state = |source: &mut MemorySource, cluster: u64, claimed: &ClaimedClusters| {
            let offset = view.layout.cluster_offset(cluster).unwrap();
            extent_state(
                source,
                &ByteExtent::new(offset, 512),
                &view,
                claimed,
                &cancel,
            )
            .unwrap()
        };

        assert_eq!(state(&mut source, 3, &none), ExtentState::FreeUnclaimed);
        assert_eq!(state(&mut source, 2, &none), ExtentState::AllZero);
        assert_eq!(state(&mut source, 5, &none), ExtentState::InUse);
        assert_eq!(
            state(&mut source, 3, &ClaimedClusters::from_ranges(vec![(3, 1)])),
            ExtentState::InUse
        );
    }

    #[test]
    fn classify_gives_a_reason_for_every_non_intact_case() {
        use ExtentState::{AllZero, FreeUnclaimed, InUse};

        assert_eq!(classify(DataForm::Extents, &[]), Condition::Intact);
        assert_eq!(classify(DataForm::Resident, &[InUse]), Condition::Intact);
        assert_eq!(
            classify(DataForm::Extents, &[AllZero, AllZero]),
            unrecoverable(UnrecoverableReason::LikelyTrimmed)
        );
        assert_eq!(
            classify(DataForm::Extents, &[InUse, AllZero]),
            unrecoverable(UnrecoverableReason::AllExtentsReused)
        );
        assert_eq!(
            classify(DataForm::Extents, &[FreeUnclaimed, InUse]),
            partial(PartialReason::SomeExtentsReused)
        );
        assert_eq!(
            classify(DataForm::Extents, &[FreeUnclaimed, AllZero]),
            partial(PartialReason::SomeExtentsZeroed)
        );
        assert_eq!(
            classify(DataForm::Encrypted, &[FreeUnclaimed]),
            unrecoverable(UnrecoverableReason::Encrypted)
        );
    }

    #[test]
    fn short_runs_are_never_intact_and_keep_a_worse_condition() {
        let trimmed = unrecoverable(UnrecoverableReason::LikelyTrimmed);
        let reused = partial(PartialReason::SomeExtentsReused);

        assert_eq!(
            cap_for_short_runs(Condition::Intact),
            partial(PartialReason::RunsEndEarly)
        );
        assert_eq!(cap_for_short_runs(trimmed), trimmed);
        assert_eq!(cap_for_short_runs(reused), reused);
    }

    #[test]
    fn free_extents_merge_runs() {
        let view = bits(vec![false, false, true, false, true, true, false, false]);
        let extents = free_extents(&view);

        assert_eq!(
            extents,
            vec![
                ByteExtent::new(1024, 1024),
                ByteExtent::new(1024 + 3 * 512, 512),
                ByteExtent::new(1024 + 6 * 512, 1024),
            ]
        );
    }

    fn state_strategy() -> impl Strategy<Value = ExtentState> {
        prop_oneof![
            Just(ExtentState::FreeUnclaimed),
            Just(ExtentState::InUse),
            Just(ExtentState::AllZero),
        ]
    }

    proptest! {
        #[test]
        fn intact_is_never_reported_when_an_extent_is_in_use(
            mut states in proptest::collection::vec(state_strategy(), 0..20),
            position in 0_usize..20,
        ) {
            let index = position.min(states.len());
            states.insert(index, ExtentState::InUse);

            prop_assert_ne!(classify(DataForm::Extents, &states), Condition::Intact);
        }
    }
}
