//! Storage analysis: the scan model, size accounting and the analyses over it.
//!
//! Flow: [`scan`] drives a `VolumeSource` into a [`tree::ScanTree`] and collects
//! [`issues`]; [`aggregate`] computes subtree and per-type totals; the [`analyses`] are pure
//! functions over the tree, except duplicates and broken shortcuts, which read through
//! `ContentReader` and `PathProbe`.

use std::path::PathBuf;

use candor_os::{CancelToken, ProgressEvent, ProgressSink, ProgressStage};

pub mod aggregate;
pub mod analyses;
pub mod issues;
#[cfg(feature = "mft")]
pub mod mft;
pub mod paging;
pub mod scan;
pub mod tree;

/// The cancellation token and progress sink a long storage operation reports to.
#[derive(Clone, Copy)]
pub struct RunControl<'a> {
    cancel: &'a CancelToken,
    progress: &'a dyn ProgressSink,
} // End of struct RunControl.

impl std::fmt::Debug for RunControl<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RunControl")
            .field("cancel", self.cancel)
            .finish_non_exhaustive()
    } // End of fn fmt.
} // End of impl Debug for RunControl.

impl<'a> RunControl<'a> {
    /// Bundles a token and a sink.
    #[must_use]
    pub fn new(cancel: &'a CancelToken, progress: &'a dyn ProgressSink) -> Self {
        Self { cancel, progress }
    } // End of fn new.

    /// The cancellation token.
    #[must_use]
    pub fn cancel(&self) -> &'a CancelToken {
        self.cancel
    } // End of fn cancel.

    /// True once the operation should stop.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    } // End of fn is_cancelled.

    /// Reports progress of `stage`: `done` units and `bytes` so far, at `current`.
    pub fn report(&self, stage: ProgressStage, counts: ProgressCounts, current: Option<PathBuf>) {
        let event = ProgressEvent {
            stage,
            done: counts.done,
            total: counts.total,
            bytes: counts.bytes,
            current,
        };

        self.progress.report(event);
    } // End of fn report.

    /// Reports the end of an operation (completed, cancelled or stopped).
    pub fn report_finished(&self, counts: ProgressCounts) {
        self.report(ProgressStage::Finished, counts, None);
    } // End of fn report_finished.
} // End of impl RunControl.

/// The numbers of one progress event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProgressCounts {
    /// Units of work done so far.
    pub done: u64,
    /// Total units, when known in advance.
    pub total: Option<u64>,
    /// Bytes seen so far.
    pub bytes: u64,
} // End of struct ProgressCounts.
