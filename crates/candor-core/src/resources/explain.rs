//! Plain-language explanations of resource numbers, as Fluent message ids and arguments.
//!
//! The core never formats text: each function returns [`Message`] values whose ids live in
//! `i18n/en-US/resources.ftl`, and the CLI or GUI renders them in the user's language.

use crate::limitation::Message;
use crate::resources::gpu_instance::GpuSummary;
use crate::resources::grouping::{AppGroup, GroupReason};
use crate::resources::reconcile::{LineKind, ReconcileError, ReconcileGap, Reconciliation};
use crate::resources::trend::{TrendAssessment, TrendVerdict};

/// Message ids defined in `i18n/en-US/resources.ftl`.
pub mod ids {
    /// "Available (standby, free and zero lists)".
    pub const LINE_AVAILABLE: &str = "resources-line-available";
    /// What the available line means, with Microsoft's "standby is cache" quote.
    pub const LINE_AVAILABLE_EXPLAIN: &str = "resources-line-available-explain";
    /// "Modified page list".
    pub const LINE_MODIFIED: &str = "resources-line-modified";
    /// What the modified list means.
    pub const LINE_MODIFIED_EXPLAIN: &str = "resources-line-modified-explain";
    /// "Process private working sets".
    pub const LINE_PROCESS_PRIVATE: &str = "resources-line-process-private";
    /// What the process line counts and why shared pages are left out.
    pub const LINE_PROCESS_PRIVATE_EXPLAIN: &str = "resources-line-process-private-explain";
    /// "Compressed memory store".
    pub const LINE_COMPRESSED: &str = "resources-line-compressed";
    /// What the compressed store is.
    pub const LINE_COMPRESSED_EXPLAIN: &str = "resources-line-compressed-explain";
    /// "Kernel pools (paged and non-paged)".
    pub const LINE_KERNEL_POOLS: &str = "resources-line-kernel-pools";
    /// What the kernel pools are.
    pub const LINE_KERNEL_POOLS_EXPLAIN: &str = "resources-line-kernel-pools-explain";
    /// "Not attributed to a process".
    pub const LINE_NOT_ATTRIBUTED: &str = "resources-line-not-attributed";
    /// What the remainder holds and why it cannot be split without admin.
    pub const LINE_NOT_ATTRIBUTED_EXPLAIN: &str = "resources-line-not-attributed-explain";
    /// Why the process sum differs from the total.
    pub const WHY_SUM_DIFFERS: &str = "resources-why-sum-differs";
    /// Commit charge versus physical memory, with `$commit` and `$limit`.
    pub const COMMIT_VS_PHYSICAL: &str = "resources-commit-vs-physical";
    /// The available split, with `$standby` and `$free`.
    pub const AVAILABLE_SPLIT: &str = "resources-available-split";
    /// The modified-list counter was unreadable.
    pub const GAP_MODIFIED_UNREADABLE: &str = "resources-gap-modified-unreadable";
    /// `$count` processes had no readable private working set.
    pub const GAP_PRIVATE_MISSING: &str = "resources-gap-private-missing";
    /// No compression process was listed.
    pub const GAP_COMPRESSED_NOT_FOUND: &str = "resources-gap-compressed-not-found";
    /// The compression process's counters were unreadable.
    pub const GAP_COMPRESSED_UNREADABLE: &str = "resources-gap-compressed-unreadable";
    /// The lines overflowed 64 bits, with `$line` (the line's stable name).
    pub const RECONCILE_OVERFLOW: &str = "resources-reconcile-overflow";
    /// The measured lines exceed the total, with `$attributed` and `$total`.
    pub const RECONCILE_OVER_ATTRIBUTED: &str = "resources-reconcile-over-attributed";
    /// The resident paged-pool counter was unreadable.
    pub const GAP_PAGED_RESIDENT_UNREADABLE: &str = "resources-gap-paged-resident-unreadable";
    /// A service host, with `$services` and `$count`.
    pub const GROUP_SERVICES: &str = "resources-group-services";
    /// A shared service host's memory is not split per service.
    pub const GROUP_SHARED_HOST: &str = "resources-group-shared-host";
    /// A packaged app, with `$package` and `$count`.
    pub const GROUP_PACKAGE: &str = "resources-group-package";
    /// A process tree, with `$image` and `$children`.
    pub const GROUP_TREE: &str = "resources-group-tree";
    /// A single process, with `$image`.
    pub const GROUP_SINGLE: &str = "resources-group-single";
    /// Memory kept growing, with `$minutes` and `$rate`.
    pub const TREND_KEEPS_GROWING: &str = "resources-trend-keeps-growing";
    /// Not enough samples yet, with `$samples` and `$needed`.
    pub const TREND_NOT_ENOUGH_SAMPLES: &str = "resources-trend-not-enough-samples";
    /// No steady growth.
    pub const TREND_NO_STEADY_GROWTH: &str = "resources-trend-no-steady-growth";
    /// Steady but small growth, with `$minutes` and `$rate`.
    pub const TREND_BELOW_MINIMUM: &str = "resources-trend-below-minimum";
    /// `$count` GPU counter rows were not understood.
    pub const GPU_UNPARSED_ROWS: &str = "resources-gpu-unparsed-rows";
    /// The I/O counters count all kinds of I/O, not disk only.
    pub const IO_ALL_KINDS: &str = "resources-io-all-kinds";
} // End of mod ids.

/// The label of a reconciliation line.
#[must_use]
pub fn line_label(kind: LineKind) -> Message {
    let id: &'static str = match kind {
        LineKind::Available => ids::LINE_AVAILABLE,
        LineKind::ModifiedList => ids::LINE_MODIFIED,
        LineKind::ProcessPrivate => ids::LINE_PROCESS_PRIVATE,
        LineKind::CompressedStore => ids::LINE_COMPRESSED,
        LineKind::KernelPools => ids::LINE_KERNEL_POOLS,
        LineKind::NotAttributed => ids::LINE_NOT_ATTRIBUTED,
    }; // End of match kind.

    Message::new(id)
} // End of fn line_label.

/// What a reconciliation line means, in plain language.
#[must_use]
pub fn line_explanation(kind: LineKind) -> Message {
    let id: &'static str = match kind {
        LineKind::Available => ids::LINE_AVAILABLE_EXPLAIN,
        LineKind::ModifiedList => ids::LINE_MODIFIED_EXPLAIN,
        LineKind::ProcessPrivate => ids::LINE_PROCESS_PRIVATE_EXPLAIN,
        LineKind::CompressedStore => ids::LINE_COMPRESSED_EXPLAIN,
        LineKind::KernelPools => ids::LINE_KERNEL_POOLS_EXPLAIN,
        LineKind::NotAttributed => ids::LINE_NOT_ATTRIBUTED_EXPLAIN,
    }; // End of match kind.

    Message::new(id)
} // End of fn line_explanation.

/// Why the reconciliation was refused, in plain language.
#[must_use]
pub fn reconcile_error_message(error: &ReconcileError) -> Message {
    match error {
        ReconcileError::Overflow { line } => {
            Message::new(ids::RECONCILE_OVERFLOW).with_arg("line", line.as_str())
        }
        ReconcileError::OverAttributed { total, attributed } => {
            Message::new(ids::RECONCILE_OVER_ATTRIBUTED)
                .with_arg("attributed", *attributed)
                .with_arg("total", *total)
        }
    } // End of match error.
} // End of fn reconcile_error_message.

/// What could not be measured, in plain language.
#[must_use]
pub fn gap_message(gap: &ReconcileGap) -> Message {
    match gap {
        ReconcileGap::ModifiedListUnreadable => Message::new(ids::GAP_MODIFIED_UNREADABLE),
        ReconcileGap::PrivateWorkingSetMissing { processes } => {
            let count: u64 = usize_arg(*processes);

            Message::new(ids::GAP_PRIVATE_MISSING).with_arg("count", count)
        }
        ReconcileGap::CompressedStoreNotFound => Message::new(ids::GAP_COMPRESSED_NOT_FOUND),
        ReconcileGap::CompressedStoreUnreadable => Message::new(ids::GAP_COMPRESSED_UNREADABLE),
        ReconcileGap::PagedPoolResidentUnreadable => {
            Message::new(ids::GAP_PAGED_RESIDENT_UNREADABLE)
        }
    } // End of match gap.
} // End of fn gap_message.

/// The notes shown under a reconciliation: why the sum differs, commit versus physical, the
/// available split when known, and one message per gap.
#[must_use]
pub fn reconciliation_notes(reconciliation: &Reconciliation) -> Vec<Message> {
    let commit = Message::new(ids::COMMIT_VS_PHYSICAL)
        .with_arg("commit", reconciliation.commit_total)
        .with_arg("limit", reconciliation.commit_limit);
    let split: Option<Message> = reconciliation.available_split.map(|split| {
        Message::new(ids::AVAILABLE_SPLIT)
            .with_arg("standby", split.standby)
            .with_arg("free", split.free_zero)
    });
    let mut notes: Vec<Message> = vec![Message::new(ids::WHY_SUM_DIFFERS), commit];

    notes.extend(split);
    notes.extend(reconciliation.gaps.iter().map(gap_message));
    notes
} // End of fn reconciliation_notes.

/// Why a group's processes belong together, in plain language.
#[must_use]
pub fn group_reason(group: &AppGroup) -> Message {
    let count: u64 = usize_arg(group.members.len());

    match &group.reason {
        GroupReason::Services { names, .. } => {
            let services: String = names.join(", ");

            Message::new(ids::GROUP_SERVICES)
                .with_arg("services", services)
                .with_arg("count", usize_arg(names.len()))
        }
        GroupReason::Package { package_id } => Message::new(ids::GROUP_PACKAGE)
            .with_arg("package", package_id.as_str())
            .with_arg("count", count),
        GroupReason::ParentTree { .. } => {
            let children: u64 = count.saturating_sub(1);

            Message::new(ids::GROUP_TREE)
                .with_arg("image", group.label.as_str())
                .with_arg("children", children)
        }
        GroupReason::SingleProcess => {
            Message::new(ids::GROUP_SINGLE).with_arg("image", group.label.as_str())
        }
    } // End of match reason.
} // End of fn group_reason.

/// The note for a shared service host, whose memory cannot be split per service.
#[must_use]
pub fn shared_host_note(group: &AppGroup) -> Option<Message> {
    let is_shared = matches!(
        group.reason,
        GroupReason::Services {
            shared_host: true,
            ..
        }
    );

    is_shared.then(|| Message::new(ids::GROUP_SHARED_HOST))
} // End of fn shared_host_note.

/// The "keeps growing" verdict, in plain language.
#[must_use]
pub fn trend_message(assessment: &TrendAssessment, min_samples: usize) -> Message {
    let minutes: u64 = assessment.span_minutes();
    let rate: f64 = round_one_decimal(assessment.megabytes_per_minute().unwrap_or(0.0));

    match assessment.verdict {
        TrendVerdict::KeepsGrowing => Message::new(ids::TREND_KEEPS_GROWING)
            .with_arg("minutes", minutes)
            .with_arg("rate", rate),
        TrendVerdict::NotEnoughSamples => Message::new(ids::TREND_NOT_ENOUGH_SAMPLES)
            .with_arg("samples", usize_arg(assessment.samples))
            .with_arg("needed", usize_arg(min_samples)),
        TrendVerdict::NoSteadyGrowth => Message::new(ids::TREND_NO_STEADY_GROWTH),
        TrendVerdict::BelowMinimumGrowth => Message::new(ids::TREND_BELOW_MINIMUM)
            .with_arg("minutes", minutes)
            .with_arg("rate", rate),
    } // End of match verdict.
} // End of fn trend_message.

/// A note when some GPU counter rows were not understood.
#[must_use]
pub fn gpu_note(summary: &GpuSummary) -> Option<Message> {
    let has_unparsed = summary.unparsed_rows > 0;
    let count: u64 = usize_arg(summary.unparsed_rows);

    has_unparsed.then(|| Message::new(ids::GPU_UNPARSED_ROWS).with_arg("count", count))
} // End of fn gpu_note.

/// The label note for I/O counters: all kinds of I/O, not disk only.
#[must_use]
pub fn io_counters_note() -> Message {
    Message::new(ids::IO_ALL_KINDS)
} // End of fn io_counters_note.

/// A count as a message argument (saturating on exotic targets).
fn usize_arg(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
} // End of fn usize_arg.

/// Rounds to one decimal place for display.
fn round_one_decimal(value: f64) -> f64 {
    (value * 10.0).round() / 10.0
} // End of fn round_one_decimal.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resources::trend::TrendAssessment;

    #[test]
    fn every_line_has_a_label_and_an_explanation() {
        let kinds = [
            LineKind::Available,
            LineKind::ModifiedList,
            LineKind::ProcessPrivate,
            LineKind::CompressedStore,
            LineKind::KernelPools,
            LineKind::NotAttributed,
        ];

        for kind in kinds {
            let label = line_label(kind);
            let explanation = line_explanation(kind);

            assert_eq!(format!("{}-explain", label.id()), explanation.id());
        }
    }

    #[test]
    fn growth_message_carries_minutes_and_rate() {
        let assessment = TrendAssessment {
            verdict: TrendVerdict::KeepsGrowing,
            samples: 30,
            slope_bytes_per_second: Some(50_000.0),
            lower_bound_bytes_per_second: Some(40_000.0),
            span_seconds: 600.0,
            growth_bytes: 30_000_000.0,
        };

        let message = trend_message(&assessment, 10);

        assert_eq!(message.id(), ids::TREND_KEEPS_GROWING);
        assert_eq!(
            message.args().get("minutes"),
            Some(&crate::MessageArg::Unsigned(10))
        );
        assert_eq!(
            message.args().get("rate"),
            Some(&crate::MessageArg::Decimal(3.0))
        );
    }
} // End of mod tests.
