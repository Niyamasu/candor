//! Boot-time history (PLAN.md D.1 "Startup impact"): event 100 boots and the items events
//! 101 to 110 name as slowing startup, read through the elevated helper; and the before/after
//! comparison that reports a measured difference or "no measurable change".
//!
//! Design parameters of the comparison: each side needs at least [`MIN_BOOTS_PER_SIDE`]
//! boots; the medians are compared; a difference counts only when it is larger than both
//! [`MIN_CHANGE_MS`] and [`MIN_CHANGE_PERCENT`] percent of the earlier median (boot times vary
//! by seconds between boots, so smaller differences are noise).

use std::cmp::Reverse;

use candor_os::{BootEvent, FileTime, Message};
use serde::{Deserialize, Serialize};

use super::ids;

/// The boot event (`BootTime`, `MainPathBootTime`, `BootPostBootTime`).
const BOOT_EVENT_ID: u32 = 100;
/// An application slowed startup.
const APPLICATION_EVENT_ID: u32 = 101;
/// A driver slowed startup.
const DRIVER_EVENT_ID: u32 = 102;
/// A service slowed startup.
const SERVICE_EVENT_ID: u32 = 103;
/// A device slowed startup.
const DEVICE_EVENT_ID: u32 = 109;
/// The last slow-item event id read.
const LAST_ITEM_EVENT_ID: u32 = 110;

/// Boots needed on each side before a comparison is made.
pub const MIN_BOOTS_PER_SIDE: usize = 3;
/// The smallest difference of median boot time reported as a change, in milliseconds.
pub const MIN_CHANGE_MS: u64 = 1_000;
/// The smallest difference reported as a change, in percent of the earlier median.
pub const MIN_CHANGE_PERCENT: u64 = 10;

/// One boot (event 100).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootRecord {
    /// When the event was logged.
    pub time: FileTime,
    /// `BootTime` in ms (main path plus post-boot).
    pub boot_time_ms: u64,
    /// `MainPathBootTime` in ms.
    pub main_path_ms: Option<u64>,
    /// `BootPostBootTime` in ms.
    pub post_boot_ms: Option<u64>,
} // End of struct BootRecord.

/// What slowed startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SlowItemKind {
    /// Event 101.
    Application,
    /// Event 102.
    Driver,
    /// Event 103.
    Service,
    /// Event 109.
    Device,
    /// Events 104 to 108 and 110.
    Other,
} // End of enum SlowItemKind.

/// One item an event named as slowing startup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlowItem {
    /// When the event was logged.
    pub time: FileTime,
    /// The event id.
    pub event_id: u32,
    /// What kind of item.
    pub kind: SlowItemKind,
    /// The item's name.
    pub name: Option<String>,
    /// The item's friendly name.
    pub friendly_name: Option<String>,
    /// How much it slowed startup, in ms.
    pub degradation_ms: Option<u64>,
} // End of struct SlowItem.

/// Boots and slow items, newest first.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BootHistory {
    /// Boots with a `BootTime`, newest first.
    pub boots: Vec<BootRecord>,
    /// Slow items, newest first.
    pub slow_items: Vec<SlowItem>,
} // End of struct BootHistory.

impl BootHistory {
    /// The history before `time` and the history at or after it (for a before/after
    /// comparison around a change).
    #[must_use]
    pub fn split_at(&self, time: FileTime) -> (Self, Self) {
        let (after_boots, before_boots): (Vec<BootRecord>, Vec<BootRecord>) =
            self.boots.iter().partition(|boot| boot.time >= time);
        let (after_items, before_items): (Vec<SlowItem>, Vec<SlowItem>) = self
            .slow_items
            .iter()
            .cloned()
            .partition(|item| item.time >= time);
        let before = Self {
            boots: before_boots,
            slow_items: before_items,
        };
        let after = Self {
            boots: after_boots,
            slow_items: after_items,
        };

        (before, after)
    } // End of fn split_at.
} // End of impl BootHistory.

/// Sorts boot events into boots (event 100 with a `BootTime`) and slow items (101 to 110);
/// other events and boots without a time are ignored.
#[must_use]
pub fn boot_history(events: &[BootEvent]) -> BootHistory {
    let mut history = BootHistory::default();

    for event in events {
        let is_boot = event.event_id == BOOT_EVENT_ID;
        let is_item = (APPLICATION_EVENT_ID..=LAST_ITEM_EVENT_ID).contains(&event.event_id);

        if is_boot {
            history.boots.extend(boot_record(event));
        } else if is_item {
            history.slow_items.push(slow_item(event));
        } // End of if is_boot.
    } // End of for event.

    history.boots.sort_by_key(|boot| Reverse(boot.time));
    history.slow_items.sort_by_key(|item| Reverse(item.time));
    history
} // End of fn boot_history.

/// The boot of an event 100, when it has a `BootTime`.
fn boot_record(event: &BootEvent) -> Option<BootRecord> {
    let boot_time_ms: u64 = event.boot_time_ms?;

    Some(BootRecord {
        time: event.time,
        boot_time_ms,
        main_path_ms: event.main_path_ms,
        post_boot_ms: event.post_boot_ms,
    })
} // End of fn boot_record.

/// The slow item of an event 101 to 110.
fn slow_item(event: &BootEvent) -> SlowItem {
    SlowItem {
        time: event.time,
        event_id: event.event_id,
        kind: slow_item_kind(event.event_id),
        name: event.item_name.clone(),
        friendly_name: event.item_friendly_name.clone(),
        degradation_ms: event.degradation_ms,
    }
} // End of fn slow_item.

/// The kind named by a slow-item event id.
fn slow_item_kind(event_id: u32) -> SlowItemKind {
    match event_id {
        APPLICATION_EVENT_ID => SlowItemKind::Application,
        DRIVER_EVENT_ID => SlowItemKind::Driver,
        SERVICE_EVENT_ID => SlowItemKind::Service,
        DEVICE_EVENT_ID => SlowItemKind::Device,
        _ => SlowItemKind::Other,
    } // End of match event_id.
} // End of fn slow_item_kind.

/// The result of comparing boot times before and after a change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "kebab-case")]
pub enum BootComparison {
    /// Too few boots on one side to compare.
    NotEnoughBoots {
        /// Boots before.
        before: usize,
        /// Boots after.
        after: usize,
        /// Boots needed on each side.
        needed: usize,
    },
    /// The medians differ by no more than the threshold.
    NoMeasurableChange {
        /// Median boot time before, in ms.
        before_median_ms: u64,
        /// Median boot time after, in ms.
        after_median_ms: u64,
        /// The threshold used, in ms.
        threshold_ms: u64,
    },
    /// The medians differ by more than the threshold.
    Changed {
        /// Median boot time before, in ms.
        before_median_ms: u64,
        /// Median boot time after, in ms.
        after_median_ms: u64,
        /// After minus before, in ms (negative = faster).
        difference_ms: i64,
        /// The threshold used, in ms.
        threshold_ms: u64,
    },
} // End of enum BootComparison.

impl BootComparison {
    /// The result for display (a Fluent message).
    #[must_use]
    pub fn message(&self) -> Message {
        match *self {
            Self::NotEnoughBoots {
                before,
                after,
                needed,
            } => Message::new(ids::BOOT_NOT_ENOUGH)
                .with_arg("before", count_arg(before))
                .with_arg("after", count_arg(after))
                .with_arg("needed", count_arg(needed)),
            Self::NoMeasurableChange {
                before_median_ms,
                after_median_ms,
                threshold_ms,
            } => Message::new(ids::BOOT_NO_CHANGE)
                .with_arg("before_ms", before_median_ms)
                .with_arg("after_ms", after_median_ms)
                .with_arg("threshold_ms", threshold_ms),
            Self::Changed {
                before_median_ms,
                after_median_ms,
                difference_ms,
                threshold_ms,
            } => Message::new(ids::BOOT_CHANGED)
                .with_arg("before_ms", before_median_ms)
                .with_arg("after_ms", after_median_ms)
                .with_arg("difference_ms", difference_ms)
                .with_arg("threshold_ms", threshold_ms),
        } // End of match self.
    } // End of fn message.
} // End of impl BootComparison.

/// A count as a message argument.
fn count_arg(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
} // End of fn count_arg.

/// Compares the median boot times of `before` and `after` (see the module's design
/// parameters).
#[must_use]
pub fn compare_boot_times(before: &BootHistory, after: &BootHistory) -> BootComparison {
    let before_times: Vec<u64> = before.boots.iter().map(|boot| boot.boot_time_ms).collect();
    let after_times: Vec<u64> = after.boots.iter().map(|boot| boot.boot_time_ms).collect();
    let before_count: usize = before_times.len();
    let after_count: usize = after_times.len();
    let has_enough = before_count >= MIN_BOOTS_PER_SIDE && after_count >= MIN_BOOTS_PER_SIDE;
    let medians: Option<(u64, u64)> = median(before_times).zip(median(after_times));

    match medians {
        Some((before_median_ms, after_median_ms)) if has_enough => {
            classify(before_median_ms, after_median_ms)
        }
        _ => BootComparison::NotEnoughBoots {
            before: before_count,
            after: after_count,
            needed: MIN_BOOTS_PER_SIDE,
        },
    } // End of match medians.
} // End of fn compare_boot_times.

/// `Changed` or `NoMeasurableChange` for two medians.
fn classify(before_median_ms: u64, after_median_ms: u64) -> BootComparison {
    let threshold_ms: u64 = change_threshold(before_median_ms);
    let distance_ms: u64 = before_median_ms.abs_diff(after_median_ms);
    let is_measurable = distance_ms > threshold_ms;

    if is_measurable {
        BootComparison::Changed {
            before_median_ms,
            after_median_ms,
            difference_ms: signed_difference(before_median_ms, after_median_ms),
            threshold_ms,
        }
    } else {
        BootComparison::NoMeasurableChange {
            before_median_ms,
            after_median_ms,
            threshold_ms,
        }
    } // End of if is_measurable.
} // End of fn classify.

/// The larger of [`MIN_CHANGE_MS`] and [`MIN_CHANGE_PERCENT`] percent of `before_median_ms`.
fn change_threshold(before_median_ms: u64) -> u64 {
    let relative: u64 = before_median_ms / 100 * MIN_CHANGE_PERCENT;

    relative.max(MIN_CHANGE_MS)
} // End of fn change_threshold.

/// `after - before`, saturated to the `i64` range.
fn signed_difference(before: u64, after: u64) -> i64 {
    let distance: i64 = i64::try_from(before.abs_diff(after)).unwrap_or(i64::MAX);
    let is_faster = after < before;

    if is_faster { -distance } else { distance }
} // End of fn signed_difference.

/// The median of `values` (the mean of the two middle values for an even count, rounded
/// down); `None` when empty.
fn median(mut values: Vec<u64>) -> Option<u64> {
    values.sort_unstable();

    let middle: usize = values.len() / 2;
    let upper: u64 = *values.get(middle)?;
    let is_even = values.len().is_multiple_of(2);

    if is_even {
        let lower: u64 = *values.get(middle.checked_sub(1)?)?;

        Some(lower / 2 + upper / 2 + (lower % 2 + upper % 2) / 2)
    } else {
        Some(upper)
    } // End of if is_even.
} // End of fn median.

#[cfg(test)]
mod tests {
    use super::*;

    fn boot(time: u64, boot_time_ms: u64) -> BootEvent {
        BootEvent {
            event_id: BOOT_EVENT_ID,
            time: FileTime(time),
            boot_time_ms: Some(boot_time_ms),
            main_path_ms: None,
            post_boot_ms: None,
            item_name: None,
            item_friendly_name: None,
            degradation_ms: None,
        }
    } // End of fn boot.

    fn history(times: &[u64]) -> BootHistory {
        let events: Vec<BootEvent> = times
            .iter()
            .enumerate()
            .map(|(index, ms)| boot(u64::try_from(index).unwrap(), *ms))
            .collect();

        boot_history(&events)
    } // End of fn history.

    #[test]
    fn events_sort_into_boots_and_slow_items_newest_first() {
        let mut slow = boot(5, 0);

        slow.event_id = 103;
        slow.boot_time_ms = None;
        slow.item_name = Some("Spooler".to_owned());

        let mut timeless = boot(6, 0);

        timeless.boot_time_ms = None;

        let events: Vec<BootEvent> = vec![boot(1, 30_000), boot(3, 31_000), slow, timeless];
        let result: BootHistory = boot_history(&events);

        assert_eq!(result.boots.len(), 2);
        assert_eq!(
            result.boots.first().map(|boot| boot.time),
            Some(FileTime(3))
        );
        assert_eq!(result.slow_items.len(), 1);
        assert_eq!(
            result.slow_items.first().map(|item| item.kind),
            Some(SlowItemKind::Service)
        );
    } // End of fn events_sort_into_boots_and_slow_items_newest_first.

    #[test]
    fn too_few_boots_is_not_a_measurement() {
        let result = compare_boot_times(&history(&[30_000, 31_000]), &history(&[20_000; 5]));

        assert_eq!(
            result,
            BootComparison::NotEnoughBoots {
                before: 2,
                after: 5,
                needed: MIN_BOOTS_PER_SIDE
            }
        );
    } // End of fn too_few_boots_is_not_a_measurement.

    #[test]
    fn small_differences_are_no_measurable_change() {
        let result = compare_boot_times(
            &history(&[30_000, 31_000, 29_000]),
            &history(&[29_000, 28_500, 30_500]),
        );

        assert_eq!(
            result,
            BootComparison::NoMeasurableChange {
                before_median_ms: 30_000,
                after_median_ms: 29_000,
                threshold_ms: 3_000
            }
        );
    } // End of fn small_differences_are_no_measurable_change.

    #[test]
    fn large_differences_are_measured_with_sign() {
        let result = compare_boot_times(
            &history(&[30_000, 31_000, 29_000, 30_000]),
            &history(&[20_000, 21_000, 19_000]),
        );

        assert_eq!(
            result,
            BootComparison::Changed {
                before_median_ms: 30_000,
                after_median_ms: 20_000,
                difference_ms: -10_000,
                threshold_ms: 3_000
            }
        );
    } // End of fn large_differences_are_measured_with_sign.

    #[test]
    fn split_at_separates_before_and_after() {
        let whole: BootHistory = history(&[1, 2, 3, 4]);
        let (before, after) = whole.split_at(FileTime(2));

        assert_eq!(before.boots.len(), 2);
        assert_eq!(after.boots.len(), 2);
        assert!(after.boots.iter().all(|boot| boot.time >= FileTime(2)));
    } // End of fn split_at_separates_before_and_after.

    #[test]
    fn median_handles_even_odd_and_large_values() {
        assert_eq!(median(Vec::new()), None);
        assert_eq!(median(vec![3, 1, 2]), Some(2));
        assert_eq!(median(vec![4, 1, 2, 3]), Some(2));
        assert_eq!(median(vec![u64::MAX, u64::MAX]), Some(u64::MAX));
    } // End of fn median_handles_even_odd_and_large_values.
} // End of mod tests.
