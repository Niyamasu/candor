//! The sampler: one thread calls `ResourceProbe` each interval and keeps fixed-capacity ring
//! buffers per process key and for the system, so memory stays bounded and computable from
//! the configuration.
//!
//! Processes are keyed by (PID, start time), so a reused PID starts a new history and CPU
//! deltas never span two processes. A process not seen for one window is dropped. The number
//! of tracked processes is capped; processes beyond the cap are counted, not stored.

use std::collections::{HashMap, VecDeque};
use std::mem::size_of;
use std::ops::ControlFlow;
use std::thread;
use std::time::{Duration, Instant};

use candor_os::{CancelToken, OsError, ProcessKey, ProcessSample, ResourceProbe, SystemTotals};

use crate::error::CoreError;
use crate::resources::trend::{
    self, MAX_TREND_POINTS, TrendAssessment, TrendConfig, TrendError, TrendPoint,
};

/// The largest ring capacity (window divided by interval) accepted, so every window can be
/// assessed by the trend test.
pub const MAX_RING_CAPACITY: usize = MAX_TREND_POINTS;

/// The most processes a configuration may ask to track.
pub const MAX_TRACKED_PROCESSES: usize = 65_536;

/// How often a waiting sampler checks its cancel token.
const CANCEL_POLL: Duration = Duration::from_millis(50);

/// Extra control bytes a hash table allocates past its buckets (one SIMD group).
const HASH_GROUP_WIDTH: usize = 16;

/// Sampling interval, window and process cap, validated together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SamplerConfig {
    /// Time between two samples.
    interval: Duration,
    /// Time span each ring buffer covers.
    window: Duration,
    /// The most processes tracked at once.
    max_processes: usize,
} // End of struct SamplerConfig.

impl SamplerConfig {
    /// Provisional default interval; the plan (C.7, C.9) sets the final value from the
    /// measured self-cost of the sampler.
    pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(2);
    /// Provisional default window (150 samples at the default interval).
    pub const DEFAULT_WINDOW: Duration = Duration::from_secs(5 * 60);
    /// Default process cap; a desktop typically runs a few hundred processes.
    pub const DEFAULT_MAX_PROCESSES: usize = 2048;

    /// Creates a validated configuration.
    ///
    /// # Errors
    ///
    /// [`CoreError::InvalidConfig`] when the interval is zero, the window is shorter than two
    /// intervals, the ring capacity exceeds [`MAX_RING_CAPACITY`], or `max_processes` is zero
    /// or above [`MAX_TRACKED_PROCESSES`].
    pub fn new(
        interval: Duration,
        window: Duration,
        max_processes: usize,
    ) -> Result<Self, CoreError> {
        validate_interval(interval)?;
        validate_capacity(ring_capacity(interval, window))?;
        validate_max_processes(max_processes)?;

        Ok(Self {
            interval,
            window,
            max_processes,
        })
    } // End of fn new.

    /// Time between two samples.
    #[must_use]
    pub fn interval(&self) -> Duration {
        self.interval
    } // End of fn interval.

    /// Time span each ring buffer covers.
    #[must_use]
    pub fn window(&self) -> Duration {
        self.window
    } // End of fn window.

    /// The most processes tracked at once.
    #[must_use]
    pub fn max_processes(&self) -> usize {
        self.max_processes
    } // End of fn max_processes.

    /// Samples per ring buffer: the window divided by the interval, rounded up.
    #[must_use]
    pub fn capacity(&self) -> usize {
        ring_capacity(self.interval, self.window)
    } // End of fn capacity.

    /// An upper bound, in bytes, of the memory the sampler's buffers can hold: the process map
    /// reserved for [`SamplerConfig::max_processes`] entries, one full ring per tracked
    /// process and the system ring. Allocator overhead is not included.
    #[must_use]
    pub fn memory_bound_bytes(&self) -> usize {
        let capacity: usize = self.capacity();
        let process_rings: usize = self
            .max_processes
            .saturating_mul(capacity)
            .saturating_mul(size_of::<ProcessPoint>());
        let system_ring: usize = capacity.saturating_mul(size_of::<SystemPoint>());
        let map: usize = hash_map_bytes(self.max_processes);

        map.saturating_add(process_rings)
            .saturating_add(system_ring)
    } // End of fn memory_bound_bytes.
} // End of impl SamplerConfig.

impl Default for SamplerConfig {
    fn default() -> Self {
        Self {
            interval: Self::DEFAULT_INTERVAL,
            window: Self::DEFAULT_WINDOW,
            max_processes: Self::DEFAULT_MAX_PROCESSES,
        }
    } // End of fn default.
} // End of impl Default for SamplerConfig.

/// A fixed-capacity buffer that drops its oldest item when full.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RingBuffer<T> {
    /// The items, oldest first.
    items: VecDeque<T>,
    /// The most items kept.
    capacity: usize,
} // End of struct RingBuffer.

impl<T> RingBuffer<T> {
    /// Creates an empty buffer holding at most `capacity` items (at least one).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let capacity: usize = capacity.max(1);

        Self {
            items: VecDeque::with_capacity(capacity),
            capacity,
        }
    } // End of fn new.

    /// Appends `item`, dropping the oldest item when full.
    pub fn push(&mut self, item: T) {
        let is_full = self.items.len() >= self.capacity;

        if is_full {
            self.items.pop_front();
        } // End of if is_full.

        self.items.push_back(item);
    } // End of fn push.

    /// The number of items held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    } // End of fn len.

    /// True when no item is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    } // End of fn is_empty.

    /// The most items kept.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.capacity
    } // End of fn capacity.

    /// The items, oldest first.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &T> + ExactSizeIterator {
        self.items.iter()
    } // End of fn iter.

    /// The newest item.
    #[must_use]
    pub fn latest(&self) -> Option<&T> {
        self.items.back()
    } // End of fn latest.
} // End of impl RingBuffer.

/// One sample of one process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessPoint {
    /// Milliseconds since the sampler started.
    pub at_millis: u64,
    /// Private commit charge in bytes, when readable.
    pub private_commit: Option<u64>,
    /// Kernel plus user CPU time in 100 ns units, when readable.
    pub cpu_time_100ns: Option<u64>,
} // End of struct ProcessPoint.

/// One sample of the system totals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemPoint {
    /// Milliseconds since the sampler started.
    pub at_millis: u64,
    /// Available physical memory in bytes.
    pub physical_available: u64,
    /// System-wide commit charge in bytes.
    pub commit_total: u64,
} // End of struct SystemPoint.

/// The bounded history of one process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessHistory {
    /// The samples, oldest first.
    points: RingBuffer<ProcessPoint>,
    /// When the process was last seen, in milliseconds since the sampler started.
    last_seen_millis: u64,
} // End of struct ProcessHistory.

impl ProcessHistory {
    /// The samples, oldest first.
    #[must_use]
    pub fn points(&self) -> &RingBuffer<ProcessPoint> {
        &self.points
    } // End of fn points.

    /// When the process was last seen, in milliseconds since the sampler started.
    #[must_use]
    pub fn last_seen_millis(&self) -> u64 {
        self.last_seen_millis
    } // End of fn last_seen_millis.

    /// Commit charge over time, skipping samples where it was unreadable.
    #[must_use]
    pub fn commit_series(&self) -> Vec<TrendPoint> {
        self.points.iter().filter_map(commit_trend_point).collect()
    } // End of fn commit_series.

    /// Applies the "keeps growing" test to the commit charge.
    ///
    /// # Errors
    ///
    /// [`TrendError`] when the series is longer than the trend test accepts (impossible with a
    /// validated [`SamplerConfig`]) or holds a non-finite value.
    pub fn assess_growth(&self, config: &TrendConfig) -> Result<TrendAssessment, TrendError> {
        let series: Vec<TrendPoint> = self.commit_series();

        trend::assess(&series, config)
    } // End of fn assess_growth.

    /// CPU use between the last two samples with CPU times, in percent of all logical
    /// processors; `None` without two such samples, a zero time step or zero processors.
    #[must_use]
    pub fn cpu_percent(&self, logical_processors: u32) -> Option<f64> {
        let mut with_cpu = self
            .points
            .iter()
            .rev()
            .filter_map(|point| point.cpu_time_100ns.map(|cpu| (point.at_millis, cpu)));
        let (latest_at, latest_cpu) = with_cpu.next()?;
        let (previous_at, previous_cpu) = with_cpu.next()?;

        cpu_share(
            latest_cpu.checked_sub(previous_cpu)?,
            latest_at.checked_sub(previous_at)?,
            logical_processors,
        )
    } // End of fn cpu_percent.
} // End of impl ProcessHistory.

/// Bounded histories of every tracked process and of the system.
#[derive(Debug, Clone)]
pub struct Sampler {
    /// The validated configuration.
    config: SamplerConfig,
    /// System totals over time.
    system: RingBuffer<SystemPoint>,
    /// Histories per process key.
    processes: HashMap<ProcessKey, ProcessHistory>,
    /// Processes in the latest sample that were not tracked because the cap was reached.
    untracked: usize,
    /// The latest system totals.
    latest_totals: Option<SystemTotals>,
} // End of struct Sampler.

impl Sampler {
    /// Creates an empty sampler; the process map is reserved up front, so its size never
    /// exceeds [`SamplerConfig::memory_bound_bytes`].
    #[must_use]
    pub fn new(config: SamplerConfig) -> Self {
        Self {
            config,
            system: RingBuffer::new(config.capacity()),
            processes: HashMap::with_capacity(config.max_processes),
            untracked: 0,
            latest_totals: None,
        }
    } // End of fn new.

    /// The configuration.
    #[must_use]
    pub fn config(&self) -> &SamplerConfig {
        &self.config
    } // End of fn config.

    /// System totals over time.
    #[must_use]
    pub fn system(&self) -> &RingBuffer<SystemPoint> {
        &self.system
    } // End of fn system.

    /// The latest system totals, once a sample was recorded.
    #[must_use]
    pub fn latest_totals(&self) -> Option<&SystemTotals> {
        self.latest_totals.as_ref()
    } // End of fn latest_totals.

    /// The history of one process.
    #[must_use]
    pub fn history(&self, key: &ProcessKey) -> Option<&ProcessHistory> {
        self.processes.get(key)
    } // End of fn history.

    /// Every tracked process and its history, in no particular order.
    pub fn histories(&self) -> impl Iterator<Item = (&ProcessKey, &ProcessHistory)> {
        self.processes.iter()
    } // End of fn histories.

    /// The number of tracked processes.
    #[must_use]
    pub fn tracked_processes(&self) -> usize {
        self.processes.len()
    } // End of fn tracked_processes.

    /// Processes in the latest sample left untracked because the cap was reached.
    #[must_use]
    pub fn untracked_processes(&self) -> usize {
        self.untracked
    } // End of fn untracked_processes.

    /// Records one sample taken `at` after the sampler started.
    ///
    /// Processes not seen for one window are dropped first, then each sample is appended to
    /// its process's ring. `at` should not decrease between calls.
    pub fn record(&mut self, at: Duration, totals: &SystemTotals, samples: &[ProcessSample]) {
        let at_millis: u64 = duration_millis(at);

        self.record_system(at_millis, totals);
        self.drop_exited(at_millis);
        self.untracked = 0;

        for sample in samples {
            self.record_process(at_millis, sample);
        } // End of for sample.
    } // End of fn record.

    /// Reads the system totals and the processes from `probe` and records them.
    ///
    /// Returns the samples, so the caller can group and display them without a second read.
    ///
    /// # Errors
    ///
    /// [`CoreError::Cancelled`] when `cancel` fired; [`CoreError::Os`] when a probe call failed.
    pub fn sample_once<P: ResourceProbe + ?Sized>(
        &mut self,
        probe: &P,
        cancel: &CancelToken,
        at: Duration,
    ) -> Result<Vec<ProcessSample>, CoreError> {
        cancel.check()?;

        let totals: SystemTotals = probe.system_totals().map_err(probe_error)?;
        let samples: Vec<ProcessSample> = probe.processes(cancel).map_err(probe_error)?;

        self.record(at, &totals, &samples);
        Ok(samples)
    } // End of fn sample_once.

    /// Samples every interval until `on_tick` breaks or `cancel` fires.
    ///
    /// Runs on the calling thread (spawn one to sample in the background). After each sample,
    /// `on_tick` receives the sampler and the fresh samples. A tick that runs late is not made
    /// up: the next one waits for the following interval boundary.
    ///
    /// # Errors
    ///
    /// [`CoreError::Cancelled`] when `cancel` fired; [`CoreError::Os`] when a probe call failed.
    pub fn run<P, F>(
        &mut self,
        probe: &P,
        cancel: &CancelToken,
        mut on_tick: F,
    ) -> Result<(), CoreError>
    where
        P: ResourceProbe + ?Sized,
        F: FnMut(&Self, &[ProcessSample]) -> ControlFlow<()>,
    {
        let start = Instant::now();

        loop {
            let samples: Vec<ProcessSample> = self.sample_once(probe, cancel, start.elapsed())?;
            let flow: ControlFlow<()> = on_tick(self, &samples);

            if flow.is_break() {
                break Ok(());
            } // End of if is_break.

            wait_for_next_tick(start, self.config.interval, cancel)?;
        } // End of loop.
    } // End of fn run.

    /// Appends the system totals.
    fn record_system(&mut self, at_millis: u64, totals: &SystemTotals) {
        let point = SystemPoint {
            at_millis,
            physical_available: totals.physical_available,
            commit_total: totals.commit_total,
        };

        self.system.push(point);
        self.latest_totals = Some(*totals);
    } // End of fn record_system.

    /// Drops processes not seen for one window.
    fn drop_exited(&mut self, at_millis: u64) {
        let window_millis: u64 = duration_millis(self.config.window);

        self.processes.retain(|_key, history| {
            at_millis.saturating_sub(history.last_seen_millis) <= window_millis
        });
    } // End of fn drop_exited.

    /// Appends one process sample, or counts it as untracked when the cap is reached.
    fn record_process(&mut self, at_millis: u64, sample: &ProcessSample) {
        let point: ProcessPoint = process_point(at_millis, sample);
        let key: ProcessKey = sample.info.key;
        let is_tracked = self.processes.contains_key(&key);
        let has_room = self.processes.len() < self.config.max_processes;

        if is_tracked || has_room {
            let capacity: usize = self.config.capacity();
            let history = self.processes.entry(key).or_insert_with(|| ProcessHistory {
                points: RingBuffer::new(capacity),
                last_seen_millis: at_millis,
            });

            history.points.push(point);
            history.last_seen_millis = at_millis;
        } else {
            self.untracked = self.untracked.saturating_add(1);
        } // End of if is_tracked.
    } // End of fn record_process.
} // End of impl Sampler.

/// Builds the point stored for one process sample.
fn process_point(at_millis: u64, sample: &ProcessSample) -> ProcessPoint {
    let private_commit: Option<u64> = sample.memory.map(|memory| memory.private_commit);
    let cpu_time_100ns: Option<u64> = sample
        .cpu
        .map(|cpu| duration_100ns(cpu.kernel.saturating_add(cpu.user)));

    ProcessPoint {
        at_millis,
        private_commit,
        cpu_time_100ns,
    }
} // End of fn process_point.

/// The trend point of one sample, when its commit charge was readable.
fn commit_trend_point(point: &ProcessPoint) -> Option<TrendPoint> {
    let commit: u64 = point.private_commit?;
    // Millisecond and byte counts convert to f64 exactly up to 2^53, far above real values.
    let seconds: f64 = point.at_millis as f64 / 1000.0;
    let bytes: f64 = commit as f64;

    Some(TrendPoint { seconds, bytes })
} // End of fn commit_trend_point.

/// CPU time over elapsed time and processors, in percent.
fn cpu_share(cpu_delta_100ns: u64, elapsed_millis: u64, logical_processors: u32) -> Option<f64> {
    let has_time = elapsed_millis > 0 && logical_processors > 0;

    if !has_time {
        return None;
    } // End of if has_time.

    // 1 ms = 10,000 units of 100 ns.
    let elapsed_100ns: f64 = elapsed_millis as f64 * 10_000.0;
    let capacity_100ns: f64 = elapsed_100ns * f64::from(logical_processors);
    let share: f64 = cpu_delta_100ns as f64 / capacity_100ns * 100.0;

    Some(share)
} // End of fn cpu_share.

/// Sleeps until the next interval boundary after now, polling `cancel`.
fn wait_for_next_tick(
    start: Instant,
    interval: Duration,
    cancel: &CancelToken,
) -> Result<(), CoreError> {
    let elapsed: Duration = start.elapsed();
    let next_tick: Duration = next_boundary(elapsed, interval);
    let deadline: Instant = start.checked_add(next_tick).unwrap_or_else(Instant::now);

    loop {
        cancel.check()?;

        let remaining: Duration = deadline.saturating_duration_since(Instant::now());
        let is_due = remaining.is_zero();

        if is_due {
            break Ok(());
        } // End of if is_due.

        thread::sleep(remaining.min(CANCEL_POLL));
    } // End of loop.
} // End of fn wait_for_next_tick.

/// The first multiple of `interval` strictly after `elapsed`.
fn next_boundary(elapsed: Duration, interval: Duration) -> Duration {
    let interval_nanos: u128 = interval.as_nanos().max(1);
    let ticks_done: u128 = elapsed.as_nanos() / interval_nanos;
    let next_nanos: u128 = ticks_done.saturating_add(1).saturating_mul(interval_nanos);
    let secs: u64 = u64::try_from(next_nanos / 1_000_000_000).unwrap_or(u64::MAX);
    let nanos: u32 = u32::try_from(next_nanos % 1_000_000_000).unwrap_or(0);

    Duration::new(secs, nanos)
} // End of fn next_boundary.

/// Turns a probe failure into a core error; a cancelled probe call is a cancellation.
fn probe_error(error: OsError) -> CoreError {
    if error.is_cancelled() {
        CoreError::Cancelled
    } else {
        CoreError::Os(error)
    } // End of if is_cancelled.
} // End of fn probe_error.

/// Whole milliseconds, saturating at `u64::MAX`.
fn duration_millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
} // End of fn duration_millis.

/// Whole 100 ns units, saturating at `u64::MAX`.
fn duration_100ns(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos() / 100).unwrap_or(u64::MAX)
} // End of fn duration_100ns.

/// Samples per ring: the window over the interval, rounded up (0 for a zero interval).
fn ring_capacity(interval: Duration, window: Duration) -> usize {
    let interval_nanos: u128 = interval.as_nanos();
    let samples: u128 = window.as_nanos().checked_div(interval_nanos).unwrap_or(0);
    let has_remainder = window.as_nanos().checked_rem(interval_nanos).unwrap_or(0) > 0;
    let rounded: u128 = if has_remainder {
        samples.saturating_add(1)
    } else {
        samples
    };

    usize::try_from(rounded).unwrap_or(usize::MAX)
} // End of fn ring_capacity.

/// The bytes a `HashMap<ProcessKey, ProcessHistory>` reserved for `entries` uses: buckets
/// (a power of two at most 7/8 full) of one entry plus one control byte each.
fn hash_map_bytes(entries: usize) -> usize {
    let needed: usize = entries.saturating_mul(8).div_ceil(7);
    let buckets: usize = needed
        .max(4)
        .checked_next_power_of_two()
        .unwrap_or(usize::MAX);
    let per_bucket: usize = size_of::<(ProcessKey, ProcessHistory)>().saturating_add(1);

    buckets
        .saturating_mul(per_bucket)
        .saturating_add(HASH_GROUP_WIDTH)
} // End of fn hash_map_bytes.

/// Refuses a zero interval.
fn validate_interval(interval: Duration) -> Result<(), CoreError> {
    let is_zero = interval.is_zero();

    if is_zero {
        return Err(invalid("sampler.interval", "must be above zero".to_owned()));
    } // End of if is_zero.

    Ok(())
} // End of fn validate_interval.

/// Refuses windows shorter than two intervals or longer than [`MAX_RING_CAPACITY`] intervals.
fn validate_capacity(capacity: usize) -> Result<(), CoreError> {
    let is_in_range = (2..=MAX_RING_CAPACITY).contains(&capacity);

    if !is_in_range {
        let reason: String =
            format!("must cover 2 to {MAX_RING_CAPACITY} intervals, covers {capacity}");

        return Err(invalid("sampler.window", reason));
    } // End of if is_in_range.

    Ok(())
} // End of fn validate_capacity.

/// Refuses a process cap of zero or above [`MAX_TRACKED_PROCESSES`].
fn validate_max_processes(max_processes: usize) -> Result<(), CoreError> {
    let is_in_range = (1..=MAX_TRACKED_PROCESSES).contains(&max_processes);

    if !is_in_range {
        let reason: String = format!("must be 1 to {MAX_TRACKED_PROCESSES}, is {max_processes}");

        return Err(invalid("sampler.max_processes", reason));
    } // End of if is_in_range.

    Ok(())
} // End of fn validate_max_processes.

/// Builds an invalid-configuration error.
fn invalid(field: &'static str, reason: String) -> CoreError {
    CoreError::InvalidConfig { field, reason }
} // End of fn invalid.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_never_exceeds_capacity_and_keeps_the_newest() {
        let mut ring = RingBuffer::new(3);

        for value in 0..10 {
            ring.push(value);
        }

        assert_eq!(ring.len(), 3);
        assert_eq!(ring.iter().copied().collect::<Vec<i32>>(), vec![7, 8, 9]);
        assert_eq!(ring.latest(), Some(&9));
    }

    #[test]
    fn config_capacity_rounds_up_and_validates() {
        let config =
            SamplerConfig::new(Duration::from_secs(3), Duration::from_secs(10), 8).unwrap();

        assert_eq!(config.capacity(), 4);
        assert!(SamplerConfig::new(Duration::ZERO, Duration::from_secs(10), 8).is_err());
        assert!(SamplerConfig::new(Duration::from_secs(10), Duration::from_secs(10), 8).is_err());
        assert!(SamplerConfig::new(Duration::from_millis(1), Duration::from_secs(10), 8).is_err());
        assert!(SamplerConfig::new(Duration::from_secs(1), Duration::from_secs(10), 0).is_err());
        assert_eq!(SamplerConfig::default().capacity(), 150);
    }

    #[test]
    fn memory_bound_grows_with_processes_and_window() {
        let small =
            SamplerConfig::new(Duration::from_secs(1), Duration::from_secs(10), 10).unwrap();
        let more = SamplerConfig::new(Duration::from_secs(1), Duration::from_secs(10), 20).unwrap();
        let longer =
            SamplerConfig::new(Duration::from_secs(1), Duration::from_secs(20), 10).unwrap();
        let rings: usize = 10 * 10 * size_of::<ProcessPoint>() + 10 * size_of::<SystemPoint>();

        assert!(small.memory_bound_bytes() > rings);
        assert!(more.memory_bound_bytes() > small.memory_bound_bytes());
        assert!(longer.memory_bound_bytes() > small.memory_bound_bytes());
    }

    #[test]
    fn next_boundary_skips_missed_ticks() {
        let interval = Duration::from_millis(100);

        assert_eq!(next_boundary(Duration::ZERO, interval), interval);
        assert_eq!(
            next_boundary(Duration::from_millis(350), interval),
            Duration::from_millis(400)
        );
    }

    #[test]
    fn cpu_share_handles_zero_time() {
        assert_eq!(cpu_share(10, 0, 4), None);
        assert_eq!(cpu_share(10, 1, 0), None);
        assert_eq!(cpu_share(20_000, 1, 2), Some(100.0));
    }
} // End of mod tests.
