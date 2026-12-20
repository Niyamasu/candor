//! Candor's own cost: peak working set, peak commit and CPU time of the current process.
//!
//! The budget harness (`cargo xtask budget`) and the CLI's `--self-cost` mode read these
//! numbers to check Candor against its own memory and CPU budgets.
//!
//! - memory: `GetProcessMemoryInfo` with `PROCESS_MEMORY_COUNTERS_EX` on the current process
//!   (working set, its peak, the commit charge `PrivateUsage` and its peak `PeakPagefileUsage`);
//! - CPU: `GetProcessTimes` (kernel + user, summed over all threads) and `GetThreadTimes` for
//!   the calling thread only, so a sampler thread can time its own work.
//!
//! Both calls use pseudo-handles of the current process or thread: nothing is opened and
//! nothing needs closing.

use std::time::Duration;

use candor_os::{OsError, OsOperation, OsTarget};
use windows::Win32::Foundation::{FILETIME, HANDLE};
use windows::Win32::System::ProcessStatus::{
    GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetCurrentThread, GetProcessTimes, GetThreadTimes,
};

use crate::error::from_windows;

/// 100-ns `FILETIME` ticks per microsecond.
const TICKS_PER_MICROSECOND: u64 = 10;

/// Nanoseconds per `FILETIME` tick.
const NANOS_PER_TICK: u64 = 100;

/// One reading of the current process's own memory and CPU use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SelfCost {
    /// Current working set in bytes.
    pub working_set: u64,
    /// Highest working set since the process started, in bytes.
    pub peak_working_set: u64,
    /// Current commit charge (private bytes) in bytes.
    pub commit: u64,
    /// Highest commit charge since the process started, in bytes.
    pub peak_commit: u64,
    /// CPU time spent in kernel mode, all threads.
    pub kernel_time: Duration,
    /// CPU time spent in user mode, all threads.
    pub user_time: Duration,
} // End of struct SelfCost.

impl SelfCost {
    /// Kernel plus user CPU time (can exceed wall time on several cores).
    #[must_use]
    pub fn cpu_time(&self) -> Duration {
        self.kernel_time.saturating_add(self.user_time)
    } // End of fn cpu_time.

    /// CPU time spent between `earlier` and this reading (zero if the clock went backwards).
    #[must_use]
    pub fn cpu_since(&self, earlier: &Self) -> Duration {
        self.cpu_time().saturating_sub(earlier.cpu_time())
    } // End of fn cpu_since.
} // End of impl SelfCost.

/// Reads the current process's working set, commit charge, their peaks and its CPU times.
///
/// # Errors
///
/// [`OsError`] with operation `QueryMemory` or `QueryCpuTimes` when the OS refuses the query
/// (not expected for the process's own pseudo-handle).
pub fn measure() -> Result<SelfCost, OsError> {
    // SAFETY: GetCurrentProcess returns a pseudo-handle that is always valid and needs no closing.
    let process: HANDLE = unsafe { GetCurrentProcess() };
    let memory: PROCESS_MEMORY_COUNTERS_EX = query_memory(process)?;
    let (kernel_time, user_time): (Duration, Duration) = query_process_times(process)?;

    Ok(SelfCost {
        working_set: bytes(memory.WorkingSetSize),
        peak_working_set: bytes(memory.PeakWorkingSetSize),
        commit: bytes(memory.PrivateUsage),
        peak_commit: bytes(memory.PeakPagefileUsage),
        kernel_time,
        user_time,
    })
} // End of fn measure.

/// CPU time (kernel + user) used so far by the calling thread only.
///
/// # Errors
///
/// [`OsError`] with operation `QueryCpuTimes` when the OS refuses the query.
pub fn thread_cpu_time() -> Result<Duration, OsError> {
    // SAFETY: GetCurrentThread returns a pseudo-handle that is always valid and needs no closing.
    let thread: HANDLE = unsafe { GetCurrentThread() };
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: `thread` is the current thread's pseudo-handle; the four out pointers are valid
    // FILETIME locals that live across the call.
    let queried = unsafe {
        GetThreadTimes(
            thread,
            &raw mut creation,
            &raw mut exit,
            &raw mut kernel,
            &raw mut user,
        )
    };

    queried.map_err(|error| times_error(&error))?;

    let kernel_time: Duration = duration_from_ticks(ticks(kernel));
    let user_time: Duration = duration_from_ticks(ticks(user));

    Ok(kernel_time.saturating_add(user_time))
} // End of fn thread_cpu_time.

/// `GetProcessMemoryInfo` with `PROCESS_MEMORY_COUNTERS_EX` on `process`.
fn query_memory(process: HANDLE) -> Result<PROCESS_MEMORY_COUNTERS_EX, OsError> {
    let size: u32 = u32::try_from(size_of::<PROCESS_MEMORY_COUNTERS_EX>()).unwrap_or(u32::MAX);
    let mut counters = PROCESS_MEMORY_COUNTERS_EX {
        cb: size,
        ..PROCESS_MEMORY_COUNTERS_EX::default()
    };
    let pointer: *mut PROCESS_MEMORY_COUNTERS =
        (&raw mut counters).cast::<PROCESS_MEMORY_COUNTERS>();
    // SAFETY: the EX structure starts with the PROCESS_MEMORY_COUNTERS fields, `size` is its real
    // size and `pointer` points to the local `counters`, which outlives the call.
    let queried = unsafe { GetProcessMemoryInfo(process, pointer, size) };

    queried
        .map_err(|error| from_windows(OsOperation::QueryMemory, own_process_target(), &error))?;

    Ok(counters)
} // End of fn query_memory.

/// `GetProcessTimes` on `process`: (kernel, user).
fn query_process_times(process: HANDLE) -> Result<(Duration, Duration), OsError> {
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: `process` is the current process's pseudo-handle; the four out pointers are valid
    // FILETIME locals that live across the call.
    let queried = unsafe {
        GetProcessTimes(
            process,
            &raw mut creation,
            &raw mut exit,
            &raw mut kernel,
            &raw mut user,
        )
    };

    queried.map_err(|error| times_error(&error))?;

    let kernel_time: Duration = duration_from_ticks(ticks(kernel));
    let user_time: Duration = duration_from_ticks(ticks(user));

    Ok((kernel_time, user_time))
} // End of fn query_process_times.

/// The error of a failed CPU-time query on the current process or thread.
fn times_error(error: &windows::core::Error) -> OsError {
    from_windows(OsOperation::QueryCpuTimes, own_process_target(), error)
} // End of fn times_error.

/// The error target naming the current process.
fn own_process_target() -> OsTarget {
    // SAFETY: GetCurrentProcessId has no preconditions and cannot fail.
    let pid: u32 = unsafe { GetCurrentProcessId() };

    OsTarget::Process(pid)
} // End of fn own_process_target.

/// Joins a FILETIME's halves into 100-ns ticks.
fn ticks(time: FILETIME) -> u64 {
    let high: u64 = u64::from(time.dwHighDateTime);
    let low: u64 = u64::from(time.dwLowDateTime);

    (high << 32) | low
} // End of fn ticks.

/// Converts 100-ns ticks to a duration without overflow.
fn duration_from_ticks(value: u64) -> Duration {
    let micros: u64 = value / TICKS_PER_MICROSECOND;
    let rest_nanos: u64 = (value % TICKS_PER_MICROSECOND) * NANOS_PER_TICK;

    Duration::from_micros(micros) + Duration::from_nanos(rest_nanos)
} // End of fn duration_from_ticks.

/// Widens a `SIZE_T` byte count.
fn bytes(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
} // End of fn bytes.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peaks_are_at_least_the_current_values() {
        let cost: SelfCost = measure().unwrap();

        assert!(cost.working_set > 0);
        assert!(cost.commit > 0);
        assert!(cost.peak_working_set >= cost.working_set);
        assert!(cost.peak_commit >= cost.commit);
    } // End of fn peaks_are_at_least_the_current_values.

    #[test]
    fn committing_memory_raises_the_peak_commit() {
        const EXTRA: usize = 64 * 1024 * 1024;
        let before: SelfCost = measure().unwrap();
        let block: Vec<u8> = vec![1_u8; EXTRA];
        let during: SelfCost = measure().unwrap();
        let touched: u64 = block.iter().map(|byte| u64::from(*byte)).sum();
        drop(block);
        let extra_bytes: u64 = u64::try_from(EXTRA).unwrap();

        assert_eq!(touched, extra_bytes);
        assert!(during.peak_commit >= before.commit + extra_bytes / 2);
        assert!(during.peak_working_set >= before.working_set + extra_bytes / 2);
    } // End of fn committing_memory_raises_the_peak_commit.

    #[test]
    fn busy_thread_time_grows_and_counts_in_the_process_time() {
        let process_before: SelfCost = measure().unwrap();
        let thread_before: Duration = thread_cpu_time().unwrap();
        // Spin until the thread itself has been charged 100 ms of CPU, not for a fixed wall
        // time: under a loaded test run the scheduler may give the thread only a fraction of
        // the wall clock. The wall deadline only stops a starved run from hanging.
        let target = Duration::from_millis(100);
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        let mut value: u64 = 1;
        let mut thread_spent = Duration::ZERO;
        while thread_spent < target && std::time::Instant::now() < deadline {
            for _ in 0..100_000 {
                value = value
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1);
            }
            thread_spent = thread_cpu_time().unwrap().saturating_sub(thread_before);
        }
        std::hint::black_box(value);
        let process_spent: Duration = measure().unwrap().cpu_since(&process_before);

        assert!(thread_spent >= target, "{thread_spent:?}");
        assert!(process_spent >= thread_spent / 2, "{process_spent:?}");
    } // End of fn busy_thread_time_grows_and_counts_in_the_process_time.

    #[test]
    fn ticks_convert_without_loss_of_whole_microseconds() {
        assert_eq!(duration_from_ticks(15), Duration::from_nanos(1_500));
        assert_eq!(duration_from_ticks(0), Duration::ZERO);
    } // End of fn ticks_convert_without_loss_of_whole_microseconds.
} // End of mod tests.
