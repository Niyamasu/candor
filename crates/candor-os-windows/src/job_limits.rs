//! Job Object caps on Candor's own committed memory and CPU rate: the safety net behind the
//! internal budgets.
//!
//! [`apply`] creates an unnamed Job Object, sets the requested caps on it and puts the current
//! process in it:
//!
//! - memory: `JOB_OBJECT_LIMIT_PROCESS_MEMORY`, a cap on the process's committed memory; an
//!   allocation past it fails (Rust's `try_reserve` returns an error, a plain allocation aborts),
//!   so Candor can never grow without bound;
//! - CPU: `JobObjectCpuRateControlInformation` with `JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP`, a
//!   share of the whole machine's CPU time per scheduling interval.
//!
//! `KillOnCloseJob` is the command runner's job: each child it starts runs in one, so a
//! cancelled run ends the child's own children too.
//!
//! Nothing here needs administrator rights: any process may create a job and join it (nested
//! jobs are supported since Windows 8). Only Candor's own process is affected; processes it
//! starts later inherit the job, which is the intent.

use std::ffi::c_void;
use std::os::windows::io::AsRawHandle;
use std::process::Child;

use candor_os::{OsError, OsErrorKind, OsOperation, OsTarget};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_CPU_RATE_CONTROL,
    JOB_OBJECT_CPU_RATE_CONTROL_ENABLE, JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP, JOB_OBJECT_LIMIT,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
    JOBOBJECT_CPU_RATE_CONTROL_INFORMATION, JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOBOBJECTINFOCLASS, JobObjectCpuRateControlInformation,
    JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
    TerminateJobObject,
};
use windows::Win32::System::Threading::{GetCurrentProcess, GetCurrentProcessId};
use windows::core::PCWSTR;

use crate::error::from_windows;
use crate::handle::OwnedHandle;

/// The Job Object API counts CPU rate in hundredths of a percent.
const CPU_RATE_UNITS_PER_PERCENT: u32 = 100;

/// The smallest memory cap accepted: below this the process could not even start its work.
pub const MIN_MEMORY_CAP_BYTES: u64 = 16 * 1024 * 1024;

/// A hard cap on the share of the machine's CPU time, from 1 to 100 percent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CpuRateCap(u32);

impl CpuRateCap {
    /// The cap for `percent` of all logical processors together; `None` outside 1 to 100.
    #[must_use]
    pub fn from_percent(percent: u32) -> Option<Self> {
        let is_in_range = (1..=100).contains(&percent);

        is_in_range.then_some(Self(percent))
    } // End of fn from_percent.

    /// The cap in percent of all logical processors together.
    #[must_use]
    pub fn percent(self) -> u32 {
        self.0
    } // End of fn percent.
} // End of impl CpuRateCap.

/// The caps to put on Candor's own process. `None` leaves that resource uncapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct JobLimits {
    /// The most memory the process may commit, in bytes (at least [`MIN_MEMORY_CAP_BYTES`]).
    pub memory_cap_bytes: Option<u64>,
    /// The hard cap on the process's CPU rate.
    pub cpu_rate: Option<CpuRateCap>,
} // End of struct JobLimits.

impl JobLimits {
    /// True when neither cap is set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.memory_cap_bytes.is_none() && self.cpu_rate.is_none()
    } // End of fn is_empty.
} // End of impl JobLimits.

/// The Job Object that holds Candor's process.
///
/// Dropping the guard closes Candor's handle to the job, but the process stays in it and the
/// caps stay in force until the process exits (a process cannot leave a job). The job is not
/// created with "kill on close", so dropping the guard never ends the process.
#[derive(Debug)]
pub struct JobGuard {
    job: OwnedHandle,
    limits: JobLimits,
} // End of struct JobGuard.

impl JobGuard {
    /// The caps that were requested and applied.
    #[must_use]
    pub fn limits(&self) -> JobLimits {
        self.limits
    } // End of fn limits.

    /// Reads the caps back from the job, as the OS holds them.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ApplyLimits` when the job cannot be queried.
    pub fn query(&self) -> Result<JobLimits, OsError> {
        let memory: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = query_memory_info(self.job.raw())?;
        let cpu: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION = query_cpu_info(self.job.raw())?;

        Ok(JobLimits {
            memory_cap_bytes: memory_cap_from(&memory),
            cpu_rate: cpu_rate_from(&cpu),
        })
    } // End of fn query.
} // End of impl JobGuard.

/// Creates a Job Object with `limits` and puts the current process in it.
///
/// The caps are set before the process joins, so they hold from the first moment.
///
/// # Errors
///
/// [`OsError`] with operation `ApplyLimits`: kind `InvalidData` for a memory cap below
/// [`MIN_MEMORY_CAP_BYTES`] or above the address space, or the OS error when the job cannot be
/// created, configured or joined (for example a parent job that forbids nested jobs).
pub fn apply(limits: JobLimits) -> Result<JobGuard, OsError> {
    let memory_cap: Option<usize> = validated_memory_cap(limits.memory_cap_bytes)?;
    let job: OwnedHandle = create_job()?;

    if let Some(cap) = memory_cap {
        set_memory_cap(job.raw(), cap)?;
    } // End of if let memory_cap.

    if let Some(rate) = limits.cpu_rate {
        set_cpu_rate(job.raw(), rate)?;
    } // End of if let cpu_rate.

    assign_current_process(job.raw())?;

    Ok(JobGuard { job, limits })
} // End of fn apply.

/// The exit code the processes of a terminated [`KillOnCloseJob`] get.
const TERMINATED_EXIT_CODE: u32 = 1;

/// A Job Object that ends every process in it on [`KillOnCloseJob::terminate_all`] or when it
/// closes (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), so processes a child started end with it.
#[derive(Debug)]
pub(crate) struct KillOnCloseJob {
    /// The job handle; closing it ends the processes still in the job.
    job: OwnedHandle,
} // End of struct KillOnCloseJob.

impl KillOnCloseJob {
    /// Creates an unnamed job with the kill-on-close limit.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ApplyLimits` when the job cannot be created or configured.
    pub(crate) fn create() -> Result<Self, OsError> {
        let job: OwnedHandle = create_job()?;

        set_limit_flags(job.raw(), JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)?;
        Ok(Self { job })
    } // End of fn create.

    /// Puts `child` (and every process it starts later) in the job.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ApplyLimits` when the OS refuses the assignment.
    pub(crate) fn assign(&self, child: &Child) -> Result<(), OsError> {
        let process = HANDLE(child.as_raw_handle());
        // SAFETY: `job` is an open job handle with all access; `process` is the child's process
        // handle, opened with full access by CreateProcess and alive while `child` is borrowed.
        let assigned = unsafe { AssignProcessToJobObject(self.job.raw(), process) };

        assigned.map_err(|error| windows_limits_error(&error))
    } // End of fn assign.

    /// Ends every process in the job now.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ApplyLimits` when the OS refuses.
    pub(crate) fn terminate_all(&self) -> Result<(), OsError> {
        // SAFETY: `job` is an open job handle with all access, `JOB_OBJECT_TERMINATE` included.
        let terminated = unsafe { TerminateJobObject(self.job.raw(), TERMINATED_EXIT_CODE) };

        terminated.map_err(|error| windows_limits_error(&error))
    } // End of fn terminate_all.

    /// Clears the kill-on-close limit, then closes the job: processes still in it keep running,
    /// as they would without the job. Used after the child exited normally.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ApplyLimits` when the limit cannot be cleared (the job then
    /// still closes, ending those processes).
    pub(crate) fn release(self) -> Result<(), OsError> {
        set_limit_flags(self.job.raw(), JOB_OBJECT_LIMIT(0))
    } // End of fn release.
} // End of impl KillOnCloseJob.

/// Sets the basic limit flags of `job` (and only those).
fn set_limit_flags(job: HANDLE, flags: JOB_OBJECT_LIMIT) -> Result<(), OsError> {
    let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    info.BasicLimitInformation.LimitFlags = flags;

    set_job_info(job, JobObjectExtendedLimitInformation, &info)
} // End of fn set_limit_flags.

/// Checks the memory cap and converts it to `SIZE_T`.
fn validated_memory_cap(cap: Option<u64>) -> Result<Option<usize>, OsError> {
    'done: {
        let Some(bytes) = cap else {
            break 'done Ok(None);
        }; // End of let-else bytes.

        let is_too_small = bytes < MIN_MEMORY_CAP_BYTES;
        let converted: Option<usize> = usize::try_from(bytes).ok();

        match (is_too_small, converted) {
            (false, Some(size)) => Ok(Some(size)),
            _ => Err(limits_error(OsErrorKind::InvalidData)),
        } // End of match cap check.
    } // End of block 'done.
} // End of fn validated_memory_cap.

/// Creates an unnamed Job Object with default security.
fn create_job() -> Result<OwnedHandle, OsError> {
    // SAFETY: no security attributes and a null name are valid arguments; the returned handle is
    // owned by the OwnedHandle below.
    let created = unsafe { CreateJobObjectW(None, PCWSTR::null()) };
    let raw: HANDLE = created.map_err(|error| windows_limits_error(&error))?;

    // SAFETY: `raw` was just returned by CreateJobObjectW and nothing else holds it.
    let owned: Option<OwnedHandle> = unsafe { OwnedHandle::new(raw) };

    owned.ok_or_else(|| limits_error(OsErrorKind::Other))
} // End of fn create_job.

/// Sets the per-process committed-memory cap on `job`.
fn set_memory_cap(job: HANDLE, cap: usize) -> Result<(), OsError> {
    let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_PROCESS_MEMORY;
    info.ProcessMemoryLimit = cap;

    set_job_info(job, JobObjectExtendedLimitInformation, &info)
} // End of fn set_memory_cap.

/// Sets the hard CPU-rate cap on `job`.
fn set_cpu_rate(job: HANDLE, rate: CpuRateCap) -> Result<(), OsError> {
    let flags = JOB_OBJECT_CPU_RATE_CONTROL(
        JOB_OBJECT_CPU_RATE_CONTROL_ENABLE.0 | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP.0,
    );
    let units: u32 = rate.percent() * CPU_RATE_UNITS_PER_PERCENT;
    let info = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION {
        ControlFlags: flags,
        Anonymous: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0 { CpuRate: units },
    };

    set_job_info(job, JobObjectCpuRateControlInformation, &info)
} // End of fn set_cpu_rate.

/// `SetInformationJobObject` with one information structure.
fn set_job_info<T>(job: HANDLE, class: JOBOBJECTINFOCLASS, info: &T) -> Result<(), OsError> {
    let size: u32 = u32::try_from(size_of::<T>()).unwrap_or(u32::MAX);
    let pointer: *const c_void = std::ptr::from_ref(info).cast::<c_void>();
    // SAFETY: `job` is an open job handle; `pointer` points to a live structure of the type the
    // information class expects and `size` is its real size.
    let set = unsafe { SetInformationJobObject(job, class, pointer, size) };

    set.map_err(|error| windows_limits_error(&error))
} // End of fn set_job_info.

/// Puts the current process in `job`.
fn assign_current_process(job: HANDLE) -> Result<(), OsError> {
    // SAFETY: GetCurrentProcess returns a pseudo-handle that is always valid and needs no closing.
    let process: HANDLE = unsafe { GetCurrentProcess() };
    // SAFETY: `job` is an open job handle with all access; `process` is the current process.
    let assigned = unsafe { AssignProcessToJobObject(job, process) };

    assigned.map_err(|error| windows_limits_error(&error))
} // End of fn assign_current_process.

/// Reads the extended limit information of `job`.
fn query_memory_info(job: HANDLE) -> Result<JOBOBJECT_EXTENDED_LIMIT_INFORMATION, OsError> {
    let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    query_job_info(job, JobObjectExtendedLimitInformation, &mut info)?;

    Ok(info)
} // End of fn query_memory_info.

/// Reads the CPU-rate information of `job`.
fn query_cpu_info(job: HANDLE) -> Result<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION, OsError> {
    let mut info = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION::default();
    query_job_info(job, JobObjectCpuRateControlInformation, &mut info)?;

    Ok(info)
} // End of fn query_cpu_info.

/// `QueryInformationJobObject` into one information structure.
fn query_job_info<T>(job: HANDLE, class: JOBOBJECTINFOCLASS, info: &mut T) -> Result<(), OsError> {
    let size: u32 = u32::try_from(size_of::<T>()).unwrap_or(u32::MAX);
    let pointer: *mut c_void = std::ptr::from_mut(info).cast::<c_void>();
    // SAFETY: `job` is an open job handle with query access; `pointer` points to a live,
    // writable structure of the type the information class expects and `size` is its real size.
    let queried = unsafe { QueryInformationJobObject(Some(job), class, pointer, size, None) };

    queried.map_err(|error| windows_limits_error(&error))
} // End of fn query_job_info.

/// The memory cap held in the extended limit information, if its flag is set.
fn memory_cap_from(info: &JOBOBJECT_EXTENDED_LIMIT_INFORMATION) -> Option<u64> {
    let flags: u32 = info.BasicLimitInformation.LimitFlags.0;
    let has_cap = flags & JOB_OBJECT_LIMIT_PROCESS_MEMORY.0 != 0;
    let cap: u64 = u64::try_from(info.ProcessMemoryLimit).unwrap_or(u64::MAX);

    has_cap.then_some(cap)
} // End of fn memory_cap_from.

/// The CPU cap held in the rate information, if hard capping is enabled.
fn cpu_rate_from(info: &JOBOBJECT_CPU_RATE_CONTROL_INFORMATION) -> Option<CpuRateCap> {
    'done: {
        let required: u32 =
            JOB_OBJECT_CPU_RATE_CONTROL_ENABLE.0 | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP.0;
        let is_hard_capped = info.ControlFlags.0 & required == required;

        if !is_hard_capped {
            break 'done None;
        } // End of if not is_hard_capped.

        // SAFETY: with ENABLE and HARD_CAP set (and no WEIGHT_BASED or MIN_MAX_RATE flag written
        // by `set_cpu_rate`) the union holds `CpuRate`; every bit pattern is a valid u32.
        let units: u32 = unsafe { info.Anonymous.CpuRate };

        CpuRateCap::from_percent(units / CPU_RATE_UNITS_PER_PERCENT)
    } // End of block 'done.
} // End of fn cpu_rate_from.

/// An `ApplyLimits` error of `kind` on the current process.
fn limits_error(kind: OsErrorKind) -> OsError {
    OsError::new(OsOperation::ApplyLimits, own_process_target(), kind)
} // End of fn limits_error.

/// An `ApplyLimits` error from a Windows API error.
fn windows_limits_error(error: &windows::core::Error) -> OsError {
    from_windows(OsOperation::ApplyLimits, own_process_target(), error)
} // End of fn windows_limits_error.

/// The error target naming the current process.
fn own_process_target() -> OsTarget {
    // SAFETY: GetCurrentProcessId has no preconditions and cannot fail.
    let pid: u32 = unsafe { GetCurrentProcessId() };

    OsTarget::Process(pid)
} // End of fn own_process_target.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_rate_accepts_only_one_to_one_hundred() {
        assert_eq!(CpuRateCap::from_percent(0), None);
        assert_eq!(
            CpuRateCap::from_percent(1).map(CpuRateCap::percent),
            Some(1)
        );
        assert_eq!(
            CpuRateCap::from_percent(100).map(CpuRateCap::percent),
            Some(100)
        );
        assert_eq!(CpuRateCap::from_percent(101), None);
    } // End of fn cpu_rate_accepts_only_one_to_one_hundred.

    #[test]
    fn a_tiny_memory_cap_is_refused_before_any_job_is_created() {
        let limits = JobLimits {
            memory_cap_bytes: Some(MIN_MEMORY_CAP_BYTES - 1),
            cpu_rate: None,
        };

        let error: OsError = apply(limits).unwrap_err();

        assert_eq!(error.kind(), OsErrorKind::InvalidData);
        assert_eq!(error.operation(), OsOperation::ApplyLimits);
    } // End of fn a_tiny_memory_cap_is_refused_before_any_job_is_created.

    #[test]
    fn empty_limits_are_reported_empty() {
        assert!(JobLimits::default().is_empty());
        assert!(
            !JobLimits {
                memory_cap_bytes: Some(MIN_MEMORY_CAP_BYTES),
                cpu_rate: None,
            }
            .is_empty()
        );
    } // End of fn empty_limits_are_reported_empty.

    /// Set in the child test process that joins a job (the caps would hurt sibling tests).
    const CHILD_MARKER: &str = "CANDOR_JOB_LIMITS_CHILD";
    /// The child test's full name, as libtest filters it.
    const CHILD_TEST: &str = "job_limits::tests::child_caps_memory_and_cpu";

    #[test]
    fn caps_hold_in_a_child_process() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", CHILD_TEST, "--nocapture"])
            .env(CHILD_MARKER, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);

        assert!(output.status.success(), "child failed: {stdout}");
        assert!(stdout.contains("1 passed"), "child did not run: {stdout}");
    } // End of fn caps_hold_in_a_child_process.

    #[test]
    #[ignore = "runs only inside caps_hold_in_a_child_process"]
    fn child_caps_memory_and_cpu() {
        if std::env::var_os(CHILD_MARKER).is_none() {
            return;
        }
        let limits = JobLimits {
            memory_cap_bytes: Some(256 * 1024 * 1024),
            cpu_rate: CpuRateCap::from_percent(1),
        };

        let guard: JobGuard = apply(limits).unwrap();

        assert_eq!(guard.limits(), limits);
        assert_eq!(guard.query().unwrap(), limits);

        let mut too_big: Vec<u8> = Vec::new();
        assert!(too_big.try_reserve_exact(512 * 1024 * 1024).is_err());
        let mut small: Vec<u8> = Vec::new();
        assert!(small.try_reserve_exact(8 * 1024 * 1024).is_ok());

        let before = crate::self_cost::thread_cpu_time().unwrap();
        let started = std::time::Instant::now();
        let mut value: u64 = 1;
        while started.elapsed() < std::time::Duration::from_millis(1_500) {
            value = value
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
        }
        std::hint::black_box(value);
        let spent = crate::self_cost::thread_cpu_time()
            .unwrap()
            .saturating_sub(before);
        let wall = started.elapsed();
        println!("capped thread: {spent:?} cpu in {wall:?} wall");

        assert!(spent < wall.mul_f64(0.75), "{spent:?} cpu in {wall:?}");
    } // End of fn child_caps_memory_and_cpu.

    #[test]
    fn rate_information_without_hard_cap_reads_as_uncapped() {
        let info = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION::default();

        assert_eq!(cpu_rate_from(&info), None);
    } // End of fn rate_information_without_hard_cap_reads_as_uncapped.
} // End of mod tests.
