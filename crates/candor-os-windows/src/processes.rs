//! Process listing (Toolhelp snapshot) and per-process memory, CPU and I/O counters, opened
//! with the limited-information right; processes that cannot be opened are still listed.
//!
//! Which API gives which number (plan C.3):
//! - working set, private working set, commit charge (`PrivateUsage`), pool quotas:
//!   `GetProcessMemoryInfo` with `PROCESS_MEMORY_COUNTERS_EX2` where the build supports it
//!   (Windows 10 22H2 / Windows 11 22H2 with the September 2023 update), else
//!   `PROCESS_MEMORY_COUNTERS_EX` with no private working set;
//! - CPU: `GetProcessTimes` (kernel + user, summed over threads, can exceed wall time);
//! - I/O: `GetProcessIoCounters`, which counts **all** I/O the process issued (files, devices,
//!   pipes, network), not disk I/O only;
//! - identity: `QueryFullProcessImageNameW`, `GetApplicationUserModelId`, `ProcessIdToSessionId`.
//!
//! A process that cannot be opened (protected, another user's, exited) is listed with
//! [`ProcessAccess::Denied`] and the reason in `issue`. [`ProcessMemoryFallback`] then fills
//! its memory counters from the PDH `Process(*)` object, which needs no process handle.

use std::collections::HashMap;
use std::mem::size_of;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

use candor_os::{
    CancelToken, CpuTimes, FileTime, IoCounters, MemoryCounters, OsError, OsErrorKind, OsOperation,
    OsTarget, ProcessAccess, ProcessInfo, ProcessKey, ProcessSample,
};
use windows::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_FILES, FILETIME, HANDLE, WIN32_ERROR,
};
use windows::Win32::Storage::Packaging::Appx::GetApplicationUserModelId;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::ProcessStatus::{
    GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX,
    PROCESS_MEMORY_COUNTERS_EX2,
};
use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetProcessIoCounters, GetProcessTimes, IO_COUNTERS, OpenProcess,
    PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::core::PWSTR;

use crate::error::{from_windows, win32_from_hresult};
use crate::handle::OwnedHandle;
use crate::pdh::{CounterId, CounterValue, PdhQuery};
use crate::wide::from_wide_nul;

/// `ERROR_INVALID_PARAMETER`: `OpenProcess` returns it for a process id that no longer exists.
const ERROR_INVALID_PARAMETER: u32 = 87;

/// The System Idle pseudo-process id; it has no process object to open.
const IDLE_PROCESS_ID: u32 = 0;

/// First image-path buffer, in UTF-16 units (`MAX_PATH`); most paths fit.
const SHORT_PATH_UNITS: usize = 260;

/// Largest image-path buffer, in UTF-16 units (the long-path limit).
const LONG_PATH_UNITS: usize = 32_768;

/// First application user model id buffer, in UTF-16 units
/// (`APPLICATION_USER_MODEL_ID_MAX_LENGTH`).
const AUMID_UNITS: u32 = 130;

/// 100-ns `FILETIME` ticks per microsecond.
const TICKS_PER_MICROSECOND: u64 = 10;

/// Nanoseconds per `FILETIME` tick.
const NANOS_PER_TICK: u64 = 100;

/// One row of the Toolhelp process snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SnapshotEntry {
    pid: u32,
    parent_pid: Option<u32>,
    image_name: String,
} // End of struct SnapshotEntry.

/// Creation, kernel and user times of one process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProcessTimes {
    creation: FileTime,
    cpu: CpuTimes,
} // End of struct ProcessTimes.

/// What could be read from one opened process.
#[derive(Debug, Default)]
struct OpenedReadings {
    times: Option<ProcessTimes>,
    memory: Option<MemoryCounters>,
    io: Option<IoCounters>,
    issue: Option<OsError>,
} // End of struct OpenedReadings.

/// Lists every process with whatever counters can be read with the limited-information right.
///
/// # Errors
///
/// [`OsError`] with operation `ListProcesses` when the snapshot fails, or kind `Cancelled`
/// when `cancel` fired. A single process's failure is its sample's `issue`, never an error.
pub fn list_processes(cancel: &CancelToken) -> Result<Vec<ProcessSample>, OsError> {
    let entries: Vec<SnapshotEntry> = snapshot_processes()?;
    let mut samples: Vec<ProcessSample> = Vec::with_capacity(entries.len());

    for entry in entries {
        check_cancel(cancel)?;
        samples.push(sample_process(entry));
    } // End of for entry.

    Ok(samples)
} // End of fn list_processes.

/// True when `GetProcessMemoryInfo` accepts `PROCESS_MEMORY_COUNTERS_EX2` on this build,
/// tested once on the current process.
#[must_use]
pub fn supports_private_working_set() -> bool {
    static SUPPORTED: OnceLock<bool> = OnceLock::new();

    *SUPPORTED.get_or_init(|| {
        // SAFETY: GetCurrentProcess returns a pseudo-handle that needs no closing.
        let current: HANDLE = unsafe { GetCurrentProcess() };

        query_memory_ex2(current).is_ok()
    })
} // End of fn supports_private_working_set.

/// Returns a cancelled error when the token fired.
fn check_cancel(cancel: &CancelToken) -> Result<(), OsError> {
    cancel
        .check()
        .map_err(|_| OsError::cancelled(OsOperation::ListProcesses, OsTarget::System))
} // End of fn check_cancel.

/// Takes a Toolhelp snapshot of the running processes.
fn snapshot_processes() -> Result<Vec<SnapshotEntry>, OsError> {
    // SAFETY: TH32CS_SNAPPROCESS with process id 0 snapshots all processes; no pointers.
    let created = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    let raw: HANDLE = created
        .map_err(|error| from_windows(OsOperation::ListProcesses, OsTarget::System, &error))?;
    // SAFETY: `raw` was just returned by CreateToolhelp32Snapshot and nothing else holds it.
    let Some(snapshot) = (unsafe { OwnedHandle::new(raw) }) else {
        return Err(OsError::new(
            OsOperation::ListProcesses,
            OsTarget::System,
            OsErrorKind::InvalidData,
        ));
    }; // End of let-else snapshot.

    walk_snapshot(&snapshot)
} // End of fn snapshot_processes.

/// Reads every entry of an open process snapshot.
fn walk_snapshot(snapshot: &OwnedHandle) -> Result<Vec<SnapshotEntry>, OsError> {
    let mut entries: Vec<SnapshotEntry> = Vec::new();
    let mut entry = new_process_entry();
    // SAFETY: `snapshot` is an open Toolhelp handle and `entry` has `dwSize` set.
    let first = unsafe { Process32FirstW(snapshot.raw(), &raw mut entry) };
    let mut has_entry: bool = snapshot_step(first)?;

    while has_entry {
        entries.push(entry_from_raw(&entry));
        entry = new_process_entry();
        // SAFETY: as above; the snapshot stays open for the whole walk.
        let next = unsafe { Process32NextW(snapshot.raw(), &raw mut entry) };

        has_entry = snapshot_step(next)?;
    } // End of while has_entry.

    Ok(entries)
} // End of fn walk_snapshot.

/// A zeroed process entry with its size set, as Toolhelp requires.
fn new_process_entry() -> PROCESSENTRY32W {
    let size: u32 = u32::try_from(size_of::<PROCESSENTRY32W>()).unwrap_or(u32::MAX);

    PROCESSENTRY32W {
        dwSize: size,
        ..PROCESSENTRY32W::default()
    }
} // End of fn new_process_entry.

/// True when the walk produced an entry, false at its normal end; any other failure is an
/// error.
fn snapshot_step(result: windows::core::Result<()>) -> Result<bool, OsError> {
    let Err(error) = result else {
        return Ok(true);
    }; // End of let-else error.
    let code: Option<u32> = win32_from_hresult(error.code().0);
    let is_end = code == Some(ERROR_NO_MORE_FILES.0);

    if is_end {
        Ok(false)
    } else {
        Err(from_windows(
            OsOperation::ListProcesses,
            OsTarget::System,
            &error,
        ))
    } // End of if is_end.
} // End of fn snapshot_step.

/// Copies one Toolhelp row into an owned entry.
fn entry_from_raw(raw: &PROCESSENTRY32W) -> SnapshotEntry {
    let pid: u32 = raw.th32ProcessID;
    let parent: u32 = raw.th32ParentProcessID;
    let has_parent = parent != IDLE_PROCESS_ID && parent != pid;
    let parent_pid: Option<u32> = has_parent.then_some(parent);
    let image_name: String = from_wide_nul(&raw.szExeFile).to_string_lossy().into_owned();

    SnapshotEntry {
        pid,
        parent_pid,
        image_name,
    }
} // End of fn entry_from_raw.

/// Reads one process, or lists it as denied with the reason.
fn sample_process(entry: SnapshotEntry) -> ProcessSample {
    match open_limited(entry.pid) {
        Ok(handle) => sample_opened(entry, &handle),
        Err(issue) => denied_sample(entry, issue),
    } // End of match open_limited.
} // End of fn sample_process.

/// Opens a process with the limited-information right only.
fn open_limited(pid: u32) -> Result<OwnedHandle, OsError> {
    let target = OsTarget::Process(pid);
    let is_idle = pid == IDLE_PROCESS_ID;

    if is_idle {
        return Err(OsError::new(
            OsOperation::OpenProcess,
            target,
            OsErrorKind::Unsupported,
        ));
    } // End of if is_idle.

    // SAFETY: plain value arguments; the returned handle is owned by OwnedHandle below.
    let opened = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) };
    let raw: HANDLE = opened.map_err(|error| open_error(pid, &error))?;

    // SAFETY: `raw` was just returned by OpenProcess and nothing else holds it.
    let owned: Option<OwnedHandle> = unsafe { OwnedHandle::new(raw) };

    owned.ok_or_else(|| {
        OsError::new(
            OsOperation::OpenProcess,
            OsTarget::Process(pid),
            OsErrorKind::Other,
        )
    })
} // End of fn open_limited.

/// Maps an `OpenProcess` failure; an invalid-parameter answer means the process exited.
fn open_error(pid: u32, error: &windows::core::Error) -> OsError {
    let code: Option<u32> = win32_from_hresult(error.code().0);
    let has_exited = code == Some(ERROR_INVALID_PARAMETER);

    if has_exited {
        OsError::new(
            OsOperation::OpenProcess,
            OsTarget::Process(pid),
            OsErrorKind::ProcessGone,
        )
        .with_code(87)
    } else {
        from_windows(OsOperation::OpenProcess, OsTarget::Process(pid), error)
    } // End of if has_exited.
} // End of fn open_error.

/// Builds the sample of a process that could not be opened.
fn denied_sample(entry: SnapshotEntry, issue: OsError) -> ProcessSample {
    let session_id: Option<u32> = query_session_id(entry.pid);
    let info = ProcessInfo {
        key: ProcessKey {
            pid: entry.pid,
            start_time: FileTime(0),
        },
        parent_pid: entry.parent_pid,
        image_name: entry.image_name,
        image_path: None,
        package_id: None,
        session_id,
        access: ProcessAccess::Denied,
    };

    ProcessSample {
        info,
        memory: None,
        cpu: None,
        io: None,
        issue: Some(issue),
    }
} // End of fn denied_sample.

/// Builds the sample of an opened process.
fn sample_opened(entry: SnapshotEntry, handle: &OwnedHandle) -> ProcessSample {
    let pid: u32 = entry.pid;
    let readings: OpenedReadings = read_counters(handle.raw(), pid);
    let start_time: FileTime = readings.times.map_or(FileTime(0), |times| times.creation);
    let info = ProcessInfo {
        key: ProcessKey { pid, start_time },
        parent_pid: entry.parent_pid,
        image_name: entry.image_name,
        image_path: query_image_path(handle.raw()),
        package_id: query_package_id(handle.raw()),
        session_id: query_session_id(pid),
        access: ProcessAccess::Limited,
    };
    let cpu: Option<CpuTimes> = readings.times.map(|times| times.cpu);

    ProcessSample {
        info,
        memory: readings.memory,
        cpu,
        io: readings.io,
        issue: readings.issue,
    }
} // End of fn sample_opened.

/// Reads times, memory and I/O, keeping the first failure as the issue.
fn read_counters(handle: HANDLE, pid: u32) -> OpenedReadings {
    let mut readings = OpenedReadings::default();

    match query_times(handle, pid) {
        Ok(times) => readings.times = Some(times),
        Err(error) => readings.issue = Some(error),
    } // End of match query_times.

    match query_memory(handle, pid) {
        Ok(memory) => readings.memory = Some(memory),
        Err(error) => readings.issue = readings.issue.or(Some(error)),
    } // End of match query_memory.

    match query_io(handle, pid) {
        Ok(io) => readings.io = Some(io),
        Err(error) => readings.issue = readings.issue.or(Some(error)),
    } // End of match query_io.

    readings
} // End of fn read_counters.

/// Reads creation, kernel and user times.
fn query_times(handle: HANDLE, pid: u32) -> Result<ProcessTimes, OsError> {
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: `handle` is an open process handle with the limited-information right; the four
    // out pointers are valid FILETIME locals.
    let queried = unsafe {
        GetProcessTimes(
            handle,
            &raw mut creation,
            &raw mut exit,
            &raw mut kernel,
            &raw mut user,
        )
    };

    queried.map_err(|error| {
        from_windows(OsOperation::QueryCpuTimes, OsTarget::Process(pid), &error)
    })?;

    let cpu = CpuTimes {
        kernel: duration_from_ticks(ticks(kernel)),
        user: duration_from_ticks(ticks(user)),
    };

    Ok(ProcessTimes {
        creation: FileTime(ticks(creation)),
        cpu,
    })
} // End of fn query_times.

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

/// Reads the memory counters, with the private working set when the build supports EX2.
fn query_memory(handle: HANDLE, pid: u32) -> Result<MemoryCounters, OsError> {
    let has_ex2 = supports_private_working_set();
    let result: windows::core::Result<MemoryCounters> = if has_ex2 {
        query_memory_ex2(handle)
    } else {
        query_memory_ex(handle)
    }; // End of if has_ex2.

    result.map_err(|error| from_windows(OsOperation::QueryMemory, OsTarget::Process(pid), &error))
} // End of fn query_memory.

/// `GetProcessMemoryInfo` with `PROCESS_MEMORY_COUNTERS_EX2`.
fn query_memory_ex2(handle: HANDLE) -> windows::core::Result<MemoryCounters> {
    let size: u32 = u32::try_from(size_of::<PROCESS_MEMORY_COUNTERS_EX2>()).unwrap_or(u32::MAX);
    let mut counters = PROCESS_MEMORY_COUNTERS_EX2 {
        cb: size,
        ..PROCESS_MEMORY_COUNTERS_EX2::default()
    };
    let pointer: *mut PROCESS_MEMORY_COUNTERS =
        (&raw mut counters).cast::<PROCESS_MEMORY_COUNTERS>();
    // SAFETY: the EX2 structure starts with the PROCESS_MEMORY_COUNTERS fields, `size` is its
    // real size, and the API is documented to accept EX2 through this pointer type.
    unsafe { GetProcessMemoryInfo(handle, pointer, size) }?;

    Ok(MemoryCounters {
        working_set: bytes(counters.WorkingSetSize),
        private_working_set: Some(bytes(counters.PrivateWorkingSetSize)),
        private_commit: bytes(counters.PrivateUsage),
        peak_working_set: bytes(counters.PeakWorkingSetSize),
        paged_pool: bytes(counters.QuotaPagedPoolUsage),
        nonpaged_pool: bytes(counters.QuotaNonPagedPoolUsage),
    })
} // End of fn query_memory_ex2.

/// `GetProcessMemoryInfo` with `PROCESS_MEMORY_COUNTERS_EX` (no private working set).
fn query_memory_ex(handle: HANDLE) -> windows::core::Result<MemoryCounters> {
    let size: u32 = u32::try_from(size_of::<PROCESS_MEMORY_COUNTERS_EX>()).unwrap_or(u32::MAX);
    let mut counters = PROCESS_MEMORY_COUNTERS_EX {
        cb: size,
        ..PROCESS_MEMORY_COUNTERS_EX::default()
    };
    let pointer: *mut PROCESS_MEMORY_COUNTERS =
        (&raw mut counters).cast::<PROCESS_MEMORY_COUNTERS>();
    // SAFETY: the EX structure starts with the PROCESS_MEMORY_COUNTERS fields and `size` is its
    // real size.
    unsafe { GetProcessMemoryInfo(handle, pointer, size) }?;

    Ok(MemoryCounters {
        working_set: bytes(counters.WorkingSetSize),
        private_working_set: None,
        private_commit: bytes(counters.PrivateUsage),
        peak_working_set: bytes(counters.PeakWorkingSetSize),
        paged_pool: bytes(counters.QuotaPagedPoolUsage),
        nonpaged_pool: bytes(counters.QuotaNonPagedPoolUsage),
    })
} // End of fn query_memory_ex.

/// Widens a `SIZE_T` byte count.
fn bytes(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
} // End of fn bytes.

/// Reads the I/O counters (all I/O kinds, not disk only).
fn query_io(handle: HANDLE, pid: u32) -> Result<IoCounters, OsError> {
    let mut counters = IO_COUNTERS::default();
    // SAFETY: `handle` is an open process handle; `counters` is a valid out pointer.
    let queried = unsafe { GetProcessIoCounters(handle, &raw mut counters) };

    queried.map_err(|error| {
        from_windows(OsOperation::QueryIoCounters, OsTarget::Process(pid), &error)
    })?;

    Ok(IoCounters {
        read_operations: counters.ReadOperationCount,
        write_operations: counters.WriteOperationCount,
        other_operations: counters.OtherOperationCount,
        read_bytes: counters.ReadTransferCount,
        write_bytes: counters.WriteTransferCount,
        other_bytes: counters.OtherTransferCount,
    })
} // End of fn query_io.

/// Reads the full Win32 image path; `None` when it cannot be read.
fn query_image_path(handle: HANDLE) -> Option<PathBuf> {
    image_path_with_units(handle, SHORT_PATH_UNITS)
        .or_else(|| image_path_with_units(handle, LONG_PATH_UNITS))
} // End of fn query_image_path.

/// One `QueryFullProcessImageNameW` attempt with a buffer of `units` UTF-16 units.
fn image_path_with_units(handle: HANDLE, units: usize) -> Option<PathBuf> {
    let mut buffer: Vec<u16> = vec![0; units];
    let mut length: u32 = u32::try_from(units).ok()?;
    // SAFETY: `buffer` holds `length` writable units and outlives the call; `length` is a
    // valid in/out pointer.
    let queried = unsafe {
        QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            PWSTR(buffer.as_mut_ptr()),
            &raw mut length,
        )
    };

    queried.ok()?;

    let written: usize = usize::try_from(length).ok()?;
    let path_units: &[u16] = buffer.get(..written)?;

    Some(PathBuf::from(from_wide_nul(path_units)))
} // End of fn image_path_with_units.

/// Reads the packaged-app identity; `None` for desktop apps or when it cannot be read.
fn query_package_id(handle: HANDLE) -> Option<String> {
    match package_id_with_units(handle, AUMID_UNITS) {
        Ok(found) => found,
        Err(needed) => package_id_with_units(handle, needed).ok().flatten(),
    } // End of match package_id_with_units.
} // End of fn query_package_id.

/// One `GetApplicationUserModelId` attempt with a buffer of `units` UTF-16 units;
/// `Err(units)` asks for a larger buffer.
fn package_id_with_units(handle: HANDLE, units: u32) -> Result<Option<String>, u32> {
    let mut length: u32 = units;
    let buffer_units: usize = usize::try_from(units).unwrap_or(0);
    let mut buffer: Vec<u16> = vec![0; buffer_units];
    // SAFETY: `buffer` holds `length` writable units and outlives the call; `length` is a
    // valid in/out pointer.
    let status: WIN32_ERROR = unsafe {
        GetApplicationUserModelId(handle, &raw mut length, Some(PWSTR(buffer.as_mut_ptr())))
    };
    let is_success = status.0 == 0;
    let is_too_small = status == ERROR_INSUFFICIENT_BUFFER;

    if is_success {
        let id: String = from_wide_nul(&buffer).to_string_lossy().into_owned();

        Ok(Some(id))
    } else if is_too_small {
        Err(length)
    } else {
        // APPMODEL_ERROR_NO_APPLICATION means a desktop app; any other failure leaves the
        // identity unknown. Both mean "no package id".
        Ok(None)
    } // End of if is_success.
} // End of fn package_id_with_units.

/// Reads the Terminal Services session id; `None` when it cannot be read.
fn query_session_id(pid: u32) -> Option<u32> {
    let mut session: u32 = 0;
    // SAFETY: plain process id and a valid out pointer.
    let queried = unsafe { ProcessIdToSessionId(pid, &raw mut session) };

    queried.ok().map(|()| session)
} // End of fn query_session_id.

/// Memory counters of every process from the PDH `Process(*)` object, used for processes
/// that cannot be opened. Instance names are image names, so rows are matched to processes
/// through the `ID Process` counter.
#[derive(Debug)]
pub struct ProcessMemoryFallback {
    query: PdhQuery,
    counters: FallbackCounters,
} // End of struct ProcessMemoryFallback.

/// The counter ids of the fallback query.
#[derive(Debug, Clone, Copy)]
struct FallbackCounters {
    pid: CounterId,
    working_set: CounterId,
    private_working_set: CounterId,
    private_bytes: CounterId,
    peak_working_set: CounterId,
    paged_pool: CounterId,
    nonpaged_pool: CounterId,
} // End of struct FallbackCounters.

impl ProcessMemoryFallback {
    /// Opens the PDH query with the `Process(*)` memory counters.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `QueryMemory`; kind `Unsupported` when the counters do not
    /// exist.
    pub fn open() -> Result<Self, OsError> {
        let to_os = |error: crate::pdh::PdhError| error.to_os_error(OsOperation::QueryMemory);
        let mut query: PdhQuery = PdhQuery::open().map_err(to_os)?;
        let counters = FallbackCounters {
            pid: query
                .add_english_counter(r"\Process(*)\ID Process")
                .map_err(to_os)?,
            working_set: query
                .add_english_counter(r"\Process(*)\Working Set")
                .map_err(to_os)?,
            private_working_set: query
                .add_english_counter(r"\Process(*)\Working Set - Private")
                .map_err(to_os)?,
            private_bytes: query
                .add_english_counter(r"\Process(*)\Private Bytes")
                .map_err(to_os)?,
            peak_working_set: query
                .add_english_counter(r"\Process(*)\Working Set Peak")
                .map_err(to_os)?,
            paged_pool: query
                .add_english_counter(r"\Process(*)\Pool Paged Bytes")
                .map_err(to_os)?,
            nonpaged_pool: query
                .add_english_counter(r"\Process(*)\Pool Nonpaged Bytes")
                .map_err(to_os)?,
        };

        Ok(Self { query, counters })
    } // End of fn open.

    /// Fills, from one PDH collection, the memory counters of every sample that has none and
    /// the private working set of every sample that lacks it (builds without EX2). The PDH
    /// row is matched by process id; a process that exited and whose id was reused in the few
    /// milliseconds between the snapshot and the collection could get the new process's
    /// numbers (accepted: the window is far shorter than a sampling interval).
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `QueryMemory` when the collection fails; the samples are then
    /// left as they were.
    pub fn fill_missing(&mut self, samples: &mut [ProcessSample]) -> Result<(), OsError> {
        let has_missing = samples.iter().any(needs_fallback);

        if !has_missing {
            return Ok(());
        } // End of if has_missing.

        let by_pid: HashMap<u32, MemoryCounters> = self.read_by_pid()?;

        for sample in samples.iter_mut().filter(|sample| needs_fallback(sample)) {
            let fallback: Option<MemoryCounters> = by_pid.get(&sample.info.key.pid).copied();

            sample.memory = merge_memory(sample.memory, fallback);
        } // End of for sample.

        Ok(())
    } // End of fn fill_missing.

    /// Collects once and builds the memory counters per process id.
    fn read_by_pid(&mut self) -> Result<HashMap<u32, MemoryCounters>, OsError> {
        let to_os = |error: crate::pdh::PdhError| error.to_os_error(OsOperation::QueryMemory);

        self.query.collect().map_err(to_os)?;

        let ids: Vec<CounterValue<i64>> =
            self.query.read_integers(self.counters.pid).map_err(to_os)?;
        let columns = FallbackColumns {
            working_set: self.column(self.counters.working_set)?,
            private_working_set: self.column(self.counters.private_working_set)?,
            private_bytes: self.column(self.counters.private_bytes)?,
            peak_working_set: self.column(self.counters.peak_working_set)?,
            paged_pool: self.column(self.counters.paged_pool)?,
            nonpaged_pool: self.column(self.counters.nonpaged_pool)?,
        };
        let by_pid: HashMap<u32, MemoryCounters> = ids
            .iter()
            .filter_map(|row| columns.counters_for(row))
            .collect();

        Ok(by_pid)
    } // End of fn read_by_pid.

    /// Reads one counter as a map from instance name to bytes.
    fn column(&self, id: CounterId) -> Result<HashMap<String, u64>, OsError> {
        let rows: Vec<CounterValue<i64>> = self
            .query
            .read_integers(id)
            .map_err(|error| error.to_os_error(OsOperation::QueryMemory))?;
        let column: HashMap<String, u64> = rows
            .into_iter()
            .map(|row| (row.instance, u64::try_from(row.value).unwrap_or(0)))
            .collect();

        Ok(column)
    } // End of fn column.
} // End of impl ProcessMemoryFallback.

/// True when a sample lacks memory counters or its private working set.
fn needs_fallback(sample: &ProcessSample) -> bool {
    sample
        .memory
        .is_none_or(|memory| memory.private_working_set.is_none())
} // End of fn needs_fallback.

/// Keeps the process's own counters and takes from PDH only what is missing.
fn merge_memory(
    own: Option<MemoryCounters>,
    fallback: Option<MemoryCounters>,
) -> Option<MemoryCounters> {
    match (own, fallback) {
        (Some(own), Some(fallback)) => Some(MemoryCounters {
            private_working_set: fallback.private_working_set,
            ..own
        }),
        (Some(own), None) => Some(own),
        (None, fallback) => fallback,
    } // End of match (own, fallback).
} // End of fn merge_memory.

/// The fallback counters of one collection, keyed by instance name.
struct FallbackColumns {
    working_set: HashMap<String, u64>,
    private_working_set: HashMap<String, u64>,
    private_bytes: HashMap<String, u64>,
    peak_working_set: HashMap<String, u64>,
    paged_pool: HashMap<String, u64>,
    nonpaged_pool: HashMap<String, u64>,
} // End of struct FallbackColumns.

impl FallbackColumns {
    /// The memory counters of the instance in `row` (whose value is its process id). The
    /// `_Total` and `Idle` instances both report process id 0; neither is a process with memory
    /// of its own (`_Total` is the whole system), so any row with id 0 or named `_Total` is
    /// skipped.
    fn counters_for(&self, row: &CounterValue<i64>) -> Option<(u32, MemoryCounters)> {
        let pid: u32 = u32::try_from(row.value).ok()?;
        let name: &str = row.instance.as_str();
        let is_not_a_process = is_aggregate_instance(pid, name);

        if is_not_a_process {
            return None;
        } // End of if is_not_a_process.

        let counters = MemoryCounters {
            working_set: *self.working_set.get(name)?,
            private_working_set: self.private_working_set.get(name).copied(),
            private_commit: *self.private_bytes.get(name)?,
            peak_working_set: self.peak_working_set.get(name).copied().unwrap_or(0),
            paged_pool: self.paged_pool.get(name).copied().unwrap_or(0),
            nonpaged_pool: self.nonpaged_pool.get(name).copied().unwrap_or(0),
        };

        Some((pid, counters))
    } // End of fn counters_for.
} // End of impl FallbackColumns.

/// The PDH instance that sums every process.
const TOTAL_INSTANCE: &str = "_Total";

/// True for a PDH Process row that is not a real process: the `_Total` sum, or the idle
/// pseudo-process (id 0), which has no memory of its own.
fn is_aggregate_instance(pid: u32, name: &str) -> bool {
    let is_idle_id = pid == 0;
    let is_total = name.eq_ignore_ascii_case(TOTAL_INSTANCE);

    is_idle_id || is_total
} // End of fn is_aggregate_instance.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ticks_become_durations_without_losing_the_sub_microsecond_part() {
        assert_eq!(duration_from_ticks(0), Duration::ZERO);
        assert_eq!(duration_from_ticks(15), Duration::from_nanos(1_500));
        assert_eq!(duration_from_ticks(10_000_000), Duration::from_secs(1));
        assert!(duration_from_ticks(u64::MAX) > Duration::from_secs(1));
    } // End of fn ticks_become_durations_without_losing_the_sub_microsecond_part.

    fn one_row_column(name: &str, bytes: u64) -> HashMap<String, u64> {
        HashMap::from([(name.to_owned(), bytes)])
    } // End of fn one_row_column.

    fn columns_with(rows: &[(&str, u64)]) -> FallbackColumns {
        let column: HashMap<String, u64> = rows
            .iter()
            .flat_map(|(name, bytes)| one_row_column(name, *bytes))
            .collect();

        FallbackColumns {
            working_set: column.clone(),
            private_working_set: column.clone(),
            private_bytes: column.clone(),
            peak_working_set: column.clone(),
            paged_pool: column.clone(),
            nonpaged_pool: column,
        }
    } // End of fn columns_with.

    #[test]
    fn pdh_total_and_idle_rows_are_not_mapped_to_a_process() {
        let columns = columns_with(&[("_Total", 40_000), ("Idle", 8), ("notepad", 100)]);
        let rows = [
            CounterValue {
                instance: "_Total".to_owned(),
                value: 0_i64,
            },
            CounterValue {
                instance: "Idle".to_owned(),
                value: 0_i64,
            },
            CounterValue {
                instance: "notepad".to_owned(),
                value: 1234_i64,
            },
        ];
        let by_pid: HashMap<u32, MemoryCounters> = rows
            .iter()
            .filter_map(|row| columns.counters_for(row))
            .collect();

        assert_eq!(by_pid.len(), 1);
        assert!(!by_pid.contains_key(&0));
        assert_eq!(by_pid[&1234].private_working_set, Some(100));
    } // End of fn pdh_total_and_idle_rows_are_not_mapped_to_a_process.

    #[test]
    fn a_total_row_with_a_nonzero_id_is_still_skipped() {
        assert!(is_aggregate_instance(7, "_Total"));
        assert!(is_aggregate_instance(0, "Idle"));
        assert!(!is_aggregate_instance(4, "System"));
    } // End of fn a_total_row_with_a_nonzero_id_is_still_skipped.

    #[test]
    fn filetime_halves_are_joined() {
        let time = FILETIME {
            dwLowDateTime: 2,
            dwHighDateTime: 1,
        };

        assert_eq!(ticks(time), (1_u64 << 32) | 2);
    } // End of fn filetime_halves_are_joined.

    #[test]
    fn the_current_process_is_listed_with_counters() {
        let own_pid: u32 = std::process::id();
        let samples = list_processes(&CancelToken::new()).unwrap();
        let own = samples
            .iter()
            .find(|sample| sample.info.key.pid == own_pid)
            .unwrap();

        assert_eq!(own.info.access, ProcessAccess::Limited);
        assert!(own.memory.unwrap().private_commit > 0);
        assert!(own.cpu.is_some());
        assert!(own.io.is_some());
        assert!(own.info.key.start_time.0 > 0);
        assert!(own.info.image_path.is_some());
    } // End of fn the_current_process_is_listed_with_counters.

    #[test]
    fn the_idle_process_is_listed_as_denied_not_dropped() {
        let samples = list_processes(&CancelToken::new()).unwrap();
        let idle = samples
            .iter()
            .find(|sample| sample.info.key.pid == IDLE_PROCESS_ID)
            .unwrap();

        assert_eq!(idle.info.access, ProcessAccess::Denied);
        assert!(idle.issue.is_some());
    } // End of fn the_idle_process_is_listed_as_denied_not_dropped.

    #[test]
    fn a_cancelled_token_stops_the_listing() {
        let token = CancelToken::new();

        token.cancel();

        let error = list_processes(&token).unwrap_err();

        assert!(error.is_cancelled());
    } // End of fn a_cancelled_token_stops_the_listing.
} // End of mod tests.
