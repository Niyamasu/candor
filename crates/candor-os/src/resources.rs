//! The resource probe and the OS-neutral process and system readings it returns.
//!
//! Every reading is read-only and needs no administrator rights. A process that cannot be
//! opened is still listed, with its counters set to `None` and the reason in
//! [`ProcessSample::issue`]: processes are reported, never dropped.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::cancel::CancelToken;
use crate::error::OsError;
use crate::storage::FileTime;

/// Identifies one process instance: process ids are reused, so the start time is part of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ProcessKey {
    /// The process id.
    pub pid: u32,
    /// The process creation time.
    pub start_time: FileTime,
} // End of struct ProcessKey.

/// How far the caller could open a process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ProcessAccess {
    /// Opened with the limited-information right; counters are available.
    Limited,
    /// Could not be opened (protected process or access denied); only the listing is known.
    Denied,
} // End of enum ProcessAccess.

/// Identity of one process, from the process listing and its image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessInfo {
    /// Process id plus start time.
    pub key: ProcessKey,
    /// The parent's process id as recorded at creation (the parent may have exited or the id
    /// may be reused; compare start times before linking).
    pub parent_pid: Option<u32>,
    /// The executable's file name, such as `chrome.exe`.
    pub image_name: String,
    /// The executable's full path, when readable.
    pub image_path: Option<PathBuf>,
    /// The packaged-app identity (application user model id), when the process has one.
    pub package_id: Option<String>,
    /// The session id, when known.
    pub session_id: Option<u32>,
    /// How far the process could be opened.
    pub access: ProcessAccess,
} // End of struct ProcessInfo.

/// Memory counters of one process, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MemoryCounters {
    /// Resident pages, shared pages included (`WorkingSetSize`).
    pub working_set: u64,
    /// Resident private pages (`PrivateWorkingSetSize`, or the PDH fallback), when available.
    /// The default memory column.
    pub private_working_set: Option<u64>,
    /// Private committed memory (`PrivateUsage`, Task Manager's "Commit Size"); growth
    /// analysis uses this number.
    pub private_commit: u64,
    /// Peak working set.
    pub peak_working_set: u64,
    /// Paged pool charged to the process.
    pub paged_pool: u64,
    /// Non-paged pool charged to the process.
    pub nonpaged_pool: u64,
} // End of struct MemoryCounters.

/// Accumulated CPU time of one process, summed over its threads (can exceed wall time).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CpuTimes {
    /// Time spent in kernel mode.
    pub kernel: Duration,
    /// Time spent in user mode.
    pub user: Duration,
} // End of struct CpuTimes.

/// I/O counters of one process: all kinds of I/O (files, devices, pipes, network), not disk only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct IoCounters {
    /// Read operations.
    pub read_operations: u64,
    /// Write operations.
    pub write_operations: u64,
    /// Other operations (neither read nor write).
    pub other_operations: u64,
    /// Bytes read.
    pub read_bytes: u64,
    /// Bytes written.
    pub write_bytes: u64,
    /// Bytes moved by other operations.
    pub other_bytes: u64,
} // End of struct IoCounters.

/// One process with whatever counters could be read.
#[derive(Debug)]
pub struct ProcessSample {
    /// The process identity.
    pub info: ProcessInfo,
    /// Memory counters, when readable.
    pub memory: Option<MemoryCounters>,
    /// CPU times, when readable.
    pub cpu: Option<CpuTimes>,
    /// I/O counters, when readable.
    pub io: Option<IoCounters>,
    /// Why some counters are missing, when they are.
    pub issue: Option<OsError>,
} // End of struct ProcessSample.

/// System-wide memory and CPU totals, in bytes unless stated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SystemTotals {
    /// Installed physical memory visible to the OS.
    pub physical_total: u64,
    /// Available physical memory (standby, free and zero lists).
    pub physical_available: u64,
    /// Committed memory, system-wide.
    pub commit_total: u64,
    /// The commit limit (physical memory plus page files).
    pub commit_limit: u64,
    /// The system cache (standby list plus the system working set).
    pub system_cache: u64,
    /// Paged kernel pool, committed size (part of it may be paged out).
    pub kernel_paged: u64,
    /// Non-paged kernel pool.
    pub kernel_nonpaged: u64,
    /// The resident (in physical memory) part of the paged kernel pool, when the counter is
    /// readable; the physical-memory reconciliation uses it instead of `kernel_paged`.
    pub kernel_paged_resident: Option<u64>,
    /// The modified page list, when the counter is readable.
    pub modified_list: Option<u64>,
    /// The standby lists (all priorities), when the counters are readable.
    pub standby_list: Option<u64>,
    /// The free and zero page lists, when the counter is readable.
    pub free_zero_list: Option<u64>,
    /// The page size.
    pub page_size: u64,
    /// The number of logical processors, used to turn CPU time into a percentage.
    pub logical_processors: u32,
} // End of struct SystemTotals.

/// A transport protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportProtocol {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
} // End of enum TransportProtocol.

/// An IP address family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpFamily {
    /// IPv4.
    V4,
    /// IPv6.
    V6,
} // End of enum IpFamily.

/// A TCP connection state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum TcpState {
    /// Closed.
    Closed,
    /// Listening for connections.
    Listen,
    /// SYN sent.
    SynSent,
    /// SYN received.
    SynReceived,
    /// Established.
    Established,
    /// FIN wait 1.
    FinWait1,
    /// FIN wait 2.
    FinWait2,
    /// Close wait.
    CloseWait,
    /// Closing.
    Closing,
    /// Last ACK.
    LastAck,
    /// Time wait.
    TimeWait,
    /// Delete TCB.
    DeleteTcb,
    /// A value this build does not know.
    Unknown,
} // End of enum TcpState.

/// One TCP or UDP endpoint owned by a process (from the OS tables; no bytes, no sockets).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Connection {
    /// The owning process id.
    pub pid: u32,
    /// TCP or UDP.
    pub protocol: TransportProtocol,
    /// IPv4 or IPv6.
    pub family: IpFamily,
    /// The local address and port.
    pub local: SocketAddr,
    /// The remote address and port (TCP only).
    pub remote: Option<SocketAddr>,
    /// The TCP state (TCP only).
    pub state: Option<TcpState>,
} // End of struct Connection.

/// One raw "GPU Engine" counter row; core parses the instance name.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GpuEngineReading {
    /// The counter instance name, such as `pid_1234_luid_0x0_0x1_phys_0_eng_3_engtype_3D`.
    pub instance_name: String,
    /// Utilization in percent over the sampling interval.
    pub utilization_percent: f64,
} // End of struct GpuEngineReading.

/// One raw "GPU Process Memory" counter row; core parses the instance name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuMemoryReading {
    /// The counter instance name, such as `pid_1234_luid_0x0_0x1_phys_0`.
    pub instance_name: String,
    /// Dedicated GPU memory in bytes.
    pub dedicated_bytes: u64,
    /// Shared GPU memory in bytes.
    pub shared_bytes: u64,
} // End of struct GpuMemoryReading.

/// All GPU counter rows of one sample.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GpuReadings {
    /// Engine utilization rows.
    pub engines: Vec<GpuEngineReading>,
    /// Process memory rows.
    pub memory: Vec<GpuMemoryReading>,
} // End of struct GpuReadings.

/// One service and the process hosting it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceInfo {
    /// The service's key name.
    pub name: String,
    /// The display name.
    pub display_name: String,
    /// The hosting process id (0 when the service is not running).
    pub pid: u32,
    /// True when the host process is shared by several services (for example `svchost.exe`).
    pub shared_process: bool,
} // End of struct ServiceInfo.

/// Reads processes and system totals, read-only and without administrator rights.
///
/// Contract for implementations: never write to another process, never start an ETW session,
/// never raise privileges; anything that would need them is reported as an [`OsError`] of
/// kind `NeedsElevation` or `Unsupported`, which core turns into a Limitation.
pub trait ResourceProbe: Send + Sync {
    /// Reads system-wide memory and CPU totals.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ReadSystemTotals`.
    fn system_totals(&self) -> Result<SystemTotals, OsError>;

    /// Lists every process with whatever counters can be read.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ListProcesses` when the listing itself fails, or kind
    /// `Cancelled` when `cancel` fired.
    fn processes(&self, cancel: &CancelToken) -> Result<Vec<ProcessSample>, OsError>;

    /// Lists services and their host processes.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ListServices`.
    fn services(&self) -> Result<Vec<ServiceInfo>, OsError>;

    /// Lists TCP and UDP endpoints per process.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ListConnections`.
    fn connections(&self) -> Result<Vec<Connection>, OsError>;

    /// Reads the GPU engine and GPU process memory counters.
    ///
    /// # Errors
    ///
    /// [`OsError`] with operation `ReadGpuCounters`; kind `Unsupported` when the counters do
    /// not exist on this machine.
    fn gpu(&self) -> Result<GpuReadings, OsError>;
} // End of trait ResourceProbe.
