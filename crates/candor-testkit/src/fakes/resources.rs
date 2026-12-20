//! [`FakeResources`]: a scripted [`ResourceProbe`].
//!
//! Each call to [`ResourceProbe::processes`] returns the next queued frame; the last frame
//! repeats once the queue is exhausted. Frames are built from [`ProcessSpec`] values, which
//! (unlike [`ProcessSample`]) can be cloned.

use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, PoisonError};

use candor_os::{
    CancelToken, Connection, CpuTimes, GpuReadings, IoCounters, MemoryCounters, OsError,
    OsErrorKind, OsOperation, OsTarget, ProcessInfo, ProcessSample, ResourceProbe, ServiceInfo,
    SystemTotals,
};

/// One process as the fake returns it.
#[derive(Debug, Clone, PartialEq)]
pub struct ProcessSpec {
    /// The process identity.
    pub info: ProcessInfo,
    /// Memory counters, or `None` when unreadable.
    pub memory: Option<MemoryCounters>,
    /// CPU times, or `None` when unreadable.
    pub cpu: Option<CpuTimes>,
    /// I/O counters, or `None` when unreadable.
    pub io: Option<IoCounters>,
    /// When set, the sample carries an issue of this kind (for example `AccessDenied`).
    pub issue: Option<OsErrorKind>,
} // End of struct ProcessSpec.

impl ProcessSpec {
    /// Converts the spec into the sample the probe returns.
    fn to_sample(&self) -> ProcessSample {
        let pid: u32 = self.info.key.pid;
        let issue: Option<OsError> = self
            .issue
            .map(|kind| OsError::new(OsOperation::OpenProcess, OsTarget::Process(pid), kind));

        ProcessSample {
            info: self.info.clone(),
            memory: self.memory,
            cpu: self.cpu,
            io: self.io,
            issue,
        }
    } // End of fn to_sample.
} // End of impl ProcessSpec.

/// Which probe call an injected failure applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ResourceCall {
    /// [`ResourceProbe::system_totals`].
    SystemTotals,
    /// [`ResourceProbe::processes`].
    Processes,
    /// [`ResourceProbe::services`].
    Services,
    /// [`ResourceProbe::connections`].
    Connections,
    /// [`ResourceProbe::gpu`].
    Gpu,
} // End of enum ResourceCall.

impl ResourceCall {
    /// The operation reported for this call.
    fn operation(self) -> OsOperation {
        match self {
            Self::SystemTotals => OsOperation::ReadSystemTotals,
            Self::Processes => OsOperation::ListProcesses,
            Self::Services => OsOperation::ListServices,
            Self::Connections => OsOperation::ListConnections,
            Self::Gpu => OsOperation::ReadGpuCounters,
        } // End of match self.
    } // End of fn operation.
} // End of impl ResourceCall.

/// Scripted system totals, processes, services, connections and GPU rows.
#[derive(Debug, Default)]
pub struct FakeResources {
    totals: SystemTotals,
    frames: Mutex<VecDeque<Vec<ProcessSpec>>>,
    last_frame: Mutex<Vec<ProcessSpec>>,
    services: Vec<ServiceInfo>,
    connections: Vec<Connection>,
    gpu: GpuReadings,
    failures: HashMap<ResourceCall, OsErrorKind>,
} // End of struct FakeResources.

impl FakeResources {
    /// Creates a fake reporting `totals` and no processes.
    #[must_use]
    pub fn new(totals: SystemTotals) -> Self {
        Self {
            totals,
            ..Self::default()
        }
    } // End of fn new.

    /// Queues one frame of processes for a later [`ResourceProbe::processes`] call.
    pub fn push_frame(&mut self, processes: Vec<ProcessSpec>) -> &mut Self {
        self.frames
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .push_back(processes);
        self
    } // End of fn push_frame.

    /// Sets the services list.
    pub fn set_services(&mut self, services: Vec<ServiceInfo>) -> &mut Self {
        self.services = services;
        self
    } // End of fn set_services.

    /// Sets the connections list.
    pub fn set_connections(&mut self, connections: Vec<Connection>) -> &mut Self {
        self.connections = connections;
        self
    } // End of fn set_connections.

    /// Sets the GPU counter rows.
    pub fn set_gpu(&mut self, gpu: GpuReadings) -> &mut Self {
        self.gpu = gpu;
        self
    } // End of fn set_gpu.

    /// Makes `call` fail with `kind`.
    pub fn fail(&mut self, call: ResourceCall, kind: OsErrorKind) -> &mut Self {
        self.failures.insert(call, kind);
        self
    } // End of fn fail.

    /// Returns the injected failure for `call`, if any.
    fn check(&self, call: ResourceCall) -> Result<(), OsError> {
        match self.failures.get(&call) {
            Some(kind) => Err(OsError::new(call.operation(), OsTarget::System, *kind)),
            None => Ok(()),
        } // End of match failures.
    } // End of fn check.

    /// Takes the next queued frame, or repeats the last one.
    fn next_frame(&self) -> Vec<ProcessSpec> {
        // Poisoned locks only mean another test thread panicked; the data is still valid.
        let mut frames = self.frames.lock().unwrap_or_else(PoisonError::into_inner);
        let mut last = self
            .last_frame
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        if let Some(frame) = frames.pop_front() {
            *last = frame;
        } // End of if let frame.

        last.clone()
    } // End of fn next_frame.
} // End of impl FakeResources.

impl ResourceProbe for FakeResources {
    fn system_totals(&self) -> Result<SystemTotals, OsError> {
        self.check(ResourceCall::SystemTotals)?;
        Ok(self.totals)
    } // End of fn system_totals.

    fn processes(&self, cancel: &CancelToken) -> Result<Vec<ProcessSample>, OsError> {
        self.check(ResourceCall::Processes)?;

        if cancel.is_cancelled() {
            return Err(OsError::cancelled(
                OsOperation::ListProcesses,
                OsTarget::System,
            ));
        } // End of if is_cancelled.

        let frame: Vec<ProcessSpec> = self.next_frame();
        let samples: Vec<ProcessSample> = frame.iter().map(ProcessSpec::to_sample).collect();

        Ok(samples)
    } // End of fn processes.

    fn services(&self) -> Result<Vec<ServiceInfo>, OsError> {
        self.check(ResourceCall::Services)?;
        Ok(self.services.clone())
    } // End of fn services.

    fn connections(&self) -> Result<Vec<Connection>, OsError> {
        self.check(ResourceCall::Connections)?;
        Ok(self.connections.clone())
    } // End of fn connections.

    fn gpu(&self) -> Result<GpuReadings, OsError> {
        self.check(ResourceCall::Gpu)?;
        Ok(self.gpu.clone())
    } // End of fn gpu.
} // End of impl ResourceProbe for FakeResources.

#[cfg(test)]
mod tests {
    use super::*;
    use candor_os::{FileTime, ProcessAccess, ProcessKey};

    fn spec(pid: u32, commit: u64) -> ProcessSpec {
        ProcessSpec {
            info: ProcessInfo {
                key: ProcessKey {
                    pid,
                    start_time: FileTime(100),
                },
                parent_pid: None,
                image_name: format!("p{pid}.exe"),
                image_path: None,
                package_id: None,
                session_id: Some(1),
                access: ProcessAccess::Limited,
            },
            memory: Some(MemoryCounters {
                private_commit: commit,
                ..MemoryCounters::default()
            }),
            cpu: None,
            io: None,
            issue: None,
        }
    } // End of fn spec.

    #[test]
    fn frames_play_in_order_then_the_last_repeats() {
        let mut fake = FakeResources::new(SystemTotals::default());
        fake.push_frame(vec![spec(1, 10)])
            .push_frame(vec![spec(1, 20)]);
        let cancel = CancelToken::new();

        let commits: Vec<u64> = (0..3)
            .map(|_| {
                fake.processes(&cancel).unwrap()[0]
                    .memory
                    .unwrap()
                    .private_commit
            })
            .collect();

        assert_eq!(commits, vec![10, 20, 20]);
    } // End of fn frames_play_in_order_then_the_last_repeats.

    #[test]
    fn issues_and_failures_are_reported() {
        let mut fake = FakeResources::new(SystemTotals::default());
        let denied = ProcessSpec {
            issue: Some(OsErrorKind::AccessDenied),
            memory: None,
            ..spec(4, 0)
        };
        fake.push_frame(vec![denied])
            .fail(ResourceCall::Gpu, OsErrorKind::Unsupported);

        let samples = fake.processes(&CancelToken::new()).unwrap();

        assert_eq!(
            samples[0].issue.as_ref().unwrap().kind(),
            OsErrorKind::AccessDenied
        );
        assert_eq!(fake.gpu().unwrap_err().kind(), OsErrorKind::Unsupported);
    } // End of fn issues_and_failures_are_reported.
} // End of mod tests.
